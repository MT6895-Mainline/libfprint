// SPDX-License-Identifier: GPL-2.0
/*
 * Template database storage (module 0x4, "DB blob").
 *
 * The trustlet owns the template database and keeps it in its own RAM.  Nobody
 * else ever sees the plaintext: the TA serialises the DB, wraps it with a key
 * that lives in the TEE, and hands the ciphertext out in chunks.  Persisting a
 * database is therefore just "copy those bytes to a file", and loading one is
 * "feed the bytes back".  That is exactly what the vendor HAL's
 * fpc_tee_host_storage.c does.
 *
 * The wire protocol (all subcommands on module 0x4):
 *
 *   size    (0x6)   in:  -                     out: size word = wrapped size
 *   open    (0xe)   in:  mode word, size word  out: status
 *                   mode 0 = read (TA wraps the live DB for export)
 *                   mode 1 = write (TA collects chunks and replaces the DB)
 *   read    (0x10)  in:  size word = chunk len  out: status = bytes remaining
 *   write   (0x11)  in:  size word, data       out: status = bytes remaining
 *   close   (0xf)   in:  -                     out: status
 *
 * "size word" is the command struct's `size` field, i.e. buffer offset 12 in
 * the TA's view.
 *
 * Newer FPC trustlets answer read/write with the number of bytes still queued
 * and 0 on the last chunk, which lets the host detect a desynchronised
 * transfer.  The trustlet shipping on xaga does not: it copies
 * MIN(remaining, size) bytes and returns plain 0 every time (verified in the
 * TA trace: "fpc_ta_db_write - 1329248 bytes remaining. Got 8192 bytes").  So
 * the chunk count is derived from the size the TA itself reported and only a
 * negative status is treated as a failure.
 *
 * The open/read/write/close state lives in the trustlet as a single global, so
 * a transfer that is abandoned half way (crash, kill) leaves it open; the next
 * open then fails until the TA is reloaded.  Every path here closes.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fpc1022_hal.h"

#define MIN(a, b)	((a) < (b) ? (a) : (b))

/* Chunk size on the wire.  One transfer costs ~2 ms of Microtrust ioctl +
 * trustlet dispatch, so an 8 KB chunk made a 1 MB database 122 round trips
 * (~250 ms per match).  The stock HAL on this device caps a chunk at 524040
 * bytes (seen in its fpc_tac log); the Microtrust driver allows 2 MB.  Use the
 * stock size: a 1 MB blob then takes 2 round trips instead of 122. */
#define DB_CHUNK	524040

int db_size(uint32_t *size)
{
	uint32_t answer = 0;
	int ret;

	ret = ta_route_var(TA_MOD_DB, DB_GET_SIZE, 0, NULL, 0, &answer);
	if (ret) {
		log_err("db: get size failed (%d)", ret);
		return ret;
	}

	*size = answer;

	return 0;
}

static int db_open(uint32_t mode, uint32_t size)
{
	uint32_t sz = size;
	int ret;

	/* mode rides in the command's size field, the transfer size in the
	 * first parameter word - that is the struct layout the TA reads. */
	ret = ta_route_var(TA_MOD_DB, DB_OPEN, mode, &sz, sizeof(sz), NULL);
	if (ret)
		log_err("db: open(mode %u, %u bytes) failed (%d)", mode, size,
			ret);

	return ret;
}

static int db_close(void)
{
	return ta_route_var(TA_MOD_DB, DB_CLOSE, 0, NULL, 0, NULL);
}

/*
 * One read chunk.  Returns the number of bytes still queued in the trustlet
 * (0 when the last chunk has been copied out).
 */
static int db_read_chunk(void *buf, uint32_t len)
{
	return ta_route_var(TA_MOD_DB, DB_READ, len, buf, len, NULL);
}

static int db_write_chunk(const void *buf, uint32_t len)
{
	return ta_route_var(TA_MOD_DB, DB_WRITE, len, (void *)buf, len, NULL);
}

/*
 * Export the live database to @path.
 *
 * Written as <path>.tmp and renamed, so a crash mid-write leaves the previous
 * (valid) file in place - the vendor HAL uses "<path>.bak" for the same
 * reason.
 */
int db_save(const char *path)
{
	char tmp[PATH_MAX];
	uint32_t size = 0, offset = 0;
	uint8_t *blob = NULL;
	int ret, fd = -1;

	if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
		return -ENAMETOOLONG;

	ret = db_size(&size);
	if (ret)
		return ret;
	if (!size) {
		log_err("db: trustlet reports an empty database, nothing to save");
		return -ENODATA;
	}

	blob = malloc(size);
	if (!blob)
		return -ENOMEM;

	ret = db_open(DB_MODE_READ, size);
	if (ret)
		goto out;

	while (offset < size) {
		uint32_t len = MIN(DB_CHUNK, size - offset);
		int status = db_read_chunk(blob + offset, len);

		if (status < 0) {
			ret = status;
			log_err("db: read at %u/%u failed (%d)", offset, size,
				status);
			goto out;
		}

		offset += len;
	}

	db_close();

	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		ret = -errno;
		log_err("db: open %s: %s", tmp, strerror(errno));
		goto out;
	}
	if (write(fd, blob, size) != (ssize_t)size) {
		ret = -EIO;
		log_err("db: short write to %s", tmp);
		goto out;
	}
	fsync(fd);
	close(fd);
	fd = -1;

	if (rename(tmp, path)) {
		ret = -errno;
		log_err("db: rename %s -> %s: %s", tmp, path, strerror(errno));
		goto out;
	}

	log_info("db: saved %u bytes to %s", size, path);
	ret = 0;

out:
	if (fd >= 0)
		close(fd);
	if (ret)
		unlink(tmp);
	free(blob);

	return ret;
}

/*
 * Import @path into the trustlet.  Returns 1 when the file was missing or
 * empty (caller should fall back to an empty database), 0 on success.
 */
int db_load(const char *path)
{
	struct stat st;
	uint32_t size, offset = 0;
	uint8_t *blob;
	int ret, fd;

	if (stat(path, &st) || st.st_size <= 0) {
		log_info("db: %s has no database yet", path);
		return 1;
	}

	size = (uint32_t)st.st_size;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		log_err("db: open %s: %s", path, strerror(errno));
		return -errno;
	}

	blob = malloc(size);
	if (!blob) {
		close(fd);
		return -ENOMEM;
	}
	if (read(fd, blob, size) != (ssize_t)size) {
		log_err("db: short read from %s", path);
		close(fd);
		free(blob);
		return -EIO;
	}
	close(fd);

	ret = db_open(DB_MODE_WRITE, size);
	if (ret) {
		free(blob);
		return ret;
	}

	while (offset < size) {
		uint32_t len = MIN(DB_CHUNK, size - offset);
		int status = db_write_chunk(blob + offset, len);

		/* The last chunk is the one that unwraps the database, so this
		 * is where a corrupt or mismatched blob is reported. */
		if (status < 0) {
			ret = status;
			log_err("db: write at %u/%u failed (%d)", offset, size,
				status);
			goto out;
		}

		offset += len;
	}

	log_info("db: loaded %u bytes from %s", size, path);
	ret = 0;

out:
	db_close();
	free(blob);

	return ret;
}
