// SPDX-License-Identifier: GPL-2.0
/*
 * Transport to the FPC trustlet: /dev/teei_fp ioctl(CMD_FP_CMD).
 *
 * Each call opens a TA session (the kernel driver does that per ioctl) so a
 * failed call never wedges the link; the trustlet reloads itself as needed.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "fpc1022_hal.h"

#define TEEI_IOC_MAGIC		'T'
#define CMD_FP_CMD		_IO(TEEI_IOC_MAGIC, 0x2)

static int ta_fd = -1;
int fpc_verbosity = LOG_INFO;

static int64_t log_t0;

int64_t log_now_ms(void);

int64_t log_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);

	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void fpc_log(int level, const char *fmt, ...)
{
	va_list ap;

	if (level > fpc_verbosity)
		return;

	if (!log_t0)
		log_t0 = log_now_ms();

	fprintf(stderr, "[%7.3f] ", (log_now_ms() - log_t0) / 1000.0);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

int ta_open(void)
{
	ta_fd = open("/dev/teei_fp", O_RDWR | O_CLOEXEC);
	if (ta_fd < 0) {
		log_err("open /dev/teei_fp: %s", strerror(errno));
		return -errno;
	}

	return 0;
}

void ta_close(void)
{
	if (ta_fd >= 0) {
		close(ta_fd);
		ta_fd = -1;
	}
}

/*
 * The one transfer routine: every command is
 *
 *   [0x00] Microtrust descriptor - desc[3] is the byte count the driver hands
 *          to the TA, and the TA sees everything from 0x10 on.
 *   [0x10] TA command struct: int32 target, int32 command, int32 response,
 *          uint32 response/size, then the command's parameters.
 *
 * @size lands in the struct's `size` field (which several commands use as an
 * input as well: db_open takes its mode there), @params in the parameter
 * block.  Small commands are always padded to FPC_TA_BUF_SIZE because the
 * trustlet rejects a shorter message - it reads parameters it assumes are
 * there.
 */
int fpc_last_ioctl_ret;

/*
 * The full transfer.  The buffer is
 *
 *   +0  ...    Microtrust descriptor.  The TEE writes the trustlet's signed
 *              result (the value fpc_tac_transfer() returns) to +8.
 *   +12 u32    byte count handed to the trustlet (input)
 *   +16 int32  target (module)
 *   +20 int32  command (subcmd)
 *   +24 u32    low     (command word 0: answer/size/challenge low)
 *   +28 u32    high    (command word 1: size/answer/challenge high)
 *   +32        parameters
 *
 * The return value is the status from the descriptor, NOT command word 0:
 * word 0 is a result (finger id, remaining count, size, challenge...) and is
 * often 0 even when the trustlet failed.
 */
int ta_route_words(int module, int subcmd, uint32_t low, uint32_t high,
		   void *params, size_t len, uint32_t *word0, uint32_t *word1)
{
	uint8_t *buf;
	size_t payload = 16 + len;
	int64_t start, elapsed;
	int ret, status;

	if (ta_fd < 0)
		return -EBADF;

	if (payload < FPC_TA_BUF_SIZE)
		payload = FPC_TA_BUF_SIZE;

	buf = calloc(1, 16 + payload);
	if (!buf)
		return -ENOMEM;

	*(uint32_t *)(buf + 12) = payload;
	*(int32_t *)(buf + 16) = module;
	*(int32_t *)(buf + 20) = subcmd;
	*(uint32_t *)(buf + 24) = low;
	*(uint32_t *)(buf + 28) = high;
	if (len)
		memcpy(buf + 32, params, len);

	start = log_now_ms();
	ret = ioctl(ta_fd, CMD_FP_CMD, buf);
	elapsed = log_now_ms() - start;

	fpc_last_ioctl_ret = ret;

	if (ret < 0) {
		status = -errno;
		log_err("route %#x/%#x: ioctl: %s", module, subcmd,
			strerror(errno));
		goto out;
	}

	/* The TEEI layer writes the trustlet's return value at descriptor +8. */
	status = *(int32_t *)(buf + 8);

	if (len)
		memcpy(params, buf + 32, len);
	if (word0)
		*word0 = *(uint32_t *)(buf + 24);
	if (word1)
		*word1 = *(uint32_t *)(buf + 28);

	log_dbg("route %#x/%#x (%zu B) -> %d (w0 %u, w1 %u, ioctl %d) "
		"in %lld ms", module, subcmd, len, status,
		*(uint32_t *)(buf + 24), *(uint32_t *)(buf + 28), ret,
		(long long)elapsed);

out:
	free(buf);

	return status;
}

/* The common case: the command's low word is an output, so it starts at 0. */
int ta_route_var(int module, int subcmd, uint32_t size, void *params,
		 size_t len, uint32_t *answer)
{
	return ta_route_words(module, subcmd, 0, size, params, len, NULL,
			      answer);
}

/* Same as ta_route(), but copies the trustlet's reply back into @params. */
int ta_route_full(int module, int subcmd, void *params, size_t len,
		  uint32_t *answer)
{
	return ta_route_var(module, subcmd, 0, params, len, answer);
}

int ta_route_filled(int module, int subcmd, void *params, size_t len)
{
	return ta_route_var(module, subcmd, 0, params, len, NULL);
}

int ta_route(int module, int subcmd, const void *params, size_t len)
{
	/* ta_route_var() copies the reply back into @params, so hand it a
	 * writable copy of what the caller passed. */
	uint8_t scratch[FPC_TA_BUF_SIZE - 16];
	size_t n = len < sizeof(scratch) ? len : sizeof(scratch);

	if (len > sizeof(scratch)) {
		log_err("route %#x/%#x: %zu bytes of params is too much",
			module, subcmd, len);
		return -EINVAL;
	}

	if (n)
		memcpy(scratch, params, n);

	return ta_route_var(module, subcmd, 0, scratch, n, NULL);
}
