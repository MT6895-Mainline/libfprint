// SPDX-License-Identifier: GPL-2.0
/*
 * Native Gatekeeper client for the Microtrust gatekeeper trustlet.
 *
 * The stock gatekeeper.beanpod.so HAL is only an ABI adapter: it encodes an
 * AOSP EnrollRequest/VerifyRequest into a 4 KB shared buffer and invokes the
 * trustlet through /dev/isee_tee0 with command 0x51.  There is no cryptography
 * in the HAL; the trustlet owns the key and signs the hw_auth_token itself.
 *
 * Wire format (all little-endian, header 21 bytes, buffers follow at +21):
 *
 *   enroll  u8 cmd=1 | u32 uid | u32 handle_len | u32 cur_pw_len
 *           | u32 new_pw_len | u32 pad | handle, cur_pw, new_pw
 *   verify  u8 cmd=2 | u32 uid | u64 challenge | u32 handle_len
 *           | u32 pw_len | handle, pw
 *
 *   response: u32 error | u32 payload_len | u32 retry_timeout | payload @12
 *
 * Errors: 0 ok, 1 parameter wrong, 2 retry, 3 unknown/inner, 4 password wrong,
 *         5 not implemented, 6 bad command.
 *
 * The GP parameter shape is the Microtrust one, not mainline <linux/tee.h>:
 * a session is opened with four parameters, the invoke uses the same four
 * parameters with the whole 4 KB buffer as MEMREF_INOUT in param0, and shared
 * memory is mmap()ed from the tee device and named with TEE_IOC_SHM_ID.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "fpc1022_hal.h"

#define TEE_DEVICE		"/dev/isee_tee0"
#define TEE_IOC_MAGIC		0xa4
#define TEE_IOC_NR(req)		((req) & 0xff)
#define GK_TA_FUNC		0x51
#define GK_BUF_SIZE		4096

#define ATTR_MEMREF_INOUT	7

/* Microtrust TEE fork's ioctl structs (see tee-cli.c for the full rationale). */
struct tee_param {
	uint64_t attr;
	uint64_t a;
	uint64_t b;
	uint64_t c;
};

struct tee_buf_data {
	uint64_t buf_ptr;
	uint64_t buf_len;
};

struct tee_version_data {
	uint32_t impl_id;
	uint32_t impl_caps;
	uint32_t gen_caps;
};

struct tee_open_session_arg {
	uint8_t  uuid[16];
	uint8_t  clnt_uuid[16];
	uint32_t clnt_login;
	uint32_t cancel_id;
	uint32_t session;
	uint32_t ret;
	uint32_t ret_origin;
	uint32_t num_params;
	struct tee_param params[];
};

struct tee_invoke_arg {
	uint32_t func;
	uint32_t session;
	uint32_t cancel_id;
	uint32_t ret;
	uint32_t ret_origin;
	uint32_t num_params;
	struct tee_param params[];
};

struct tee_close_session_arg {
	uint32_t session;
};

struct tee_set_hostname_arg {
	char hostname[16];
};

#define TEE_IOC_VERSION		_IOR(TEE_IOC_MAGIC, 0, struct tee_version_data)
#define TEE_IOC_SET_HOSTNAME	_IOR(TEE_IOC_MAGIC, 8, struct tee_set_hostname_arg)
#define TEE_IOC_SHM_ID		_IOR(TEE_IOC_MAGIC, 13, struct tee_buf_data)
#define TEE_IOC_OPEN_SESSION	_IOR(TEE_IOC_MAGIC, 2, struct tee_buf_data)
#define TEE_IOC_INVOKE		_IOR(TEE_IOC_MAGIC, 3, struct tee_buf_data)
#define TEE_IOC_CLOSE_SESSION	_IOR(TEE_IOC_MAGIC, 5, struct tee_close_session_arg)

/* The UUID bytes are passed in the order they appear in the .ta filename. */
static const uint8_t gk_uuid[16] = {
	0xc1, 0x88, 0x2f, 0x2d, 0x88, 0x5e, 0x4e, 0x13,
	0xa8, 0xc8, 0xe2, 0x62, 0x24, 0x61, 0xb2, 0xfa,
};

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static const char *gk_error_string(unsigned int err)
{
	switch (err) {
	case 0: return "ok";
	case 1: return "parameter wrong";
	case 2: return "retry timeout";
	case 3: return "unknown/inner error";
	case 4: return "password wrong";
	case 5: return "not implemented";
	case 6: return "bad command";
	default: return "unknown error";
	}
}

/*
 * One 0x51 invoke.  @buf must hold 4096 bytes; the trustlet overwrites it with
 * its response.  Returns 0 on success, negative errno on failure.
 */
static int gk_invoke(uint8_t *buf, size_t retry_off)
{
	struct tee_open_session_arg *os = NULL;
	struct tee_invoke_arg *iv = NULL;
	struct tee_close_session_arg cs;
	struct tee_buf_data bd;
	struct tee_set_hostname_arg hn = { 0 };
	uint8_t *shm = NULL;
	long shmid;
	int fd, ret = 0;
	uint32_t gk_err;

	fd = open(TEE_DEVICE, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		log_err("gatekeeper: open %s: %s", TEE_DEVICE, strerror(errno));
		return -errno;
	}

	/* Same hostname the Microtrust clients use. */
	strcpy(hn.hostname, "bta_loader");
	if (ioctl(fd, TEE_IOC_SET_HOSTNAME, &hn) < 0)
		log_dbg("gatekeeper: set hostname: %s (continuing)",
			strerror(errno));

	shm = mmap(NULL, GK_BUF_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
		   fd, 0);
	if (shm == MAP_FAILED) {
		log_err("gatekeeper: mmap: %s", strerror(errno));
		ret = -errno;
		goto out;
	}
	memcpy(shm, buf, GK_BUF_SIZE);

	shmid = ioctl(fd, TEE_IOC_SHM_ID, shm);
	if (shmid < 0) {
		log_err("gatekeeper: SHM_ID: %s", strerror(errno));
		ret = -errno;
		goto out_unmap;
	}

	os = calloc(1, sizeof(*os) + 4 * sizeof(struct tee_param));
	if (!os) {
		ret = -ENOMEM;
		goto out_unmap;
	}
	memcpy(os->uuid, gk_uuid, sizeof(gk_uuid));
	os->clnt_login = 0;
	os->num_params = 4;
	bd.buf_ptr = (uint64_t)(unsigned long)os;
	bd.buf_len = sizeof(*os) + 4 * sizeof(struct tee_param);
	if (ioctl(fd, TEE_IOC_OPEN_SESSION, &bd) < 0) {
		log_err("gatekeeper: OPEN_SESSION: %s", strerror(errno));
		ret = -errno;
		goto out_free;
	}
	if (os->ret) {
		log_err("gatekeeper: open refused (ret %#x origin %u)",
			os->ret, os->ret_origin);
		ret = -EIO;
		goto out_close;
	}

	iv = calloc(1, sizeof(*iv) + 4 * sizeof(struct tee_param));
	if (!iv) {
		ret = -ENOMEM;
		goto out_close;
	}
	iv->func = GK_TA_FUNC;
	iv->session = os->session;
	iv->num_params = 4;
	iv->params[0].attr = ATTR_MEMREF_INOUT;
	iv->params[0].a = 0;
	iv->params[0].b = GK_BUF_SIZE;
	iv->params[0].c = (uint64_t)shmid;

	bd.buf_ptr = (uint64_t)(unsigned long)iv;
	bd.buf_len = sizeof(*iv) + 4 * sizeof(struct tee_param);
	if (ioctl(fd, TEE_IOC_INVOKE, &bd) < 0) {
		log_err("gatekeeper: INVOKE: %s", strerror(errno));
		ret = -errno;
		goto out_free_iv;
	}
	if (iv->ret) {
		log_err("gatekeeper: invoke refused (ret %#x origin %u)",
			iv->ret, iv->ret_origin);
		ret = -EIO;
		goto out_free_iv;
	}

	memcpy(buf, shm, GK_BUF_SIZE);

	gk_err = get_le32(buf);
	if (gk_err) {
		uint32_t retry = get_le32(buf + retry_off);

		if (gk_err == 4)
			log_err("gatekeeper: %s", gk_error_string(gk_err));
		else if (gk_err == 2)
			log_err("gatekeeper: %s (%u s)",
				gk_error_string(gk_err), retry);
		else
			log_err("gatekeeper: %s (%u)",
				gk_error_string(gk_err), gk_err);

		switch (gk_err) {
		case 1: ret = -EINVAL; break;
		case 2: ret = -EAGAIN; break;
		case 4: ret = -EACCES; break;
		default: ret = -EIO; break;
		}
	}

out_free_iv:
	free(iv);
out_close:
	cs.session = os->session;
	ioctl(fd, TEE_IOC_CLOSE_SESSION, &cs);
out_free:
	free(os);
out_unmap:
	munmap(shm, GK_BUF_SIZE);
out:
	close(fd);
	return ret;
}

/*
 * Create a password handle for @uid with @pin.  The caller owns the returned
 * handle bytes and must store them; Gatekeeper keeps only the matching record.
 */
int gk_enroll(uint32_t uid, const uint8_t *pin, size_t pin_len,
	      uint8_t *handle, size_t *handle_len)
{
	uint8_t *buf;
	uint32_t len;
	int ret;

	if (!pin || !pin_len || pin_len > 512)
		return -EINVAL;
	if (!handle || !handle_len || *handle_len < 512)
		return -EINVAL;

	buf = calloc(1, GK_BUF_SIZE);
	if (!buf)
		return -ENOMEM;

	buf[0] = 1;
	put_le32(buf + 1, uid);
	put_le32(buf + 5, 0);			/* current handle: none */
	put_le32(buf + 9, 0);			/* current password: none */
	put_le32(buf + 13, (uint32_t)pin_len);
	put_le32(buf + 17, 0);
	memcpy(buf + 21, pin, pin_len);

	ret = gk_invoke(buf, 8);
	if (!ret) {
		len = get_le32(buf + 4);
		if (len == 0 || len > *handle_len || 12 + len > GK_BUF_SIZE) {
			log_err("gatekeeper: enroll returned invalid handle length %u",
				len);
			ret = -EPROTO;
		} else {
			memcpy(handle, buf + 12, len);
			*handle_len = len;
			log_info("gatekeeper: enrolled uid %#x, handle %u bytes",
				 uid, len);
		}
	}

	free(buf);
	return ret;
}

/*
 * Ask Gatekeeper to verify @pin against @handle and sign @challenge.  On
 * success @token holds the 69-byte hw_auth_token_t and *token_len is 69.
 */
int gk_verify(uint32_t uid, uint64_t challenge,
	      const uint8_t *handle, size_t handle_len,
	      const uint8_t *pin, size_t pin_len,
	      uint8_t *token, size_t *token_len)
{
	uint8_t *buf;
	uint32_t len;
	int ret;

	if (!handle || !handle_len || handle_len > 512)
		return -EINVAL;
	if (!pin || !pin_len || pin_len > 512)
		return -EINVAL;
	if (!token || !token_len || *token_len < 69)
		return -EINVAL;

	buf = calloc(1, GK_BUF_SIZE);
	if (!buf)
		return -ENOMEM;

	buf[0] = 2;
	put_le32(buf + 1, uid);
	for (int i = 0; i < 8; i++)
		buf[5 + i] = (uint8_t)(challenge >> (8 * i));
	put_le32(buf + 13, (uint32_t)handle_len);
	put_le32(buf + 17, (uint32_t)pin_len);
	memcpy(buf + 21, handle, handle_len);
	memcpy(buf + 21 + handle_len, pin, pin_len);

	ret = gk_invoke(buf, 9);
	if (!ret) {
		len = get_le32(buf + 4);
		if (len != 69) {
			log_err("gatekeeper: verify returned %u-byte token, expected 69",
				len);
			ret = -EPROTO;
		} else if (13 + len > GK_BUF_SIZE) {
			ret = -EPROTO;
		} else {
			/*
			 * The verify response carries one extra byte at +8
			 * (request_reenroll), retry_timeout at +9, and the token
			 * at +13.  (The enroll response has retry_timeout at +8
			 * and the handle at +12.)
			 */
			memcpy(token, buf + 13, len);
			*token_len = len;
			log_info("gatekeeper: uid %#x verified, %u-byte token",
				 uid, len);
		}
	}

	free(buf);
	return ret;
}
