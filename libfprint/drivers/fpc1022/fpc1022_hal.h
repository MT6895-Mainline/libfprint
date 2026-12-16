/* SPDX-License-Identifier: GPL-2.0 */
/*
 * fpc1022 - hardware access for the stock FPC1540/FPC1022 trustlet on
 * mainline Linux.
 *
 * The sensor protocol lives in the trustlet; this layer speaks the command
 * ABI over /dev/teei_fp, the Gatekeeper ABI over /dev/isee_tee0 and the IRQ
 * contract over sysfs.  It is derived from the standalone fpc-hal client.
 */
#ifndef FPC1022_HAL_H
#define FPC1022_HAL_H

#include <stddef.h>
#include <stdint.h>

/*
 * Keep the exported hardware symbols driver-local in libfprint.  The original
 * fpc-hal source is intentionally kept close to its standalone form, so map
 * the handful of global entry points to prefixed names instead of rewriting
 * every call site.
 */
#define ta_open fpc1022_ta_open
#define ta_close fpc1022_ta_close
#define ta_route fpc1022_ta_route
#define ta_route_filled fpc1022_ta_route_filled
#define ta_route_full fpc1022_ta_route_full
#define ta_route_var fpc1022_ta_route_var
#define ta_route_words fpc1022_ta_route_words
#define fpc_last_ioctl_ret fpc1022_last_ioctl_ret
#define fpc_verbosity fpc1022_verbosity
#define fpc_log fpc1022_log
#define hw_auth_init fpc1022_hw_auth_init
#define hw_auth_set_challenge fpc1022_hw_auth_set_challenge
#define hw_auth_get_challenge fpc1022_hw_auth_get_challenge
#define hw_auth_authorize_enrol fpc1022_hw_auth_authorize_enrol
#define hw_auth_get_result fpc1022_hw_auth_get_result
#define hw_auth_set_token_validation fpc1022_hw_auth_set_token_validation
#define gk_enroll fpc1022_gk_enroll
#define gk_verify fpc1022_gk_verify
#define sensor_init fpc1022_sensor_init
#define sensor_arm fpc1022_sensor_arm
#define sensor_service fpc1022_sensor_service
#define sensor_capture fpc1022_sensor_capture
#define sensor_deep_sleep fpc1022_sensor_deep_sleep
#define bio_init fpc1022_bio_init
#define bio_ensure_init fpc1022_bio_ensure_init
#define bio_prepare_db fpc1022_bio_prepare_db
#define bio_begin_enrol fpc1022_bio_begin_enrol
#define bio_enrol fpc1022_bio_enrol
#define bio_end_enrol fpc1022_bio_end_enrol
#define bio_identify fpc1022_bio_identify
#define bio_open_db fpc1022_bio_open_db
#define bio_activate fpc1022_bio_activate
#define bio_get_finger_ids fpc1022_bio_get_finger_ids
#define bio_delete fpc1022_bio_delete
#define bio_update_template fpc1022_bio_update_template
#define bio_save_db fpc1022_bio_save_db
#define db_size fpc1022_db_size
#define db_save fpc1022_db_save
#define db_load fpc1022_db_load
#define fp_irq_open fpc1022_irq_open
#define fp_irq_wait fpc1022_irq_wait
#define fp_irq_level fpc1022_irq_level
#define fp_irq_close fpc1022_irq_close

/*
 * Transport buffer.
 *
 *   [0x00] Microtrust descriptor.  drivers/tee/teei/400/teei_fp/fp_func.c reads
 *          the TA's byte count from desc[3] (buf[12]) and hands the TA buf+16.
 *   [0x10] FPC command: int32 module, int32 subcmd, int32 status, u32 size.
 *
 * A full 0x100-byte payload is always passed; that is what the working
 * userspace harness does and it satisfies the TA's largest command struct.
 */
#define FPC_TA_BUF_SIZE		0x100

struct fpc_msg {
	uint32_t desc[4];
	int32_t  module;
	int32_t  subcmd;
	int32_t  status;
	uint32_t size;
	uint8_t  params[FPC_TA_BUF_SIZE - 16];
};

enum ta_module {
	TA_MOD_HW_AUTH	= 0x3,
	TA_MOD_DB	= 0x4,
	TA_MOD_AUTH	= 0x5,
	TA_MOD_SENSOR	= 0xa,
	TA_MOD_BIO	= 0xb,
};

/* Sensor subcommands, recovered from the shipping trustlet's own trace. */
enum sensor_cmd {
	SENSOR_DEVICE_INIT		= 0,
	SENSOR_CHECK_FINGER_LOST	= 1,
	SENSOR_FINGER_LOST_WAKEUP_SETUP	= 2,
	SENSOR_WAKEUP_SETUP		= 3,
	SENSOR_CAPTURE			= 4,
	SENSOR_DEEP_SLEEP		= 5,
	SENSOR_CHECK_FNGR_DWN_UP_INT	= 11,
	SENSOR_CHECK_FINGER_LOST_WET	= 15,
};

/* Bio subcommands (matcher / template management). */
enum bio_cmd {
	BIO_INIT		= 0,
	BIO_BEGIN_ENROL		= 1,
	BIO_ENROL		= 2,
	BIO_END_ENROL		= 3,
	BIO_IDENTIFY		= 4,
	BIO_UPDATE_TEMPLATE	= 5,
	BIO_LOAD_EMPTY_DB	= 7,
	BIO_SET_GID		= 0x14,
	BIO_GET_FINGER_IDS	= 8,
	BIO_DELETE_TEMPLATE	= 9,
	BIO_SET_ACTIVE_GROUP	= 0xa,
	BIO_LOAD_INSTANCE_DATA	= 0x13,
};

/*
 * Database blob subcommands (module 0x4).  The trustlet keeps one transfer
 * open at a time; see db.c for the protocol.
 */
enum db_cmd {
	DB_GET_SIZE		= 0x6,
	DB_OPEN			= 0xe,
	DB_CLOSE		= 0xf,
	DB_READ			= 0x10,
	DB_WRITE		= 0x11,
};

#define DB_MODE_READ		0	/* TA exports the wrapped database */
#define DB_MODE_WRITE		1	/* TA imports a wrapped database */

/* ---- transport ---- */
int ta_open(void);
void ta_close(void);
int ta_route(int module, int subcmd, const void *params, size_t len);
int ta_route_filled(int module, int subcmd, void *params, size_t len);
int ta_route_full(int module, int subcmd, void *params, size_t len,
		  uint32_t *answer);

/*
 * Same as ta_route_full(), but with the command's `size` word and a parameter
 * block of @len bytes - the byte-array commands (database blob) put their
 * payload there and can be far larger than the fixed 0x100-byte command union.
 */
int ta_route_var(int module, int subcmd, uint32_t size, void *params,
		 size_t len, uint32_t *answer);

/*
 * The full transfer: @low and @high are command words 0 and 1 (the FPC
 * command's offsets 8 and 12).  @word0/@word1 receive the same words on the
 * way out.  The return value is the trustlet status from the Microtrust
 * descriptor (offset 8), not command word 0.
 */
int ta_route_words(int module, int subcmd, uint32_t low, uint32_t high,
		   void *params, size_t len, uint32_t *word0,
		   uint32_t *word1);

/* Raw return value of the last CMD_FP_CMD ioctl (0 on a completed transfer). */
extern int fpc_last_ioctl_ret;

/* ---- hw_auth (module 3): the Android enrol/auth token handshake ---- */
enum hw_auth_cmd {
	HW_AUTH_SET_CHALLENGE	= 1,	/* in:  u64 incoming challenge */
	HW_AUTH_GET_CHALLENGE	= 2,	/* out: u64 outgoing challenge */
	HW_AUTH_AUTHORIZE_ENROL	= 3,	/* in:  69-byte hw_auth_token */
	HW_AUTH_GET_RESULT	= 4,	/* out: 69-byte hw_auth_token */
	HW_AUTH_INIT		= 5,	/* in:  - (fetches the HMAC key) */
	HW_AUTH_SET_TOKEN_CHECK	= 6,	/* in:  u8 enable (in the low word) */
};

int hw_auth_init(void);
int hw_auth_set_challenge(uint64_t challenge);
int hw_auth_get_challenge(uint64_t *challenge);
int hw_auth_authorize_enrol(const void *token, size_t len);
int hw_auth_get_result(void *token, size_t len);

/*
 * Engineering switch (0x3/6): when validation is disabled the trustlet stores
 * an enrolment without an hw_auth_token.  The vendor HAL only touches this
 * from its engineering extension; it is the only way to bootstrap a template
 * on a device whose gatekeeper cannot mint a token.
 */
int hw_auth_set_token_validation(int enable);

/* ---- native Gatekeeper client (module 0x51 through /dev/isee_tee0) ---- */
int gk_enroll(uint32_t uid, const uint8_t *pin, size_t pin_len,
	      uint8_t *handle, size_t *handle_len);
int gk_verify(uint32_t uid, uint64_t challenge,
	      const uint8_t *handle, size_t handle_len,
	      const uint8_t *pin, size_t pin_len,
	      uint8_t *token, size_t *token_len);

/* ---- sensor ---- */
int sensor_init(void);
int sensor_arm(void);
int sensor_service(void);
int sensor_capture(void);
int sensor_deep_sleep(void);

/* ---- matcher ---- */
int bio_init(void);
int bio_ensure_init(void);
int bio_prepare_db(int gid);
int bio_begin_enrol(void);
int bio_enrol(int *remaining);
int bio_end_enrol(int *finger_id);
int bio_identify(int *finger_id);

/*
 * Open a template set: gid, database (from @path, or empty when the file is
 * missing), active group, matcher instance.  Returns 1 when the trustlet came
 * up with an empty database, 0 when @path was loaded.
 */
int bio_open_db(int gid, const char *path);
int bio_activate(int gid);
int bio_get_finger_ids(uint32_t *ids, int max);
int bio_delete(int finger_id);
int bio_update_template(uint32_t *result);
int bio_save_db(const char *path);

/* ---- database blob ---- */
int db_size(uint32_t *size);	/* wrapped size of the live database */
int db_save(const char *path);
int db_load(const char *path);

/* ---- IRQ (sysfs) ---- */
int fp_irq_open(void);
void fp_irq_close(void);
int fp_irq_wait(int timeout_ms);	/* 1 = asserted, 0 = timeout, <0 error */
int fp_irq_level(void);

/* ---- logging ---- */
extern int fpc_verbosity;
void fpc_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

#define LOG_ERR		0
#define LOG_INFO	1
#define LOG_DBG		2

#define log_err(...)	fpc_log(LOG_ERR, __VA_ARGS__)
#define log_info(...)	fpc_log(LOG_INFO, __VA_ARGS__)
#define log_dbg(...)	do { if (fpc_verbosity >= LOG_DBG) fpc_log(LOG_DBG, __VA_ARGS__); } while (0)

#endif /* FPC1022_HAL_H */
