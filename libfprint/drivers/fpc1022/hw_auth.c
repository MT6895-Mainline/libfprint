// SPDX-License-Identifier: GPL-2.0
/*
 * Android auth-token handshake (module 3, "hw_auth").
 *
 * The trustlet only stores an enrolment if it is presented with a valid
 * hw_auth_token_t, which is the same 69-byte structure Android's gatekeeper
 * signs.  The exchange is:
 *
 *   get_challenge   -> C            (trustlet picks a random 64-bit challenge)
 *   (somebody signs C into a token)
 *   authorize_enrol(token)          (trustlet checks challenge, age, HMAC)
 *   begin_enrol ... end_enrol
 *
 * and, for authentication:
 *
 *   set_challenge(C)                (challenge the caller wants stamped)
 *   identify
 *   get_result      -> token        (trustlet stamps C and HMACs it)
 *
 * The byte layout is taken from the vendor HAL (fingerprint.fpc.default.so):
 * the two words at command offsets 8 and 12 hold a u64, and the token is the
 * parameter block.  That is why this module needs ta_route_words() rather than
 * the usual single-word interface.
 */
#include <errno.h>
#include <string.h>

#include "fpc1022_hal.h"

/* Fetch the auth-token HMAC key from the keymaster trustlet. */
int hw_auth_init(void)
{
	int ret;

	ret = ta_route_var(TA_MOD_HW_AUTH, HW_AUTH_INIT, 0, NULL, 0, NULL);
	if (ret)
		log_err("hw_auth: init failed (%d)", ret);
	else
		log_dbg("hw_auth: initialised");

	return ret;
}

int hw_auth_set_challenge(uint64_t challenge)
{
	int ret;

	ret = ta_route_words(TA_MOD_HW_AUTH, HW_AUTH_SET_CHALLENGE,
			     (uint32_t)challenge, (uint32_t)(challenge >> 32),
			     NULL, 0, NULL, NULL);
	if (ret < 0) {
		log_err("hw_auth: set challenge %#llx failed (%d)",
			(unsigned long long)challenge, ret);
		return ret;
	}

	log_dbg("hw_auth: challenge %#llx set", (unsigned long long)challenge);
	return 0;
}

/*
 * The trustlet answers with the u64 in the two command words, so the low half
 * comes back as the call's status word.  A negative ioctl is the only failure
 * signal here - the value itself is random and may look like an error.
 */
int hw_auth_get_challenge(uint64_t *challenge)
{
	uint32_t low = 0, high = 0;
	int ret;

	ret = ta_route_words(TA_MOD_HW_AUTH, HW_AUTH_GET_CHALLENGE, 0, 0, NULL,
			     0, &low, &high);
	if (ret < 0) {
		log_err("hw_auth: get challenge failed (%d)", ret);
		return ret;
	}

	*challenge = ((uint64_t)high << 32) | (uint32_t)low;
	log_info("hw_auth: enrol challenge %#llx", (unsigned long long)*challenge);

	return 0;
}

/* Hand the trustlet a signed token.  @len is 69 for a real hw_auth_token_t. */
int hw_auth_authorize_enrol(const void *token, size_t len)
{
	uint8_t copy[256];
	int ret;

	if (len > sizeof(copy))
		return -EINVAL;

	memcpy(copy, token, len);
	ret = ta_route_words(TA_MOD_HW_AUTH, HW_AUTH_AUTHORIZE_ENROL, 0,
			     (uint32_t)len, copy, len, NULL, NULL);
	log_info("hw_auth: authorize_enrol(%zu bytes) -> %d", len, ret);

	return ret;
}

/*
 * Ask the trustlet to mint a token for the challenge set by
 * hw_auth_set_challenge().  Only meaningful after a successful identify.
 */
int hw_auth_get_result(void *token, size_t len)
{
	uint8_t copy[256];
	int ret;

	if (len > sizeof(copy))
		return -EINVAL;

	memset(copy, 0, len);
	ret = ta_route_words(TA_MOD_HW_AUTH, HW_AUTH_GET_RESULT, 0,
			     (uint32_t)len, copy, len, NULL, NULL);
	if (!ret)
		memcpy(token, copy, len);
	log_info("hw_auth: get_result(%zu bytes) -> %d", len, ret);

	return ret;
}

/*
 * Engineering switch.  The flag is a single byte in the command's low word,
 * and the trustlet echoes it back in the status, so a successful call returns
 * the value that was written.
 */
int hw_auth_set_token_validation(int enable)
{
	int ret;

	ret = ta_route_words(TA_MOD_HW_AUTH, HW_AUTH_SET_TOKEN_CHECK, enable & 1,
			     0, NULL, 0, NULL, NULL);
	log_info("hw_auth: token validation -> %s (ret %d)",
		 enable ? "on" : "off", ret);

	return ret;
}
