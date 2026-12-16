// SPDX-License-Identifier: GPL-2.0
/*
 * Matcher operations (module 0xb) and template storage (module 0x4).
 *
 * The trustlet owns the algorithm and the template database, so enrolling is
 * just a sequence of commands around a capture:
 *
 *   bio_init  ->  begin_enrol  ->  [capture, enrol] * n  ->  end_enrol
 *                                 identify (after a capture)
 */
#include <errno.h>
#include <string.h>

#include "fpc1022_hal.h"

/*
 * Initialise the matcher only when the trustlet has nothing loaded.
 *
 * bio_init() wipes the database and re-creates the algorithm state, and the
 * trustlet does not free that state (its own bio_release is a no-op), so
 * initialising on every short-lived run exhausts it: after enough sessions
 * fpc_algo_load_configuration starts failing (0xf17fc068), then
 * load_instance_data (0xf0afc067) and identify never work again until the TEE
 * is reloaded.  A trustlet that already reports a database has a configured
 * matcher, so leave it alone.
 */
int bio_ensure_init(void)
{
	uint32_t size = 0;

	if (db_size(&size) == 0 && size) {
		log_dbg("bio: trustlet already holds %u bytes, not re-initialising",
			size);
		return 0;
	}

	return bio_init();
}

int bio_init(void)
{
	int ret = ta_route(TA_MOD_BIO, BIO_INIT, NULL, 0);

	if (ret)
		log_err("bio: init failed (%d)", ret);
	else
		log_info("bio: initialised");

	return ret;
}

static int bio_set_gid(uint64_t gid)
{
	uint32_t word = 0;
	int ret;

	/* fpc_tee_set_gid writes the gid to command word 0 (offset 8). */
	ret = ta_route_words(TA_MOD_BIO, BIO_SET_GID, (uint32_t)gid, 0, NULL,
			     0, &word, NULL);
	log_dbg("bio: set gid %llu -> %d (word %u)",
		(unsigned long long)gid, ret, word);

	return ret;
}

/*
 * An enrolment needs a template set to write into.  On a fresh device that is
 * an empty DB for the current gid, made active before begin_enrol - the vendor
 * HAL does set_gid -> load_template_db -> set_active_group -> begin_enrol.
 */
int bio_prepare_db(int gid)
{
	int ret;

	ret = bio_set_gid((uint32_t)gid);

	/* Fails harmlessly when a DB already exists. */
	ret = ta_route(TA_MOD_BIO, BIO_LOAD_EMPTY_DB, NULL, 0);
	log_info("bio: load empty db -> %d", ret);

	ret = ta_route(TA_MOD_BIO, BIO_SET_ACTIVE_GROUP, NULL, 0);
	log_info("bio: set active group -> %d", ret);

	return ret;
}

/* Make the loaded database the matcher's active set. */
int bio_activate(int gid)
{
	int ret;

	ret = ta_route(TA_MOD_BIO, BIO_SET_ACTIVE_GROUP, NULL, 0);
	log_info("bio: set active group %d -> %d", gid, ret);
	if (ret)
		return ret;

	ret = ta_route(TA_MOD_BIO, BIO_LOAD_INSTANCE_DATA, NULL, 0);
	log_info("bio: load instance data -> %d", ret);

	return ret;
}

/*
 * The vendor's set_active_group sequence, in full:
 *
 *   set_gid(gid) -> load_template_db(file) -> set_active_group -> load_instance
 *
 * The last step is the one that hands the templates to the matcher; without it
 * identify only works when the DB happens to hold a single template.
 * Returns 1 if the trustlet was given an empty database instead of @path.
 */
int bio_open_db(int gid, const char *path)
{
	int ret, empty = 1;

	ret = bio_set_gid((uint32_t)gid);
	if (ret)
		goto out;

	if (path) {
		ret = db_load(path);
		if (ret < 0)
			goto out;
		empty = ret;		/* 1 = no file, 0 = loaded */
	}

	if (empty) {
		ret = ta_route(TA_MOD_BIO, BIO_LOAD_EMPTY_DB, NULL, 0);
		log_info("bio: empty database -> %d", ret);
		if (ret)
			goto out;
	}

	ret = bio_activate(gid);
	if (ret)
		goto out;

	return empty;

out:
	log_err("bio: opening the template set failed (%d)", ret);
	return ret;
}

int bio_save_db(const char *path)
{
	if (!path)
		return -EINVAL;

	return db_save(path);
}

int bio_begin_enrol(void)
{
	int ret = ta_route(TA_MOD_BIO, BIO_BEGIN_ENROL, NULL, 0);

	if (ret)
		log_err("bio: begin enrol failed (%d)", ret);

	return ret;
}

/*
 * Feed the captured image to the matcher.  Returns the trustlet status:
 *   0  = enrolment complete
 *   >0 = FPC_STATUS_* progress/rejection status
 *   <0 = FPC error code (e.g. 0xf11fc064 = FPC_ERROR_STATE)
 * *remaining receives the number of samples still needed (command word 0).
 */
int bio_enrol(int *remaining)
{
	uint32_t out[8] = { 0 };
	uint32_t word0 = 0, word1 = 0;
	int ret;

	ret = ta_route_words(TA_MOD_BIO, BIO_ENROL, 0, 0, out, sizeof(out),
			     &word0, &word1);

	log_info("bio: enrol status %d, remaining %u, word1 %u, reply %u %u",
		 ret, word0, word1, out[0], out[1]);

	if (remaining)
		*remaining = (int)word0;

	return ret;
}

/*
 * end_enrol answers with the new finger id in the command's first word (the
 * vendor HAL does `ldr w8, [cmd, #8]; str w8, [out]`), not with a status: a
 * non-zero value means the template was stored and names it.
 */
int bio_end_enrol(int *finger_id)
{
	uint32_t word0 = 0;
	int ret;

	ret = ta_route_words(TA_MOD_BIO, BIO_END_ENROL, 0, 0, NULL, 0,
			     &word0, NULL);
	log_info("bio: end enrol status %d, finger id %#x", ret,
		 (unsigned)word0);
	if (ret) {
		log_err("bio: end enrol failed (%d)", ret);
		return ret;
	}

	if (finger_id)
		*finger_id = (int)word0;

	return 0;
}

/*
 * Identify the current image against the loaded templates.  The vendor HAL
 * reads the finger id from the first response word and a match code from a
 * later one; log everything so the mapping is visible in the field.
 */
/*
 * Identify the current image against the loaded templates.  The finger id
 * arrives in the command's first word; 0 means "no match".
 */
int bio_identify(int *finger_id)
{
	uint32_t word0 = 0, word1 = 0;
	int ret;

	ret = ta_route_words(TA_MOD_BIO, BIO_IDENTIFY, 0, 0, NULL, 0,
			     &word0, &word1);
	if (ret < 0) {
		log_err("bio: identify failed (%d)", ret);
		return ret;
	}

	if (finger_id)
		*finger_id = ret ? 0 : (int)word0;

	if (ret)
		log_info("bio: identify status %d (word0 %#x, word1 %u)",
			 ret, (unsigned)word0, word1);
	else if (word0)
		log_info("bio: identify finger id %#x", (unsigned)word0);
	else
		log_info("bio: identify no match (word1 %u)", word1);

	return ret;
}

/*
 * Finger ids in the active set.
 *
 * The vendor HAL is explicit about this one (fpc_tee_get_finger_ids): the
 * *limit* travels in the command's first word, the trustlet answers with the
 * *count* in that same word, and the ids start at the command's second word -
 * so the first id arrives in the answer word and the rest in the parameter
 * block.  MAX_NR_TEMPLATES is 25 in this generation (the HAL rejects anything
 * above 0x19).
 */
int bio_get_finger_ids(uint32_t *ids, int max)
{
	uint32_t rest[25] = { 0 };
	uint32_t word0 = 0, first = 0;
	int ret, count;

	if (max < 1 || max > 25)
		return -EINVAL;

	ret = ta_route_words(TA_MOD_BIO, BIO_GET_FINGER_IDS, (uint32_t)max, 0,
			     rest, (size_t)(max - 1) * sizeof(uint32_t),
			     &word0, &first);
	if (ret < 0)
		return ret;
	count = (int)word0;
	if (count > max)
		count = max;

	if (count > 0)
		ids[0] = first;
	for (int i = 1; i < count; i++)
		ids[i] = rest[i - 1];

	return count;
}

/*
 * Remove one template.  delete_template() puts the finger id in the command's
 * first word (`str w19,[cmd,#8]` in the vendor HAL), not in the parameters.
 */
int bio_delete(int finger_id)
{
	uint32_t word = 0;
	int ret;

	/*
	 * The command's first word comes back holding the id again, so success is
	 * the ioctl result, not that word - reading it as a status silently
	 * skips the save that follows.
	 */
	ret = ta_route_words(TA_MOD_BIO, BIO_DELETE_TEMPLATE,
			     (uint32_t)finger_id, 0, NULL, 0, &word, NULL);
	if (ret < 0) {
		log_err("bio: delete finger %#x failed (%d)",
			(unsigned)finger_id, ret);
		return ret;
	}

	log_info("bio: delete finger %#x ok (word %#x)", (unsigned)finger_id,
		 (unsigned)word);
	return 0;
}

/*
 * Self-learning step.  The vendor HAL calls this after every successful
 * identify (and then re-stores the database, because it changes a template).
 * It also re-arms the matcher: without it the next identify is answered in 2 ms
 * with no result, which shows up as a strict match/no-match alternation.
 */
int bio_update_template(uint32_t *result)
{
	uint32_t word = 0;
	int ret;

	ret = ta_route_words(TA_MOD_BIO, BIO_UPDATE_TEMPLATE, 0, 0, NULL, 0,
			     &word, NULL);
	if (ret < 0) {
		log_err("bio: update template failed (%d)", ret);
		return ret;
	}

	if (result)
		*result = word;
	log_dbg("bio: update template -> %#x (status %d)", (unsigned)word, ret);

	return ret;
}
