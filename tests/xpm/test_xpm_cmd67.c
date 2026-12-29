/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host positive & negative unit tests for XPM 173 (0011) Cmd 6
 * (SET_XPM_JITFORT_WHITELIST_CMD, 0x4b487806) and Cmd 7
 * (SET_XPM_SECURITY_POLICY_FROM_CLOUD_CFG / ro_seal, 0x40187807).
 *
 * Compiles directly against include/linux/dijun_xpm_policy.h extracted from
 * patches/30-lts-61867/0011-dijun-xpm-sealed-verity-window-61867-rebase.patch
 * AND cross-checks exact ABI parity against kmod/dijun_hmos_xpm_codesign.h.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dijun_xpm_policy.h"
#include "dijun_hmos_xpm_codesign.h"

/* Cross-header ABI lock between in-tree 0011 and companion module header */
_Static_assert(sizeof(struct xpm_jitfort_whitelist_req) == sizeof(struct jitfort_whitelist_s),
	       "Cmd 6 struct size mismatch vs companion header");
_Static_assert(offsetof(struct xpm_jitfort_whitelist_req, ownerids) ==
	       offsetof(struct jitfort_whitelist_s, ownerids),
	       "Cmd 6 ownerids offset mismatch vs companion header");
_Static_assert(sizeof(struct xpm_cloud_cfg_req) == sizeof(struct xpm_cloud_cfg_info_s),
	       "Cmd 7 outer cfg size mismatch vs companion header");
_Static_assert(offsetof(struct xpm_cloud_cfg_req, cmd_args) ==
	       offsetof(struct xpm_cloud_cfg_info_s, cmd_args),
	       "Cmd 7 cmd_args offset mismatch vs companion header");
_Static_assert(offsetof(struct xpm_cloud_cfg_req, cmd_args_size) ==
	       offsetof(struct xpm_cloud_cfg_info_s, cmd_args_size),
	       "Cmd 7 cmd_args_size offset mismatch vs companion header");
_Static_assert(sizeof(struct xpm_ro_seal_cmd_req) == sizeof(struct ro_seal_cmd_info),
	       "Cmd 7 ro_seal_cmd_info size mismatch vs companion header");
_Static_assert(offsetof(struct xpm_ro_seal_cmd_req, __reserved1) ==
	       offsetof(struct ro_seal_cmd_info, __reserved1),
	       "Cmd 7 __reserved1 offset mismatch vs companion header");
_Static_assert(XPM_SET_JITFORT_WHITELIST == SET_XPM_JITFORT_WHITELIST_CMD,
	       "Cmd 6 ioctl mismatch vs companion header");
_Static_assert(XPM_SET_CLOUD_POLICY == SET_XPM_SECURITY_POLICY_FROM_CLOUD_CFG,
	       "Cmd 7 ioctl mismatch vs companion header");
_Static_assert((unsigned int)DIJUN_XPM_MODULE_ID_RO_SEAL ==
	       (unsigned int)XPM_MODULE_ID_RO_SEAL &&
	       (unsigned int)DIJUN_XPM_MODULE_ID_MAX ==
	       (unsigned int)XPM_MODULE_ID_MAX,
	       "Cmd 7 module_id enum mismatch vs companion header");

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_fail++; \
	} \
} while (0)

static void test_cmd6_jitfort_whitelist_positive_and_negative(void)
{
	struct xpm_jitfort_wl_state st;
	struct xpm_jitfort_whitelist_req req;
	char owner_buf[XPM_POLICY_OWNERID_MAX];
	uint32_t i;

	memset(&st, 0, sizeof(st));
	memset(&req, 0, sizeof(req));

	/* Uninitialized whitelist preserves backward-compatible allow */
	memset(owner_buf, 0, sizeof(owner_buf));
	strcpy(owner_buf, "5765880207854347801");
	CHECK(xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP, owner_buf, true),
	      "uninitialized jitfort whitelist allows APP cleanly");

	/* NULL guards */
	CHECK(xpm_jitfort_wl_apply(NULL, &req) == -EINVAL, "cmd6 reject NULL state");
	CHECK(xpm_jitfort_wl_apply(&st, NULL) == -EINVAL, "cmd6 reject NULL req");

	/* Out-of-bounds whitelist.len MUST fail closed -EINVAL */
	req.len = XPM_JITFORT_WHITELIST_MAX + 1ULL;
	CHECK(xpm_jitfort_wl_apply(&st, &req) == -EINVAL && !st.initialized,
	      "cmd6 reject len=361 (-EINVAL)");
	req.len = UINT64_MAX;
	CHECK(xpm_jitfort_wl_apply(&st, &req) == -EINVAL && !st.initialized,
	      "cmd6 reject len=UINT64_MAX (-EINVAL)");

	/* Positive: unordered + duplicate ownerids deduplicated and sorted */
	memset(&req, 0, sizeof(req));
	req.len = 5U;
	req.ownerids[0] = 5765880207854347801ULL;
	req.ownerids[1] = 10001ULL;
	req.ownerids[2] = 5765880207854347801ULL; /* duplicate */
	req.ownerids[3] = 9999999999999999999ULL;
	req.ownerids[4] = 10001ULL; /* duplicate */
	CHECK(xpm_jitfort_wl_apply(&st, &req) == 0 && st.initialized && st.count == 3U,
	      "cmd6 apply dedups 5->3 sorted entries");
	CHECK(st.ownerids[0] == 10001ULL &&
	      st.ownerids[1] == 5765880207854347801ULL &&
	      st.ownerids[2] == 9999999999999999999ULL,
	      "cmd6 entries strictly ascending");

	/* Idempotent re-init with same set (different order/dups) succeeds */
	memset(&req, 0, sizeof(req));
	req.len = 3U;
	req.ownerids[0] = 9999999999999999999ULL;
	req.ownerids[1] = 5765880207854347801ULL;
	req.ownerids[2] = 10001ULL;
	CHECK(xpm_jitfort_wl_apply(&st, &req) == 0,
	      "cmd6 idempotent re-init succeeds");

	/* Conflicting mutation after init MUST fail -EEXIST (1.13.0 parity) */
	memset(&req, 0, sizeof(req));
	req.len = 1U;
	req.ownerids[0] = 42ULL;
	CHECK(xpm_jitfort_wl_apply(&st, &req) == -EEXIST && st.count == 3U,
	      "cmd6 conflicting re-init rejected -EEXIST without mutating table");

	/* Enforcement matrix */
	CHECK(xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP, owner_buf, true),
	      "whitelisted APP ownerid allowed");
	strcpy(owner_buf, "5765880207854347802");
	CHECK(!xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP, owner_buf, true),
	      "non-whitelisted APP ownerid denied");
	CHECK(!xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_DEBUG, owner_buf, true),
	      "non-whitelisted DEBUG ownerid denied");
	CHECK(!xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_ENTERPRISE_RESIGN, owner_buf, true),
	      "non-whitelisted ENTERPRISE_RESIGN ownerid denied");
	CHECK(xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_SYSTEM, owner_buf, true),
	      "SYSTEM ownerid exempt");
	CHECK(xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_NWEB_130, owner_buf, true),
	      "NWEB_130 ownerid exempt");
	CHECK(xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP_TEMP_ALLOW_130, owner_buf, true),
	      "APP_TEMP_ALLOW_130 ownerid exempt");

	/* Non-numeric / empty / overflow ownerid strings fail closed */
	strcpy(owner_buf, "not_a_number");
	CHECK(!xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP, owner_buf, true),
	      "non-numeric APP ownerid denied");
	owner_buf[0] = '\0';
	CHECK(!xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP, owner_buf, true),
	      "empty APP ownerid denied");
	strcpy(owner_buf, "18446744073709551616"); /* UINT64_MAX + 1 */
	CHECK(!xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP, owner_buf, true),
	      "u64-overflow APP ownerid denied");

	/* Max capacity boundary: exactly 360 unique entries */
	memset(&st, 0, sizeof(st));
	memset(&req, 0, sizeof(req));
	req.len = XPM_JITFORT_WHITELIST_MAX;
	for (i = 0U; i < XPM_JITFORT_WHITELIST_MAX; i++)
		req.ownerids[i] = 100000ULL + (uint64_t)(XPM_JITFORT_WHITELIST_MAX - i);
	CHECK(xpm_jitfort_wl_apply(&st, &req) == 0 && st.count == XPM_JITFORT_WHITELIST_MAX,
	      "cmd6 exact max boundary len=360 succeeds");
	CHECK(xpm_ownerid_bsearch(st.ownerids, st.count, 100001ULL) &&
	      xpm_ownerid_bsearch(st.ownerids, st.count, 100360ULL) &&
	      !xpm_ownerid_bsearch(st.ownerids, st.count, 100361ULL),
	      "cmd6 max boundary lookup exact");

	/* Empty whitelist len=0 is valid and denies non-exempt APP */
	memset(&st, 0, sizeof(st));
	memset(&req, 0, sizeof(req));
	req.len = 0U;
	CHECK(xpm_jitfort_wl_apply(&st, &req) == 0 && st.initialized && st.count == 0U,
	      "cmd6 len=0 initializes empty whitelist");
	strcpy(owner_buf, "10001");
	CHECK(!xpm_jitfort_owner_allowed(&st, PROCESS_OWNERID_APP, owner_buf, true),
	      "empty initialized whitelist denies APP");
}

static void test_cmd7_cloud_cfg_ro_seal_positive_and_negative(void)
{
	struct xpm_ro_seal_state st;
	struct xpm_cloud_cfg_req cfg;
	struct xpm_ro_seal_cmd_req ro;
	struct xpm_ro_seal_whitelist_req rwl;
	char owner_buf[XPM_POLICY_OWNERID_MAX];
	uint32_t i;

	memset(&st, 0, sizeof(st));
	memset(&cfg, 0, sizeof(cfg));
	memset(&ro, 0, sizeof(ro));
	memset(&rwl, 0, sizeof(rwl));

	/* Default permissive */
	strcpy(owner_buf, "5765880207854347801");
	CHECK(!xpm_ro_seal_should_enforce(&st, 15U, owner_buf, true),
	      "ro_seal starts permissive");

	/* Invalid module_id -> -EINVAL */
	cfg.module_id = XPM_MODULE_ID_MAX;
	cfg.cmd_id = XPM_RO_SEAL_CMD_ENFORCE;
	cfg.cmd_args = (uint64_t)(uintptr_t)&ro;
	cfg.cmd_args_size = sizeof(ro);
	ro.cmd_id = XPM_RO_SEAL_CMD_ENFORCE;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject module_id == XPM_MODULE_ID_MAX");
	cfg.module_id = 0xffffffffU;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject module_id == 0xffffffff");

	/* Invalid cmd_args_size -> -EINVAL */
	cfg.module_id = XPM_MODULE_ID_RO_SEAL;
	cfg.cmd_args_size = 0U;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject cmd_args_size == 0");
	cfg.cmd_args_size = sizeof(ro) - 1U;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject cmd_args_size == 127");
	cfg.cmd_args_size = sizeof(ro) + 1U;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject cmd_args_size == 129");
	cfg.cmd_args_size = 0xffffffffU;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject cmd_args_size == 0xffffffff");

	/* NULL cmd_args -> -EFAULT */
	cfg.cmd_args_size = sizeof(ro);
	cfg.cmd_args = 0ULL;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EFAULT,
	      "cmd7 reject NULL cmd_args (-EFAULT)");
	cfg.cmd_args = (uint64_t)(uintptr_t)&ro;

	/* Mismatched non-zero cfg.cmd_id vs ro.cmd_id -> -EINVAL */
	cfg.cmd_id = XPM_RO_SEAL_CMD_PERMISSIVE;
	ro.cmd_id = XPM_RO_SEAL_CMD_ENFORCE;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject mismatched non-zero cfg.cmd_id != ro.cmd_id");

	/* Invalid ro.cmd_id (0, 5, 0xffffffff) -> -EINVAL */
	cfg.cmd_id = 0U;
	ro.cmd_id = 0U;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject ro.cmd_id == 0");
	ro.cmd_id = 5U;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject ro.cmd_id == 5");
	ro.cmd_id = 0xffffffffU;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
	      "cmd7 reject ro.cmd_id == 0xffffffff");

	/* Non-zero reserved bits rejected across ALL 15 slots for ENFORCE/PERMISSIVE/CLEAR */
	for (i = 0U; i < XPM_MAX_ROSEAL_LEN; i++) {
		uint32_t cmds[3] = {
			XPM_RO_SEAL_CMD_ENFORCE,
			XPM_RO_SEAL_CMD_PERMISSIVE,
			XPM_RO_SEAL_CMD_CLEAR_WHITELIST,
		};
		uint32_t c;

		for (c = 0U; c < 3U; c++) {
			memset(&ro, 0, sizeof(ro));
			cfg.cmd_id = cmds[c];
			ro.cmd_id = cmds[c];
			ro.__reserved1[i] = 1ULL << (i & 63U);
			CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == -EINVAL,
			      "cmd7 reject non-zero __reserved1 slot");
		}
	}

	/* Positive ENFORCE (both cfg.cmd_id == 0 and cfg.cmd_id == ro.cmd_id) */
	memset(&ro, 0, sizeof(ro));
	cfg.cmd_id = 0U; /* 1.13.0 caller leaving outer cmd_id=0 */
	ro.cmd_id = XPM_RO_SEAL_CMD_ENFORCE;
	ro.start_api_version = 14U;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == 0 &&
	      st.configured && st.enforced && st.start_api_version == 14U,
	      "cmd7 ENFORCE (outer cmd_id=0) sets enforced + start_api_version=14");

	CHECK(!xpm_ro_seal_should_enforce(&st, 13U, owner_buf, true),
	      "ro_seal exempts api_version < start_api_version");
	CHECK(xpm_ro_seal_should_enforce(&st, 14U, owner_buf, true),
	      "ro_seal enforces api_version == start_api_version");
	CHECK(xpm_ro_seal_should_enforce(&st, 0U, owner_buf, true),
	      "ro_seal enforces api_version == 0 (1.13.0 cbz w23 -> check_wl parity)");

	/* SET_WHITELIST negative checks: NULL ptr, non-zero reserved[1..14], len > 300 */
	memset(&ro, 0, sizeof(ro));
	cfg.cmd_id = XPM_RO_SEAL_CMD_SET_WHITELIST;
	ro.cmd_id = XPM_RO_SEAL_CMD_SET_WHITELIST;
	ro.__reserved1[0] = 0ULL;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, &rwl) == -EINVAL,
	      "cmd7 SET_WHITELIST reject NULL whitelist_ptr");

	for (i = 1U; i < XPM_MAX_ROSEAL_LEN; i++) {
		memset(&ro, 0, sizeof(ro));
		ro.cmd_id = XPM_RO_SEAL_CMD_SET_WHITELIST;
		ro.__reserved1[0] = (uint64_t)(uintptr_t)&rwl;
		ro.__reserved1[i] = 0xdeadbeefULL;
		CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, &rwl) == -EINVAL,
		      "cmd7 SET_WHITELIST reject non-zero __reserved1[1..14]");
	}

	memset(&ro, 0, sizeof(ro));
	ro.cmd_id = XPM_RO_SEAL_CMD_SET_WHITELIST;
	ro.__reserved1[0] = (uint64_t)(uintptr_t)&rwl;
	rwl.len = XPM_RO_SEAL_WHITELIST_MAX + 1ULL;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, &rwl) == -EINVAL && !st.wl_initialized,
	      "cmd7 SET_WHITELIST reject len=301 (-EINVAL)");
	rwl.len = UINT64_MAX;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, &rwl) == -EINVAL && !st.wl_initialized,
	      "cmd7 SET_WHITELIST reject len=UINT64_MAX (-EINVAL)");

	/* Positive SET_WHITELIST with exact max boundary 300 entries + exempt check */
	memset(&rwl, 0, sizeof(rwl));
	rwl.len = XPM_RO_SEAL_WHITELIST_MAX;
	for (i = 0U; i < XPM_RO_SEAL_WHITELIST_MAX; i++)
		rwl.ownerids[i] = (i == 0U) ? 5765880207854347801ULL : (200000ULL + i);
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, &rwl) == 0 &&
	      st.wl_initialized && st.wl_count == XPM_RO_SEAL_WHITELIST_MAX,
	      "cmd7 SET_WHITELIST len=300 succeeds");
	CHECK(!xpm_ro_seal_should_enforce(&st, 15U, owner_buf, true),
	      "whitelisted ownerid exempt from ro_seal");
	strcpy(owner_buf, "5765880207854347999");
	CHECK(xpm_ro_seal_should_enforce(&st, 15U, owner_buf, true),
	      "non-whitelisted ownerid enforced by ro_seal");

	/* Conflicting SET_WHITELIST before CLEAR -> -EEXIST */
	memset(&rwl, 0, sizeof(rwl));
	rwl.len = 1U;
	rwl.ownerids[0] = 77777ULL;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, &rwl) == -EEXIST,
	      "cmd7 conflicting SET_WHITELIST before CLEAR rejected -EEXIST");

	/* CLEAR_WHITELIST resets wl_initialized so new SET_WHITELIST succeeds */
	memset(&ro, 0, sizeof(ro));
	cfg.cmd_id = XPM_RO_SEAL_CMD_CLEAR_WHITELIST;
	ro.cmd_id = XPM_RO_SEAL_CMD_CLEAR_WHITELIST;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == 0 &&
	      !st.wl_initialized && st.wl_count == 0U,
	      "cmd7 CLEAR_WHITELIST resets whitelist");

	memset(&ro, 0, sizeof(ro));
	cfg.cmd_id = XPM_RO_SEAL_CMD_SET_WHITELIST;
	ro.cmd_id = XPM_RO_SEAL_CMD_SET_WHITELIST;
	ro.__reserved1[0] = (uint64_t)(uintptr_t)&rwl;
	rwl.len = 1U;
	rwl.ownerids[0] = 5765880207854347999ULL;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, &rwl) == 0 && st.wl_count == 1U,
	      "cmd7 SET_WHITELIST after CLEAR succeeds");
	CHECK(!xpm_ro_seal_should_enforce(&st, 15U, owner_buf, true),
	      "newly whitelisted ownerid exempt after CLEAR+SET");

	/* PERMISSIVE resets enforced=false and start_api_version=0 */
	memset(&ro, 0, sizeof(ro));
	cfg.cmd_id = XPM_RO_SEAL_CMD_PERMISSIVE;
	ro.cmd_id = XPM_RO_SEAL_CMD_PERMISSIVE;
	ro.start_api_version = 99U;
	CHECK(xpm_ro_seal_apply_cmd(&st, &cfg, &ro, NULL) == 0 &&
	      !st.enforced && st.start_api_version == 0U,
	      "cmd7 PERMISSIVE disables enforcement and resets start_api_version=0");
	CHECK(!xpm_ro_seal_should_enforce(&st, 99U, "9999", true),
	      "permissive ro_seal does not enforce");
}

int main(void)
{
	test_cmd6_jitfort_whitelist_positive_and_negative();
	test_cmd7_cloud_cfg_ro_seal_positive_and_negative();
	printf("test_xpm_cmd67: pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
