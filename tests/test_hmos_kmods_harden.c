/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan+LSan / TSan) regression test suite for
 * hardened HarmonyOS companion kernel modules (8 .ko family).
 *
 * Covers:
 *   1. dijun_hmos_xpm_codesign.h: hash_u64_bucket shift guard, X.509 DER
 *      strictly increasing optional tags [1]/[2]/[3] and duplicate rejection,
 *      direct-output parse clearing on error, ioctl ABI numbers (including
 *      0x40407808 / 0x40087803 / 0x40087804 / 0x40587801).
 *   2. dijun_hmos_vip_bridge.h: parse_tid_kv non-loop termination on invalid
 *      "grp:abc" / "grp:999999999999" / "grp:0" / "grp:999", 64-bit
 *      rtg_grp_data vs rtg_str_data discrimination, atomic parse_kv_config
 *      rollback on partial failure, unique CREATE_RTG_GRP id allocation when
 *      default grp 3 already exists, tid_num bounds, cross-tgid owner_tgid
 *      permission checks, group list eviction (>16 tids) slot cleanup, slot
 *      table eviction (>128 slots) sched reset, LIST_RTG_THREAD zero tail,
 *      auth_ctrl pid > INT_MAX rejection.
 *   3. dijun_hmos_net_mem_qos.h: parse_s64_tok INT64_MIN / INT64_MAX / +1
 *      overflow safety without UB, aware_ctrl non-numeric prefix rejection,
 *      dpa_cmd keyword delimiter requirement, protect_lru overflow/underflow
 *      safety, workingset non-NUL and control-char bundle_name rejection.
 *   4. dijun_hmos_sec_dlp.h: normalize_path missing NUL on trailing slashes
 *      and normal segments, traversal rejection, valid collapse.
 *   5. dijun_hmos_syscompat.h: dsmm developer line 40/41B contract, u32 token
 *      UINT_MAX -> -EINVAL compatibility preservation.
 *   6. dijun_rekernel_hmos.h: power-of-two ring wrap/mask safety, peek/pop/
 *      push_front lossless short-read & EFAULT recovery, cooldown slot reuse.
 *   7. dijun_wdt_pm_guard.h: resume_noirq failure keeps currently_paused=1
 *      for subsequent failsafe restore; failsafe does not inflate resume_count
 *      when hardware unpause fails.
 *   8. dijun_hmos_exagear.h: validate_mm address/auxv overflow bounds and
 *      32-bit mmap_base calculation.
 *   9. 8-thread concurrent stress test across state machines + fd_delta == 0.
 */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dijun_hmos_xpm_codesign.h"
#include "dijun_hmos_vip_bridge.h"
#include "dijun_hmos_net_mem_qos.h"
#include "dijun_hmos_sec_dlp.h"
#include "dijun_hmos_syscompat.h"
#include "dijun_rekernel_hmos.h"
#include "dijun_wdt_pm_guard.h"
#include "dijun_hmos_exagear.h"

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
	} \
} while (0)

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	struct dirent *de;
	int n = 0;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		n++;
	}
	closedir(d);
	return n;
}

/* Build a minimal synthetic canonical DER X.509 v3 cert with custom tail TLVs inside TBS */
static size_t build_synth_x509_v3(uint8_t *out, size_t cap,
				  const uint8_t *tail, size_t tail_len)
{
	/* Mandatory TBS body (v3, serial=1, sha256RSA, issuer CN=A, validity, subject CN=B, SPKI) */
	static const uint8_t tbs_core[] = {
		/* [0] EXPLICIT version = 2 (v3) */
		0xa0, 0x03, 0x02, 0x01, 0x02,
		/* serialNumber = 1 */
		0x02, 0x01, 0x01,
		/* signature alg: OID 1.2.840.113549.1.1.11 + NULL */
		0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
		0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
		/* issuer: CN=A */
		0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03,
		0x55, 0x04, 0x03, 0x0c, 0x01, 'A',
		/* validity */
		0x30, 0x1e,
		0x17, 0x0d, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
		0x17, 0x0d, '3', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
		/* subject: CN=B */
		0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03,
		0x55, 0x04, 0x03, 0x0c, 0x01, 'B',
		/* SPKI */
		0x30, 0x13,
		0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
		0xf7, 0x0d, 0x01, 0x01, 0x01,
		0x03, 0x04, 0x00, 0x01, 0x02, 0x03,
	};
	static const uint8_t cert_tail[] = {
		/* signatureAlgorithm */
		0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
		0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
		/* signatureValue BIT STRING */
		0x03, 0x05, 0x00, 0xde, 0xad, 0xbe, 0xef,
	};
	uint8_t tbs_buf[256];
	size_t tbs_body_len = sizeof(tbs_core) + tail_len;
	size_t tbs_hdr_len = (tbs_body_len < 128U) ? 2U : 3U;
	size_t tbs_total = tbs_hdr_len + tbs_body_len;
	size_t cert_body_len = tbs_total + sizeof(cert_tail);
	size_t cert_hdr_len = (cert_body_len < 128U) ? 2U : 3U;
	size_t total = cert_hdr_len + cert_body_len;
	size_t p = 0U;

	if (tbs_total > sizeof(tbs_buf) || total > cap || tbs_body_len > 255U || cert_body_len > 255U)
		return 0U;

	tbs_buf[0] = 0x30U;
	if (tbs_body_len < 128U) {
		tbs_buf[1] = (uint8_t)tbs_body_len;
	} else {
		tbs_buf[1] = 0x81U;
		tbs_buf[2] = (uint8_t)tbs_body_len;
	}
	memcpy(tbs_buf + tbs_hdr_len, tbs_core, sizeof(tbs_core));
	if (tail && tail_len > 0U)
		memcpy(tbs_buf + tbs_hdr_len + sizeof(tbs_core), tail, tail_len);

	out[p++] = 0x30U;
	if (cert_body_len < 128U) {
		out[p++] = (uint8_t)cert_body_len;
	} else {
		out[p++] = 0x81U;
		out[p++] = (uint8_t)cert_body_len;
	}
	memcpy(out + p, tbs_buf, tbs_total);
	p += tbs_total;
	memcpy(out + p, cert_tail, sizeof(cert_tail));
	p += sizeof(cert_tail);
	return p;
}

static void test_xpm_codesign(void)
{
	uint8_t der[384];
	size_t len;
	struct dijun_x509_parsed parsed;

	/* ioctl ABI stability (including v334/019b1c7 commands) */
	CHECK(SET_XPM_REGION_CMD == 0x40587801UL, "SET_XPM_REGION_CMD == 0x40587801");
	CHECK(SET_XPM_JITFORT_ENABLE_CMD == 0x40087803UL, "SET_XPM_JITFORT_ENABLE_CMD == 0x40087803");
	CHECK(SET_XPM_JITFORT_DISABLE_CMD == 0x40087804UL, "SET_XPM_JITFORT_DISABLE_CMD == 0x40087804");
	CHECK(SET_XPM_APP_DIST_TYPE_CMD == 0x40407808UL, "SET_XPM_APP_DIST_TYPE_CMD == 0x40407808");

	/* hash_u64_bucket shift bounds guard (no UBSAN shift >= 64) */
	CHECK(dijun_hash_u64_bucket(0x12345678ULL, 0U) == 0U, "hash_u64_bucket bits=0 -> 0");
	CHECK(dijun_hash_u64_bucket(0x12345678ULL, 33U) == 0U, "hash_u64_bucket bits=33 -> 0");
	CHECK(dijun_hash_u64_bucket(0x12345678ULL, 64U) == 0U, "hash_u64_bucket bits=64 -> 0");
	CHECK(dijun_hash_u64_bucket(0x12345678ULL, 6U) < 64U, "hash_u64_bucket bits=6 in range");

	/* Valid X.509 v3 with [1], [2], [3] in strictly increasing order */
	{
		static const uint8_t ok_tail[] = {
			0x81, 0x02, 0x00, 0x01,
			0x82, 0x02, 0x00, 0x02,
			0xa3, 0x04, 0x30, 0x02, 0x05, 0x00,
		};
		len = build_synth_x509_v3(der, sizeof(der), ok_tail, sizeof(ok_tail));
		CHECK(len > 0U, "build valid x509 v3");
		CHECK(dijun_x509_parse_der(der, len, &parsed) == 0, "valid x509 ordered [1][2][3]");
		CHECK(dijun_x509_parse_der(der, len, NULL) == 0, "valid x509 with NULL out");
		CHECK(parsed.version == 2U && parsed.rdn_issuer_count == 1U, "parsed v3 metadata");
	}

	/* Out-of-order optional tags [2] then [1] must fail and clear out */
	{
		static const uint8_t bad_order[] = {
			0x82, 0x02, 0x00, 0x02,
			0x81, 0x02, 0x00, 0x01,
		};
		memset(&parsed, 0x5a, sizeof(parsed));
		len = build_synth_x509_v3(der, sizeof(der), bad_order, sizeof(bad_order));
		CHECK(dijun_x509_parse_der(der, len, &parsed) == -EBADMSG, "reject out-of-order [2][1]");
		CHECK(parsed.version == 0U && parsed.issuer_dn[0] == '\0', "clear out on parse failure");
	}

	/* Duplicate [3] extensions tag must fail */
	{
		static const uint8_t dup_ext[] = {
			0xa3, 0x04, 0x30, 0x02, 0x05, 0x00,
			0xa3, 0x04, 0x30, 0x02, 0x05, 0x00,
		};
		len = build_synth_x509_v3(der, sizeof(der), dup_ext, sizeof(dup_ext));
		CHECK(dijun_x509_parse_der(der, len, &parsed) == -EBADMSG, "reject duplicate [3]");
	}

	/* [3] before [2] must fail */
	{
		static const uint8_t ext_before_uid[] = {
			0xa3, 0x04, 0x30, 0x02, 0x05, 0x00,
			0x82, 0x02, 0x00, 0x02,
		};
		len = build_synth_x509_v3(der, sizeof(der), ext_before_uid, sizeof(ext_before_uid));
		CHECK(dijun_x509_parse_der(der, len, &parsed) == -EBADMSG, "reject [3] before [2]");
	}
}

struct vip_mock_ctx {
	int reset_calls;
	int last_reset_tid;
	int release_calls;
	int forced_apply_rc;
};

static bool vip_mock_query(int tid, int *out_tgid, u32 *out_uid, u64 *out_start, void *ctx)
{
	(void)ctx;
	if (tid <= 0)
		return false;
	if (out_tgid)
		*out_tgid = 1000;
	if (out_uid)
		*out_uid = 2000U;
	if (out_start)
		*out_start = (u64)tid * 100ULL;
	return true;
}

static int vip_mock_apply(int tid, const struct dijun_vip_sched_req *req, void *ctx)
{
	struct vip_mock_ctx *mc = (struct vip_mock_ctx *)ctx;

	if (req && req->reset_default) {
		mc->reset_calls++;
		mc->last_reset_tid = tid;
	}
	return mc->forced_apply_rc;
}

static void vip_mock_release(unsigned int slot_idx, void *ctx)
{
	struct vip_mock_ctx *mc = (struct vip_mock_ctx *)ctx;

	(void)slot_idx;
	mc->release_calls++;
}

static void test_vip_bridge(void)
{
	struct dijun_vip_bridge_state *st = calloc(1, sizeof(*st));
	struct vip_mock_ctx mc;
	struct dijun_vip_bridge_ops ops;
	struct dijun_vip_caller_ctx root_c = { .tid = 1, .tgid = 1, .uid = 0, .cap_sys_nice = true, .owner_tag = 1 };
	struct dijun_vip_caller_ctx app_a = { .tid = 1001, .tgid = 1000, .uid = 2000, .cap_sys_nice = false, .owner_tag = 2 };
	struct dijun_vip_caller_ctx app_b = { .tid = 2001, .tgid = 2000, .uid = 2001, .cap_sys_nice = false, .owner_tag = 3 };
	int tid = 0, grp = 0;

	CHECK(st != NULL, "alloc vip state");
	if (!st)
		return;

	/* V1: infinite loop fix on malformed grp:/rtg: values */
	CHECK(dijun_vip_bridge_parse_tid_kv("grp:abc", &tid, &grp) == -ERANGE, "grp:abc returns -ERANGE (no loop)");
	CHECK(dijun_vip_bridge_parse_tid_kv("rtg=999999999999", &tid, &grp) == -ERANGE, "rtg overflow returns -ERANGE");
	CHECK(dijun_vip_bridge_parse_tid_kv("tid:123;grp:0", &tid, &grp) == -ERANGE, "grp:0 rejected");
	CHECK(dijun_vip_bridge_parse_tid_kv("tid:123;grp:65", &tid, &grp) == -ERANGE, "grp:65 rejected");
	CHECK(dijun_vip_bridge_parse_tid_kv("tid:123;grp:7", &tid, &grp) == 0 && tid == 123 && grp == 7,
	      "valid tid:123;grp:7 parsed");

	/* V2: rtg_grp_data vs rtg_str_data discrimination */
	{
		struct dijun_rtg_str_data sd;
		/* grp_type=1, rt_cnt=2 packs to 0x0000000200000001 on LE LP64 */
		sd.type = DIJUN_CMD_ADD_RTG_THREAD;
		sd.len = 2;
		sd.data_ptr = ((u64)2U << 32) | 1ULL;
		CHECK(dijun_vip_looks_like_rtg_grp_64(&sd), "recognize rtg_grp_data(type=1,rt_cnt=2)");

		/* Real 64-bit user pointer */
		sd.type = 0;
		sd.len = 12;
		sd.data_ptr = 0x0000007f80012340ULL;
		CHECK(!dijun_vip_looks_like_rtg_grp_64(&sd), "recognize real 64-bit string pointer");

		/* Low 32-bit user pointer */
		sd.data_ptr = 0x0000000000401200ULL;
		CHECK(!dijun_vip_looks_like_rtg_grp_64(&sd), "recognize low 32-bit string pointer");
	}

	memset(&mc, 0, sizeof(mc));
	memset(&ops, 0, sizeof(ops));
	ops.query_task = vip_mock_query;
	ops.apply_sched = vip_mock_apply;
	ops.release_slot_ref = vip_mock_release;
	ops.ctx = &mc;
	dijun_vip_bridge_state_init(st);

	/* V4: atomic parse_kv_config rollback on partial error */
	st->sched_cycle = 4;
	st->frame_max_util = 800;
	CHECK(dijun_vip_bridge_parse_kv_config(st, "sched_cycle:12;frame_max_util:99999") == -EINVAL,
	      "partial bad kv_config fails");
	CHECK(st->sched_cycle == 4 && st->frame_max_util == 800,
	      "kv_config rolled back atomically on failure");
	CHECK(dijun_vip_bridge_parse_kv_config(st, "sched_cycle:12;frame_max_util:900") == 0 &&
	      st->sched_cycle == 12 && st->frame_max_util == 900,
	      "valid kv_config commits all fields");

	/* V5: CREATE_RTG_GRP does not duplicate pre-existing grp_id=3 */
	{
		struct dijun_rtg_grp_data gd;
		int g1, g2;

		CHECK(dijun_vip_ensure_default_rtg(st, 3, app_a.owner_tag, app_a.tgid) != NULL,
		      "seed default rtg grp_id=3 in slot 0");
		memset(&gd, 0, sizeof(gd));
		gd.rtg_cmd = DIJUN_CMD_CREATE_RTG_GRP;
		gd.tid_num = -1;
		CHECK(dijun_vip_bridge_handle_rtg_grp(st, &gd, &app_a, &ops) == -EINVAL,
		      "CREATE_RTG_GRP rejects negative tid_num");
		gd.tid_num = (int)DIJUN_RTG_MAX_TID_NUM + 1;
		CHECK(dijun_vip_bridge_handle_rtg_grp(st, &gd, &app_a, &ops) == -EINVAL,
		      "CREATE_RTG_GRP rejects oversized tid_num");
		gd.tid_num = 0;
		g1 = dijun_vip_bridge_handle_rtg_grp(st, &gd, &app_a, &ops);
		g2 = dijun_vip_bridge_handle_rtg_grp(st, &gd, &app_a, &ops);
		CHECK(g1 >= DIJUN_RTG_BASE_GRP_ID && g1 != 3 && g2 != 3 && g1 != g2,
		      "CREATE_RTG_GRP produces unique non-colliding grp_ids");

		/* Cross-tgid ownership check on ADD_RTG_THREAD, SET_RTG_ATTR, state cmd */
		gd.rtg_cmd = DIJUN_CMD_ADD_RTG_THREAD;
		gd.grp_id = g1;
		gd.tid_num = 1;
		gd.tids[0] = 2001;
		CHECK(dijun_vip_bridge_handle_rtg_grp(st, &gd, &app_b, &ops) == -EPERM,
		      "cross-tgid ADD_RTG_THREAD denied");
		{
			char abuf[64];
			snprintf(abuf, sizeof(abuf), "rtgId:%d;rate:60", g1);
			CHECK(dijun_vip_bridge_handle_rtg_attr(st, abuf, &app_b, &ops) == -EPERM,
			      "cross-tgid SET_RTG_ATTR denied");
		}
		CHECK(dijun_vip_bridge_handle_rtg_state_cmd(st, DIJUN_RTG_NR_BEGIN_FRAME_FREQ,
							    g1, 1, 0, 100ULL, &app_b, &ops) == -EPERM,
		      "cross-tgid BEGIN_FRAME_FREQ denied");
		{
			char bstr[64];
			snprintf(bstr, sizeof(bstr), "tid:2001;grp:%d", g1);
			CHECK(dijun_vip_bridge_handle_rtg_bind_str(st, bstr, &app_b, &ops) == -EPERM,
			      "cross-tgid bind_str denied");
		}

		/* LIST_RTG_THREAD zeros tail entries */
		memset(&gd, 0x55, sizeof(gd));
		gd.grp_id = g1;
		CHECK(dijun_vip_bridge_list_rtg_threads(st, &gd) == 0 && gd.tid_num == 0 &&
		      gd.tids[0] == 0 && gd.tids[DIJUN_RTG_MAX_TID_NUM - 1U] == 0,
		      "LIST_RTG_THREAD zeroes unused tail tids");
	}

	/* V6a: group eviction (>16 threads) clears evicted slot rtg_group */
	{
		struct dijun_rtg_group_entry *g;
		int i;
		dijun_vip_bridge_state_init(st);
		g = dijun_vip_ensure_default_rtg(st, 2, app_a.owner_tag, app_a.tgid);
		CHECK(g != NULL, "create grp 2 for eviction test");
		for (i = 1; i <= (int)DIJUN_RTG_GRP_THREAD_CAP + 1; i++) {
			CHECK(dijun_vip_bridge_bind_single_rtg_tid(st, g, 500 + i, &app_a, &ops) == 0,
			      "bind rtg tid");
		}
		CHECK(dijun_vip_find_slot_idx(st, 501, false, &ops) == -1,
		      "evicted tid 501 slot released cleanly");
	}

	/* V6b: slot table eviction (>128 slots) calls apply_sched(reset_default=true) */
	{
		int i;
		int prev_resets = mc.reset_calls;
		struct dijun_qos_ctrl_data qd;

		dijun_vip_bridge_state_init(st);
		for (i = 1; i <= (int)DIJUN_VIP_TRACK_CAP + 1; i++) {
			memset(&qd, 0, sizeof(qd));
			qd.pid = 7000 + i;
			qd.type = DIJUN_QOS_OP_APPLY;
			qd.level = 5;
			CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0,
			      "fill vip slot");
		}
		CHECK(mc.reset_calls > prev_resets && mc.last_reset_tid == 7001,
		      "evicted slot 0 (tid 7001) sched restored to default");
	}

	/* V8: auth_ctrl rejects pid > INT_MAX */
	{
		struct dijun_auth_ctrl_data ad = {
			.pid = 0x80000001U,
			.type = DIJUN_AUTH_OP_ENABLE,
			.status = DIJUN_AUTH_STATUS_FOREGROUND,
		};
		CHECK(dijun_vip_bridge_handle_auth_ctrl(st, &ad, &root_c, &ops) == -EINVAL,
		      "auth_ctrl rejects pid > INT_MAX");
	}

	free(st);
}

static void test_net_mem_qos(void)
{
	const char *p;
	int64_t v = 0;
	struct dijun_net_uid_set ns;
	struct dijun_protect_lru_state pl;
	struct dijun_workingset_state ws;
	struct dijun_workingset_req req;

	/* N2: parse_s64_tok INT64 bounds without signed overflow UB */
	p = "9223372036854775807";
	CHECK(dijun_nmq_parse_s64_tok(&p, &v) == 0 && v == INT64_MAX, "parse INT64_MAX");
	p = "9223372036854775808";
	CHECK(dijun_nmq_parse_s64_tok(&p, &v) == -ERANGE, "reject INT64_MAX+1");
	p = "-9223372036854775808";
	CHECK(dijun_nmq_parse_s64_tok(&p, &v) == 0 && v == INT64_MIN, "parse INT64_MIN without UB");
	p = "-9223372036854775809";
	CHECK(dijun_nmq_parse_s64_tok(&p, &v) == -ERANGE, "reject INT64_MIN-1");

	/* N5: aware_ctrl rejects non-numeric prefix before colon */
	dijun_net_uid_set_init(&ns);
	CHECK(dijun_net_parse_aware_ctrl(&ns, "garbage:1") == -EINVAL, "aware_ctrl rejects garbage:1");
	CHECK(dijun_net_parse_aware_ctrl(&ns, ":1") == -EINVAL, "aware_ctrl rejects :1");
	CHECK(dijun_net_parse_aware_ctrl(&ns, "-1:1") == -EINVAL, "aware_ctrl rejects -1:1");
	CHECK(dijun_net_parse_aware_ctrl(&ns, "1:2:100:100:100") == 0 && ns.mode == 2,
	      "aware_ctrl accepts valid numeric tuple");

	/* N5: dpa_cmd requires whitespace after keyword */
	CHECK(dijun_net_parse_dpa_cmd(&ns, "dpa_wifi_switch1") == -EINVAL, "reject dpa_wifi_switch1");
	CHECK(dijun_net_parse_dpa_cmd(&ns, "dpa_stack_bypass1") == -EINVAL, "reject dpa_stack_bypass1");
	CHECK(dijun_net_parse_dpa_cmd(&ns, "stack_support_wifi1") == -EINVAL, "reject stack_support_wifi1");
	CHECK(dijun_net_parse_dpa_cmd(&ns, "dpa_wifi_switch 2") == 0 && ns.dpa_wifi_switch == 2U,
	      "accept dpa_wifi_switch 2");

	/* N5: protect_lru safe budget arithmetic */
	dijun_protect_lru_init(&pl);
	pl.max_mbytes = 1U;
	pl.total_bytes = UINT64_MAX - 10ULL;
	CHECK(dijun_protect_lru_handle_write(&pl, "add 1 1024 /a/b") == -ENOSPC,
	      "protect_lru prevents total_bytes + bytes wrap");

	/* N5: workingset rejects non-NUL 64B name and control chars */
	dijun_workingset_init(&ws);
	memset(&req, 0, sizeof(req));
	req.state = 1U;
	memset(req.bundle_name, 'a', DIJUN_WORKINGSET_NAME_MAX);
	CHECK(dijun_workingset_apply_req(&ws, &req, false) == -EINVAL,
	      "workingset rejects non-NUL bundle_name");
	memset(req.bundle_name, 0, sizeof(req.bundle_name));
	memcpy(req.bundle_name, "com.app\nfake", 12U);
	CHECK(dijun_workingset_apply_req(&ws, &req, false) == -EINVAL,
	      "workingset rejects newline in bundle_name");
	memcpy(req.bundle_name, "com.demo.ok", 12U);
	CHECK(dijun_workingset_apply_req(&ws, &req, false) == 0,
	      "workingset accepts clean bundle_name");
}

static void test_sec_dlp_and_syscompat(void)
{
	char norm[64];
	__u32 nlen = 0U;
	const char raw_slashes[4] = { '/', '/', '/', '/' };
	const char raw_seg[4] = { '/', 'a', 'b', 'c' };
	uint32_t tok = 0U;

	/* D11: normalize_path must reject missing NUL even on pure slashes */
	CHECK(dijun_dec_normalize_path(raw_slashes, sizeof(raw_slashes), norm, sizeof(norm), &nlen) == -ENAMETOOLONG,
	      "normalize_path rejects unterminated slashes");
	CHECK(dijun_dec_normalize_path(raw_seg, sizeof(raw_seg), norm, sizeof(norm), &nlen) == -ENAMETOOLONG,
	      "normalize_path rejects unterminated segment");
	CHECK(dijun_dec_normalize_path("////", 8U, norm, sizeof(norm), &nlen) == 0 && strcmp(norm, "/") == 0,
	      "normalize_path collapses NUL-terminated slashes");
	CHECK(dijun_dec_normalize_path("/a/../b", 8U, norm, sizeof(norm), &nlen) == -EINVAL,
	      "normalize_path rejects traversal");

	/* D3: 32-bit masked token sanity */
	CHECK((0x100000000ULL & DEC_TOKENID_MASK) == 0ULL, "0x100000000 masks to 0");

	/* Syscompat preserved contracts (exact 40B true / 41B false) */
	CHECK(strlen(dijun_dsmm_developer_line(1)) == 40U &&
	      strlen(dijun_dsmm_developer_line(0)) == 41U,
	      "dsmm developer line 40B(true)/41B(false) preserved");
	CHECK(dijun_encaps_parse_u32_token("4294967295", 10U, &tok) == -EINVAL,
	      "preserve UINT_MAX -> -EINVAL legacy contract");
	CHECK(dijun_encaps_parse_u32_token("4294967294", 10U, &tok) == 0 && tok == 4294967294U,
	      "parse UINT_MAX - 1");
}

static void test_rekernel_wdt_exagear(void)
{
	struct dijun_rekernel_core core;
	struct dijun_rekernel_event ev, ev2;
	int i;

	/* R1/R4/R6: ring mask wrap + peek/pop/push_front + cooldown slot reuse */
	dijun_rekernel_core_init(&core);
	core.head = 0xdeadbeefU;
	core.tail = 0xdeadbeefU;
	core.cd_next = 0x12345678U;
	for (i = 0; i < 80; i++) {
		CHECK(dijun_rekernel_record_txn(&core, 10, 1000U, 200 + i, 2000U,
						i, false, true, false,
						(u64)(i + 1) * 100000000ULL) == 1,
		      "rekernel record txn with unmasked initial cursor");
	}
	CHECK(core.count == DIJUN_REKERNEL_RING_CAP && core.ring_overflows == 16U,
	      "rekernel ring cap and overflow count exact");
	CHECK(dijun_rekernel_peek_event(&core, &ev) && ev.target_pid == 216,
	      "rekernel peek matches oldest surviving event");
	CHECK(dijun_rekernel_pop_event(&core, &ev2) && ev2.target_pid == 216,
	      "rekernel pop returns peeked event");
	CHECK(dijun_rekernel_push_front_event(&core, &ev2), "push_front succeeds with room");
	CHECK(core.count == DIJUN_REKERNEL_RING_CAP && core.requeue_drops == 0ULL,
	      "push_front restores count without drops");
	CHECK(dijun_rekernel_peek_event(&core, &ev) && ev.target_pid == 216,
	      "push_front restores exact head event");

	/* Cooldown slot reuse for repeated target_pid across cooldown expirations */
	dijun_rekernel_core_init(&core);
	for (i = 0; i < 40; i++) {
		CHECK(dijun_rekernel_record_txn(&core, 10, 1000U, 555, 2000U,
						i, false, true, false,
						(u64)(i + 1) * 100000000ULL) == 1,
		      "rekernel repeated target after cooldown");
	}
	CHECK(core.cd_next == 1U, "cooldown slot reused in-place instead of filling all 32 slots");

	/* E1: exagear validate_mm overflow bounds */
	{
		struct exagear32_mm mm;
		__u64 base = 0ULL;

		memset(&mm, 0, sizeof(mm));
		mm.start_code = 0x10000ULL;
		mm.end_code = 0x20000ULL;
		mm.start_data = 0x20000ULL;
		mm.end_data = 0x30000ULL;
		mm.start_brk = 0x30000ULL;
		mm.brk = 0x40000ULL;
		mm.start_stack = 0x70000000ULL;
		mm.arg_start = 0x70000100ULL;
		mm.arg_end = 0x70000200ULL;
		mm.env_start = 0x70000200ULL;
		mm.env_end = 0x70000300ULL;
		mm.auxv = 0x7ffffff0ULL;
		mm.auxv_size = 0x20ULL;
		CHECK(dijun_exagear_validate_mm(&mm, 0x1000ULL, 0x80000000ULL, 4096ULL) == -EINVAL,
		      "exagear rejects auxv overflowing max_addr");
		mm.auxv = 0x7fff0000ULL;
		CHECK(dijun_exagear_validate_mm(&mm, 0x1000ULL, 0x80000000ULL, 4096ULL) == 0,
		      "exagear accepts valid mm");
		CHECK(dijun_exagear_calc_32bit_mmap_base(0x1000000000ULL, 0x1000ULL, &base) == 0 &&
		      (base & 0xfffULL) == 0ULL,
		      "exagear calc_32bit_mmap_base aligned");
	}
}

static int g_wdt_fail_unpause;
static uint32_t g_wdt_last_pause = UINT32_MAX;
static int mock_wdt_pause_fn(uint32_t pause)
{
	g_wdt_last_pause = pause;
	if (pause == 0U && g_wdt_fail_unpause > 0) {
		g_wdt_fail_unpause--;
		return -EIO;
	}
	return 0;
}

static void test_wdt_state_machine(void)
{
	struct dijun_wdt_pm_state wst;
	dijun_wdt_pause_fn_t typed_fn = mock_wdt_pause_fn;

	dijun_wdt_sm_init(&wst, true);
	g_wdt_fail_unpause = 1;
	g_wdt_last_pause = UINT32_MAX;
	CHECK(dijun_wdt_sm_suspend_noirq(&wst, typed_fn) == 0 && wst.currently_paused == 1 &&
	      g_wdt_last_pause == 1U,
	      "wdt suspend_noirq pauses with u32 arg 1U");
	CHECK(dijun_wdt_sm_resume_noirq(&wst, typed_fn) == -EIO && g_wdt_last_pause == 0U,
	      "wdt resume_noirq propagates -EIO with u32 arg 0U");
	CHECK(wst.currently_paused == 1 && wst.resume_count == 0UL,
	      "wdt resume_noirq failure retains currently_paused=1 for failsafe retry");
	CHECK(dijun_wdt_sm_failsafe_restore(&wst, typed_fn) &&
	      wst.currently_paused == 0 && wst.resume_count == 1UL && g_wdt_last_pause == 0U,
	      "wdt failsafe_restore retries and succeeds");

	/* Failsafe when hardware pause(0U) fails does not inflate resume_count */
	g_wdt_fail_unpause = 1;
	CHECK(dijun_wdt_sm_suspend_noirq(&wst, typed_fn) == 0 && g_wdt_last_pause == 1U,
	      "wdt second pause");
	CHECK(dijun_wdt_sm_failsafe_restore(&wst, typed_fn) &&
	      wst.currently_paused == 0 && wst.resume_count == 1UL && g_wdt_last_pause == 0U,
	      "wdt failsafe failure does not inflate resume_count");
}

struct stress_ctx {
	pthread_mutex_t lock;
	struct dijun_rekernel_core rk;
	struct dijun_net_uid_set ns;
	struct dijun_vip_bridge_state vip;
};

static void *stress_worker(void *arg)
{
	struct stress_ctx *sc = (struct stress_ctx *)arg;
	int i;

	for (i = 0; i < 400; i++) {
		struct dijun_rekernel_event ev;
		char buf[64];

		pthread_mutex_lock(&sc->lock);
		(void)dijun_rekernel_record_txn(&sc->rk, 100, 1000U, 200 + (i & 31), 2000U,
						i, false, true, false,
						(u64)(i + 1) * 60000000ULL);
		if (dijun_rekernel_peek_event(&sc->rk, &ev) && (i & 1)) {
			(void)dijun_rekernel_pop_event(&sc->rk, &ev);
			if ((i & 3) == 1)
				(void)dijun_rekernel_push_front_event(&sc->rk, &ev);
		}
		snprintf(buf, sizeof(buf), "1:%d:100:100:100", (i % 4) + 1);
		(void)dijun_net_parse_aware_ctrl(&sc->ns, buf);
		(void)dijun_vip_bridge_parse_kv_config(&sc->vip, "sched_cycle:8;frame_max_util:900");
		pthread_mutex_unlock(&sc->lock);
	}
	return NULL;
}

static void test_concurrent_stress(void)
{
	struct stress_ctx *sc = calloc(1, sizeof(*sc));
	pthread_t th[8];
	int i;

	CHECK(sc != NULL, "alloc stress ctx");
	if (!sc)
		return;
	pthread_mutex_init(&sc->lock, NULL);
	dijun_rekernel_core_init(&sc->rk);
	dijun_net_uid_set_init(&sc->ns);
	dijun_vip_bridge_state_init(&sc->vip);

	for (i = 0; i < 8; i++)
		CHECK(pthread_create(&th[i], NULL, stress_worker, sc) == 0, "spawn thread");
	for (i = 0; i < 8; i++)
		pthread_join(th[i], NULL);

	CHECK(sc->rk.events_emitted > 0ULL && sc->vip.sched_cycle == 8,
	      "8-thread stress completed consistently");
	pthread_mutex_destroy(&sc->lock);
	free(sc);
}

static bool r3_mock_query_dead(int tid, int *out_tgid, u32 *out_uid,
			       u64 *out_start_time, void *ctx)
{
	(void)tid;
	(void)out_tgid;
	(void)out_uid;
	(void)out_start_time;
	(void)ctx;
	return false;
}

static void test_round3_regressions(void)
{
	/* R3-4: deeper partial DENY preserves ancestor READ deny; deeper ALLOW(READ) only overrides READ */
	{
		struct dijun_dec_eval_ctx ctx;
		const char *target = "/vault/sub/secret.txt";
		__u32 tlen = (__u32)strlen(target);

		dijun_dec_eval_begin(&ctx, 0x1001ULL, target, tlen, SANDBOX_MODE_READ, 1, false);
		dijun_dec_eval_feed_deny(&ctx, "/vault", 6U,
					 SANDBOX_MODE_READ | SANDBOX_MODE_WRITE | DEC_DENY_INHERIT);
		dijun_dec_eval_feed_deny(&ctx, "/vault/sub", 10U,
					 SANDBOX_MODE_WRITE | DEC_DENY_INHERIT);
		CHECK(dijun_dec_eval_finish(&ctx) == -EACCES,
		      "R3-4: deeper DENY(WRITE) does not wipe ancestor DENY(READ)");

		dijun_dec_eval_begin(&ctx, 0x1001ULL, target, tlen, SANDBOX_MODE_READ, 1, false);
		dijun_dec_eval_feed_deny(&ctx, "/vault", 6U,
					 SANDBOX_MODE_READ | SANDBOX_MODE_WRITE | DEC_DENY_INHERIT);
		dijun_dec_eval_feed_allow(&ctx, 0x1001ULL, "/vault/sub", 10U,
					  SANDBOX_MODE_READ, 0U, false);
		CHECK(dijun_dec_eval_finish(&ctx) == 0,
		      "R3-4: deeper ALLOW(READ) overrides ancestor DENY(READ)");

		dijun_dec_eval_begin(&ctx, 0x1001ULL, target, tlen, SANDBOX_MODE_WRITE, 1, false);
		dijun_dec_eval_feed_deny(&ctx, "/vault", 6U,
					 SANDBOX_MODE_READ | SANDBOX_MODE_WRITE | DEC_DENY_INHERIT);
		dijun_dec_eval_feed_allow(&ctx, 0x1001ULL, "/vault/sub", 10U,
					  SANDBOX_MODE_READ, 0U, false);
		CHECK(dijun_dec_eval_finish(&ctx) == -EACCES,
		      "R3-4: deeper ALLOW(READ) does not override ancestor DENY(WRITE)");

		dijun_dec_eval_begin(&ctx, 0x1001ULL, target, tlen, DEC_DENY_REMOVE, 1, false);
		dijun_dec_eval_feed_deny(&ctx, "/vault", 6U,
					 DEC_DENY_REMOVE | DEC_DENY_INHERIT);
		dijun_dec_eval_feed_allow(&ctx, 0x1001ULL, "/vault/sub", 10U,
					  SANDBOX_MODE_READ, 0U, false);
		CHECK(dijun_dec_eval_finish(&ctx) == -EACCES,
		      "R3-4: deeper ALLOW(READ) does not override ancestor DENY(REMOVE)");
	}

	/* R3-7: worst-case 15-quote comm + max integers exceeds 384B and fits cleanly inside 512B */
	{
		struct dijun_sg_event ev;
		char jbuf[512];
		size_t jlen;
		const char *suffix = ",\"localOnly\":true}\n";
		size_t slen = strlen(suffix);

		memset(&ev, 0, sizeof(ev));
		ev.event_id = UINT64_MAX;
		ev.seq = UINT64_MAX;
		ev.type = DIJUN_CED_EV_CRED_ESCAPE;
		ev.pid = INT32_MIN;
		ev.tgid = INT32_MIN;
		ev.ppid = INT32_MIN;
		ev.base_uid = UINT32_MAX;
		ev.cur_uid = UINT32_MAX;
		ev.cur_euid = UINT32_MAX;
		ev.cur_fsuid = UINT32_MAX;
		ev.cur_egid = UINT32_MAX;
		ev.cap_eff = UINT64_MAX;
		ev.ns_changed = UINT32_MAX;
		ev.timestamp_sec = UINT64_MAX;
		memset(ev.comm, '"', sizeof(ev.comm) - 1U);
		ev.comm[sizeof(ev.comm) - 1U] = '\0';

		jlen = dijun_sg_format_event_json(&ev, jbuf, sizeof(jbuf));
		CHECK(jlen > 384U && jlen < sizeof(jbuf),
		      "R3-7: worst-case SG JSON exceeds 384B and fits in 512B");
		CHECK(jlen >= slen && memcmp(jbuf + jlen - slen, suffix, slen) == 0,
		      "R3-7: worst-case SG JSON preserves complete closing suffix");
	}

	/* R3-10: invalid RTG state cmd, failed bind rollback, negative tid, trailing junk */
	{
		struct dijun_vip_bridge_state *st = calloc(1, sizeof(*st));
		struct dijun_vip_caller_ctx caller = {
			.tid = 500, .tgid = 500, .uid = 2000U,
			.cap_sys_nice = false, .owner_tag = 0x55ULL,
		};
		struct dijun_vip_bridge_ops dead_ops;
		struct dijun_rtg_grp_data gd;
		int tid = 0, grp = 0;
		int g;

		CHECK(st != NULL, "R3-10: alloc vip state");
		if (st) {
			dijun_vip_bridge_state_init(st);
			st->rtg_enabled = true;
			memset(&dead_ops, 0, sizeof(dead_ops));
			dead_ops.query_task = r3_mock_query_dead;

			for (g = 1; g <= 20; g++) {
				CHECK(dijun_vip_bridge_handle_rtg_state_cmd(
					st, DIJUN_RTG_NR_SET_MIN_UTIL, g, -1, 0, 0ULL,
					&caller, &dead_ops) == -EINVAL,
				      "R3-10a: SET_MIN_UTIL(-1) rejected");
				CHECK(dijun_vip_bridge_handle_rtg_state_cmd(
					st, DIJUN_RTG_NR_SET_MARGIN, g, 9999, 0, 0ULL,
					&caller, &dead_ops) == -EINVAL,
				      "R3-10a: SET_MARGIN(9999) rejected");
				CHECK(dijun_vip_bridge_handle_rtg_state_cmd(
					st, 0xfe, g, 0, 0, 0ULL,
					&caller, &dead_ops) == -ENOTTY,
				      "R3-10a: unknown RTG state nr rejected");
			}
			CHECK(st->active_rtg_groups == 0U && st->rtg_grp_created == 0ULL,
			      "R3-10a: zero RTG groups leaked on invalid state cmds");

			memset(&gd, 0, sizeof(gd));
			gd.rtg_cmd = DIJUN_CMD_ADD_RTG_THREAD;
			gd.grp_id = 5;
			gd.tid_num = 1;
			gd.tids[0] = 99999;
			CHECK(dijun_vip_bridge_handle_rtg_grp(st, &gd, &caller, &dead_ops) == -ESRCH,
			      "R3-10b: ADD_RTG_THREAD dead tid returns -ESRCH");
			CHECK(st->active_rtg_groups == 0U && st->rtg_grp_created == 0ULL,
			      "R3-10b: ADD_RTG_THREAD rolls back auto-created empty group");

			CHECK(dijun_vip_bridge_handle_rtg_bind_str(
				st, "tid:99999;grp:6", &caller, &dead_ops) == -ESRCH,
			      "R3-10b: bind_str dead tid returns -ESRCH");
			CHECK(st->active_rtg_groups == 0U && st->rtg_grp_created == 0ULL,
			      "R3-10b: bind_str rolls back auto-created empty group");

			CHECK(dijun_vip_bridge_parse_tid_kv("tid:-5", &tid, &grp) == -ERANGE,
			      "R3-10c: parse_tid_kv rejects tid:-5");
			CHECK(dijun_vip_bridge_parse_tid_kv("tid:0", &tid, &grp) == -ERANGE,
			      "R3-10c: parse_tid_kv rejects tid:0");
			CHECK(dijun_vip_bridge_parse_tid_kv("tid:12abc", &tid, &grp) == -ERANGE,
			      "R3-10c: parse_tid_kv rejects trailing junk");
			CHECK(dijun_vip_bridge_parse_tid_kv("tid:12,grp:3", &tid, &grp) == 0 &&
			      tid == 12 && grp == 3,
			      "R3-10c: parse_tid_kv keeps comma delimiter compatibility");
			CHECK(dijun_vip_bridge_parse_kv_config(st, "sched_cycle:4abc") == -EINVAL,
			      "R3-10d: parse_kv_config rejects trailing junk");
			CHECK(dijun_vip_bridge_handle_rtg_attr(st, "rtgId:2xyz", &caller, &dead_ops) == -EINVAL,
			      "R3-10d: handle_rtg_attr rejects trailing junk");
			free(st);
		}
	}

	/* net_mem_qos delimiter and control-char hardening */
	{
		struct dijun_net_uid_set ns;
		struct dijun_protect_lru_state pl;

		dijun_net_uid_set_init(&ns);
		CHECK(dijun_net_parse_dpa_cmd(&ns, "add 10001+1") == -EINVAL,
		      "R3: dpa_cmd rejects trailing junk after uid");
		CHECK(dijun_net_parse_dpa_cmd(&ns, "add 10001 1xyz") == -EINVAL,
		      "R3: dpa_cmd rejects trailing junk after opt");
		CHECK(dijun_net_parse_dpa_cmd(&ns, "add 10001 1") == 0 &&
		      ns.dpa_count == 1U && ns.dpa_uids[0] == 10001U && ns.dpa_opts[0] == 1U,
		      "R3: dpa_cmd accepts clean uid and opt");

		dijun_protect_lru_init(&pl);
		CHECK(dijun_protect_lru_handle_write(&pl, "add 1 1024tag") == -EINVAL,
		      "R3: protect_lru rejects missing space after bytes");
		CHECK(dijun_protect_lru_handle_write(&pl, "add 1 1024 bad\x1btag") == -EINVAL,
		      "R3: protect_lru rejects ESC control char in tag");
		CHECK(dijun_protect_lru_handle_write(&pl, "del bad\x07tag") == -EINVAL,
		      "R3: protect_lru del rejects control char in tag");
		CHECK(dijun_protect_lru_handle_write(&pl, "add 1 1024 /good/tag") == 0,
		      "R3: protect_lru accepts printable tag");
	}
}

static void test_p1_09_vip_apply_accounting(void)
{
	struct dijun_vip_bridge_state *st = calloc(1, sizeof(*st));
	struct vip_mock_ctx mc;
	struct dijun_vip_bridge_ops ops;
	struct dijun_vip_caller_ctx root_c = {
		.tid = 1, .tgid = 1, .uid = 0, .cap_sys_nice = true, .owner_tag = 9,
	};
	struct dijun_qos_ctrl_data qd;
	int idx;

	CHECK(st != NULL, "P1-09: alloc vip state");
	if (!st)
		return;

	/* Pure outcome combiner matrix */
	CHECK(dijun_vip_combine_apply_rc(0, 0, false) == 0,
	      "P1-09: combine (vip=0, sched=0) -> full direct 0");
	CHECK(dijun_vip_combine_apply_rc(0, -EINVAL, true) == DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE,
	      "P1-09: combine (vip=0, sched=-EINVAL, nice_fallback) -> DEGRADED_SCHED_NICE");
	CHECK(dijun_vip_combine_apply_rc(0, -EINVAL, false) == -EINVAL,
	      "P1-09: combine (vip=0, sched=-EINVAL, no fallback) -> -EINVAL");
	CHECK(dijun_vip_combine_apply_rc(-ENOSYS, 0, false) == DIJUN_VIP_APPLY_DEGRADED_VIP_UNAVAIL,
	      "P1-09: combine (vip=-ENOSYS, sched=0) -> DEGRADED_VIP_UNAVAIL");
	CHECK(dijun_vip_combine_apply_rc(-ENOSYS, -EPERM, true) ==
	      (DIJUN_VIP_APPLY_DEGRADED_VIP_UNAVAIL | DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE),
	      "P1-09: combine (vip=-ENOSYS, sched=-EPERM, nice_fallback) -> dual degraded");
	CHECK(dijun_vip_combine_apply_rc(-EINVAL, 0, false) == -EINVAL,
	      "P1-09: hard VIP error not masked by sched success");
	CHECK(dijun_vip_combine_apply_rc(-EPERM, -EINVAL, true) == -EPERM,
	      "P1-09: hard VIP error not masked by nice fallback");

	memset(&mc, 0, sizeof(mc));
	memset(&ops, 0, sizeof(ops));
	ops.query_task = vip_mock_query;
	ops.apply_sched = vip_mock_apply;
	ops.release_slot_ref = vip_mock_release;
	ops.ctx = &mc;
	dijun_vip_bridge_state_init(st);

	/* Case 1: Full direct success */
	mc.forced_apply_rc = 0;
	memset(&qd, 0, sizeof(qd));
	qd.pid = 8001;
	qd.type = DIJUN_QOS_OP_APPLY;
	qd.level = 5;
	CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0,
	      "P1-09: full direct QoS apply returns 0");
	CHECK(st->vip_direct_calls == 1ULL && st->sched_attr_calls == 1ULL &&
	      st->sched_nice_fallback_calls == 0ULL && st->sched_apply_failures == 0ULL,
	      "P1-09: full direct increments vip_direct + sched_attr only");
	idx = dijun_vip_find_slot_idx(st, 8001, false, &ops);
	CHECK(idx >= 0 && st->slots[idx].vip_prio == 4 && st->slots[idx].uclamp_min == 384,
	      "P1-09: full direct records VIP + uclamp in slot");

	/* Case 2: Nice fallback degradation MUST NOT increment sched_attr_calls */
	mc.forced_apply_rc = DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE;
	memset(&qd, 0, sizeof(qd));
	qd.pid = 8002;
	qd.type = DIJUN_QOS_OP_APPLY;
	qd.level = 5;
	CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0,
	      "P1-09: nice-degraded QoS apply still succeeds");
	CHECK(st->vip_direct_calls == 2ULL && st->sched_attr_calls == 1ULL &&
	      st->sched_nice_fallback_calls == 1ULL && st->sched_apply_failures == 0ULL,
	      "P1-09: nice degradation increments sched_nice_fallback_calls, NOT sched_attr_calls");
	idx = dijun_vip_find_slot_idx(st, 8002, false, &ops);
	CHECK(idx >= 0 && st->slots[idx].vip_prio == 4 && st->slots[idx].nice == -10 &&
	      st->slots[idx].uclamp_min == 0 && st->slots[idx].uclamp_max == 1024 &&
	      st->slots[idx].rt_prio == 0,
	      "P1-09: nice-degraded slot clears unapplied uclamp/RT while keeping VIP+nice");

	/* Case 3: VIP unavailable + sched_attr direct */
	mc.forced_apply_rc = DIJUN_VIP_APPLY_DEGRADED_VIP_UNAVAIL;
	memset(&qd, 0, sizeof(qd));
	qd.pid = 8003;
	qd.type = DIJUN_QOS_OP_APPLY;
	qd.level = 5;
	CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0,
	      "P1-09: vip-unavail + sched_attr succeeds");
	CHECK(st->vip_direct_calls == 2ULL && st->vip_fallback_calls == 1ULL &&
	      st->sched_attr_calls == 2ULL && st->sched_nice_fallback_calls == 1ULL,
	      "P1-09: vip-unavail increments vip_fallback + sched_attr");
	idx = dijun_vip_find_slot_idx(st, 8003, false, &ops);
	CHECK(idx >= 0 && st->slots[idx].vip_prio == 0 && st->slots[idx].uclamp_min == 384,
	      "P1-09: vip-unavail clears slot vip_prio while keeping uclamp");

	/* Case 4a: First-time APPLY hard failure MUST NOT allocate slot or report active QoS via GET */
	{
		unsigned int active_before = st->active_count;
		int rel_before = mc.release_calls;

		mc.forced_apply_rc = -EINVAL;
		memset(&qd, 0, sizeof(qd));
		qd.pid = 8050;
		qd.type = DIJUN_QOS_OP_APPLY;
		qd.level = 5;
		CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == -EINVAL,
		      "P1-09/B5: first-time APPLY hard failure returns -EINVAL");
		CHECK(st->sched_apply_failures == 1ULL && st->qos_apply_ok == 3ULL &&
		      st->active_count == active_before && mc.release_calls == rel_before,
		      "P1-09/B5: first-time APPLY hard failure keeps slot table and counters clean");
		CHECK(dijun_vip_find_slot_idx(st, 8050, false, &ops) < 0,
		      "P1-09/B5: first-time APPLY hard failure does not allocate phantom slot");
		memset(&qd, 0, sizeof(qd));
		qd.pid = 8050;
		qd.type = DIJUN_QOS_OP_GET;
		CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0 && qd.qos == -1,
		      "P1-09/B5: GET after first-time APPLY hard failure returns -1");

		/* Pre-existing RTG-only slot: first QoS APPLY hard failure keeps in_qos=false & rtg_group intact */
		idx = dijun_vip_find_slot_idx(st, 8051, true, &ops);
		CHECK(idx >= 0, "P1-09/B5: allocate RTG-only slot 8051");
		if (idx >= 0) {
			st->slots[idx].rtg_group = 3;
			st->slots[idx].in_qos = false;
			st->slots[idx].qos_level = 0U;
			st->slots[idx].vip_prio = 3;
			mc.forced_apply_rc = -EINVAL;
			memset(&qd, 0, sizeof(qd));
			qd.pid = 8051;
			qd.type = DIJUN_QOS_OP_APPLY;
			qd.level = 5;
			CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == -EINVAL,
			      "P1-09/B5: RTG-only slot APPLY hard failure returns -EINVAL");
			CHECK(!st->slots[idx].in_qos && st->slots[idx].qos_level == 0U &&
			      st->slots[idx].rtg_group == 3 && st->slots[idx].vip_prio == 3,
			      "P1-09/B5: RTG-only slot retains in_qos=false and rtg_group=3 after APPLY failure");
			memset(&qd, 0, sizeof(qd));
			qd.pid = 8051;
			qd.type = DIJUN_QOS_OP_GET;
			CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0 && qd.qos == -1,
			      "P1-09/B5: GET on RTG-only slot after APPLY hard failure returns -1");
			dijun_vip_free_slot_idx(st, (unsigned int)idx, &ops);
			/* Restore sched_apply_failures baseline expected by Case 4b below */
			st->sched_apply_failures = 1ULL;
		}
	}

	/* Case 4b: Existing QoS level update APPLY hard failure MUST preserve previous level for GET */
	mc.forced_apply_rc = -EINVAL;
	memset(&qd, 0, sizeof(qd));
	qd.pid = 8001;
	qd.type = DIJUN_QOS_OP_APPLY;
	qd.level = 6;
	CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == -EINVAL,
	      "P1-09/B5: existing-level update APPLY hard failure returns -EINVAL");
	CHECK(st->sched_apply_failures == 2ULL && st->vip_direct_calls == 2ULL &&
	      st->sched_attr_calls == 2ULL && st->qos_apply_ok == 3ULL,
	      "P1-09/B5: hard failure increments sched_apply_failures without inflating direct/ok counters");
	idx = dijun_vip_find_slot_idx(st, 8001, false, &ops);
	CHECK(idx >= 0 && st->slots[idx].in_qos && st->slots[idx].qos_level == 5U &&
	      st->slots[idx].vip_prio == 4 && st->slots[idx].uclamp_min == 384,
	      "P1-09/B5: hard failure preserves previous committed qos_level and sched fields");
	memset(&qd, 0, sizeof(qd));
	qd.pid = 8001;
	qd.type = DIJUN_QOS_OP_GET;
	CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0 && qd.qos == 5,
	      "P1-09/B5: GET after existing-level APPLY hard failure returns prior level 5");

	/* Case 4c: LEAVE hard failure MUST NOT clear in_qos/qos_level or free slot */
	{
		unsigned int active_before = st->active_count;
		int rel_before = mc.release_calls;
		u64 leave_ok_before = st->qos_leave_ok;

		mc.forced_apply_rc = -EINVAL;
		memset(&qd, 0, sizeof(qd));
		qd.pid = 8001;
		qd.type = DIJUN_QOS_OP_LEAVE;
		CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == -EINVAL,
		      "P1-09/B5: LEAVE hard failure returns -EINVAL");
		CHECK(st->sched_apply_failures == 3ULL && st->qos_leave_ok == leave_ok_before &&
		      st->active_count == active_before && mc.release_calls == rel_before,
		      "P1-09/B5: LEAVE hard failure does not free slot or increment qos_leave_ok");
		idx = dijun_vip_find_slot_idx(st, 8001, false, &ops);
		CHECK(idx >= 0 && st->slots[idx].in_qos && st->slots[idx].qos_level == 5U &&
		      st->slots[idx].vip_prio == 4 && st->slots[idx].uclamp_min == 384,
		      "P1-09/B5: LEAVE hard failure retains true active QoS slot state");
		memset(&qd, 0, sizeof(qd));
		qd.pid = 8001;
		qd.type = DIJUN_QOS_OP_GET;
		CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0 && qd.qos == 5,
		      "P1-09/B5: GET after LEAVE hard failure still returns 5");

		/* Subsequent successful LEAVE clears QoS, frees slot, and GET returns -1 */
		mc.forced_apply_rc = 0;
		memset(&qd, 0, sizeof(qd));
		qd.pid = 8001;
		qd.type = DIJUN_QOS_OP_LEAVE;
		CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0 && qd.qos == -1,
		      "P1-09/B5: retry LEAVE succeeds after scheduler recovers");
		CHECK(st->qos_leave_ok == leave_ok_before + 1ULL &&
		      st->active_count == active_before - 1U &&
		      mc.release_calls == rel_before + 1 &&
		      dijun_vip_find_slot_idx(st, 8001, false, &ops) < 0,
		      "P1-09/B5: successful LEAVE commits clear and releases slot");
		memset(&qd, 0, sizeof(qd));
		qd.pid = 8001;
		qd.type = DIJUN_QOS_OP_GET;
		CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0 && qd.qos == -1,
		      "P1-09/B5: GET after successful LEAVE returns -1");
	}

	/* Case 5: Untracked LEAVE also uses unified accounting */
	mc.forced_apply_rc = DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE;
	memset(&qd, 0, sizeof(qd));
	qd.pid = 8099;
	qd.type = DIJUN_QOS_OP_LEAVE;
	CHECK(dijun_vip_bridge_handle_qos_basic(st, &qd, &root_c, &ops) == 0,
	      "P1-09: untracked LEAVE with nice fallback returns 0");
	CHECK(st->sched_nice_fallback_calls == 2ULL && st->sched_attr_calls == 3ULL,
	      "P1-09: untracked LEAVE accounts nice degradation accurately");

	free(st);
}

struct rk_race_ctx {
	pthread_mutex_t lock;
	struct dijun_rekernel_core core;
	int stop;
	u64 requeue_ok;
	u64 requeue_fail;
	u64 consumed;
};

static void *rk_producer_worker(void *arg)
{
	struct rk_race_ctx *rc = (struct rk_race_ctx *)arg;
	int i;

	for (i = 0; i < 600; i++) {
		pthread_mutex_lock(&rc->lock);
		(void)dijun_rekernel_record_txn(
			&rc->core, 10, 1000U, 1000 + (i % 97), 2000U,
			i, false, true, true, (u64)(i + 1) * 1000000ULL);
		pthread_mutex_unlock(&rc->lock);
	}
	return NULL;
}

static void *rk_faulting_reader_worker(void *arg)
{
	struct rk_race_ctx *rc = (struct rk_race_ctx *)arg;
	int i;

	for (i = 0; i < 400; i++) {
		struct dijun_rekernel_event ev;
		bool got;

		pthread_mutex_lock(&rc->lock);
		got = dijun_rekernel_pop_event(&rc->core, &ev);
		pthread_mutex_unlock(&rc->lock);
		if (!got)
			continue;

		/* Simulate copy_to_user -EFAULT on 50% of reads while producers fill ring */
		if ((i & 1) == 0) {
			bool rq;

			pthread_mutex_lock(&rc->lock);
			rq = dijun_rekernel_push_front_event(&rc->core, &ev);
			if (rq)
				rc->requeue_ok++;
			else
				rc->requeue_fail++;
			pthread_mutex_unlock(&rc->lock);
		} else {
			pthread_mutex_lock(&rc->lock);
			rc->consumed++;
			pthread_mutex_unlock(&rc->lock);
		}
	}
	return NULL;
}

static void test_p1_10_rekernel_requeue_stash_and_race(void)
{
	struct dijun_rekernel_core core;
	struct dijun_rekernel_event ev, ev_a, ev_b, ev_c;
	int i;

	/* ABI check: legacy v1 stats struct stays unchanged (76B/80B aligned), v2 wraps it */
	CHECK(offsetof(struct dijun_rekernel_stats_v2, base) == 0U &&
	      sizeof(struct dijun_rekernel_stats_v2) > sizeof(struct dijun_rekernel_stats),
	      "P1-10: v2 stats wraps v1 ABI cleanly");

	/* Scenario 1: ring full during failed read -> preserved losslessly via requeue_stash */
	dijun_rekernel_core_init(&core);
	for (i = 0; i < (int)DIJUN_REKERNEL_RING_CAP; i++) {
		CHECK(dijun_rekernel_record_txn(&core, 1, 1000U, 100 + i, 2000U,
						i, false, true, true, (u64)i) == 1,
		      "P1-10: fill ring to 64");
	}
	CHECK(dijun_rekernel_pop_event(&core, &ev_a) && ev_a.target_pid == 100,
	      "P1-10: pop oldest event 100");
	/* Concurrent producer refills ring back to 64 while copy_to_user runs */
	CHECK(dijun_rekernel_record_txn(&core, 1, 1000U, 164, 2000U,
					64, false, true, true, 64ULL) == 1,
	      "P1-10: concurrent producer refills ring to 64");
	CHECK(core.count == DIJUN_REKERNEL_RING_CAP, "P1-10: ring is full (64)");

	/* Requeue must NOT silently drop ev_a! */
	CHECK(dijun_rekernel_push_front_event(&core, &ev_a),
	      "P1-10: push_front preserves event in requeue_stash when ring is full");
	CHECK(core.has_requeue_stash && core.requeue_drops == 0ULL &&
	      dijun_rekernel_pending_count(&core) == DIJUN_REKERNEL_RING_CAP + 1U,
	      "P1-10: pending count reflects ring + stash with 0 drops");
	CHECK(dijun_rekernel_peek_event(&core, &ev) && ev.target_pid == 100,
	      "P1-10: peek serves stashed event 100 first");

	/* Dual-reader collision: ring full AND stash full -> returns false and increments requeue_drops */
	ev_b = ev_a;
	ev_b.target_pid = 999;
	CHECK(!dijun_rekernel_push_front_event(&core, &ev_b),
	      "P1-10: second push_front with full ring+stash returns false (never silent)");
	CHECK(core.requeue_drops == 1ULL && core.has_requeue_stash,
	      "P1-10: requeue_drops incremented on dual overflow");

	/* Drain must return stashed 100 first, then 101..164 in exact FIFO order */
	CHECK(dijun_rekernel_pop_event(&core, &ev) && ev.target_pid == 100 && !core.has_requeue_stash,
	      "P1-10: pop drains stash 100 first");
	for (i = 101; i <= 164; i++) {
		CHECK(dijun_rekernel_pop_event(&core, &ev) && ev.target_pid == i,
		      "P1-10: subsequent ring FIFO order intact");
	}
	CHECK(dijun_rekernel_pending_count(&core) == 0U && !dijun_rekernel_peek_event(&core, &ev),
	      "P1-10: queue completely drained");

	/* Scenario 2: stash occupied + ring has room -> push_front demotes stash to ring, zero drops */
	dijun_rekernel_core_init(&core);
	for (i = 0; i < (int)DIJUN_REKERNEL_RING_CAP; i++)
		(void)dijun_rekernel_record_txn(&core, 1, 1000U, 200 + i, 2000U, i, false, true, true, (u64)i);
	CHECK(dijun_rekernel_pop_event(&core, &ev_a) && ev_a.target_pid == 200, "P1-10s2: pop 200");
	(void)dijun_rekernel_record_txn(&core, 1, 1000U, 264, 2000U, 64, false, true, true, 64ULL);
	CHECK(dijun_rekernel_push_front_event(&core, &ev_a), "P1-10s2: stash 200");
	/* Now pop 200 (stash), pop 201 (ring -> count=63), stash 201 when ring refilled? Simpler:
	 * pop 200 -> stash empty; keep count=63 by popping 201, manually fill to 64 -> stash 201 ->
	 * pop 202 from ring (not possible via pop since stash is first). Instead simulate 200 in stash
	 * and count=62: test direct helper invariant! */
	core.count = 1U;
	core.tail = 0U;
	core.head = 1U;
	core.ring[0].target_pid = 300;
	core.requeue_stash.target_pid = 299;
	core.has_requeue_stash = true;
	ev_c = ev_a;
	ev_c.target_pid = 298;
	CHECK(dijun_rekernel_push_front_event(&core, &ev_c) && core.requeue_drops == 0ULL,
	      "P1-10s2: push_front demotes stash into ring when ring has space");
	CHECK(dijun_rekernel_pop_event(&core, &ev) && ev.target_pid == 298, "P1-10s2: pop 298");
	CHECK(dijun_rekernel_pop_event(&core, &ev) && ev.target_pid == 299, "P1-10s2: pop 299");
	CHECK(dijun_rekernel_pop_event(&core, &ev) && ev.target_pid == 300, "P1-10s2: pop 300");

	/* Scenario 3: Multi-threaded producer + faulting-reader requeue concurrency (TSan verified) */
	{
		struct rk_race_ctx *rc = calloc(1, sizeof(*rc));
		pthread_t prod[4], rdr[2];
		u64 drained = 0ULL;

		CHECK(rc != NULL, "P1-10: alloc race ctx");
		if (rc) {
			pthread_mutex_init(&rc->lock, NULL);
			dijun_rekernel_core_init(&rc->core);
			for (i = 0; i < 4; i++)
				CHECK(pthread_create(&prod[i], NULL, rk_producer_worker, rc) == 0,
				      "P1-10: spawn producer");
			for (i = 0; i < 2; i++)
				CHECK(pthread_create(&rdr[i], NULL, rk_faulting_reader_worker, rc) == 0,
				      "P1-10: spawn faulting reader");
			for (i = 0; i < 4; i++)
				pthread_join(prod[i], NULL);
			for (i = 0; i < 2; i++)
				pthread_join(rdr[i], NULL);

			while (dijun_rekernel_pop_event(&rc->core, &ev))
				drained++;
			CHECK(rc->core.events_emitted == 2400ULL, "P1-10: all 2400 produced events accounted");
			CHECK(rc->core.requeue_drops == rc->requeue_fail,
			      "P1-10: every failed requeue accounted in requeue_drops (zero silent drops)");
			CHECK(rc->consumed + rc->core.ring_overflows + rc->core.requeue_drops + drained ==
			      rc->core.events_emitted,
			      "P1-10: exact event conservation equation holds under concurrency");
			pthread_mutex_destroy(&rc->lock);
			free(rc);
		}
	}
}

int main(void)
{
	int fd_before = count_open_fds();
	int fd_after;

	test_xpm_codesign();
	test_vip_bridge();
	test_net_mem_qos();
	test_sec_dlp_and_syscompat();
	test_rekernel_wdt_exagear();
	test_wdt_state_machine();
	test_round3_regressions();
	test_p1_09_vip_apply_accounting();
	test_p1_10_rekernel_requeue_stash_and_race();
	test_concurrent_stress();

	fd_after = count_open_fds();
	CHECK(fd_before >= 0 && fd_before == fd_after, "fd_delta == 0");

	printf("test_hmos_kmods_harden: pass=%d fail=%d fd_delta=%d\n",
	       g_pass, g_fail, fd_after - fd_before);
	return g_fail == 0 ? 0 : 1;
}
