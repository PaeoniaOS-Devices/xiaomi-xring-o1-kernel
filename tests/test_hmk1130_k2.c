// SPDX-License-Identifier: GPL-2.0
/*
 * Host unit tests (positive + boundary + negative) for HMK1130-K2 deliverables:
 *   1. kmod/dijun_hmos_syscompat.h (3 new 1.13.0 encaps keys + hm_version)
 *   2. kmod/dijun_hmos_ucollection.h (ioctl ABI, caps, self-only, item scaling)
 *   3. kmod/dijun_hmos_vip_bridge.h (hisi_perf_ctrl, qos71, sched_fus contracts)
 */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../kmod/dijun_hmos_syscompat.h"
#include "../kmod/dijun_hmos_ucollection.h"
#include "../kmod/dijun_hmos_vip_bridge.h"

static int g_checks = 0;
static int g_fails = 0;
static size_t g_kvmalloc_live = 0U;
static size_t g_kvmalloc_max_bytes = 0U;

static void *host_kvmalloc(size_t size)
{
	void *p = malloc(size);

	if (p) {
		g_kvmalloc_live++;
		if (size > g_kvmalloc_max_bytes)
			g_kvmalloc_max_bytes = size;
	}
	return p;
}

static void host_kvfree(void *p)
{
	if (p) {
		free(p);
		if (g_kvmalloc_live > 0U)
			g_kvmalloc_live--;
	}
}

#define CHECK(cond, msg) do { \
	g_checks++; \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_fails++; \
	} \
} while (0)

static void test_syscompat_1130(void)
{
	struct dijun_encaps_parsed p;
	struct dijun_user_lv_encap arr[3];
	char buf[128];
	const char *json =
		"{\"encaps\":{\"ohos.encaps.count\":3,"
		"\"ohos.permission.kernel.ALLOW_USE_JITFORT_INTERFACE\":true,"
		"\"ohos.permission.kernel.LOAD_CERTSIGN_LIBRARY_FOR_WEB\":false,"
		"\"ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN\":true}}";
	const char *dup_json =
		"{\"encaps\":{\"ohos.encaps.count\":2,"
		"\"ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN\":true,"
		"\"ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN\":false}}";

	CHECK(dijun_encaps_lookup_key("ohos.permission.kernel.ALLOW_USE_JITFORT_INTERFACE") == 27U,
	      "encaps key 27 exact ID");
	CHECK(dijun_encaps_lookup_key("ohos.permission.kernel.LOAD_CERTSIGN_LIBRARY_FOR_WEB") == 28U,
	      "encaps key 28 exact ID");
	CHECK(dijun_encaps_lookup_key("ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN") == 29U,
	      "encaps key 29 exact ID");
	CHECK(dijun_encaps_lookup_key("ohos.permission.kernel.allow_use_jitfort_interface") == 0U,
	      "encaps lookup is case-sensitive");
	CHECK(dijun_encaps_lookup_key("ohos.permission.kernel.NON_EXISTENT") == 0U,
	      "encaps lookup rejects unknown key");

	CHECK(dijun_encaps_parse_json(json, &p) == 0 && p.count == 3U,
	      "parse JSON with 3 new 1.13.0 keys");
	CHECK(dijun_encaps_eval_check_query(&p, "ohos.permission.kernel.ALLOW_USE_JITFORT_INTERFACE") == 1,
	      "check key 27 true");
	CHECK(dijun_encaps_eval_check_query(&p, "ohos.permission.kernel.LOAD_CERTSIGN_LIBRARY_FOR_WEB") == 0,
	      "check key 28 false");
	CHECK(dijun_encaps_eval_check_query(&p, "b#ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN=true") == 1,
	      "check key 29 typed true");
	CHECK(dijun_encaps_eval_get_query(&p, "ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN", buf, sizeof(buf)) == 0 &&
	      strcmp(buf, "true") == 0,
	      "get key 29 returns true");
	CHECK(dijun_encaps_parse_json(dup_json, &p) == -EINVAL,
	      "JSON rejects duplicate key 29");

	memset(arr, 0, sizeof(arr));
	strcpy(arr[0].key, "ohos.permission.kernel.ALLOW_USE_JITFORT_INTERFACE");
	arr[0].type = DIJUN_ENCAPS_BOOL_VALUE;
	arr[0].value = 1ULL;
	strcpy(arr[1].key, "ohos.permission.kernel.LOAD_CERTSIGN_LIBRARY_FOR_WEB");
	arr[1].type = DIJUN_ENCAPS_BOOL_VALUE;
	arr[1].value = 1ULL;
	strcpy(arr[2].key, "ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN");
	arr[2].type = DIJUN_ENCAPS_INT_VALUE;
	arr[2].value = 7ULL;
	CHECK(dijun_encaps_parse_ulv_array(arr, 3U, &p) == 0 && p.count == 3U,
	      "parse ULV array with 3 new 1.13.0 keys");
	CHECK(dijun_encaps_eval_get_query(&p, "ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN", buf, sizeof(buf)) == 0 &&
	      strcmp(buf, "7") == 0,
	      "ULV get key 29 returns 7");

	/* hm_version formatter positive, override, boundary, and negative */
	CHECK(dijun_hm_version_format(NULL, "6.18.67-4k", buf, sizeof(buf)) > 0U &&
	      strcmp(buf, "HongMeng Kernel 1.9.3 (Linux 6.18.67-4k) #1 SMP PREEMPT\n") == 0,
	      "hm_version NULL defaults to 1.9.3");
	CHECK(dijun_hm_version_format("1.13.0", "6.18.67-4k", buf, sizeof(buf)) > 0U &&
	      strcmp(buf, "HongMeng Kernel 1.13.0 (Linux 6.18.67-4k) #1 SMP PREEMPT\n") == 0,
	      "hm_version accepts 1.13.0 override");
	CHECK(dijun_hm_version_format("bad\nver", "6.18.67-4k", buf, sizeof(buf)) > 0U &&
	      strstr(buf, "HongMeng Kernel 1.9.3") != NULL,
	      "hm_version rejects newline and falls back");
	CHECK(dijun_hm_version_format("123456789012345678901234567890123", "6.18.67-4k", buf, sizeof(buf)) > 0U &&
	      strstr(buf, "HongMeng Kernel 1.9.3") != NULL,
	      "hm_version rejects >32 chars and falls back");
	CHECK(dijun_hm_version_format("1.13.0", "6.18.67-4k", buf, 16U) == 0U,
	      "hm_version rejects undersized buffer");
}

static void test_ucollection(void)
{
	struct dijun_ucoll_caller_ctx hap = { .tgid = 200U, .euid = 20020100U, .privileged = false };
	struct dijun_ucoll_caller_ctx sys = { .tgid = 100U, .euid = 1000U, .privileged = false };
	struct dijun_ucoll_proc_item pi;
	struct dijun_ucoll_thread_item ti;
	size_t bytes = 0U;

	/* Self-only checks */
	CHECK(dijun_ucoll_check_app_self(&hap, 200U) == 0, "ucoll self allows own tgid");
	CHECK(dijun_ucoll_check_app_self(&hap, 201U) == -EPERM, "ucoll self denies other tgid");
	CHECK(dijun_ucoll_check_app_self(&hap, 0U) == -EINVAL, "ucoll self rejects pid 0");
	CHECK(dijun_ucoll_check_app_self(&hap, 0x80000000U) == -EINVAL, "ucoll self rejects high-bit pid");

	/* Cross-pid checks */
	CHECK(dijun_ucoll_check_cross_pid(&hap, 200U, 20020100U) == 0, "ucoll cross allows self");
	CHECK(dijun_ucoll_check_cross_pid(&hap, 300U, 20020100U) == 0, "ucoll cross allows same euid");
	CHECK(dijun_ucoll_check_cross_pid(&hap, 300U, 20020200U) == -EPERM, "ucoll cross denies other euid");
	CHECK(dijun_ucoll_check_cross_pid(&sys, 300U, 20020200U) == 0, "ucoll cross allows system uid 1000");

	/* Max count clamping & overflow guards */
	CHECK(dijun_ucoll_normalize_max_count(0U, true) == 0U, "ucoll max_count 0");
	CHECK(dijun_ucoll_normalize_max_count(64U, true) == 64U, "ucoll max_count 64");
	CHECK(dijun_ucoll_normalize_max_count(0x10000U, true) == DIJUN_UCOLL_KERNEL_MAX_ITEMS,
	      "ucoll max_count 0x10000 clamped to kernel cap");
	CHECK(dijun_ucoll_normalize_max_count(UINT32_MAX, true) == DIJUN_UCOLL_KERNEL_MAX_ITEMS,
	      "ucoll max_count UINT32_MAX clamped to kernel cap");
	CHECK(dijun_ucoll_calc_payload_bytes(16U, sizeof(pi), &bytes) == 0 && bytes == 16U * 48U,
	      "ucoll payload bytes exact");
	CHECK(dijun_ucoll_calc_payload_bytes(DIJUN_UCOLL_KERNEL_MAX_ITEMS + 1U, sizeof(pi), &bytes) == -EINVAL,
	      "ucoll payload bytes rejects over-cap");
	CHECK(dijun_ucoll_calc_payload_bytes(1U, 0U, &bytes) == -EINVAL,
	      "ucoll payload bytes rejects zero item_sz");

	/* Item scaling & comm truncation */
	dijun_ucoll_fill_proc_item(&pi, 1234U, 9U, 5000000ULL, 2500000ULL, 7500000ULL);
	CHECK(pi.pid == 1234U && pi.thread_count == 9U &&
	      pi.utime_ns == 5000000ULL && pi.stime_ns == 2500000ULL &&
	      pi.utime_ms == 5ULL && pi.stime_ms == 2ULL && pi.runtime_us == 7500ULL,
	      "ucoll proc item scaling exact");

	dijun_ucoll_fill_thread_item(&ti, 5678U, "very_long_thread_name_over_16",
				     1000000ULL, 3000000ULL, UINT64_MAX);
	CHECK(ti.tid == 5678U && strlen(ti.comm) == 15U && ti.comm[15] == '\0' &&
	      ti.utime_ms == 1ULL && ti.stime_ms == 3ULL &&
	      ti.runtime_us == UINT64_MAX / 1000ULL,
	      "ucoll thread item scaling and comm NUL clamp");

	/* P1-7: kvmalloc/kvfree path at max_count == 4096 (196608 B, non-contiguous safe) */
	{
		u32 cap = dijun_ucoll_normalize_max_count(DIJUN_UCOLL_KERNEL_MAX_ITEMS, true);
		struct dijun_ucoll_proc_item *procs = NULL;
		struct dijun_ucoll_thread_item *thrds = NULL;
		size_t pbytes = 0U, tbytes = 0U;

		CHECK(cap == 4096U, "ucoll max_count 4096 preserved");
		CHECK(dijun_ucoll_calc_payload_bytes(cap, sizeof(*procs), &pbytes) == 0 &&
		      pbytes == 196608U, "ucoll 4096 proc items == 196608 bytes");
		CHECK(dijun_ucoll_calc_payload_bytes(cap, sizeof(*thrds), &tbytes) == 0 &&
		      tbytes == 196608U, "ucoll 4096 thread items == 196608 bytes");
		procs = (struct dijun_ucoll_proc_item *)host_kvmalloc(pbytes);
		thrds = (struct dijun_ucoll_thread_item *)host_kvmalloc(tbytes);
		CHECK(procs != NULL && thrds != NULL, "ucoll host kvmalloc 4096 succeeds");
		if (procs && thrds) {
			dijun_ucoll_fill_proc_item(&procs[cap - 1U], 4096U, 2U, 1000000ULL, 2000000ULL, 3000000ULL);
			dijun_ucoll_fill_thread_item(&thrds[cap - 1U], 4097U, "edge_4096", 1000000ULL, 0ULL, 1000000ULL);
			CHECK(procs[cap - 1U].pid == 4096U && thrds[cap - 1U].tid == 4097U,
			      "ucoll 4096 tail write/read in bounds");
		}
		host_kvfree(procs);
		host_kvfree(thrds);
		CHECK(g_kvmalloc_live == 0U && g_kvmalloc_max_bytes == 196608U,
		      "ucoll kvfree releases all allocations");
	}
}

struct mock_vip_ctx {
	int last_max_tid;
	unsigned int last_max_util;
	int last_proc_pid;
	unsigned int last_proc_util;
	int last_rt_tid;
	u32 last_rt_policy;
	u32 last_rt_prio;
	int query_tgid;
	u32 query_uid;
	bool query_alive;
};

static bool mock_query_task(int tid, int *tgid, u32 *uid, u64 *st, void *ctx)
{
	struct mock_vip_ctx *m = (struct mock_vip_ctx *)ctx;
	(void)tid;
	if (!m->query_alive)
		return false;
	if (tgid)
		*tgid = m->query_tgid;
	if (uid)
		*uid = m->query_uid;
	if (st)
		*st = 12345ULL;
	return true;
}

static int mock_set_max_util(int tid, unsigned int util, void *ctx)
{
	struct mock_vip_ctx *m = (struct mock_vip_ctx *)ctx;
	m->last_max_tid = tid;
	m->last_max_util = util;
	return 0;
}

static int mock_set_proc_max_util(int pid, unsigned int util, void *ctx)
{
	struct mock_vip_ctx *m = (struct mock_vip_ctx *)ctx;
	m->last_proc_pid = pid;
	m->last_proc_util = util;
	return 0;
}

static int mock_set_rt_policy(int tid, u32 policy, u32 prio, void *ctx)
{
	struct mock_vip_ctx *m = (struct mock_vip_ctx *)ctx;
	m->last_rt_tid = tid;
	m->last_rt_policy = policy;
	m->last_rt_prio = prio;
	return 0;
}

static void test_vip_bridge_1130(void)
{
	struct dijun_vip_bridge_state st;
	struct mock_vip_ctx m;
	struct dijun_vip_bridge_ops ops;
	struct dijun_vip_caller_ctx unpriv = { .tid = 10, .tgid = 10, .uid = 20020100U, .cap_sys_nice = false };
	struct dijun_vip_caller_ctx priv = { .tid = 1, .tgid = 1, .uid = 1000U, .cap_sys_nice = true };
	struct dijun_hisi_perf_task_min_util mu;
	struct dijun_hisi_perf_cluster_freq cf;
	struct dijun_qos71_rt_policy rp;
	int vip_p = -1, umin = -1;
	s32 q;

	dijun_vip_bridge_state_init(&st);
	memset(&m, 0, sizeof(m));
	m.query_alive = true;
	m.query_tgid = 10;
	m.query_uid = 20020100U;

	memset(&ops, 0, sizeof(ops));
	ops.query_task = mock_query_task;
	ops.set_task_max_util = mock_set_max_util;
	ops.set_process_max_util = mock_set_proc_max_util;
	ops.set_task_rt_policy = mock_set_rt_policy;
	ops.ctx = &m;

	/* hisi_perf_ctrl set_task_max_util / set_process_max_util */
	mu.pid = 10;
	mu.util = 512U;
	CHECK(dijun_vip_bridge_handle_hisi_perf_max_util_ex(&st, &mu, false, &unpriv, &ops, true) == 0 &&
	      m.last_max_tid == 10 && m.last_max_util == 512U && st.hisi_perf_max_util_ok == 1ULL,
	      "hisi_perf max_util positive self");
	CHECK(dijun_vip_bridge_handle_hisi_perf_max_util_ex(&st, &mu, true, &unpriv, &ops, true) == 0 &&
	      m.last_proc_pid == 10 && m.last_proc_util == 512U && st.hisi_perf_proc_max_util_ok == 1ULL,
	      "hisi_perf proc_max_util positive self");
	CHECK(dijun_vip_bridge_handle_hisi_perf_max_util_ex(&st, &mu, false, &unpriv, &ops, false) == -EPERM,
	      "hisi_perf max_util rejects RO fd");
	mu.util = 1025U;
	CHECK(dijun_vip_bridge_handle_hisi_perf_max_util_ex(&st, &mu, false, &priv, &ops, true) == -EINVAL,
	      "hisi_perf max_util rejects util > 1024");
	mu.util = 1024U;
	m.query_tgid = 999;
	m.query_uid = 20020999U;
	CHECK(dijun_vip_bridge_handle_hisi_perf_max_util_ex(&st, &mu, false, &unpriv, &ops, true) == -EPERM,
	      "hisi_perf max_util rejects cross-UID unprivileged");
	m.query_alive = false;
	CHECK(dijun_vip_bridge_handle_hisi_perf_max_util_ex(&st, &mu, false, &priv, &ops, true) == -ESRCH,
	      "hisi_perf max_util returns -ESRCH for dead task");
	m.query_alive = true;

	/* set_cluster_freq records state only (no HW write) */
	cf.cluster = 2U;
	cf.freq = 2400000U;
	CHECK(dijun_vip_bridge_handle_hisi_perf_cluster_freq(&st, &cf, &priv, true) == 0 &&
	      st.last_cluster_freq_req[2] == 2400000U && st.hisi_perf_cluster_freq_recorded == 1ULL,
	      "cluster_freq records state for privileged write");
	CHECK(dijun_vip_bridge_handle_hisi_perf_cluster_freq(&st, &cf, &unpriv, true) == -EPERM,
	      "cluster_freq rejects unprivileged");
	cf.cluster = DIJUN_HISI_PERF_CLUSTER_SLOTS;
	CHECK(dijun_vip_bridge_handle_hisi_perf_cluster_freq(&st, &cf, &priv, true) == -EINVAL,
	      "cluster_freq rejects OOB cluster");

	/* set_task_ddl exact mapping */
	CHECK(dijun_hisi_perf_map_ddl_level(0U, &vip_p, &umin) == 0 && vip_p == 0 && umin == 0,
	      "ddl 0 resets");
	CHECK(dijun_hisi_perf_map_ddl_level(3U, &vip_p, &umin) == 0 && vip_p == 1 && umin == 128,
	      "ddl 3 maps to vip=1 umin=128");
	CHECK(dijun_hisi_perf_map_ddl_level(6U, &vip_p, &umin) == 0 && vip_p == 5 && umin == 512,
	      "ddl 6 maps to vip=5 umin=512");
	CHECK(dijun_hisi_perf_map_ddl_level(2U, &vip_p, &umin) == -EINVAL, "ddl 2 rejected");
	CHECK(dijun_hisi_perf_map_ddl_level(7U, &vip_p, &umin) == -EINVAL, "ddl 7 rejected");

	/* qos71 thread qos 0xe03f bitmask */
	for (q = -8; q <= 12; q++) {
		bool expect = (q >= -6 && q <= -1) || (q >= 7 && q <= 9);
		CHECK(dijun_qos71_valid_thread_qos(q) == expect, "qos71 0xe03f exact mask");
	}
	CHECK(dijun_qos71_map_to_level(-3) == 0U && dijun_qos71_map_to_level(7) == 4U &&
	      dijun_qos71_map_to_level(8) == 5U && dijun_qos71_map_to_level(9) == 6U,
	      "qos71 level mapping");

	/* qos71 rt_policy (99 - prio inversion + privilege checks) */
	rp.tid = 10;
	rp.policy = 1U;
	rp.prio = 1U;
	CHECK(dijun_vip_bridge_handle_qos71_rt_policy(&st, &rp, &priv, &ops) == 0 &&
	      m.last_rt_policy == 1U && m.last_rt_prio == 98U,
	      "qos71 rt_policy prio=1 -> linux 98");
	rp.prio = 98U;
	CHECK(dijun_vip_bridge_handle_qos71_rt_policy(&st, &rp, &priv, &ops) == 0 &&
	      m.last_rt_prio == 1U,
	      "qos71 rt_policy prio=98 -> linux 1");
	CHECK(dijun_vip_bridge_handle_qos71_rt_policy(&st, &rp, &unpriv, &ops) == -EPERM,
	      "qos71 rt_policy rejects unprivileged");
	rp.prio = 99U;
	CHECK(dijun_vip_bridge_handle_qos71_rt_policy(&st, &rp, &priv, &ops) == -EINVAL,
	      "qos71 rt_policy rejects prio 99");
	rp.prio = 10U;
	rp.policy = 3U;
	CHECK(dijun_vip_bridge_handle_qos71_rt_policy(&st, &rp, &priv, &ops) == -EOPNOTSUPP,
	      "qos71 rt_policy returns -EOPNOTSUPP for policy 3..6");
	rp.policy = 7U;
	CHECK(dijun_vip_bridge_handle_qos71_rt_policy(&st, &rp, &priv, &ops) == -EINVAL,
	      "qos71 rt_policy rejects policy 7");

	/* P1-4: qos71 cmd 0x67 _IOC_SIZE guard (12B 0x400c7167 vs 8B 0x40087167) */
	{
		size_t copy_len = 999U;
		uint8_t caller_8b[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

		CHECK(_IOC_SIZE(DIJUN_QOS71_CMD_SET_RT_POLICY) == 12U,
		      "qos71 0x400c7167 _IOC_SIZE == 12");
		CHECK(_IOC_SIZE(DIJUN_QOS71_CMD_SET_RT_POL_SMGR) == 8U,
		      "qos71 0x40087167 _IOC_SIZE == 8");
		CHECK(dijun_qos71_rt_policy_cmd_validate(DIJUN_QOS71_CMD_SET_RT_POLICY, &copy_len) == 0 &&
		      copy_len == sizeof(struct dijun_qos71_rt_policy) &&
		      copy_len <= _IOC_SIZE(DIJUN_QOS71_CMD_SET_RT_POLICY),
		      "qos71 12B cmd copy_len strictly equals _IOC_SIZE");
		copy_len = 999U;
		CHECK(dijun_qos71_rt_policy_cmd_validate(DIJUN_QOS71_CMD_SET_RT_POL_SMGR, &copy_len) == -EOPNOTSUPP &&
		      copy_len == 0U && caller_8b[7] == 8U,
		      "qos71 8B smgr cmd returns -EOPNOTSUPP with zero bytes copied");
		copy_len = 999U;
		CHECK(dijun_qos71_rt_policy_cmd_validate(_IOW(DIJUN_QOS71_CTRL_MAGIC, 0x67, u32), &copy_len) == -ENOTTY &&
		      copy_len == 0U,
		      "qos71 unknown 0x67 size returns -ENOTTY");
	}

	/* P1-6: hardware-owned FLO/DDR/MARCH/PMU-AMU cmds must be unsupported (-EOPNOTSUPP) */
	CHECK(dijun_hisi_perf_nr_is_unsupported(DIJUN_HISI_PERF_NR_SET_FLO_CFG),
	      "hisi_perf 0x33 SET_FLO_CFG unsupported");
	CHECK(dijun_hisi_perf_nr_is_unsupported(DIJUN_HISI_PERF_NR_SET_DDR_SCN),
	      "hisi_perf 0x34 SET_DDR_SCN unsupported");
	CHECK(dijun_hisi_perf_nr_is_unsupported(DIJUN_HISI_PERF_NR_SET_MARCH),
	      "hisi_perf 0x35 SET_MARCH unsupported");
	CHECK(dijun_hisi_perf_nr_is_unsupported(DIJUN_HISI_PERF_NR_GET_TID_AMU),
	      "hisi_perf 0x3a GET_TID_AMU unsupported");
	CHECK(!dijun_hisi_perf_nr_is_unsupported(DIJUN_HISI_PERF_NR_MIN_UTIL) &&
	      !dijun_hisi_perf_nr_is_unsupported(DIJUN_HISI_PERF_NR_GET_DEV_CAP),
	      "hisi_perf implemented cmds not marked unsupported");
}

int main(void)
{
	test_syscompat_1130();
	test_ucollection();
	test_vip_bridge_1130();
	if (g_fails != 0) {
		fprintf(stderr, "FAILED %d/%d checks\n", g_fails, g_checks);
		return 1;
	}
	printf("HMK1130_K2_HOST_TESTS_PASS checks=%d fails=0\n", g_checks);
	return 0;
}
