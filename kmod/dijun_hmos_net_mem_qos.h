/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_hmos_net_mem_qos.h - HarmonyOS NEXT 7.0 Foreground Low-Latency Network
 * QoS + Real-Time MGLRU Memory Ledger, protect_lru & workingset UAPI and
 * Portable Logic for Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Verified against 5 authoritative sources:
 *   1. Donor 207.0.0.115 system_common.cil genfscon & file_contexts:
 *      - /proc/net/foreground_uid, /proc/net/dpa_uid, /proc/net/aware/<node>
 *      - /proc/protect_lru & /proc/sys/vm/protect_lru/<node>
 *      - /proc/sys/vm/memctrl/{mem_slice,slab_leakage_threshold,memmgr_ctrl,
 *        seczone_kill_min_adj,mem_ledger/mem_ledger_event}
 *      - /dev/workingset (MISC_DYNAMIC_MINOR)
 *   2. Donor .115 init configs: netmanager_base.cfg, wifi_standard.cfg,
 *      memmgrservice.cfg, init.sched.cfg, plus libmemmgrservice.z.so strings
 *   3. Huawei SGT-AL10 HarmonyOS 6.1.0 network_aware.c & lowpower_protocol.c
 *   4. OpenHarmony kernel_linux_6.6 mm/workingset.c & zswapd_control.c
 *   5. XRING O1 OS4.0.5.0 / vmlinux-hmos-opt4-v331.symvers exports:
 *      init_net, nf_register_net_hooks, nf_unregister_net_hooks, si_meminfo,
 *      si_swapinfo, si_mem_available, vm_node_stat, vm_zone_stat.
 *
 * Dual-compilable for Linux 6.18 kernel module and host 3-mode C11 unit tests.
 */
#ifndef DIJUN_HMOS_NET_MEM_QOS_H
#define DIJUN_HMOS_NET_MEM_QOS_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/types.h>
#define DIJUN_NMQ_SNPRINTF scnprintf
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
#define DIJUN_NMQ_SNPRINTF snprintf
#endif

/* Linux pkt_sched.h local qdisc priority bands (never alters IP DSCP/payload) */
#define DIJUN_TC_PRIO_BESTEFFORT        0U
#define DIJUN_TC_PRIO_FILLER            1U
#define DIJUN_TC_PRIO_INTERACTIVE       6U

#define DIJUN_AWARE_UID_CAP             32U
#define DIJUN_DPA_UID_CAP               64U
#define DIJUN_AWARE_BUF_MAX             256U

#define DIJUN_PROTECT_LRU_CAP           32U
#define DIJUN_PROTECT_LEVEL_MIN         1U
#define DIJUN_PROTECT_LEVEL_MAX         3U
#define DIJUN_PROTECT_TAG_MAX           96U
#define DIJUN_PROTECT_DEFAULT_MAX_MB    256U
#define DIJUN_PROTECT_HARD_MAX_MB       4096U

#define DIJUN_SLAB_THRESH_DEFAULT_KB    1048576ULL
#define DIJUN_SLAB_THRESH_MAX_KB        67108864ULL

#define DIJUN_WORKINGSET_IOC_MAGIC      'W'
#define DIJUN_WORKINGSET_RECORD_CAP     16U
#define DIJUN_WORKINGSET_NAME_MAX       64U
#define DIJUN_MEM_EVENT_TAG_MAX         64U

enum dijun_workingset_state_id {
	DIJUN_WS_STATE_IDLE        = 0,
	DIJUN_WS_STATE_RECORDING   = 1,
	DIJUN_WS_STATE_PREREADING  = 2,
	DIJUN_WS_STATE_PAUSED      = 3,
	DIJUN_WS_STATE_STOPPED     = 4,
	DIJUN_WS_STATE_MAX
};

struct dijun_workingset_req {
	u32 state;
	u32 uid;
	u32 hint_pages;
	u32 flags;
	char bundle_name[DIJUN_WORKINGSET_NAME_MAX];
};

struct dijun_workingset_status {
	u32 state;
	u32 active_records;
	u64 preread_hints;
	u64 total_hint_pages;
	u64 clear_record_count;
	u64 clear_young_count;
	u64 kernel_refault_anon;
	u64 kernel_refault_file;
	u64 kernel_activate_anon;
	u64 kernel_activate_file;
};

#define DIJUN_WS_IOC_SET_STATE     _IOW(DIJUN_WORKINGSET_IOC_MAGIC, 1, struct dijun_workingset_req)
#define DIJUN_WS_IOC_GET_STATUS    _IOR(DIJUN_WORKINGSET_IOC_MAGIC, 2, struct dijun_workingset_status)
#define DIJUN_WS_IOC_PREREAD_HINT  _IOW(DIJUN_WORKINGSET_IOC_MAGIC, 3, struct dijun_workingset_req)
#define DIJUN_WS_IOC_CLEAR         _IOW(DIJUN_WORKINGSET_IOC_MAGIC, 4, u32)

typedef char dijun_assert_ws_req_80b[(sizeof(struct dijun_workingset_req) == 80) ? 1 : -1];
typedef char dijun_assert_ws_stat_72b[(sizeof(struct dijun_workingset_status) == 72) ? 1 : -1];

/* Immutable RCU snapshot content read locklessly on NF_INET_LOCAL_OUT hotpath */
struct dijun_net_uid_set {
	bool enabled;
	int mode;
	int limit_rate;
	int limit_ratio;
	int package_ratio;
	bool has_primary_fg;
	u32 primary_fg_uid;
	unsigned int fg_count;
	u32 fg_uids[DIJUN_AWARE_UID_CAP];
	unsigned int bg_count;
	u32 bg_uids[DIJUN_AWARE_UID_CAP];
	unsigned int bg_pid_count;
	s32 bg_pids[DIJUN_AWARE_UID_CAP];
	unsigned int dpa_count;
	u32 dpa_uids[DIJUN_DPA_UID_CAP];
	u32 dpa_opts[DIJUN_DPA_UID_CAP];
	u32 dpa_wifi_switch;
	u32 dpa_stack_bypass;
	u32 dpa_support_wifi;
};

enum dijun_net_pkt_verdict {
	DIJUN_NET_VERDICT_NEUTRAL = 0,
	DIJUN_NET_VERDICT_FG_HIGH = 1,
	DIJUN_NET_VERDICT_BG_LOW  = 2,
};

struct dijun_mem_ledger_sample {
	u64 mem_total_kb;
	u64 mem_free_kb;
	u64 mem_avail_kb;
	u64 buffers_kb;
	u64 cached_kb;
	u64 anon_kb;
	u64 active_anon_kb;
	u64 inactive_anon_kb;
	u64 file_kb;
	u64 active_file_kb;
	u64 inactive_file_kb;
	u64 file_mapped_kb;
	u64 shmem_kb;
	u64 unevictable_kb;
	u64 slab_reclaim_kb;
	u64 slab_unreclaim_kb;
	u64 slab_total_kb;
	u64 kreclaimable_kb;
	u64 kernel_stack_kb;
	u64 pagetables_kb;
	u64 swap_total_kb;
	u64 swap_free_kb;
	u64 swap_used_kb;
	u64 zram_zspages_kb;
	u64 ws_nodes;
	u64 ws_refault_anon;
	u64 ws_refault_file;
	u64 ws_activate_anon;
	u64 ws_activate_file;
	u64 protect_lru_bytes;
};

struct dijun_protect_lru_entry {
	bool active;
	u32 level;
	u64 bytes;
	char tag[DIJUN_PROTECT_TAG_MAX];
};

struct dijun_protect_lru_state {
	u32 enable;
	u32 level_enable;
	u32 reclaim_ratio;
	u32 max_mbytes;
	unsigned int count;
	u64 total_bytes;
	u64 add_ops;
	u64 del_ops;
	u64 reject_ops;
	struct dijun_protect_lru_entry entries[DIJUN_PROTECT_LRU_CAP];
};

struct dijun_workingset_record {
	bool active;
	u32 uid;
	u32 hint_pages;
	char bundle_name[DIJUN_WORKINGSET_NAME_MAX];
};

struct dijun_workingset_state {
	u32 state;
	unsigned int active_records;
	u64 preread_hints;
	u64 total_hint_pages;
	u64 clear_record_count;
	u64 clear_young_count;
	struct dijun_workingset_record records[DIJUN_WORKINGSET_RECORD_CAP];
};

struct dijun_memctrl_cfg {
	u64 slab_leakage_threshold_kb;
	s32 seczone_kill_min_adj;
	u32 memmgr_enable;
	u32 zswapd_adaptive;
	u64 clear_pool_events;
	u64 ledger_seq;
	u64 ledger_events;
	char last_event[DIJUN_MEM_EVENT_TAG_MAX];
};

/* -------------------------------------------------------------------------
 * Portable string & integer parsing helpers (strict bounds, zero UB)
 * ------------------------------------------------------------------------- */
static inline void dijun_nmq_skip_ws(const char **pp)
{
	const char *p = *pp;

	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	*pp = p;
}

static inline int dijun_nmq_parse_s64_tok(const char **pp, int64_t *out)
{
	const char *p = *pp;
	bool neg = false;
	uint64_t acc = 0ULL;
	bool any = false;

	if (!p || !out)
		return -EINVAL;
	if (*p == '-') {
		neg = true;
		p++;
	} else if (*p == '+') {
		p++;
	}
	while (*p >= '0' && *p <= '9') {
		uint64_t d = (uint64_t)(*p - '0');
		if (acc > 922337203685477580ULL ||
		    (acc == 922337203685477580ULL && d > (neg ? 8ULL : 7ULL)))
			return -ERANGE;
		acc = acc * 10ULL + d;
		any = true;
		p++;
	}
	if (!any)
		return -EINVAL;
	if (neg)
		*out = (acc == 9223372036854775808ULL) ?
		       (-9223372036854775807LL - 1LL) : -(int64_t)acc;
	else
		*out = (int64_t)acc;
	*pp = p;
	return 0;
}

static inline int dijun_nmq_parse_u64_exact(const char *str, u64 min_v, u64 max_v, u64 *out)
{
	const char *p = str;
	int64_t val = 0;

	if (!str || !out)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p == '-')
		return -EINVAL;
	if (dijun_nmq_parse_s64_tok(&p, &val) != 0 || val < 0)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p != '\0')
		return -EINVAL;
	if ((u64)val < min_v || (u64)val > max_v)
		return -EINVAL;
	*out = (u64)val;
	return 0;
}

static inline int dijun_nmq_parse_s32_exact(const char *str, s32 min_v, s32 max_v, s32 *out)
{
	const char *p = str;
	int64_t val = 0;

	if (!str || !out)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &val) != 0)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p != '\0')
		return -EINVAL;
	if (val < (int64_t)min_v || val > (int64_t)max_v)
		return -EINVAL;
	*out = (s32)val;
	return 0;
}

/* -------------------------------------------------------------------------
 * Sub-feature A: Network QoS UID/PID list parsing & skb classification
 * ------------------------------------------------------------------------- */
static inline void dijun_net_uid_set_init(struct dijun_net_uid_set *ns)
{
	if (!ns)
		return;
	memset(ns, 0, sizeof(*ns));
	ns->enabled = true;
	ns->mode = 1;
	ns->limit_rate = 1;
	ns->limit_ratio = 100;
	ns->package_ratio = 100;
}

static inline int dijun_net_parse_foreground_uid(struct dijun_net_uid_set *ns, const char *buf)
{
	const char *p = buf;
	u64 uid_v = 0ULL;

	if (!ns || !buf)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (strncmp(p, "clear", 5) == 0) {
		p += 5;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		ns->has_primary_fg = false;
		ns->primary_fg_uid = 0U;
		return 0;
	}
	if (dijun_nmq_parse_u64_exact(buf, 0ULL, 2147483647ULL, &uid_v) != 0)
		return -EINVAL;
	ns->primary_fg_uid = (u32)uid_v;
	ns->has_primary_fg = (uid_v > 0ULL);
	return 0;
}

/* Parse semicolon/comma/space separated UID list (supports "-1" or "clear" to reset) */
static inline int dijun_net_parse_uid_list(
	const char *buf, u32 *out_arr, unsigned int cap, unsigned int *out_cnt)
{
	const char *p = buf;
	unsigned int n = 0U;

	if (!buf || !out_arr || !out_cnt || cap == 0U)
		return -EINVAL;

	dijun_nmq_skip_ws(&p);
	if (*p == '\0')
		return -EINVAL;

	if (strncmp(p, "clear", 5) == 0) {
		p += 5;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		*out_cnt = 0U;
		return 0;
	}

	while (*p) {
		int64_t v = 0;
		unsigned int k;
		bool dup = false;

		while (*p == ';' || *p == ',' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
			p++;
		if (!*p)
			break;
		if (dijun_nmq_parse_s64_tok(&p, &v) != 0)
			return -EINVAL;
		if (*p != '\0' && *p != ';' && *p != ',' &&
		    *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
			return -EINVAL;
		if (v == -1 && n == 0U) {
			while (*p == ';' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
				p++;
			if (*p != '\0')
				return -EINVAL;
			*out_cnt = 0U;
			return 0;
		}
		if (v < 0 || v > 2147483647LL)
			return -EINVAL;
		if (v == 0)
			continue;
		for (k = 0U; k < n; k++) {
			if (out_arr[k] == (u32)v) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			if (n >= cap)
				return -ENOSPC;
			out_arr[n++] = (u32)v;
		}
	}

	*out_cnt = n;
	return 0;
}

static inline int dijun_net_parse_pid_list(
	const char *buf, s32 *out_arr, unsigned int cap, unsigned int *out_cnt)
{
	u32 tmp[DIJUN_AWARE_UID_CAP];
	unsigned int n = 0U;
	unsigned int i;
	int rc;

	if (cap > DIJUN_AWARE_UID_CAP)
		cap = DIJUN_AWARE_UID_CAP;
	rc = dijun_net_parse_uid_list(buf, tmp, cap, &n);
	if (rc != 0)
		return rc;
	for (i = 0U; i < n; i++)
		out_arr[i] = (s32)tmp[i];
	*out_cnt = n;
	return 0;
}

/* Parse Huawei network_aware.c aware_ctrl ("1:1:100:100:100" or "0"/"1") */
static inline int dijun_net_parse_aware_ctrl(struct dijun_net_uid_set *ns, const char *buf)
{
	const char *p = buf;
	const char *colon;
	int64_t mode_v = 0;
	int64_t rate_v = 1;
	int64_t lratio_v = 100;
	int64_t pratio_v = 100;

	if (!ns || !buf)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p == '\0')
		return -EINVAL;

	colon = strchr(p, ':');
	if (!colon) {
		u64 simple_en = 0ULL;

		if (dijun_nmq_parse_u64_exact(p, 0ULL, 1ULL, &simple_en) != 0)
			return -EINVAL;
		ns->enabled = (simple_en != 0ULL);
		ns->mode = ns->enabled ? 1 : 0;
		return 0;
	}

	if (strncmp(p, "enable:", 7) == 0) {
		u64 en = 0ULL;

		if (dijun_nmq_parse_u64_exact(p + 7, 0ULL, 1ULL, &en) != 0)
			return -EINVAL;
		ns->enabled = (en != 0ULL);
		ns->mode = ns->enabled ? 1 : 0;
		return 0;
	}

	{
		const char *q;

		if (colon == p || (size_t)(colon - p) > 16U)
			return -EINVAL;
		for (q = p; q < colon; q++) {
			if (*q < '0' || *q > '9')
				return -EINVAL;
		}
	}
	p = colon + 1;
	if (dijun_nmq_parse_s64_tok(&p, &mode_v) != 0 || mode_v < 0 || mode_v > 12)
		return -EINVAL;
	if (*p == ':') {
		p++;
		if (dijun_nmq_parse_s64_tok(&p, &rate_v) != 0 || rate_v < 0 || rate_v > 10000000)
			return -EINVAL;
	}
	if (*p == ':') {
		p++;
		if (dijun_nmq_parse_s64_tok(&p, &lratio_v) != 0 || lratio_v < 1 || lratio_v > 800)
			return -EINVAL;
	}
	if (*p == ':') {
		p++;
		if (dijun_nmq_parse_s64_tok(&p, &pratio_v) != 0 || pratio_v < 1 || pratio_v > 800)
			return -EINVAL;
	}
	dijun_nmq_skip_ws(&p);
	if (*p != '\0')
		return -EINVAL;

	ns->mode = (int)mode_v;
	ns->enabled = (mode_v != 0);
	ns->limit_rate = (int)rate_v;
	ns->limit_ratio = (int)lratio_v;
	ns->package_ratio = (int)pratio_v;
	return 0;
}

/* Parse Huawei lowpower_protocol.c /proc/net/dpa_uid commands */
static inline int dijun_net_parse_dpa_cmd(struct dijun_net_uid_set *ns, const char *buf)
{
	const char *p = buf;

	if (!ns || !buf)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p == '\0')
		return -EINVAL;

	if (strncmp(p, "clear", 5) == 0) {
		p += 5;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		ns->dpa_count = 0U;
		return 0;
	}
	if (strncmp(p, "dpa_wifi_switch", 15) == 0 && (p[15] == ' ' || p[15] == '\t')) {
		u64 sw = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 15, 0ULL, 10ULL, &sw) != 0)
			return -EINVAL;
		ns->dpa_wifi_switch = (u32)sw;
		return 0;
	}
	if (strncmp(p, "dpa_stack_bypass", 16) == 0 && (p[16] == ' ' || p[16] == '\t')) {
		u64 bp = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 16, 0ULL, 1ULL, &bp) != 0)
			return -EINVAL;
		ns->dpa_stack_bypass = (u32)bp;
		return 0;
	}
	if (strncmp(p, "stack_support_wifi", 18) == 0 && (p[18] == ' ' || p[18] == '\t')) {
		u64 wf = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 18, 0ULL, 1ULL, &wf) != 0)
			return -EINVAL;
		ns->dpa_support_wifi = (u32)wf;
		return 0;
	}
	if (strncmp(p, "add ", 4) == 0 || strncmp(p, "del ", 4) == 0) {
		bool is_add = (p[0] == 'a');
		unsigned int parsed_pairs = 0U;

		p += 4;
		while (*p) {
			int64_t uid_v = 0;
			int64_t opt_v = 0;
			unsigned int i;

			dijun_nmq_skip_ws(&p);
			if (!*p)
				break;
			if (dijun_nmq_parse_s64_tok(&p, &uid_v) != 0 ||
			    uid_v <= 0 || uid_v > 2147483647LL)
				return -EINVAL;
			if (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
				return -EINVAL;
			dijun_nmq_skip_ws(&p);
			if (*p >= '0' && *p <= '9') {
				if (dijun_nmq_parse_s64_tok(&p, &opt_v) != 0 ||
				    opt_v < 0 || opt_v > 1)
					return -EINVAL;
				if (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
					return -EINVAL;
			} else if (is_add) {
				return -EINVAL;
			}

			if (is_add) {
				bool found = false;
				for (i = 0U; i < ns->dpa_count; i++) {
					if (ns->dpa_uids[i] == (u32)uid_v) {
						ns->dpa_opts[i] = (u32)opt_v;
						found = true;
						break;
					}
				}
				if (!found) {
					if (ns->dpa_count >= DIJUN_DPA_UID_CAP)
						return -ENOSPC;
					ns->dpa_uids[ns->dpa_count] = (u32)uid_v;
					ns->dpa_opts[ns->dpa_count] = (u32)opt_v;
					ns->dpa_count++;
				}
			} else {
				for (i = 0U; i < ns->dpa_count; i++) {
					if (ns->dpa_uids[i] == (u32)uid_v) {
						unsigned int j;
						for (j = i; j + 1U < ns->dpa_count; j++) {
							ns->dpa_uids[j] = ns->dpa_uids[j + 1U];
							ns->dpa_opts[j] = ns->dpa_opts[j + 1U];
						}
						ns->dpa_count--;
						break;
					}
				}
			}
			parsed_pairs++;
		}
		return (parsed_pairs > 0U) ? 0 : -EINVAL;
	}

	return -EINVAL;
}

/*
 * Lockless skb priority classifier:
 *   - Foreground UID / DPA opt=1 UID -> TC_PRIO_INTERACTIVE (6)
 *   - Background UID -> TC_PRIO_FILLER (1)
 *   - Unmatched or disabled -> preserves original skb->priority untouched.
 */
static inline u32 dijun_net_classify_skb_prio(
	const struct dijun_net_uid_set *snap,
	u32 sk_uid,
	u32 orig_prio,
	enum dijun_net_pkt_verdict *out_verdict)
{
	unsigned int i;

	if (out_verdict)
		*out_verdict = DIJUN_NET_VERDICT_NEUTRAL;
	if (!snap || !snap->enabled)
		return orig_prio;

	if (snap->has_primary_fg && sk_uid == snap->primary_fg_uid) {
		if (out_verdict)
			*out_verdict = DIJUN_NET_VERDICT_FG_HIGH;
		return DIJUN_TC_PRIO_INTERACTIVE;
	}
	for (i = 0U; i < snap->fg_count; i++) {
		if (snap->fg_uids[i] == sk_uid) {
			if (out_verdict)
				*out_verdict = DIJUN_NET_VERDICT_FG_HIGH;
			return DIJUN_TC_PRIO_INTERACTIVE;
		}
	}
	for (i = 0U; i < snap->dpa_count; i++) {
		if (snap->dpa_uids[i] == sk_uid && snap->dpa_opts[i] == 1U) {
			if (out_verdict)
				*out_verdict = DIJUN_NET_VERDICT_FG_HIGH;
			return DIJUN_TC_PRIO_INTERACTIVE;
		}
	}
	for (i = 0U; i < snap->bg_count; i++) {
		if (snap->bg_uids[i] == sk_uid) {
			if (out_verdict)
				*out_verdict = DIJUN_NET_VERDICT_BG_LOW;
			return DIJUN_TC_PRIO_FILLER;
		}
	}
	return orig_prio;
}

/* -------------------------------------------------------------------------
 * Sub-feature B: MGLRU Memory Ledger, protect_lru & workingset logic
 * ------------------------------------------------------------------------- */
static inline void dijun_protect_lru_init(struct dijun_protect_lru_state *pl)
{
	if (!pl)
		return;
	memset(pl, 0, sizeof(*pl));
	pl->enable = 1U;
	pl->level_enable = 7U;
	pl->reclaim_ratio = 50U;
	pl->max_mbytes = DIJUN_PROTECT_DEFAULT_MAX_MB;
}

static inline void dijun_memctrl_cfg_init(struct dijun_memctrl_cfg *mc)
{
	if (!mc)
		return;
	memset(mc, 0, sizeof(*mc));
	mc->slab_leakage_threshold_kb = DIJUN_SLAB_THRESH_DEFAULT_KB;
	mc->seczone_kill_min_adj = 200;
	mc->memmgr_enable = 1U;
	mc->zswapd_adaptive = 1U;
	memcpy(mc->last_event, "boot_init", 10);
}

static inline void dijun_workingset_init(struct dijun_workingset_state *ws)
{
	if (!ws)
		return;
	memset(ws, 0, sizeof(*ws));
	ws->state = DIJUN_WS_STATE_IDLE;
}

static inline int dijun_protect_lru_handle_write(
	struct dijun_protect_lru_state *pl, const char *buf)
{
	const char *p = buf;

	if (!pl || !buf)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p == '\0')
		return -EINVAL;

	if (strncmp(p, "clear", 5) == 0) {
		p += 5;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		memset(pl->entries, 0, sizeof(pl->entries));
		pl->count = 0U;
		pl->total_bytes = 0ULL;
		return 0;
	}
	if (strncmp(p, "enable ", 7) == 0) {
		u64 v = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 7, 0ULL, 1ULL, &v) != 0) {
			pl->reject_ops++;
			return -EINVAL;
		}
		pl->enable = (u32)v;
		return 0;
	}
	if (strncmp(p, "level ", 6) == 0) {
		u64 v = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 6, 0ULL, 7ULL, &v) != 0) {
			pl->reject_ops++;
			return -EINVAL;
		}
		pl->level_enable = (u32)v;
		return 0;
	}
	if (strncmp(p, "ratio ", 6) == 0) {
		u64 v = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 6, 0ULL, 100ULL, &v) != 0) {
			pl->reject_ops++;
			return -EINVAL;
		}
		pl->reclaim_ratio = (u32)v;
		return 0;
	}
	if (strncmp(p, "max_mb ", 7) == 0) {
		u64 v = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 7, 0ULL, DIJUN_PROTECT_HARD_MAX_MB, &v) != 0) {
			pl->reject_ops++;
			return -EINVAL;
		}
		if (pl->total_bytes > v * 1048576ULL) {
			pl->reject_ops++;
			return -EBUSY;
		}
		pl->max_mbytes = (u32)v;
		return 0;
	}
	if (strncmp(p, "add ", 4) == 0) {
		int64_t lvl = 0;
		int64_t bytes = 0;
		u64 budget;
		size_t tlen;
		unsigned int i;
		int free_idx = -1;
		int exist_idx = -1;
		char clean_tag[DIJUN_PROTECT_TAG_MAX];

		p += 4;
		dijun_nmq_skip_ws(&p);
		if (dijun_nmq_parse_s64_tok(&p, &lvl) != 0 ||
		    lvl < (int64_t)DIJUN_PROTECT_LEVEL_MIN ||
		    lvl > (int64_t)DIJUN_PROTECT_LEVEL_MAX ||
		    (*p != ' ' && *p != '\t')) {
			pl->reject_ops++;
			return -EINVAL;
		}
		dijun_nmq_skip_ws(&p);
		if (dijun_nmq_parse_s64_tok(&p, &bytes) != 0 || bytes <= 0 ||
		    (*p != ' ' && *p != '\t')) {
			pl->reject_ops++;
			return -EINVAL;
		}
		dijun_nmq_skip_ws(&p);
		tlen = 0U;
		while (p[tlen] != '\0' && p[tlen] != '\r' && p[tlen] != '\n' &&
		       p[tlen] != ' ' && p[tlen] != '\t') {
			unsigned char ch = (unsigned char)p[tlen];

			if (ch < 0x21U || ch > 0x7eU) {
				pl->reject_ops++;
				return -EINVAL;
			}
			if (tlen + 1U >= sizeof(clean_tag)) {
				pl->reject_ops++;
				return -ENAMETOOLONG;
			}
			clean_tag[tlen] = p[tlen];
			tlen++;
		}
		clean_tag[tlen] = '\0';
		p += tlen;
		dijun_nmq_skip_ws(&p);
		if (tlen == 0U || *p != '\0') {
			pl->reject_ops++;
			return -EINVAL;
		}

		for (i = 0U; i < DIJUN_PROTECT_LRU_CAP; i++) {
			if (pl->entries[i].active && strcmp(pl->entries[i].tag, clean_tag) == 0) {
				exist_idx = (int)i;
				break;
			}
			if (!pl->entries[i].active && free_idx < 0)
				free_idx = (int)i;
		}

		budget = (u64)pl->max_mbytes * 1048576ULL;
		if (exist_idx >= 0) {
			u64 cur = pl->entries[exist_idx].bytes;
			u64 base = (pl->total_bytes >= cur) ? (pl->total_bytes - cur) : 0ULL;

			if (base > budget || (u64)bytes > budget - base) {
				pl->reject_ops++;
				return -ENOSPC;
			}
			pl->entries[exist_idx].level = (u32)lvl;
			pl->entries[exist_idx].bytes = (u64)bytes;
			pl->total_bytes = base + (u64)bytes;
			pl->add_ops++;
			return 0;
		}
		if (free_idx < 0 || pl->total_bytes > budget ||
		    (u64)bytes > budget - pl->total_bytes) {
			pl->reject_ops++;
			return -ENOSPC;
		}
		pl->entries[free_idx].active = true;
		pl->entries[free_idx].level = (u32)lvl;
		pl->entries[free_idx].bytes = (u64)bytes;
		memcpy(pl->entries[free_idx].tag, clean_tag, tlen + 1U);
		pl->count++;
		pl->total_bytes += (u64)bytes;
		pl->add_ops++;
		return 0;
	}
	if (strncmp(p, "del ", 4) == 0) {
		size_t tlen = 0U;
		char clean_tag[DIJUN_PROTECT_TAG_MAX];
		unsigned int i;

		p += 4;
		dijun_nmq_skip_ws(&p);
		while (p[tlen] != '\0' && p[tlen] != '\r' && p[tlen] != '\n' &&
		       p[tlen] != ' ' && p[tlen] != '\t') {
			unsigned char ch = (unsigned char)p[tlen];

			if (ch < 0x21U || ch > 0x7eU) {
				pl->reject_ops++;
				return -EINVAL;
			}
			if (tlen + 1U >= sizeof(clean_tag)) {
				pl->reject_ops++;
				return -ENAMETOOLONG;
			}
			clean_tag[tlen] = p[tlen];
			tlen++;
		}
		clean_tag[tlen] = '\0';
		p += tlen;
		dijun_nmq_skip_ws(&p);
		if (tlen == 0U || *p != '\0') {
			pl->reject_ops++;
			return -EINVAL;
		}
		for (i = 0U; i < DIJUN_PROTECT_LRU_CAP; i++) {
			if (pl->entries[i].active && strcmp(pl->entries[i].tag, clean_tag) == 0) {
				if (pl->total_bytes >= pl->entries[i].bytes)
					pl->total_bytes -= pl->entries[i].bytes;
				else
					pl->total_bytes = 0ULL;
				memset(&pl->entries[i], 0, sizeof(pl->entries[i]));
				if (pl->count > 0U)
					pl->count--;
				pl->del_ops++;
				return 0;
			}
		}
		return -ENOENT;
	}

	pl->reject_ops++;
	return -EINVAL;
}

/* Format live MGLRU / VM ledger matching donor .115 memmgrservice mem_slice keys */
static inline size_t dijun_mem_ledger_format(
	const struct dijun_mem_ledger_sample *s,
	const struct dijun_memctrl_cfg *mc,
	char *buf,
	size_t cap)
{
	u64 active_kb;
	u64 inactive_kb;
	int n;

	if (!s || !buf || cap == 0U)
		return 0U;

	active_kb = s->active_anon_kb + s->active_file_kb;
	inactive_kb = s->inactive_anon_kb + s->inactive_file_kb;

	n = DIJUN_NMQ_SNPRINTF(
		buf, cap,
		"MemTotal:       %llu kB\n"
		"MemFree:        %llu kB\n"
		"MemAvailable:   %llu kB\n"
		"mem_available:  %llu kB\n"
		"mem_free:       %llu kB\n"
		"Buffers:        %llu kB\n"
		"Cached:         %llu kB\n"
		"PAGE-cache:     %llu kB\n"
		"AnonPages:      %llu kB\n"
		"FilePages:      %llu kB\n"
		"PAGE-file:      %llu kB\n"
		"FileMapped:     %llu kB\n"
		"Shmem:          %llu kB\n"
		"Active:         %llu kB\n"
		"Inactive:       %llu kB\n"
		"Active(anon):   %llu kB\n"
		"Inactive(anon): %llu kB\n"
		"Active(file):   %llu kB\n"
		"Inactive(file): %llu kB\n"
		"Unevictable:    %llu kB\n"
		"Slab:           %llu kB\n"
		"SReclaimable:   %llu kB\n"
		"SUnreclaim:     %llu kB\n"
		"KReclaimable:   %llu kB\n"
		"LDKSlabReclaimable:   %llu kB\n"
		"LDKSlabUnreclaimable: %llu kB\n"
		"KernelStack:    %llu kB\n"
		"PageTables:     %llu kB\n"
		"PAGE-pgtable:   %llu kB\n"
		"SwapTotal:      %llu kB\n"
		"SwapFree:       %llu kB\n"
		"SwapUsed:       %llu kB\n"
		"SwapZspage:     %llu kB\n"
		"WorkingsetNodes:        %llu\n"
		"WorkingsetRefaultAnon:  %llu\n"
		"WorkingsetRefaultFile:  %llu\n"
		"WorkingsetActivateAnon: %llu\n"
		"WorkingsetActivateFile: %llu\n"
		"ProtectLruBytes:        %llu\n"
		"LedgerSeq:              %llu\n",
		(unsigned long long)s->mem_total_kb,
		(unsigned long long)s->mem_free_kb,
		(unsigned long long)s->mem_avail_kb,
		(unsigned long long)s->mem_avail_kb,
		(unsigned long long)s->mem_free_kb,
		(unsigned long long)s->buffers_kb,
		(unsigned long long)s->cached_kb,
		(unsigned long long)s->cached_kb,
		(unsigned long long)s->anon_kb,
		(unsigned long long)s->file_kb,
		(unsigned long long)s->file_kb,
		(unsigned long long)s->file_mapped_kb,
		(unsigned long long)s->shmem_kb,
		(unsigned long long)active_kb,
		(unsigned long long)inactive_kb,
		(unsigned long long)s->active_anon_kb,
		(unsigned long long)s->inactive_anon_kb,
		(unsigned long long)s->active_file_kb,
		(unsigned long long)s->inactive_file_kb,
		(unsigned long long)s->unevictable_kb,
		(unsigned long long)s->slab_total_kb,
		(unsigned long long)s->slab_reclaim_kb,
		(unsigned long long)s->slab_unreclaim_kb,
		(unsigned long long)s->kreclaimable_kb,
		(unsigned long long)s->slab_reclaim_kb,
		(unsigned long long)s->slab_unreclaim_kb,
		(unsigned long long)s->kernel_stack_kb,
		(unsigned long long)s->pagetables_kb,
		(unsigned long long)s->pagetables_kb,
		(unsigned long long)s->swap_total_kb,
		(unsigned long long)s->swap_free_kb,
		(unsigned long long)s->swap_used_kb,
		(unsigned long long)s->zram_zspages_kb,
		(unsigned long long)s->ws_nodes,
		(unsigned long long)s->ws_refault_anon,
		(unsigned long long)s->ws_refault_file,
		(unsigned long long)s->ws_activate_anon,
		(unsigned long long)s->ws_activate_file,
		(unsigned long long)s->protect_lru_bytes,
		(unsigned long long)(mc ? mc->ledger_seq : 0ULL));

	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static inline int dijun_workingset_apply_req(
	struct dijun_workingset_state *ws,
	const struct dijun_workingset_req *req,
	bool is_preread_hint)
{
	unsigned int i;
	int slot = -1;
	size_t nlen;

	if (!ws || !req)
		return -EINVAL;
	if (req->state >= DIJUN_WS_STATE_MAX)
		return -EINVAL;
	if (req->hint_pages > (1U << 20))
		return -EINVAL;

	nlen = strnlen(req->bundle_name, DIJUN_WORKINGSET_NAME_MAX);
	if (nlen >= DIJUN_WORKINGSET_NAME_MAX)
		return -EINVAL;
	for (i = 0U; i < (unsigned int)nlen; i++) {
		unsigned char ch = (unsigned char)req->bundle_name[i];

		if (ch < 0x20U || ch > 0x7eU)
			return -EINVAL;
	}

	ws->state = req->state;
	if (is_preread_hint || nlen > 0U) {
		for (i = 0U; i < DIJUN_WORKINGSET_RECORD_CAP; i++) {
			if (ws->records[i].active &&
			    ws->records[i].uid == req->uid &&
			    strcmp(ws->records[i].bundle_name, req->bundle_name) == 0) {
				slot = (int)i;
				break;
			}
			if (!ws->records[i].active && slot < 0)
				slot = (int)i;
		}
		if (slot < 0)
			slot = 0;
		else if (!ws->records[slot].active)
			ws->active_records++;

		ws->records[slot].active = true;
		ws->records[slot].uid = req->uid;
		ws->records[slot].hint_pages = req->hint_pages;
		memset(ws->records[slot].bundle_name, 0, DIJUN_WORKINGSET_NAME_MAX);
		memcpy(ws->records[slot].bundle_name, req->bundle_name, nlen);
	}
	if (is_preread_hint) {
		ws->preread_hints++;
		ws->total_hint_pages += (u64)req->hint_pages;
	}
	return 0;
}

static inline int dijun_workingset_handle_write(
	struct dijun_workingset_state *ws, const char *buf)
{
	const char *p = buf;

	if (!ws || !buf)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p == '\0')
		return -EINVAL;

	if (strncmp(p, "clearRecord", 11) == 0) {
		p += 11;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		memset(ws->records, 0, sizeof(ws->records));
		ws->active_records = 0U;
		ws->clear_record_count++;
		return 0;
	}
	if (strncmp(p, "clearYoung", 10) == 0) {
		p += 10;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		ws->clear_young_count++;
		return 0;
	}
	if (strncmp(p, "state:", 6) == 0) {
		u64 st = 0ULL;
		if (dijun_nmq_parse_u64_exact(p + 6, 0ULL, DIJUN_WS_STATE_MAX - 1U, &st) != 0)
			return -EINVAL;
		ws->state = (u32)st;
		return 0;
	}
	if (strncmp(p, "preread:", 8) == 0 || strncmp(p, "record:", 7) == 0) {
		bool is_pre = (p[0] == 'p');
		int64_t uid_v = 0;
		int64_t pages_v = 64;
		struct dijun_workingset_req req;
		size_t k = 0U;

		p += is_pre ? 8 : 7;
		if (dijun_nmq_parse_s64_tok(&p, &uid_v) != 0 || uid_v < 0 || uid_v > 2147483647LL)
			return -EINVAL;
		if (*p != ':')
			return -EINVAL;
		p++;
		if (dijun_nmq_parse_s64_tok(&p, &pages_v) != 0 || pages_v < 0 || pages_v > (1 << 20))
			return -EINVAL;
		if (*p != ':')
			return -EINVAL;
		p++;

		memset(&req, 0, sizeof(req));
		req.state = is_pre ? DIJUN_WS_STATE_PREREADING : DIJUN_WS_STATE_RECORDING;
		req.uid = (u32)uid_v;
		req.hint_pages = (u32)pages_v;
		while (p[k] != '\0' && p[k] != '\r' && p[k] != '\n' && p[k] != ' ') {
			if (k + 1U >= DIJUN_WORKINGSET_NAME_MAX)
				return -ENAMETOOLONG;
			req.bundle_name[k] = p[k];
			k++;
		}
		req.bundle_name[k] = '\0';
		p += k;
		dijun_nmq_skip_ws(&p);
		if (k == 0U || *p != '\0')
			return -EINVAL;

		return dijun_workingset_apply_req(ws, &req, is_pre);
	}

	return -EINVAL;
}

#endif /* DIJUN_HMOS_NET_MEM_QOS_H */
