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

/* HarmonyOS UIDs for strict write authorization on /proc/sys/vm/memctrl/ & /dev/memcg */
#define DIJUN_UID_ROOT                  0U
#define DIJUN_UID_SYSTEM                1000U
#define DIJUN_UID_MEMMGR                1111U
#define DIJUN_UID_HIVIEW                1201U

enum dijun_memctrl_node_id {
	DIJUN_MEMCTRL_NODE_MEM_SLICE        = 1,
	DIJUN_MEMCTRL_NODE_SLAB_THRESHOLD   = 2,
	DIJUN_MEMCTRL_NODE_MEMMGR_CTRL      = 3,
	DIJUN_MEMCTRL_NODE_SECZONE_ADJ      = 4,
	DIJUN_MEMCTRL_NODE_MEM_LEDGER_EVENT = 5,
};

/* Zero-KMI dijun_memcg pseudofs limits & defaults (ReclaimStrategyManager contract) */
#define DIJUN_MEMCG_MAX_GROUPS          256U
#define DIJUN_MEMCG_NAME_MAX            64U
#define DIJUN_MEMCG_PARAM_BUF_MAX       128U
#define DIJUN_MEMCG_PIDS_PER_GROUP      128U
#define DIJUN_MEMCG_MAX_DEPTH           4U
#define DIJUN_MEMCG_PRESSURE_SLOTS      4U
#define DIJUN_MEMCG_DEFAULT_SCORE       300
#define DIJUN_MEMCG_DEFAULT_MEM2ZRAM    60U
#define DIJUN_MEMCG_DEFAULT_ZRAM2UFS    0U
#define DIJUN_MEMCG_DEFAULT_REFAULT     50U
#define DIJUN_MEMCG_DEFAULT_ANON_WMARK  2500U
#define DIJUN_MEMCG_DEFAULT_ZRAM_WM     37U
#define DIJUN_MEMCG_DEFAULT_SWAP_FULL   80U
/*
 * Linux 64-bit 4K memcg v1 PAGE_COUNTER_MAX << PAGE_SHIFT
 * ((INT64_MAX / 4096) * 4096 = 0x7ffffffffffff000ULL <= INT64_MAX),
 * ensuring signed int64_t strtoll/std::stoll readbacks never overflow ERANGE.
 */
#define DIJUN_MEMCG_LIMIT_UNLIMITED     0x7ffffffffffff000ULL /* 9223372036854771712ULL */

/*
 * HMK 1.13.0 / .130 verified reclaim_mm, memslice, membuf_usage & /dev/dma_reclaim ABI:
 *   - sysmgr.elf reclaim_mm_eval_{read,write} @ 0x70bd40 / 0x70bf40 (ids 0..5)
 *   - sysmgr.elf memslice_ioctl table @ 0xefc810 (cmds 0..5)
 *   - sysmgr.elf procfs_membuf_usage_ioctl @ 0x7a7a58 (24B header)
 *   - sysmgr.elf procfs_compact_async_initiative_{read,write} @ 0x797c0c / 0x797c04
 *   - libmemmgrclient.z.so SuperReclaimDMA + libav1_decoder.z.so DmaSwaper + CIL allowx
 */
#define DIJUN_RECLAIM_MM_MOD_COUNT      6U
#define DIJUN_RECLAIM_MM_MAX_PAGES      65536ULL

enum dijun_memslice_cmd_id {
	DIJUN_MEMSLICE_QUERY_AVAIL_BUFFER     = 0,
	DIJUN_MEMSLICE_QUERY_STABILITY_ROLLUP = 1,
	DIJUN_MEMSLICE_QUERY_PROCESS_STAT     = 2,
	DIJUN_MEMSLICE_QUERY_PROC_PAGECOUNT   = 3,
	DIJUN_MEMSLICE_QUERY_PAGECOUNT        = 4,
	DIJUN_MEMSLICE_PROTECT_LRU_RECLAIM    = 5,
};

struct dijun_membuf_usage_req {
	u32 pid;
	u32 reserved;
	u64 buf_ptr;
	u64 buf_len;
};

struct dijun_dma_reclaim_req {
	s32 pid_or_fd;
	u32 pad;
	int64_t param;
	u32 flags;
	u32 reserved;
};

/*
 * Verified against HMK 1.13.0 libdh-linux.so.6.6.127-oh dma_reclaim_ioctl @ 0x19c1810:
 *   - Table 1 (0xc0046404..0xc0046409, _IOC_SIZE == 4):
 *       0x04..0x08 (SWAPOUT..SWAPIN_BY_FD): user pointer whose offset 0 is s32 pid_or_fd;
 *         this bridge strictly copies ONLY sizeof(s32) == 4 == _IOC_SIZE(cmd) bytes
 *         (never exceeding _IOC_SIZE(cmd)) and enforces owner/admin authorization.
 *       0x09 (DEINIT_ESWAP @ 0x19be284): no user pointer copy, clears init flag.
 *   - Table 2 (0x40046401, 0x40046410..0x40046412):
 *       Historically encoded with _IOW('d', nr, u32) while HMK kernel handlers
 *       (0x19be208, 0x19be314, 0x19be358, 0x19be3cc) take direct scalar unsigned long
 *       arg (zero copy_from_user): 0x10/0x11 enforce arg <= 1, 0x12 enforces arg <= 3.
 */
#define DIJUN_DMA_RECLAIM_IOC_MAGIC     'd'
#define DIJUN_DMA_RECLAIM_IOC_INIT_ESWAP      _IOW(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x01, u32)
#define DIJUN_DMA_RECLAIM_IOC_SWAPOUT         _IOWR(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x04, u32)
#define DIJUN_DMA_RECLAIM_IOC_SWAPIN          _IOWR(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x05, u32)
#define DIJUN_DMA_RECLAIM_IOC_CLEAR           _IOWR(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x06, u32)
#define DIJUN_DMA_RECLAIM_IOC_CODEC_SWAPOUT   _IOWR(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x07, u32)
#define DIJUN_DMA_RECLAIM_IOC_SWAPIN_BY_FD    _IOWR(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x08, u32)
#define DIJUN_DMA_RECLAIM_IOC_DEINIT_ESWAP    _IOWR(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x09, u32)
#define DIJUN_DMA_RECLAIM_IOC_INIT_SWITCH     DIJUN_DMA_RECLAIM_IOC_DEINIT_ESWAP
#define DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH    _IOW(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x10, u32)
#define DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM    _IOW(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x11, u32)
#define DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL _IOW(DIJUN_DMA_RECLAIM_IOC_MAGIC, 0x12, u32)

typedef char dijun_assert_membuf_req_24b[(sizeof(struct dijun_membuf_usage_req) == 24) ? 1 : -1];
typedef char dijun_assert_dma_req_24b[(sizeof(struct dijun_dma_reclaim_req) == 24) ? 1 : -1];
typedef char dijun_assert_dma_ioc_01[(DIJUN_DMA_RECLAIM_IOC_INIT_ESWAP == 0x40046401U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_04[(DIJUN_DMA_RECLAIM_IOC_SWAPOUT == 0xc0046404U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_05[(DIJUN_DMA_RECLAIM_IOC_SWAPIN == 0xc0046405U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_06[(DIJUN_DMA_RECLAIM_IOC_CLEAR == 0xc0046406U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_07[(DIJUN_DMA_RECLAIM_IOC_CODEC_SWAPOUT == 0xc0046407U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_08[(DIJUN_DMA_RECLAIM_IOC_SWAPIN_BY_FD == 0xc0046408U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_09[(DIJUN_DMA_RECLAIM_IOC_DEINIT_ESWAP == 0xc0046409U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_10[(DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH == 0x40046410U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_11[(DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM == 0x40046411U) ? 1 : -1];
typedef char dijun_assert_dma_ioc_12[(DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL == 0x40046412U) ? 1 : -1];

struct dijun_reclaim_mm_state {
	u32 last_id; /* 0..5 after write, 6 (idle/format view) after read */
	s32 last_pid;
	u64 target_pages;
	u64 reclaimed_pages;
	u64 total_us;
	u64 total_triggers;
	u64 rate_limited_drops;
};

struct dijun_dma_reclaim_state {
	u64 eswap_hint_bytes;
	u32 init_switch;
	u32 resume_batch_switch;
	u32 diff_reclaim_switch;
	u32 consistency_check_lvl;
	u64 init_ops;
	u64 swapout_reqs;
	u64 swapin_reqs;
	u64 clear_reqs;
	u64 codec_swapout_reqs;
	u64 swapin_fd_reqs;
	u64 unsupported_ops;
	u64 pressure_events;
	u32 last_pressure_level;
};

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

/* -------------------------------------------------------------------------
 * Sub-feature C: Strict UID Write Auth & Zero-KMI dijun_memcg Core Logic
 * ------------------------------------------------------------------------- */
static inline bool dijun_nmq_memctrl_write_allowed(
	u32 euid, bool has_cap_sys_admin, enum dijun_memctrl_node_id node)
{
	if (euid == DIJUN_UID_ROOT || has_cap_sys_admin)
		return true;
	switch (node) {
	case DIJUN_MEMCTRL_NODE_MEM_SLICE:
	case DIJUN_MEMCTRL_NODE_MEMMGR_CTRL:
	case DIJUN_MEMCTRL_NODE_SECZONE_ADJ:
	case DIJUN_MEMCTRL_NODE_MEM_LEDGER_EVENT:
		return (euid == DIJUN_UID_MEMMGR);
	case DIJUN_MEMCTRL_NODE_SLAB_THRESHOLD:
		return (euid == DIJUN_UID_HIVIEW);
	default:
		return false;
	}
}

static inline bool dijun_memcg_write_allowed(u32 euid, bool has_cap_sys_admin)
{
	return (euid == DIJUN_UID_ROOT ||
		euid == DIJUN_UID_SYSTEM ||
		euid == DIJUN_UID_MEMMGR ||
		has_cap_sys_admin);
}

struct dijun_memcg_group_cfg {
	char name[DIJUN_MEMCG_NAME_MAX];
	s32 app_score;
	u32 ub_mem2zram_ratio;
	u32 ub_zram2ufs_ratio;
	u32 refault_threshold;
	u32 avail_lru_anon_wmark;
	u32 zswapd_adaptive_enable;
	u32 oom_kill_disable;
	u32 zram_wm_ratio;
	u32 ub_ufs2zram_ratio;
	u32 swap_full_ratio;
	u32 pre_decompress_enable;
	u64 soft_limit_bytes;
	u64 limit_bytes;
	u64 memsw_limit_bytes;
	u64 ledger_limit_bytes;
	u64 force_shrink_ops;
	u64 force_swapout_ops;
	u64 reclaim_wmark_swap_ops;
	u64 force_swapin_ops;
	u64 force_soft_limit_ops;
	u64 force_shrink_purgeable_ops;
	char soft_limit_param[DIJUN_MEMCG_PARAM_BUF_MAX];
	char avail_buffers[DIJUN_MEMCG_PARAM_BUF_MAX];
	char psi_report_dynamic_param[DIJUN_MEMCG_PARAM_BUF_MAX];
	char pressure_level[32];
	char gpu_reclaimed[32];
	unsigned int pid_count;
	s32 pids[DIJUN_MEMCG_PIDS_PER_GROUP];
};

static inline void dijun_memcg_cfg_init(struct dijun_memcg_group_cfg *cfg, const char *name)
{
	size_t nlen;

	if (!cfg)
		return;
	memset(cfg, 0, sizeof(*cfg));
	if (name && name[0] != '\0') {
		nlen = strnlen(name, DIJUN_MEMCG_NAME_MAX - 1U);
		memcpy(cfg->name, name, nlen);
		cfg->name[nlen] = '\0';
	} else {
		memcpy(cfg->name, "Root", 5U);
	}
	cfg->app_score = DIJUN_MEMCG_DEFAULT_SCORE;
	cfg->ub_mem2zram_ratio = DIJUN_MEMCG_DEFAULT_MEM2ZRAM;
	cfg->ub_zram2ufs_ratio = DIJUN_MEMCG_DEFAULT_ZRAM2UFS;
	cfg->refault_threshold = DIJUN_MEMCG_DEFAULT_REFAULT;
	cfg->avail_lru_anon_wmark = DIJUN_MEMCG_DEFAULT_ANON_WMARK;
	cfg->zswapd_adaptive_enable = 1U;
	cfg->zram_wm_ratio = DIJUN_MEMCG_DEFAULT_ZRAM_WM;
	cfg->ub_ufs2zram_ratio = 0U;
	cfg->swap_full_ratio = DIJUN_MEMCG_DEFAULT_SWAP_FULL;
	cfg->pre_decompress_enable = 0U;
	cfg->soft_limit_bytes = DIJUN_MEMCG_LIMIT_UNLIMITED;
	cfg->limit_bytes = DIJUN_MEMCG_LIMIT_UNLIMITED;
	cfg->memsw_limit_bytes = DIJUN_MEMCG_LIMIT_UNLIMITED;
	cfg->ledger_limit_bytes = ~0ULL;
	memcpy(cfg->avail_buffers, "0 0 0 0", 8U);
	memcpy(cfg->pressure_level, "low", 4U);
	memcpy(cfg->gpu_reclaimed, "0", 2U);
}

/*
 * Validate userspace write buffer copied into kbuf[0..count-1]:
 * allows at most one optional trailing NUL (memmgrservice strlen + 1),
 * and unconditionally rejects any embedded NUL or empty payload.
 */
static inline int dijun_memcg_validate_write_buf(
	char *kbuf, size_t count, size_t cap, size_t *out_eff_len)
{
	size_t eff_len;

	if (!kbuf || count == 0U || count >= cap)
		return -EINVAL;
	eff_len = (count > 1U && kbuf[count - 1U] == '\0') ? (count - 1U) : count;
	if (eff_len == 0U || memchr(kbuf, '\0', eff_len) != NULL)
		return -EINVAL;
	kbuf[eff_len] = '\0';
	if (out_eff_len)
		*out_eff_len = eff_len;
	return 0;
}

static inline int dijun_memcg_parse_name(struct dijun_memcg_group_cfg *cfg, const char *buf)
{
	const char *p = buf;
	size_t raw_len = 0U;
	size_t len = 0U;
	char clean[DIJUN_MEMCG_NAME_MAX];

	if (!cfg || !buf)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	while (p[raw_len] != '\0' && p[raw_len] != '\r' && p[raw_len] != '\n') {
		unsigned char ch = (unsigned char)p[raw_len];

		if ((ch < 0x20U && ch != '\t') || ch > 0x7eU || ch == '/')
			return -EINVAL;
		if (raw_len + 1U >= sizeof(clean))
			return -ENAMETOOLONG;
		clean[raw_len] = p[raw_len];
		raw_len++;
	}
	len = raw_len;
	while (len > 0U && (clean[len - 1U] == ' ' || clean[len - 1U] == '\t'))
		len--;
	clean[len] = '\0';
	p += raw_len;
	dijun_nmq_skip_ws(&p);
	if (len == 0U || *p != '\0' || memchr(clean, '\t', len) != NULL)
		return -EINVAL;
	if ((len == 1U && clean[0] == '.') ||
	    (len == 2U && clean[0] == '.' && clean[1] == '.'))
		return -EINVAL;
	memcpy(cfg->name, clean, len + 1U);
	return 0;
}

static inline int dijun_memcg_parse_score(struct dijun_memcg_group_cfg *cfg, const char *buf)
{
	s32 val = 0;

	if (!cfg || !buf)
		return -EINVAL;
	if (dijun_nmq_parse_s32_exact(buf, -1000, 1000, &val) != 0)
		return -EINVAL;
	cfg->app_score = val;
	return 0;
}

/*
 * Parse memory.zswapd_single_memcg_param write:
 *   "<ub_mem2zram_ratio> <ub_zram2ufs_ratio> <refault_threshold>"
 * (matches Memcg::SetMemcgParamToKernel and memmgrservice.cfg).
 */
static inline int dijun_memcg_parse_single_param(
	struct dijun_memcg_group_cfg *cfg, const char *buf)
{
	const char *p = buf;
	int64_t r1 = 0, r2 = 0, r3 = 0;

	if (!cfg || !buf)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &r1) != 0 || r1 < 0 || r1 > 100)
		return -EINVAL;
	if (*p != ' ' && *p != '\t')
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &r2) != 0 || r2 < 0 || r2 > 100)
		return -EINVAL;
	if (*p != ' ' && *p != '\t')
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &r3) != 0 || r3 < 0 || r3 > 10000)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p != '\0')
		return -EINVAL;

	cfg->ub_mem2zram_ratio = (u32)r1;
	cfg->ub_zram2ufs_ratio = (u32)r2;
	cfg->refault_threshold = (u32)r3;
	return 0;
}

/*
 * Exact readback format required by libmemmgrservice.z.so
 * ReadScoreAndReclaimRatiosFromKernel_ (0x19bb68):
 *   memcg score:\s*(\d+)[\s\S]*?memcg ub_mem2zram_ratio:\s*(\d+)[\s\S]*?
 *   memcg ub_zram2ufs_ratio:\s*(\d+)[\s\S]*?memcg refault_threshold:\s*(\d+)[\s\S]*?
 */
static inline size_t dijun_memcg_format_single_param(
	const struct dijun_memcg_group_cfg *cfg, char *buf, size_t cap)
{
	int n;

	if (!cfg || !buf || cap == 0U)
		return 0U;
	n = DIJUN_NMQ_SNPRINTF(
		buf, cap,
		"memcg score: %d\n"
		"memcg ub_mem2zram_ratio: %u\n"
		"memcg ub_zram2ufs_ratio: %u\n"
		"memcg refault_threshold: %u\n",
		cfg->app_score,
		cfg->ub_mem2zram_ratio,
		cfg->ub_zram2ufs_ratio,
		cfg->refault_threshold);
	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static inline int dijun_memcg_parse_pressure_reg(
	const char *buf, int *out_efd, u32 *out_level)
{
	const char *p = buf;
	int64_t efd = -1;
	int64_t lvl = 0;

	if (!buf || !out_efd || !out_level)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &efd) != 0 || efd < 0 || efd > 1048576)
		return -EINVAL;
	if (*p != ' ' && *p != '\t')
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &lvl) != 0 || lvl < 0 || lvl > 16)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p != '\0')
		return -EINVAL;
	*out_efd = (int)efd;
	*out_level = (u32)lvl;
	return 0;
}

/*
 * Parse memory.ledger_pressure eventfd registration:
 * libmemmgrservice.z.so LedgerObserver (0x11ee78) writes "%d" (1 token, lvl=0),
 * while optional 2-token "<efd> <level>" is also accepted.
 */
static inline int dijun_memcg_parse_ledger_pressure_reg(
	const char *buf, int *out_efd, u32 *out_level)
{
	const char *p = buf;
	int64_t efd = -1;
	int64_t lvl = 0;

	if (!buf || !out_efd || !out_level)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &efd) != 0 || efd < 0 || efd > 1048576)
		return -EINVAL;
	if (*p == ' ' || *p == '\t') {
		dijun_nmq_skip_ws(&p);
		if (*p != '\0') {
			if (dijun_nmq_parse_s64_tok(&p, &lvl) != 0 || lvl < 0 || lvl > 16)
				return -EINVAL;
			dijun_nmq_skip_ws(&p);
		}
	} else {
		dijun_nmq_skip_ws(&p);
	}
	if (*p != '\0')
		return -EINVAL;
	*out_efd = (int)efd;
	*out_level = (u32)lvl;
	return 0;
}

static inline int dijun_memcg_parse_text_param(char *dst, size_t dst_cap, const char *buf)
{
	const char *p = buf;
	size_t raw_len = 0U;
	size_t len = 0U;
	size_t limit;
	char clean[DIJUN_MEMCG_PARAM_BUF_MAX];

	if (!dst || dst_cap < 2U || !buf)
		return -EINVAL;
	limit = (dst_cap < sizeof(clean)) ? dst_cap : sizeof(clean);
	dijun_nmq_skip_ws(&p);
	while (p[raw_len] != '\0' && p[raw_len] != '\r' && p[raw_len] != '\n') {
		unsigned char ch = (unsigned char)p[raw_len];

		if ((ch < 0x20U && ch != '\t') || ch > 0x7eU)
			return -EINVAL;
		if (raw_len + 1U >= limit)
			return -ENAMETOOLONG;
		clean[raw_len] = p[raw_len];
		raw_len++;
	}
	len = raw_len;
	while (len > 0U && (clean[len - 1U] == ' ' || clean[len - 1U] == '\t'))
		len--;
	clean[len] = '\0';
	p += raw_len;
	dijun_nmq_skip_ws(&p);
	if (len == 0U || *p != '\0')
		return -EINVAL;
	memcpy(dst, clean, len + 1U);
	return 0;
}

static inline int dijun_memcg_parse_limit_bytes(const char *buf, u64 *out_bytes)
{
	const char *p = buf;
	s32 sv = 0;
	int64_t val = 0;
	u64 uv = 0ULL;
	int shift = 0;

	if (!buf || !out_bytes)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (strncmp(p, "max", 3) == 0) {
		p += 3;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		*out_bytes = DIJUN_MEMCG_LIMIT_UNLIMITED;
		return 0;
	}
	if (dijun_nmq_parse_s32_exact(buf, -1, -1, &sv) == 0) {
		*out_bytes = DIJUN_MEMCG_LIMIT_UNLIMITED;
		return 0;
	}
	if (*p == '-')
		return -EINVAL;
	if (dijun_nmq_parse_s64_tok(&p, &val) != 0 || val < 0)
		return -EINVAL;
	uv = (u64)val;
	if (*p == 'K' || *p == 'k') {
		shift = 10;
		p++;
	} else if (*p == 'M' || *p == 'm') {
		shift = 20;
		p++;
	} else if (*p == 'G' || *p == 'g') {
		shift = 30;
		p++;
	} else if (*p == 'T' || *p == 't') {
		shift = 40;
		p++;
	}
	dijun_nmq_skip_ws(&p);
	if (*p != '\0')
		return -EINVAL;
	if (shift > 0) {
		if (uv > (9223372036854775807ULL >> shift))
			return -EINVAL;
		uv <<= shift;
	}
	if (uv > DIJUN_MEMCG_LIMIT_UNLIMITED)
		uv = DIJUN_MEMCG_LIMIT_UNLIMITED;
	*out_bytes = uv;
	return 0;
}

static inline int dijun_memcg_parse_ledger_limit(const char *buf, u64 *out_bytes)
{
	const char *p = buf;
	s32 sv = 0;
	u64 uv = 0ULL;

	if (!buf || !out_bytes)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (strncmp(p, "max", 3) == 0) {
		p += 3;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		*out_bytes = ~0ULL;
		return 0;
	}
	if (dijun_nmq_parse_s32_exact(buf, -1, -1, &sv) == 0) {
		*out_bytes = ~0ULL;
		return 0;
	}
	if (dijun_nmq_parse_u64_exact(buf, 0ULL, 9223372036854775807ULL, &uv) != 0)
		return -EINVAL;
	*out_bytes = uv;
	return 0;
}

/*
 * Format memory.stat combining standard Linux memcg v1 byte counters with
 * exact HarmonyOS colon-delimited kB fields required by libmemmgrservice.z.so
 * TryReclaimMemcg (0x5a443), HandleRootReclaim (0x5a4b8), and
 * GetMemcgCurReclaimRatio (0x5a5c0).
 */
static inline size_t dijun_memcg_format_stat(
	u64 g_anon_kb, u64 g_file_kb, u64 g_swap_kb,
	const struct dijun_mem_ledger_sample *sample,
	char *buf, size_t cap)
{
	int n;

	if (!sample || !buf || cap == 0U)
		return 0U;
	n = DIJUN_NMQ_SNPRINTF(
		buf, cap,
		"cache %llu\n"
		"rss %llu\n"
		"swap %llu\n"
		"total_cache %llu\n"
		"total_rss %llu\n"
		"total_swap %llu\n"
		"active_anon %llu\n"
		"inactive_anon %llu\n"
		"active_file %llu\n"
		"inactive_file %llu\n"
		"Anon: %llu kB\n"
		"File: %llu kB\n"
		"Swap: %llu kB\n"
		"Zram: %llu kB\n"
		"Eswap: 0 kB\n",
		(unsigned long long)(g_file_kb << 10),
		(unsigned long long)(g_anon_kb << 10),
		(unsigned long long)(g_swap_kb << 10),
		(unsigned long long)(sample->file_kb << 10),
		(unsigned long long)(sample->anon_kb << 10),
		(unsigned long long)(sample->swap_used_kb << 10),
		(unsigned long long)(sample->active_anon_kb << 10),
		(unsigned long long)(sample->inactive_anon_kb << 10),
		(unsigned long long)(sample->active_file_kb << 10),
		(unsigned long long)(sample->inactive_file_kb << 10),
		(unsigned long long)g_anon_kb,
		(unsigned long long)g_file_kb,
		(unsigned long long)g_swap_kb,
		(unsigned long long)g_swap_kb);
	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static inline size_t dijun_memcg_format_ledger_stat(
	u64 anon_kb, u64 zram_kb, u64 eswap_kb, u64 dmabuf_kb, u64 gpu_kb,
	char *buf, size_t cap)
{
	int n;

	if (!buf || cap == 0U)
		return 0U;
	n = DIJUN_NMQ_SNPRINTF(
		buf, cap,
		"Anon: %llu kB\n"
		"Zram: %llu kB\n"
		"Eswap: %llu kB\n"
		"Dmabuf: %llu kB\n"
		"Gpu: %llu kB\n",
		(unsigned long long)anon_kb,
		(unsigned long long)zram_kb,
		(unsigned long long)eswap_kb,
		(unsigned long long)dmabuf_kb,
		(unsigned long long)gpu_kb);
	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static inline size_t dijun_memcg_format_psi_health_info(
	u64 shrink_ops, char *buf, size_t cap)
{
	int n;

	if (!buf || cap == 0U)
		return 0U;
	n = DIJUN_NMQ_SNPRINTF(
		buf, cap,
		"pageoutrun0: 0\n"
		"allocstall: 0\n"
		"lruanonrun: %llu\n"
		"ReclaimASyncReq: %llu\n"
		"ReclaimASyncReclaimed: %llu\n"
		"ReclaimASyncFileReq: 0\n"
		"ReclaimASyncFile: 0\n"
		"ReclaimASyncAnonReq: %llu\n"
		"ReclaimASyncAnon: %llu\n"
		"ReclaimASyncFsSlabReq: 0\n"
		"ReclaimASyncFsSlab: 0\n"
		"ReclaimASyncDevhostReq: 0\n"
		"ReclaimASyncDevhost: 0\n",
		(unsigned long long)shrink_ops,
		(unsigned long long)shrink_ops,
		(unsigned long long)shrink_ops,
		(unsigned long long)shrink_ops,
		(unsigned long long)shrink_ops);
	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static inline int dijun_memcg_pid_add(struct dijun_memcg_group_cfg *cfg, s32 pid)
{
	unsigned int i;

	if (!cfg || pid <= 0)
		return -EINVAL;
	for (i = 0U; i < cfg->pid_count; i++) {
		if (cfg->pids[i] == pid)
			return 0;
	}
	if (cfg->pid_count >= DIJUN_MEMCG_PIDS_PER_GROUP)
		return -ENOSPC;
	cfg->pids[cfg->pid_count++] = pid;
	return 0;
}

static inline bool dijun_memcg_pid_remove(struct dijun_memcg_group_cfg *cfg, s32 pid)
{
	unsigned int i, j;

	if (!cfg || pid <= 0)
		return false;
	for (i = 0U; i < cfg->pid_count; i++) {
		if (cfg->pids[i] == pid) {
			for (j = i; j + 1U < cfg->pid_count; j++)
				cfg->pids[j] = cfg->pids[j + 1U];
			cfg->pid_count--;
			return true;
		}
	}
	return false;
}

static inline size_t dijun_memcg_format_total_info_line(
	const char *name, s32 score, u64 anon_kb, u64 zram_kb, u64 eswap_kb,
	char *buf, size_t cap)
{
	int n;

	if (!name || !buf || cap == 0U)
		return 0U;
	n = DIJUN_NMQ_SNPRINTF(
		buf, cap,
		"%-31s %6d %10llu %10llu %10llu\n",
		name, score,
		(unsigned long long)anon_kb,
		(unsigned long long)zram_kb,
		(unsigned long long)eswap_kb);
	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static inline void dijun_reclaim_mm_init(struct dijun_reclaim_mm_state *rm)
{
	if (!rm)
		return;
	memset(rm, 0, sizeof(*rm));
	rm->last_id = DIJUN_RECLAIM_MM_MOD_COUNT;
}

static inline const char *dijun_reclaim_mm_mod_name(u32 id)
{
	static const char *const names[DIJUN_RECLAIM_MM_MOD_COUNT] = {
		"slab_reclaim",
		"file_lru_stat",
		"anon_lru_stat",
		"shmem_stat",
		"dma_buf_stat",
		"zram_stat",
	};

	if (id >= DIJUN_RECLAIM_MM_MOD_COUNT)
		return "unknown";
	return names[id];
}

/*
 * Parses either:
 *   - "<id> <pages>" (exact sysmgr.elf reclaim_mm_eval_write format, 0 <= id < 6)
 *   - "pid <pid> <pages>" (targeted bounded policy request, pid > 0)
 */
static inline int dijun_reclaim_mm_parse_cmd(
	const char *buf, u32 *out_id, s32 *out_pid, u64 *out_pages)
{
	const char *p = buf;
	int64_t a = 0;
	int64_t b = 0;

	if (!buf || !out_id || !out_pid || !out_pages)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p == '\0')
		return -EINVAL;

	if (strncmp(p, "pid", 3) == 0 && (p[3] == ' ' || p[3] == '\t')) {
		p += 3;
		dijun_nmq_skip_ws(&p);
		if (dijun_nmq_parse_s64_tok(&p, &a) != 0 || a <= 0 || a > 2147483647LL)
			return -EINVAL;
		if (*p != ' ' && *p != '\t')
			return -EINVAL;
		dijun_nmq_skip_ws(&p);
		if (dijun_nmq_parse_s64_tok(&p, &b) != 0 ||
		    b <= 0 || (u64)b > DIJUN_RECLAIM_MM_MAX_PAGES)
			return -EINVAL;
		dijun_nmq_skip_ws(&p);
		if (*p != '\0')
			return -EINVAL;
		*out_id = 0U;
		*out_pid = (s32)a;
		*out_pages = (u64)b;
		return 0;
	}

	if (dijun_nmq_parse_s64_tok(&p, &a) != 0 ||
	    a < 0 || a >= (int64_t)DIJUN_RECLAIM_MM_MOD_COUNT)
		return -EINVAL;
	if (*p != ' ' && *p != '\t')
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (dijun_nmq_parse_s64_tok(&p, &b) != 0 ||
	    b <= 0 || (u64)b > DIJUN_RECLAIM_MM_MAX_PAGES)
		return -EINVAL;
	dijun_nmq_skip_ws(&p);
	if (*p != '\0')
		return -EINVAL;
	*out_id = (u32)a;
	*out_pid = 0;
	*out_pages = (u64)b;
	return 0;
}

static inline size_t dijun_reclaim_mm_format(
	const struct dijun_reclaim_mm_state *rm,
	const struct dijun_mem_ledger_sample *s,
	char *buf, size_t cap)
{
	int n;

	if (!rm || !s || !buf || cap == 0U)
		return 0U;

	if (rm->last_id < DIJUN_RECLAIM_MM_MOD_COUNT) {
		u64 per_int = 0ULL;
		u32 per_frac = 0U;

		if (rm->reclaimed_pages > 0ULL) {
			u64 rem = rm->total_us % rm->reclaimed_pages;

			per_int = rm->total_us / rm->reclaimed_pages;
			per_frac = (u32)((rem * 100ULL) / rm->reclaimed_pages);
		}
		n = DIJUN_NMQ_SNPRINTF(
			buf, cap,
			"Reclaimed module: %s\n"
			"Target:%-10llu Reclaimed:%-10llu\n"
			"Total Time Usage(us):%-10llu Per-Page Time(us):%llu.%02u\n",
			dijun_reclaim_mm_mod_name(rm->last_id),
			(unsigned long long)rm->target_pages,
			(unsigned long long)rm->reclaimed_pages,
			(unsigned long long)rm->total_us,
			(unsigned long long)per_int,
			per_frac);
	} else {
		u64 q[DIJUN_RECLAIM_MM_MOD_COUNT];
		size_t pos = 0U;
		u32 i;

		q[0] = s->slab_reclaim_kb;
		q[1] = s->file_kb;
		q[2] = s->anon_kb;
		q[3] = s->shmem_kb;
		q[4] = 0ULL;
		q[5] = s->zram_zspages_kb;

		n = DIJUN_NMQ_SNPRINTF(
			buf, cap,
			"Format:\n\techo $id $pages > /proc/sys/vm/reclaim_mm\n"
			"\tcat /proc/sys/vm/reclaim_mm\n");
		if (n < 0)
			return 0U;
		pos = ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
		for (i = 0U; i < DIJUN_RECLAIM_MM_MOD_COUNT && pos + 1U < cap; i++) {
			n = DIJUN_NMQ_SNPRINTF(
				buf + pos, cap - pos,
				"nid=%d, id=%u, name=%-24s, flags=0x%x, ratio=%u, reserved=%lu, skip=%u, query=%llu\n",
				0, i, dijun_reclaim_mm_mod_name(i),
				0U, (i == 0U) ? 100U : 0U, 0UL, (i == 0U) ? 0U : 1U,
				(unsigned long long)q[i]);
			if (n < 0)
				break;
			pos += ((size_t)n >= cap - pos) ? (cap - pos - 1U) : (size_t)n;
		}
		return pos;
	}
	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static inline void dijun_dma_reclaim_init(struct dijun_dma_reclaim_state *ds)
{
	if (!ds)
		return;
	memset(ds, 0, sizeof(*ds));
}

/* 0 = low, 1 = medium (<15% avail), 2 = critical (<7% avail) */
static inline u32 dijun_dma_reclaim_pressure_level(u64 mem_total_kb, u64 mem_avail_kb)
{
	if (mem_total_kb == 0ULL)
		return 0U;
	if (mem_avail_kb * 100ULL < mem_total_kb * 7ULL)
		return 2U;
	if (mem_avail_kb * 100ULL < mem_total_kb * 15ULL)
		return 1U;
	return 0U;
}

static inline bool dijun_dma_reclaim_global_allowed(u32 euid, bool has_cap_sys_admin)
{
	return (euid == DIJUN_UID_ROOT ||
		euid == DIJUN_UID_MEMMGR ||
		has_cap_sys_admin);
}

static inline bool dijun_dma_reclaim_copy_len_valid(unsigned int cmd, size_t copy_len)
{
	return copy_len > 0U && copy_len <= (size_t)_IOC_SIZE(cmd);
}

static inline bool dijun_dma_reclaim_pid_allowed(u32 caller_euid,
						 bool has_cap_sys_admin,
						 s32 caller_tgid,
						 s32 target_tgid,
						 u32 target_euid)
{
	if (dijun_dma_reclaim_global_allowed(caller_euid, has_cap_sys_admin))
		return true;
	if (caller_tgid > 0 && target_tgid == caller_tgid)
		return true;
	return target_euid == caller_euid;
}

static inline int dijun_dma_reclaim_validate_scalar(unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case DIJUN_DMA_RECLAIM_IOC_INIT_ESWAP:
	case DIJUN_DMA_RECLAIM_IOC_DEINIT_ESWAP:
		return 0;
	case DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH:
	case DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM:
		/* Matches libdh-linux.so @ 0x19be314 / 0x19be358: strict 0/1 scalar. */
		return (arg <= 1UL) ? 0 : -EINVAL;
	case DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL:
		/* Matches libdh-linux.so @ 0x19be3cc: strict 0..3 scalar. */
		return (arg <= 3UL) ? 0 : -EINVAL;
	default:
		return -ENOTTY;
	}
}

#endif /* DIJUN_HMOS_NET_MEM_QOS_H */
