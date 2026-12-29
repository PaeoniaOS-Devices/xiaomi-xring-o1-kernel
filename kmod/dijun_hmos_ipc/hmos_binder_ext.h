/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * hmos_binder_ext.h - Verified HongMeng Kernel 1.13.0 / HarmonyOS NEXT .130
 * hmbinder & /dev/binder_info extension ABI and pure-C helpers.
 *
 * Byte-verified provenance (zero invented values):
 *   1. sysmgr.elf (HMK 1.13.0):
 *      - binderfs_ioctl jump table @ 0xe7e680 (base 0xf73d0):
 *          idx  1 -> cmd 0x40046206 -> 0xf8020 -> hmb_ioctl_set_idle_pri @ 0x91bea0
 *          idx 28 -> cmd 0x40046221 -> 0xf8014 -> hmb_ioctl_thread_reclaim @ 0x91bf4c
 *      - init_binder_info_dev @ 0x576874 (creates "binder_info" node)
 *      - binder_info_ioctl @ 0x57695c:
 *          0x80084a00: 8B hdr { u32 buf_len; u32 out_len; } + u32 pids[]
 *                      validates 1 <= buf_len <= 0x258 (600) && (buf_len & 3) == 0
 *          0xc00c4a01: 12B hdr { u32 target_pid; u32 buf_len; u32 out_len; }
 *                      + { u32 pid; u32 count; }[]
 *                      validates 1 <= buf_len <= 0xfa0 (4000) && (buf_len & 7) == 0
 *   2. Donor .130 userspace cross-verification:
 *      - libipc_core.z.so BinderInvoker::EnableIPCThreadReclaim(bool) @ 0x7ffd8:
 *          0x40046206 with int32_t (0 = enable reclaim, 7 = disable reclaim)
 *      - libipc_core.z.so BinderInvoker::TriggerSystemIPCThreadReclaim() @ 0x7fe54:
 *          0x40046221 with zeroed int32_t
 *      - libprocess_relation_manager_service.z.so @ 0x8dbc (0x80084a00), 0x9010 (0xc00c4a01)
 *      - init.sched.cfg: chown ressched ressched /dev/binder_info; chmod 0600 /dev/binder_info
 */
#ifndef HMOS_BINDER_EXT_H
#define HMOS_BINDER_EXT_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#if !defined(_LINUX_TYPES_H) && !defined(__LINUX_TYPES_H)
typedef int32_t  s32;
typedef uint32_t u32;
#endif
#endif

#define HMOS_BINDER_SET_IDLE_PRI_CMD     _IOW('b', 6, s32)
#define HMOS_BINDER_THREAD_RECLAIM_CMD   _IOW('b', 33, s32)

#define HMOS_BINDER_IDLE_PRI_ENABLE      0
#define HMOS_BINDER_IDLE_PRI_DISABLE     7

#define HMOS_BINDER_INFO_IOC_MAGIC       'J'
#define HMOS_BINDER_INFO_DEAD_MAX_BYTES  0x258U /* 600 B = 150 PIDs */
#define HMOS_BINDER_INFO_REF_MAX_BYTES   0xfa0U /* 4000 B = 500 pairs */
#define HMOS_BINDER_INFO_DEAD_RING_CAP   512U
#define HMOS_BINDER_INFO_MAX_MATCH_PROCS 16U

struct hmos_binder_info_dead_hdr {
	u32 buf_len;
	u32 out_len;
};

struct hmos_binder_info_ref_hdr {
	u32 target_pid;
	u32 buf_len;
	u32 out_len;
};

struct hmos_binder_info_ref_pair {
	u32 pid;
	u32 count;
};

#define HMOS_BINDER_INFO_GET_DEAD_PROCS \
	_IOR(HMOS_BINDER_INFO_IOC_MAGIC, 0, struct hmos_binder_info_dead_hdr)
#define HMOS_BINDER_INFO_GET_REF_PROCS \
	_IOWR(HMOS_BINDER_INFO_IOC_MAGIC, 1, struct hmos_binder_info_ref_hdr)

_Static_assert(HMOS_BINDER_SET_IDLE_PRI_CMD == 0x40046206U,
	       "HMOS_BINDER_SET_IDLE_PRI_CMD mismatch");
_Static_assert(HMOS_BINDER_THREAD_RECLAIM_CMD == 0x40046221U,
	       "HMOS_BINDER_THREAD_RECLAIM_CMD mismatch");
_Static_assert(sizeof(struct hmos_binder_info_dead_hdr) == 8U,
	       "hmos_binder_info_dead_hdr must be 8 bytes");
_Static_assert(sizeof(struct hmos_binder_info_ref_hdr) == 12U,
	       "hmos_binder_info_ref_hdr must be 12 bytes");
_Static_assert(sizeof(struct hmos_binder_info_ref_pair) == 8U,
	       "hmos_binder_info_ref_pair must be 8 bytes");
_Static_assert(HMOS_BINDER_INFO_GET_DEAD_PROCS == 0x80084a00U,
	       "HMOS_BINDER_INFO_GET_DEAD_PROCS mismatch");
_Static_assert(HMOS_BINDER_INFO_GET_REF_PROCS == 0xc00c4a01U,
	       "HMOS_BINDER_INFO_GET_REF_PROCS mismatch");

static inline bool hmos_binder_dead_buf_valid(u32 buf_len)
{
	return buf_len >= (u32)sizeof(u32) &&
	       buf_len <= HMOS_BINDER_INFO_DEAD_MAX_BYTES &&
	       (buf_len & 3U) == 0U;
}

static inline bool hmos_binder_ref_buf_valid(u32 buf_len)
{
	return buf_len >= (u32)sizeof(struct hmos_binder_info_ref_pair) &&
	       buf_len <= HMOS_BINDER_INFO_REF_MAX_BYTES &&
	       (buf_len & 7U) == 0U;
}

static inline bool hmos_binder_proc_reclaim_eligible(bool is_dead,
						     bool is_frozen,
						     s32 idle_pri,
						     s32 outstanding_txns)
{
	if (is_dead || is_frozen)
		return false;
	if (idle_pri == HMOS_BINDER_IDLE_PRI_DISABLE)
		return false;
	if (outstanding_txns > 0)
		return false;
	return true;
}

static inline bool hmos_binder_thread_reclaim_eligible(bool is_waiting,
						       bool is_dead,
						       bool todo_empty,
						       bool has_txn_stack)
{
	return is_waiting && !is_dead && todo_empty && !has_txn_stack;
}

struct hmos_binder_dead_ring {
	u32 pids[HMOS_BINDER_INFO_DEAD_RING_CAP];
	u32 head;
	u32 count;
	u32 overwritten;
};

static inline void hmos_binder_dead_ring_init(struct hmos_binder_dead_ring *r)
{
	if (!r)
		return;
	memset(r, 0, sizeof(*r));
}

static inline void hmos_binder_dead_ring_push(struct hmos_binder_dead_ring *r,
					      u32 pid)
{
	u32 idx;

	if (!r || pid == 0U)
		return;
	if (r->count < HMOS_BINDER_INFO_DEAD_RING_CAP) {
		idx = (r->head + r->count) % HMOS_BINDER_INFO_DEAD_RING_CAP;
		r->count++;
	} else {
		idx = r->head;
		r->head = (r->head + 1U) % HMOS_BINDER_INFO_DEAD_RING_CAP;
		r->overwritten++;
	}
	r->pids[idx] = pid;
}

static inline u32 hmos_binder_dead_ring_pop_batch(struct hmos_binder_dead_ring *r,
						  u32 *out_pids,
						  u32 max_cnt)
{
	u32 n = 0U;

	if (!r || !out_pids || max_cnt == 0U)
		return 0U;
	while (n < max_cnt && r->count > 0U) {
		out_pids[n++] = r->pids[r->head];
		r->head = (r->head + 1U) % HMOS_BINDER_INFO_DEAD_RING_CAP;
		r->count--;
	}
	return n;
}

static inline int hmos_binder_ref_pairs_add(struct hmos_binder_info_ref_pair *pairs,
					    u32 *io_count,
					    u32 cap,
					    u32 peer_pid)
{
	u32 i;
	u32 cnt;

	if (!pairs || !io_count || peer_pid == 0U)
		return -EINVAL;
	cnt = *io_count;
	for (i = 0U; i < cnt; i++) {
		if (pairs[i].pid == peer_pid) {
			if (pairs[i].count < 0xffffffffU)
				pairs[i].count++;
			return 0;
		}
	}
	if (cnt >= cap)
		return -ENOSPC;
	pairs[cnt].pid = peer_pid;
	pairs[cnt].count = 1U;
	*io_count = cnt + 1U;
	return 0;
}

#endif /* HMOS_BINDER_EXT_H */
