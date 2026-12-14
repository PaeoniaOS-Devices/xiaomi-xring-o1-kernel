/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_rekernel_hmos.h - Shared UAPI and lock-safe 1ms cgroup freezer / binder
 * wakeup radar core for dijun_rekernel_hmos.ko.
 *
 * Monitors synchronous (and optionally high-priority async) binder transactions
 * targeting frozen processes (cgroup.freeze=1 / TASK_FROZEN / JOBCTL_TRAP_FREEZE),
 * deduplicates storms within a bounded cooldown window, and queues lock-free
 * notifications to high-priority workqueue -> Netlink + /dev/dijun_rekernel_hmos
 * so userspace thaws the target within 1ms with strictly zero deadlock risk.
 *
 * Zero private binder struct assumptions. Dual-compilable for kernel & host 3-mode tests.
 */
#ifndef DIJUN_REKERNEL_HMOS_H
#define DIJUN_REKERNEL_HMOS_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/kernel.h>
#else
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/ioctl.h>
typedef uint32_t u32;
typedef uint64_t u64;
#endif

#define DIJUN_REKERNEL_MAGIC          0x72U /* 'r' */
#define DIJUN_REKERNEL_RING_CAP       64U
#define DIJUN_REKERNEL_RING_MASK      (DIJUN_REKERNEL_RING_CAP - 1U)
#define DIJUN_REKERNEL_COOLDOWN_SLOTS 32U
#define DIJUN_REKERNEL_COOLDOWN_MASK  (DIJUN_REKERNEL_COOLDOWN_SLOTS - 1U)
#define DIJUN_REKERNEL_DEFAULT_CD_NS  50000000ULL /* 50ms per-target storm dedup */
#define DIJUN_REKERNEL_MIN_UNIT       22
#define DIJUN_REKERNEL_MAX_UNIT       31
#define DIJUN_REKERNEL_MSG_MAX        160U

#define DIJUN_REKERNEL_FLAG_ONEWAY    (1U << 0)
#define DIJUN_REKERNEL_FLAG_FROZEN    (1U << 1)
#define DIJUN_REKERNEL_FLAG_SYNTHETIC (1U << 2)
#define DIJUN_REKERNEL_FLAG_SIGNAL    (1U << 3)

struct dijun_rekernel_event {
	int caller_pid;
	u32 caller_uid;
	int target_pid;
	u32 target_uid;
	int node_debug_id;
	u32 flags;
	u64 timestamp_ns;
};

struct dijun_rekernel_stats {
	u64 events_emitted;
	u64 sync_wakeups;
	u64 async_wakeups;
	u64 dedup_suppressed;
	u64 ring_overflows;
	u64 netlink_sent;
	u64 dev_read_count;
	u32 ring_pending;
	int netlink_unit;
	u32 enabled;
	u32 report_async;
	u32 cooldown_ms;
};

struct dijun_rekernel_stats_v2 {
	struct dijun_rekernel_stats base;
	u64 dev_ring_overflows;
	u64 dev_requeue_drops;
	u32 dev_stashed_pending;
	u32 reserved;
};

#define DIJUN_REKERNEL_IOC_GET_STATS    _IOR(DIJUN_REKERNEL_MAGIC, 1, struct dijun_rekernel_stats)
#define DIJUN_REKERNEL_IOC_SET_COOLDOWN _IOW(DIJUN_REKERNEL_MAGIC, 2, u32)
#define DIJUN_REKERNEL_IOC_INJECT_PROBE _IOW(DIJUN_REKERNEL_MAGIC, 3, struct dijun_rekernel_event)
#define DIJUN_REKERNEL_IOC_GET_STATS_V2 _IOR(DIJUN_REKERNEL_MAGIC, 4, struct dijun_rekernel_stats_v2)

struct dijun_rekernel_cd_slot {
	int target_pid;
	u64 last_ns;
};

struct dijun_rekernel_core {
	struct dijun_rekernel_event ring[DIJUN_REKERNEL_RING_CAP];
	u32 head;
	u32 tail;
	u32 count;
	struct dijun_rekernel_event requeue_stash;
	bool has_requeue_stash;
	struct dijun_rekernel_cd_slot cd[DIJUN_REKERNEL_COOLDOWN_SLOTS];
	u32 cd_next;
	u64 cooldown_ns;
	bool enabled;
	bool report_async;
	u64 events_emitted;
	u64 sync_wakeups;
	u64 async_wakeups;
	u64 dedup_suppressed;
	u64 ring_overflows;
	u64 requeue_drops;
};

static inline void dijun_rekernel_core_init(struct dijun_rekernel_core *c)
{
	if (!c)
		return;
	memset(c, 0, sizeof(*c));
	c->cooldown_ns = DIJUN_REKERNEL_DEFAULT_CD_NS;
	c->enabled = true;
	c->report_async = false;
}

/*
 * Non-blocking O(1) classification & enqueue safe for atomic / binder-lock context.
 * Returns:
 *   1 if enqueued (caller should schedule highpri async notification work)
 *   0 if filtered/deduplicated/ignored
 */
static inline int dijun_rekernel_record_txn(
	struct dijun_rekernel_core *c,
	int caller_pid, u32 caller_uid,
	int target_pid, u32 target_uid,
	int node_debug_id,
	bool is_async,
	bool target_frozen,
	bool synthetic,
	u64 now_ns)
{
	u32 i;
	struct dijun_rekernel_event *ev;

	if (!c || !c->enabled)
		return 0;
	if (!target_frozen)
		return 0;
	if (target_pid <= 0 || caller_pid <= 0 || target_pid == caller_pid)
		return 0;
	if (is_async && !c->report_async)
		return 0;

	/* Storm suppression: deduplicate repeat wakeups for same frozen target within cooldown */
	if (c->cooldown_ns > 0ULL && !synthetic) {
		int match_idx = -1;

		for (i = 0U; i < DIJUN_REKERNEL_COOLDOWN_SLOTS; i++) {
			if (c->cd[i].target_pid == target_pid) {
				if (now_ns >= c->cd[i].last_ns &&
				    (now_ns - c->cd[i].last_ns) < c->cooldown_ns) {
					c->dedup_suppressed++;
					return 0;
				}
				if (match_idx < 0)
					match_idx = (int)i;
			}
		}
		if (match_idx >= 0) {
			u32 slot = (u32)match_idx & DIJUN_REKERNEL_COOLDOWN_MASK;

			c->cd[slot].last_ns = now_ns;
		} else {
			u32 slot = c->cd_next & DIJUN_REKERNEL_COOLDOWN_MASK;

			c->cd[slot].target_pid = target_pid;
			c->cd[slot].last_ns = now_ns;
			c->cd_next = (slot + 1U) & DIJUN_REKERNEL_COOLDOWN_MASK;
		}
	}

	if (c->count >= DIJUN_REKERNEL_RING_CAP) {
		/* Drop oldest event to keep newest wakeup fresh, never block! */
		c->tail = (c->tail + 1U) & DIJUN_REKERNEL_RING_MASK;
		c->count--;
		c->ring_overflows++;
	}

	{
		u32 head_idx = c->head & DIJUN_REKERNEL_RING_MASK;

		ev = &c->ring[head_idx];
		ev->caller_pid = caller_pid;
		ev->caller_uid = caller_uid;
		ev->target_pid = target_pid;
		ev->target_uid = target_uid;
		ev->node_debug_id = node_debug_id;
		ev->flags = DIJUN_REKERNEL_FLAG_FROZEN |
			    (is_async ? DIJUN_REKERNEL_FLAG_ONEWAY : 0U) |
			    (synthetic ? DIJUN_REKERNEL_FLAG_SYNTHETIC : 0U);
		ev->timestamp_ns = now_ns;

		c->head = (head_idx + 1U) & DIJUN_REKERNEL_RING_MASK;
	}
	c->count++;
	c->events_emitted++;
	if (is_async)
		c->async_wakeups++;
	else
		c->sync_wakeups++;
	return 1;
}

static inline u32 dijun_rekernel_pending_count(const struct dijun_rekernel_core *c)
{
	if (!c)
		return 0U;
	return c->count + (c->has_requeue_stash ? 1U : 0U);
}

static inline bool dijun_rekernel_peek_event(
	const struct dijun_rekernel_core *c,
	struct dijun_rekernel_event *out)
{
	u32 tail_idx;

	if (!c || !out)
		return false;
	if (c->has_requeue_stash) {
		*out = c->requeue_stash;
		return true;
	}
	if (c->count == 0U)
		return false;
	tail_idx = c->tail & DIJUN_REKERNEL_RING_MASK;
	*out = c->ring[tail_idx];
	return true;
}

static inline bool dijun_rekernel_pop_event(
	struct dijun_rekernel_core *c,
	struct dijun_rekernel_event *out)
{
	u32 tail_idx;

	if (!c || !out)
		return false;
	if (c->has_requeue_stash) {
		*out = c->requeue_stash;
		c->has_requeue_stash = false;
		return true;
	}
	if (c->count == 0U)
		return false;
	tail_idx = c->tail & DIJUN_REKERNEL_RING_MASK;
	*out = c->ring[tail_idx];
	c->tail = (tail_idx + 1U) & DIJUN_REKERNEL_RING_MASK;
	c->count--;
	return true;
}

/*
 * Requeue a popped event back to the front (e.g. after copy_to_user -EFAULT).
 * Preserves the event in a dedicated single-slot requeue_stash if concurrent
 * production filled the ring to capacity; returns false and increments
 * requeue_drops only if both the ring and stash are simultaneously full.
 */
static inline bool dijun_rekernel_push_front_event(
	struct dijun_rekernel_core *c,
	const struct dijun_rekernel_event *ev)
{
	u32 prev_idx;

	if (!c || !ev)
		return false;
	if (c->count < DIJUN_REKERNEL_RING_CAP) {
		prev_idx = (c->tail - 1U) & DIJUN_REKERNEL_RING_MASK;
		if (c->has_requeue_stash) {
			c->ring[prev_idx] = c->requeue_stash;
			c->tail = prev_idx;
			c->count++;
			c->requeue_stash = *ev;
		} else {
			c->ring[prev_idx] = *ev;
			c->tail = prev_idx;
			c->count++;
		}
		return true;
	}
	if (!c->has_requeue_stash) {
		c->requeue_stash = *ev;
		c->has_requeue_stash = true;
		return true;
	}
	c->requeue_drops++;
	return false;
}

static inline int dijun_rekernel_format_nl_msg(
	const struct dijun_rekernel_event *ev,
	char *buf,
	size_t cap)
{
	int oneway;

	if (!ev || !buf || cap < 64U)
		return -EINVAL;
	if (ev->flags & DIJUN_REKERNEL_FLAG_SIGNAL) {
		return snprintf(buf, cap,
				"type=Signal,signal=%d,from_pid=%d,from=%u,target_pid=%d,target=%u;",
				ev->node_debug_id, ev->caller_pid, ev->caller_uid, ev->target_pid, ev->target_uid);
	}
	oneway = (ev->flags & DIJUN_REKERNEL_FLAG_ONEWAY) ? 1 : 0;
	return snprintf(buf, cap,
			"type=Binder,bindertype=transaction,oneway=%d,from_pid=%d,from=%u,target_pid=%d,target=%u;",
			oneway, ev->caller_pid, ev->caller_uid, ev->target_pid, ev->target_uid);
}

#endif /* DIJUN_REKERNEL_HMOS_H */
