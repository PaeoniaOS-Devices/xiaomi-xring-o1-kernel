/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_hmos_ucollection.h - HarmonyOS /dev/ucollection unified performance
 * collection UAPI and portable validators for Linux 6.18.67-4k (KMI-6).
 *
 * Byte-verified against HongMeng 1.13.0 sysmgr.elf:
 *   - dev_ucollection_ioctl @ 0x21a354 (requires _IOC_TYPE(cmd) == 0x00)
 *   - fill_thread_count     @ 0x21a9d0
 *   - collect_thread_item   @ 0x21ac0c (item size 0x30 = 48 B)
 *   - collect_one_process   @ 0x21b378 (header 0x18 + 1 * 0x30 = 0x48 = 72 B)
 *   - libucollection_utility.z.so & libthermal_aware_plugin.z.so call sites
 */
#ifndef DIJUN_HMOS_UCOLLECTION_H
#define DIJUN_HMOS_UCOLLECTION_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
#endif

#define DIJUN_UCOLL_MAGIC                0x00U
#define DIJUN_UCOLL_MAX_ITEMS_UAPI       0x10000U
#define DIJUN_UCOLL_KERNEL_MAX_ITEMS     4096U
#define DIJUN_UCOLL_COMM_LEN             16U

#define DIJUN_UCOLL_UID_ROOT             0U
#define DIJUN_UCOLL_UID_SYSTEM           1000U
#define DIJUN_UCOLL_UID_RESSCHED         1096U
#define DIJUN_UCOLL_UID_HIVIEW           1201U

/* 8-byte request/response for thread count queries (0x80080005 / 0x80080008) */
struct dijun_ucoll_thread_count_req {
	u32 pid;
	u32 thread_count;
};

/* 24-byte (0x18) collection header at user offset 0x00 */
struct dijun_ucoll_hdr {
	u32 reserved0;
	u32 max_count;
	u32 cur_count;
	u32 reserved1;
	u32 pid;
	u32 reserved2;
};

/* 48-byte (0x30) thread item from sysmgr.elf::collect_thread_item @ 0x21ac0c */
struct dijun_ucoll_thread_item {
	u32 tid;
	char comm[DIJUN_UCOLL_COMM_LEN];
	u32 pad;
	u64 utime_ms;
	u64 stime_ms;
	u64 runtime_us;
};

/* 48-byte (0x30) process item from sysmgr.elf::collect_one_process @ 0x21b378 */
struct dijun_ucoll_proc_item {
	u32 pid;
	u32 thread_count;
	u64 utime_ns;
	u64 stime_ns;
	u64 utime_ms;
	u64 stime_ms;
	u64 runtime_us;
};

/* 72-byte (0x48) combined single-process request/response buffer */
struct dijun_ucoll_one_proc_buf {
	struct dijun_ucoll_hdr hdr;
	struct dijun_ucoll_proc_item item;
};

/* Exact ioctl numbers verified from sysmgr.elf::dev_ucollection_ioctl @ 0x21a354 */
#define DIJUN_UCOLL_CMD_ALL_PROCESS      _IOR(DIJUN_UCOLL_MAGIC, 0x01, struct dijun_ucoll_hdr)
#define DIJUN_UCOLL_CMD_ONE_PROCESS      _IOR(DIJUN_UCOLL_MAGIC, 0x02, struct dijun_ucoll_hdr)
#define DIJUN_UCOLL_CMD_APP_PROCESS      _IOR(DIJUN_UCOLL_MAGIC, 0x03, struct dijun_ucoll_hdr)
#define DIJUN_UCOLL_CMD_PROC_COUNT       _IOR(DIJUN_UCOLL_MAGIC, 0x04, u32)
#define DIJUN_UCOLL_CMD_THREAD_COUNT     _IOR(DIJUN_UCOLL_MAGIC, 0x05, struct dijun_ucoll_thread_count_req)
#define DIJUN_UCOLL_CMD_APP_THREAD       _IOR(DIJUN_UCOLL_MAGIC, 0x06, struct dijun_ucoll_hdr)
#define DIJUN_UCOLL_CMD_ONE_THREAD       _IOR(DIJUN_UCOLL_MAGIC, 0x07, struct dijun_ucoll_hdr)
#define DIJUN_UCOLL_CMD_APP_THREAD_COUNT _IOR(DIJUN_UCOLL_MAGIC, 0x08, struct dijun_ucoll_thread_count_req)

_Static_assert(sizeof(struct dijun_ucoll_thread_count_req) == 0x08U,
	       "ucollection thread_count req must be 8 bytes");
_Static_assert(sizeof(struct dijun_ucoll_hdr) == 0x18U,
	       "ucollection header must be 24 bytes");
_Static_assert(offsetof(struct dijun_ucoll_hdr, max_count) == 0x04U,
	       "ucollection hdr.max_count offset must be 0x04");
_Static_assert(offsetof(struct dijun_ucoll_hdr, cur_count) == 0x08U,
	       "ucollection hdr.cur_count offset must be 0x08");
_Static_assert(offsetof(struct dijun_ucoll_hdr, pid) == 0x10U,
	       "ucollection hdr.pid offset must be 0x10");
_Static_assert(sizeof(struct dijun_ucoll_thread_item) == 0x30U,
	       "ucollection thread item must be 48 bytes");
_Static_assert(offsetof(struct dijun_ucoll_thread_item, comm) == 0x04U,
	       "ucollection thread item comm offset must be 0x04");
_Static_assert(offsetof(struct dijun_ucoll_thread_item, utime_ms) == 0x18U,
	       "ucollection thread item utime_ms offset must be 0x18");
_Static_assert(offsetof(struct dijun_ucoll_thread_item, stime_ms) == 0x20U,
	       "ucollection thread item stime_ms offset must be 0x20");
_Static_assert(offsetof(struct dijun_ucoll_thread_item, runtime_us) == 0x28U,
	       "ucollection thread item runtime_us offset must be 0x28");
_Static_assert(sizeof(struct dijun_ucoll_proc_item) == 0x30U,
	       "ucollection proc item must be 48 bytes");
_Static_assert(offsetof(struct dijun_ucoll_proc_item, thread_count) == 0x04U,
	       "ucollection proc item thread_count offset must be 0x04");
_Static_assert(offsetof(struct dijun_ucoll_proc_item, utime_ns) == 0x08U,
	       "ucollection proc item utime_ns offset must be 0x08");
_Static_assert(offsetof(struct dijun_ucoll_proc_item, stime_ns) == 0x10U,
	       "ucollection proc item stime_ns offset must be 0x10");
_Static_assert(offsetof(struct dijun_ucoll_proc_item, utime_ms) == 0x18U,
	       "ucollection proc item utime_ms offset must be 0x18");
_Static_assert(offsetof(struct dijun_ucoll_proc_item, stime_ms) == 0x20U,
	       "ucollection proc item stime_ms offset must be 0x20");
_Static_assert(offsetof(struct dijun_ucoll_proc_item, runtime_us) == 0x28U,
	       "ucollection proc item runtime_us offset must be 0x28");
_Static_assert(sizeof(struct dijun_ucoll_one_proc_buf) == 0x48U,
	       "ucollection one-process buffer must be 72 bytes");

_Static_assert(DIJUN_UCOLL_CMD_ALL_PROCESS == 0x80180001U, "cmd 0x80180001");
_Static_assert(DIJUN_UCOLL_CMD_ONE_PROCESS == 0x80180002U, "cmd 0x80180002");
_Static_assert(DIJUN_UCOLL_CMD_APP_PROCESS == 0x80180003U, "cmd 0x80180003");
_Static_assert(DIJUN_UCOLL_CMD_PROC_COUNT == 0x80040004U, "cmd 0x80040004");
_Static_assert(DIJUN_UCOLL_CMD_THREAD_COUNT == 0x80080005U, "cmd 0x80080005");
_Static_assert(DIJUN_UCOLL_CMD_APP_THREAD == 0x80180006U, "cmd 0x80180006");
_Static_assert(DIJUN_UCOLL_CMD_ONE_THREAD == 0x80180007U, "cmd 0x80180007");
_Static_assert(DIJUN_UCOLL_CMD_APP_THREAD_COUNT == 0x80080008U, "cmd 0x80080008");

struct dijun_ucoll_caller_ctx {
	u32 tgid;
	u32 euid;
	bool privileged;
};

static inline bool dijun_ucoll_is_priv_uid(u32 euid)
{
	return euid == DIJUN_UCOLL_UID_ROOT ||
	       euid == DIJUN_UCOLL_UID_SYSTEM ||
	       euid == DIJUN_UCOLL_UID_RESSCHED ||
	       euid == DIJUN_UCOLL_UID_HIVIEW;
}

static inline int dijun_ucoll_check_app_self(
	const struct dijun_ucoll_caller_ctx *caller, u32 target_pid)
{
	if (!caller || target_pid == 0U || target_pid > 0x7fffffffU)
		return -EINVAL;
	if (target_pid != caller->tgid)
		return -EPERM;
	return 0;
}

static inline int dijun_ucoll_check_cross_pid(
	const struct dijun_ucoll_caller_ctx *caller,
	u32 target_pid,
	u32 target_euid)
{
	if (!caller || target_pid == 0U || target_pid > 0x7fffffffU)
		return -EINVAL;
	if (caller->privileged || dijun_ucoll_is_priv_uid(caller->euid))
		return 0;
	if (target_pid == caller->tgid || target_euid == caller->euid)
		return 0;
	return -EPERM;
}

static inline u32 dijun_ucoll_normalize_max_count(u32 req_max, bool allow_zero)
{
	u32 cap = req_max;

	if (cap == 0U)
		return allow_zero ? 0U : 0U;
	if (cap > DIJUN_UCOLL_MAX_ITEMS_UAPI)
		cap = DIJUN_UCOLL_MAX_ITEMS_UAPI;
	if (cap > DIJUN_UCOLL_KERNEL_MAX_ITEMS)
		cap = DIJUN_UCOLL_KERNEL_MAX_ITEMS;
	return cap;
}

static inline void dijun_ucoll_fill_proc_item(
	struct dijun_ucoll_proc_item *out,
	u32 pid,
	u32 thread_count,
	u64 utime_ns,
	u64 stime_ns,
	u64 runtime_ns)
{
	memset(out, 0, sizeof(*out));
	out->pid = pid;
	out->thread_count = thread_count;
	out->utime_ns = utime_ns;
	out->stime_ns = stime_ns;
	/* Match sysmgr.elf 0x431bde82d7b634db >> 18 (/1e6) and 0x20c49ba5e353f7cf (/1e3). */
	out->utime_ms = utime_ns / 1000000ULL;
	out->stime_ms = stime_ns / 1000000ULL;
	out->runtime_us = runtime_ns / 1000ULL;
}

static inline void dijun_ucoll_fill_thread_item(
	struct dijun_ucoll_thread_item *out,
	u32 tid,
	const char *comm,
	u64 utime_ns,
	u64 stime_ns,
	u64 runtime_ns)
{
	size_t n;

	memset(out, 0, sizeof(*out));
	out->tid = tid;
	if (comm) {
		n = strnlen(comm, DIJUN_UCOLL_COMM_LEN - 1U);
		memcpy(out->comm, comm, n);
		out->comm[n] = '\0';
	}
	out->utime_ms = utime_ns / 1000000ULL;
	out->stime_ms = stime_ns / 1000000ULL;
	out->runtime_us = runtime_ns / 1000ULL;
}

static inline int dijun_ucoll_calc_payload_bytes(u32 item_count, size_t item_sz, size_t *out_bytes)
{
	size_t n;

	if (!out_bytes || item_sz == 0U || item_count > DIJUN_UCOLL_KERNEL_MAX_ITEMS)
		return -EINVAL;
	n = (size_t)item_count;
	if (n > ((size_t)-1) / item_sz)
		return -EOVERFLOW;
	*out_bytes = n * item_sz;
	return 0;
}

#endif /* DIJUN_HMOS_UCOLLECTION_H */
