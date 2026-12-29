/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * dijun_hmos_dubai.h - Verified HongMeng 1.13.0 / libdh-linux.so.6.6.127-oh
 * read-only /dev/dubai observability bridge ABI and pure-C helpers.
 *
 * Byte-verified provenance (zero invented values, zero hardware reg access):
 *   - libdh-linux.so.6.6.127-oh dubai_ioctl @ 0x14b8928 jump table @ 0x2aab762
 *     dispatching on type = (cmd >> 8) & 0xff (0x00..0x0c):
 *       0x00 display  (0x40010001, 0x80080003, 0x80080004, 0x40010005, 0xc3900007)
 *       0x01 cpu      (0x40010101, 0x40080102, 0x80010103, 0x40040103, 0x40040104,
 *                      0x80080105, 0x80080106, 0x80080107)
 *       0x02 gpu      (0x40010201, 0x81e40202)
 *       0x04 battery  (0xc0200401)
 *       0x06 sr       (0x40080601)
 *       0x07 misc     (0x40010701, 0x40080701, 0x40080702, 0x40080703,
 *                      0x40010704, 0x40080705)
 *       0x08 ddr      (0x80040801, 0x80040802, 0x80040803, 0x80040804)
 *       0x0a noop     (returns 0; CIL allowx 0xa01..0xa02)
 *       0x0b mem      (0x80080b01..0x80080b05)
 *       0x0c driver   (0x8d000c01, 0x80040c02, 0x80f00c03)
 *   - Donor .130 CIL: allow hiview dev_dubai (chr_file (ioctl open read))
 *   - Donor .130 xpower.cfg: chown root hiview /dev/dubai
 */
#ifndef DIJUN_HMOS_DUBAI_H
#define DIJUN_HMOS_DUBAI_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/types.h>
#define DIJUN_DUBAI_SNPRINTF scnprintf
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#if !defined(_LINUX_TYPES_H) && !defined(__LINUX_TYPES_H)
typedef int32_t  s32;
typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
#endif
#define DIJUN_DUBAI_SNPRINTF snprintf
#endif

#define DIJUN_UID_ROOT                  0U
#define DIJUN_UID_SYSTEM                1000U
#define DIJUN_UID_HIVIEW                1201U
#define DIJUN_DUBAI_MAX_CPU_SLOTS       8U
#define DIJUN_DUBAI_CPU_INST_STRIDE     12U

/* Verified display subsystem ioctls (type 0x00) */
#define DUBAI_IOC_DISPLAY_ENABLE        0x40010001U
#define DUBAI_IOC_DISPLAY_STAT_A        0x80080003U
#define DUBAI_IOC_DISPLAY_STAT_B        0x80080004U
#define DUBAI_IOC_DISPLAY_CTRL          0x40010005U
#define DUBAI_IOC_DISPLAY_BRIGHTNESS    0xc3900007U

/* Verified CPU subsystem ioctls (type 0x01) */
#define DUBAI_IOC_CPU_ENABLE            0x40010101U
#define DUBAI_IOC_CPU_PROC_STAT         0x40080102U
#define DUBAI_IOC_CPU_GET_ENABLE        0x80010103U
#define DUBAI_IOC_CPU_SET_CFG           0x40040103U
#define DUBAI_IOC_CPU_DECOMPOSED_UPDATE 0x40040104U
#define DUBAI_IOC_CPU_RESERVED_05       0x80080105U
#define DUBAI_IOC_CPU_TOTAL_INST        0x80080106U
#define DUBAI_IOC_CPU_TOTAL_LOAD        0x80080107U

/* Verified GPU subsystem ioctls (type 0x02) */
#define DUBAI_IOC_GPU_ENABLE            0x40010201U
#define DUBAI_IOC_GPU_INFO              0x81e40202U

/* Verified battery subsystem ioctl (type 0x04) */
#define DUBAI_IOC_BATTERY_PROP          0xc0200401U

/* Verified suspend/resume wakeup ioctl (type 0x06) */
#define DUBAI_IOC_SR_WS_LASTING_NAME    0x40080601U

/* Verified misc subsystem ioctls (type 0x07) */
#define DUBAI_IOC_MISC_LOG_ENABLE       0x40010701U
#define DUBAI_IOC_MISC_LOG_A            0x40080701U
#define DUBAI_IOC_MISC_LOG_B            0x40080702U
#define DUBAI_IOC_MISC_LOG_C            0x40080703U
#define DUBAI_IOC_MISC_BINDER_ENABLE    0x40010704U
#define DUBAI_IOC_MISC_LOG_D            0x40080705U

/* Verified DDR subsystem ioctls (type 0x08) */
#define DUBAI_IOC_DDR_FREQ_CNT          0x80040801U
#define DUBAI_IOC_DDR_TIME_IN_STATE     0x80040802U
#define DUBAI_IOC_DDR_IP_CNT            0x80040803U
#define DUBAI_IOC_DDR_IP_STATS          0x80040804U

/* Verified memory subsystem ioctls (type 0x0b) */
#define DUBAI_IOC_MEM_PROC_STAT         0x80080b01U
#define DUBAI_IOC_MEM_RECLAIM           0x80080b02U
#define DUBAI_IOC_MEM_DETAIL            0x80080b03U
#define DUBAI_IOC_MEM_PAGE              0x80080b04U
#define DUBAI_IOC_MEM_RECLAIM_DETAIL    0x80080b05U

/* Verified driver IO subsystem ioctls (type 0x0c) */
#define DUBAI_IOC_DRV_IO_PER_PROC       0x8d000c01U
#define DUBAI_IOC_DRV_IO_SEND_CMD       0x80040c02U
#define DUBAI_IOC_DRV_ABNORMAL_IO       0x80f00c03U

struct dijun_dubai_cpu_inst_entry {
	u64 value;
	u32 reserved;
} __attribute__((packed));

struct dijun_dubai_battery_req {
	s32 cmd;
	s32 value;
	u8  reserved[24];
};

struct dijun_dubai_sample {
	u32 online_cpus;
	u32 possible_cpus;
	u64 total_cpu_busy_ns;
	u64 total_cpu_idle_ns;
	u64 wakeup_total;
	u64 wakeup_active;
	u64 mem_total_kb;
	u64 mem_avail_kb;
	u32 proc_count;
	u32 battery_present;
	s32 battery_capacity;
	s32 battery_voltage_uv;
	s32 battery_current_ua;
	s32 battery_temp_mc;
};

_Static_assert(sizeof(struct dijun_dubai_cpu_inst_entry) == 12U,
	       "dubai cpu inst entry must be 12 bytes");
_Static_assert(sizeof(struct dijun_dubai_battery_req) == 32U,
	       "dubai battery req must be 32 bytes");
_Static_assert(DUBAI_IOC_CPU_TOTAL_INST == 0x80080106U,
	       "DUBAI_IOC_CPU_TOTAL_INST mismatch");
_Static_assert(_IOC_SIZE(DUBAI_IOC_CPU_TOTAL_INST) == 8U,
	       "DUBAI_IOC_CPU_TOTAL_INST _IOC_SIZE must be 8 bytes");
_Static_assert(DUBAI_IOC_CPU_TOTAL_LOAD == 0x80080107U,
	       "DUBAI_IOC_CPU_TOTAL_LOAD mismatch");
_Static_assert(DUBAI_IOC_BATTERY_PROP == 0xc0200401U,
	       "DUBAI_IOC_BATTERY_PROP mismatch");
_Static_assert(DUBAI_IOC_SR_WS_LASTING_NAME == 0x40080601U,
	       "DUBAI_IOC_SR_WS_LASTING_NAME mismatch");
_Static_assert(DUBAI_IOC_MEM_RECLAIM == 0x80080b02U,
	       "DUBAI_IOC_MEM_RECLAIM mismatch");

static inline bool dijun_dubai_access_allowed(u32 euid,
					      u32 egid,
					      bool has_cap_sys_admin,
					      bool has_cap_syslog)
{
	return (euid == DIJUN_UID_ROOT ||
		euid == DIJUN_UID_SYSTEM ||
		euid == DIJUN_UID_HIVIEW ||
		egid == DIJUN_UID_HIVIEW ||
		has_cap_sys_admin ||
		has_cap_syslog);
}

static inline bool dijun_dubai_decomposed_size_valid(u32 sz)
{
	/* Matches libdh-linux.so dubai_ioctl_cpu 0x104: 52B stride, 52 <= sz <= 520 */
	return sz >= 52U && sz <= 520U && (sz % 52U) == 0U;
}

static inline u32 dijun_dubai_ioc_type(unsigned int cmd)
{
	return (cmd >> 8) & 0xffU;
}

/*
 * Dispatch policy for /dev/dubai CPU subsystem (type 0x01).
 * DUBAI_IOC_CPU_TOTAL_INST (0x80080106, _IOC_SIZE == 8) honestly returns
 * -EOPNOTSUPP with zero bytes copied: never fabricate PMU instruction counts
 * and never copy > _IOC_SIZE(cmd) bytes into an 8-byte caller buffer.
 */
static inline int dijun_dubai_cpu_cmd_dispatch_policy(unsigned int cmd,
						      size_t *out_copy_bytes)
{
	if (out_copy_bytes)
		*out_copy_bytes = 0U;
	switch (cmd) {
	case DUBAI_IOC_CPU_GET_ENABLE:
		if (out_copy_bytes)
			*out_copy_bytes = sizeof(u8);
		return 0;
	case DUBAI_IOC_CPU_TOTAL_LOAD:
		if (out_copy_bytes)
			*out_copy_bytes = sizeof(u64);
		return 0;
	case DUBAI_IOC_CPU_DECOMPOSED_UPDATE:
		if (out_copy_bytes)
			*out_copy_bytes = sizeof(u32);
		return -EOPNOTSUPP;
	case DUBAI_IOC_CPU_ENABLE:
	case DUBAI_IOC_CPU_PROC_STAT:
	case DUBAI_IOC_CPU_SET_CFG:
	case DUBAI_IOC_CPU_RESERVED_05:
	case DUBAI_IOC_CPU_TOTAL_INST:
		return -EOPNOTSUPP;
	default:
		return -EINVAL;
	}
}

static inline size_t dijun_dubai_format_summary(const struct dijun_dubai_sample *s,
						char *out,
						size_t cap)
{
	int n;

	if (!s || !out || cap == 0U)
		return 0U;
	n = DIJUN_DUBAI_SNPRINTF(
		out, cap,
		"mode=readonly\n"
		"hw_reg_access=disabled\n"
		"online_cpus=%u\n"
		"possible_cpus=%u\n"
		"total_cpu_busy_ns=%llu\n"
		"total_cpu_idle_ns=%llu\n"
		"wakeup_total=%llu\n"
		"wakeup_active=%llu\n"
		"mem_total_kb=%llu\n"
		"mem_avail_kb=%llu\n"
		"proc_count=%u\n"
		"battery_present=%u\n"
		"battery_capacity=%d\n"
		"battery_voltage_uv=%d\n"
		"battery_current_ua=%d\n"
		"battery_temp_mc=%d\n",
		s->online_cpus,
		s->possible_cpus,
		(unsigned long long)s->total_cpu_busy_ns,
		(unsigned long long)s->total_cpu_idle_ns,
		(unsigned long long)s->wakeup_total,
		(unsigned long long)s->wakeup_active,
		(unsigned long long)s->mem_total_kb,
		(unsigned long long)s->mem_avail_kb,
		s->proc_count,
		s->battery_present,
		s->battery_capacity,
		s->battery_voltage_uv,
		s->battery_current_ua,
		s->battery_temp_mc);
	if (n < 0)
		return 0U;
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

#endif /* DIJUN_HMOS_DUBAI_H */
