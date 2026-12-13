/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * dijun_hmos_exagear.h - HarmonyOS /dev/exagear cross-architecture 32-bit
 * memory layout acceleration contract and pure-C boundary validator.
 *
 * Authoritative contract sources:
 *   1. Huawei Mate 80 Pro Max (SGT-AL10 6.1.0) & HongMeng-Kernel (27e982ff)
 *      vfs_dev_exagear.h and sysmgr/include/intapi/mem/exagear.h
 *   2. Donor 207.0.0.115 SELinux system_common.cil ioctl allowx 0x65a0..0x65a7
 *
 * Dual-mode header: compiles cleanly in both Linux 6.18 kernel space and
 * host/OHOS C11 userspace unit tests.
 */
#ifndef DIJUN_HMOS_EXAGEAR_H
#define DIJUN_HMOS_EXAGEAR_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#if !defined(_LINUX_TYPES_H) && !defined(__LINUX_TYPES_H)
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif
#endif

#define __EXAGEAR32_IOCTL_BASE          'e'

#define DIJUN_EXAGEAR_ABI_MAJOR         1U
#define DIJUN_EXAGEAR_ABI_MINOR         0U
#define DIJUN_EXAGEAR_DEFAULT_MIN_ADDR  0x00001000ULL
#define DIJUN_EXAGEAR_MMAP32_MIN_ADDR   0x10000000ULL
#define DIJUN_EXAGEAR_MMAP32_DEF_BASE   0xE0000000ULL
#define DIJUN_EXAGEAR_MMAP32_LIMIT      0xFFFF0000ULL

struct exagear32_abi_version {
	__u16 major;
	__u16 minor;
};

struct exagear32_mm {
	__u64 start_code;
	__u64 end_code;
	__u64 start_data;
	__u64 end_data;
	__u64 start_brk;
	__u64 brk;
	__u64 start_stack;
	__u64 arg_start;
	__u64 arg_end;
	__u64 env_start;
	__u64 env_end;
	__u64 auxv;
	__u64 auxv_size;
};

struct exagear_opt_pin_range {
	__u64 start;
	__u64 len;
};

struct exagear_cpus_type {
	__u64 sym_cpus;
	__u64 asym_cpus;
};

#define __EXAGEAR32_GET_VERSION   _IOR(__EXAGEAR32_IOCTL_BASE, 0xa0, struct exagear32_abi_version)
#define __EXAGEAR32_SET_MM        _IOW(__EXAGEAR32_IOCTL_BASE, 0xa1, struct exagear32_mm)
#define __EXAGEAR32_SET_MMAP_BASE _IO(__EXAGEAR32_IOCTL_BASE, 0xa2)
#define __EXAGEAR32_SET_TLS       _IOW(__EXAGEAR32_IOCTL_BASE, 0xa3, __u64)
#define __EXAGEAR32_GET_SC_PAGE   _IOR(__EXAGEAR32_IOCTL_BASE, 0xa4, __u64)
#define __EXAGEAR32_PIN_OPT_CODE  _IOW(__EXAGEAR32_IOCTL_BASE, 0xa5, struct exagear_opt_pin_range)
#define __EXAGEAR32_UNPIN_OPT_CODE _IOW(__EXAGEAR32_IOCTL_BASE, 0xa6, struct exagear_opt_pin_range)
#define __EXAGEAR_GET_CPUS_TYPE   _IOR(__EXAGEAR32_IOCTL_BASE, 0xa7, struct exagear_cpus_type)

_Static_assert(sizeof(struct exagear32_abi_version) == 4U,
	       "exagear32_abi_version must be 4 bytes");
_Static_assert(sizeof(struct exagear32_mm) == 104U,
	       "exagear32_mm must be 104 bytes (13 x u64)");
_Static_assert(sizeof(struct exagear_cpus_type) == 16U,
	       "exagear_cpus_type must be 16 bytes");
_Static_assert(__EXAGEAR32_GET_VERSION == 0x800465a0U,
	       "__EXAGEAR32_GET_VERSION ioctl mismatch");
_Static_assert(__EXAGEAR32_SET_MM == 0x406865a1U,
	       "__EXAGEAR32_SET_MM ioctl mismatch");
_Static_assert(__EXAGEAR32_SET_MMAP_BASE == 0x000065a2U,
	       "__EXAGEAR32_SET_MMAP_BASE ioctl mismatch");
_Static_assert(__EXAGEAR_GET_CPUS_TYPE == 0x801065a7U,
	       "__EXAGEAR_GET_CPUS_TYPE ioctl mismatch");

static inline bool dijun_exagear_addr_valid(__u64 addr,
					    __u64 min_addr,
					    __u64 max_addr,
					    bool allow_end_eq_max)
{
	if (addr < min_addr)
		return false;
	if (allow_end_eq_max)
		return addr <= max_addr;
	return addr < max_addr;
}

/*
 * Validates all 13 fields of struct exagear32_mm before acquiring mmap_lock:
 *   1. All 11 segment/stack/arg/env addresses lie within [min_addr, max_addr]
 *      (start addresses strictly < max_addr).
 *   2. Monotonic bounds: start_code <= end_code, start_data <= end_data,
 *      start_brk <= brk, arg_start <= arg_end, env_start <= env_end.
 *   3. auxv / auxv_size overflow-safe validation:
 *      - auxv_size == 0 allows auxv == 0 or valid user pointer;
 *      - auxv_size > 0 requires 8-byte pair alignment, auxv_size <= max_auxv_bytes,
 *        auxv >= min_addr, and overflow-free (auxv + auxv_size) <= max_addr.
 */
static inline int dijun_exagear_validate_mm(const struct exagear32_mm *req,
					    __u64 min_addr,
					    __u64 max_addr,
					    __u64 max_auxv_bytes)
{
	if (!req || min_addr == 0ULL || max_addr <= min_addr || max_auxv_bytes < 8ULL)
		return -EINVAL;

	if (!dijun_exagear_addr_valid(req->start_code, min_addr, max_addr, false) ||
	    !dijun_exagear_addr_valid(req->end_code, min_addr, max_addr, true) ||
	    !dijun_exagear_addr_valid(req->start_data, min_addr, max_addr, false) ||
	    !dijun_exagear_addr_valid(req->end_data, min_addr, max_addr, true) ||
	    !dijun_exagear_addr_valid(req->start_brk, min_addr, max_addr, false) ||
	    !dijun_exagear_addr_valid(req->brk, min_addr, max_addr, true) ||
	    !dijun_exagear_addr_valid(req->start_stack, min_addr, max_addr, false) ||
	    !dijun_exagear_addr_valid(req->arg_start, min_addr, max_addr, false) ||
	    !dijun_exagear_addr_valid(req->arg_end, min_addr, max_addr, true) ||
	    !dijun_exagear_addr_valid(req->env_start, min_addr, max_addr, false) ||
	    !dijun_exagear_addr_valid(req->env_end, min_addr, max_addr, true))
		return -EINVAL;

	if (req->start_code > req->end_code ||
	    req->start_data > req->end_data ||
	    req->start_brk > req->brk ||
	    req->arg_start > req->arg_end ||
	    req->env_start > req->env_end)
		return -EINVAL;

	if (req->auxv_size == 0ULL) {
		if (req->auxv != 0ULL &&
		    !dijun_exagear_addr_valid(req->auxv, min_addr, max_addr, true))
			return -EINVAL;
		return 0;
	}

	if (!dijun_exagear_addr_valid(req->auxv, min_addr, max_addr, false))
		return -EINVAL;
	if ((req->auxv_size & 0x7ULL) != 0ULL)
		return -EINVAL;
	if (req->auxv_size > max_auxv_bytes)
		return -EINVAL;
	if (req->auxv > max_addr - req->auxv_size)
		return -EINVAL;

	return 0;
}

static inline int dijun_exagear_calc_32bit_mmap_base(__u64 task_limit,
						     __u64 min_addr,
						     __u64 *out_base)
{
	__u64 floor_addr;
	__u64 ceil_addr;
	__u64 chosen;

	if (!out_base || min_addr == 0ULL || task_limit <= min_addr)
		return -EINVAL;

	floor_addr = min_addr > DIJUN_EXAGEAR_MMAP32_MIN_ADDR
			     ? min_addr
			     : DIJUN_EXAGEAR_MMAP32_MIN_ADDR;
	ceil_addr = task_limit < DIJUN_EXAGEAR_MMAP32_LIMIT
			    ? task_limit
			    : DIJUN_EXAGEAR_MMAP32_LIMIT;
	ceil_addr &= ~0xFFFULL;
	if (ceil_addr <= floor_addr)
		return -EINVAL;

	chosen = DIJUN_EXAGEAR_MMAP32_DEF_BASE;
	if (chosen > ceil_addr)
		chosen = ceil_addr;
	if (chosen < floor_addr)
		chosen = floor_addr;
	chosen &= ~0xFFFULL;

	*out_base = chosen;
	return 0;
}

#endif /* DIJUN_HMOS_EXAGEAR_H */
