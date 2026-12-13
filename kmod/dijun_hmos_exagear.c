// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_exagear.c - HarmonyOS /dev/exagear cross-architecture 32-bit
 * memory layout acceleration module for Xiaomi 15S Pro (XRING O1 / 6.18.32-4k).
 *
 * Implements SGT-AL10 6.1.0 vfs_dev_exagear.h & intapi/mem/exagear.h:
 *   - /dev/exagear miscdevice (MISC_DYNAMIC_MINOR, mode 0666)
 *   - __EXAGEAR32_GET_VERSION ('e', 0xa0): returns ABI {major=1, minor=0}
 *   - __EXAGEAR32_SET_MM      ('e', 0xa1): strictly validates all 13 u64 fields
 *     against [min_user_addr, TASK_SIZE] and updates permitted current->mm
 *     layout fields atomically under mmap_write_lock_killable(mm) + arg_lock
 *   - __EXAGEAR32_SET_MMAP_BASE ('e', 0xa2): configures 32-bit guest mmap_base
 *   - __EXAGEAR_GET_CPUS_TYPE ('e', 0xa7): reports online symmetric/asymmetric
 *     CPU bitmasks on XRING O1 10-core topology
 */
#include <linux/atomic.h>
#include <linux/compat.h>
#include <linux/compiler.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

#include "dijun_hmos_exagear.h"

static ulong min_user_addr = DIJUN_EXAGEAR_DEFAULT_MIN_ADDR;
module_param(min_user_addr, ulong, 0644);
MODULE_PARM_DESC(min_user_addr,
		 "Minimum valid user address accepted by __EXAGEAR32_SET_MM (default 0x1000)");

static atomic64_t g_exagear_set_mm_ok = ATOMIC64_INIT(0);
static atomic64_t g_exagear_set_mm_rejected = ATOMIC64_INIT(0);
static bool g_exagear_registered;

static int dijun_exagear_open(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static long dijun_exagear_ioctl_get_version(void __user *uarg)
{
	struct exagear32_abi_version ver = {
		.major = DIJUN_EXAGEAR_ABI_MAJOR,
		.minor = DIJUN_EXAGEAR_ABI_MINOR,
	};

	if (!uarg)
		return -EFAULT;
	if (copy_to_user(uarg, &ver, sizeof(ver)) != 0UL)
		return -EFAULT;
	return 0;
}

static long dijun_exagear_ioctl_set_mm(const void __user *uarg)
{
	struct mm_struct *mm = current->mm;
	struct exagear32_mm *req;
	unsigned long *kauxv = NULL;
	u64 task_limit;
	u64 min_limit;
	u64 max_auxv_bytes;
	int rc;

	if (!uarg) {
		atomic64_inc(&g_exagear_set_mm_rejected);
		return -EFAULT;
	}
	if (!mm) {
		atomic64_inc(&g_exagear_set_mm_rejected);
		return -EINVAL;
	}

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, uarg, sizeof(*req)) != 0UL) {
		kfree(req);
		atomic64_inc(&g_exagear_set_mm_rejected);
		return -EFAULT;
	}

	task_limit = mm->task_size ? min_t(u64, (u64)TASK_SIZE, (u64)mm->task_size)
				   : (u64)TASK_SIZE;
	min_limit = max_t(u64, (u64)PAGE_SIZE, (u64)READ_ONCE(min_user_addr));
	max_auxv_bytes = sizeof(mm->saved_auxv) - 2ULL * sizeof(unsigned long);

	rc = dijun_exagear_validate_mm(req, min_limit, task_limit, max_auxv_bytes);
	if (rc != 0) {
		kfree(req);
		atomic64_inc(&g_exagear_set_mm_rejected);
		return rc;
	}

	if (req->auxv_size > 0ULL) {
		kauxv = kzalloc(sizeof(mm->saved_auxv), GFP_KERNEL);
		if (!kauxv) {
			kfree(req);
			return -ENOMEM;
		}
		if (copy_from_user(kauxv,
				   (const void __user *)(uintptr_t)req->auxv,
				   (size_t)req->auxv_size) != 0UL) {
			kfree(kauxv);
			kfree(req);
			atomic64_inc(&g_exagear_set_mm_rejected);
			return -EFAULT;
		}
	}

	rc = mmap_write_lock_killable(mm);
	if (rc != 0) {
		kfree(kauxv);
		kfree(req);
		return rc;
	}

	spin_lock(&mm->arg_lock);
	mm->start_code  = (unsigned long)req->start_code;
	mm->end_code    = (unsigned long)req->end_code;
	mm->start_data  = (unsigned long)req->start_data;
	mm->end_data    = (unsigned long)req->end_data;
	mm->start_brk   = (unsigned long)req->start_brk;
	mm->brk         = (unsigned long)req->brk;
	mm->start_stack = (unsigned long)req->start_stack;
	mm->arg_start   = (unsigned long)req->arg_start;
	mm->arg_end     = (unsigned long)req->arg_end;
	mm->env_start   = (unsigned long)req->env_start;
	mm->env_end     = (unsigned long)req->env_end;
	if (kauxv)
		memcpy(mm->saved_auxv, kauxv, sizeof(mm->saved_auxv));
	spin_unlock(&mm->arg_lock);

	mmap_write_unlock(mm);

	kfree(kauxv);
	kfree(req);
	atomic64_inc(&g_exagear_set_mm_ok);
	return 0;
}

static long dijun_exagear_ioctl_set_mmap_base(void)
{
	struct mm_struct *mm = current->mm;
	u64 task_limit;
	u64 min_limit;
	u64 new_base = 0ULL;
	int rc;

	if (!mm)
		return -EINVAL;

	task_limit = mm->task_size ? min_t(u64, (u64)TASK_SIZE, (u64)mm->task_size)
				   : (u64)TASK_SIZE;
	min_limit = max_t(u64, (u64)PAGE_SIZE, (u64)READ_ONCE(min_user_addr));

	rc = dijun_exagear_calc_32bit_mmap_base(task_limit, min_limit, &new_base);
	if (rc != 0)
		return rc;

	rc = mmap_write_lock_killable(mm);
	if (rc != 0)
		return rc;

	mm->mmap_base = (unsigned long)new_base;
	mmap_write_unlock(mm);
	return 0;
}

static long dijun_exagear_ioctl_get_cpus_type(void __user *uarg)
{
	struct exagear_cpus_type info = { 0, 0 };
	u64 online_mask = 0ULL;
	unsigned int cpu;

	if (!uarg)
		return -EFAULT;

	for_each_online_cpu(cpu) {
		if (cpu < 64U)
			online_mask |= (1ULL << cpu);
	}
	/*
	 * XRING O1 10-core big.LITTLE/tri-cluster layout:
	 * CPU 2..7 (Cortex-A725) form the primary symmetric AArch32/AArch64
	 * mid/big pool; remaining online cores are exposed in asym_cpus.
	 */
	info.sym_cpus = online_mask & 0xFCULL;
	if (info.sym_cpus == 0ULL)
		info.sym_cpus = online_mask;
	info.asym_cpus = online_mask & ~info.sym_cpus;

	if (copy_to_user(uarg, &info, sizeof(info)) != 0UL)
		return -EFAULT;
	return 0;
}

static long dijun_exagear_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)(uintptr_t)arg;

	(void)file;
	switch (cmd) {
	case __EXAGEAR32_GET_VERSION:
		return dijun_exagear_ioctl_get_version(uarg);
	case __EXAGEAR32_SET_MM:
		return dijun_exagear_ioctl_set_mm(uarg);
	case __EXAGEAR32_SET_MMAP_BASE:
		return dijun_exagear_ioctl_set_mmap_base();
	case __EXAGEAR_GET_CPUS_TYPE:
		return dijun_exagear_ioctl_get_cpus_type(uarg);
	case __EXAGEAR32_SET_TLS:
	case __EXAGEAR32_GET_SC_PAGE:
	case __EXAGEAR32_PIN_OPT_CODE:
	case __EXAGEAR32_UNPIN_OPT_CODE:
		return -EOPNOTSUPP;
	default:
		return -ENOTTY;
	}
}

#ifdef CONFIG_COMPAT
static long dijun_exagear_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	if (cmd == __EXAGEAR32_SET_MMAP_BASE)
		return dijun_exagear_ioctl(file, cmd, 0UL);
	return dijun_exagear_ioctl(file, cmd, (unsigned long)compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_exagear_compat_ioctl dijun_exagear_ioctl
#endif

static const struct file_operations g_exagear_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_exagear_open,
	.unlocked_ioctl = dijun_exagear_ioctl,
	.compat_ioctl   = dijun_exagear_compat_ioctl,
	.llseek         = noop_llseek,
};

static struct miscdevice g_exagear_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "exagear",
	.fops  = &g_exagear_fops,
	.mode  = 0660,
};

static int __init dijun_hmos_exagear_init(void)
{
	int rc;

	g_exagear_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_exagear_misc);
	if (rc != 0)
		return rc;

	g_exagear_registered = true;
	pr_info("dijun_hmos_exagear: loaded (/dev/exagear minor=%d, abi=%u.%u)\n",
		g_exagear_misc.minor,
		DIJUN_EXAGEAR_ABI_MAJOR,
		DIJUN_EXAGEAR_ABI_MINOR);
	return 0;
}

static void __exit dijun_hmos_exagear_exit(void)
{
	if (g_exagear_registered) {
		misc_deregister(&g_exagear_misc);
		g_exagear_registered = false;
	}
	pr_info("dijun_hmos_exagear: unloaded (set_mm_ok=%lld, rejected=%lld)\n",
		(long long)atomic64_read(&g_exagear_set_mm_ok),
		(long long)atomic64_read(&g_exagear_set_mm_rejected));
}

module_init(dijun_hmos_exagear_init);
module_exit(dijun_hmos_exagear_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("HarmonyOS /dev/exagear cross-architecture memory layout acceleration module");
MODULE_VERSION("1.1-opt4");
