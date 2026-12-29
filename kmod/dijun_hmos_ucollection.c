// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_ucollection.c - HarmonyOS /dev/ucollection unified performance
 * collection companion kernel module for Linux 6.18.67-4k (KMI-6).
 *
 * Uses strictly exported vmlinux-hmos-lts.symvers symbols and MISC_DYNAMIC_MINOR.
 * Zero task_struct layout mutation, zero KMI drift, RCU-safe traversal with
 * heap bounce buffers (never sleeps or copies to user under rcu_read_lock()).
 */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/cputime.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "dijun_hmos_ucollection.h"

static void dijun_ucoll_get_caller(struct dijun_ucoll_caller_ctx *out)
{
	out->tgid = (u32)task_tgid_vnr(current);
	out->euid = from_kuid_munged(&init_user_ns, current_euid());
	out->privileged = capable(CAP_SYS_PTRACE) || capable(CAP_SYS_ADMIN) ||
			  dijun_ucoll_is_priv_uid(out->euid);
}

static struct task_struct *dijun_ucoll_lookup_leader_rcu(u32 pid_val, u32 *out_euid)
{
	struct pid *pobj;
	struct task_struct *t;
	struct task_struct *leader;

	if (pid_val == 0U || pid_val > 0x7fffffffU)
		return NULL;
	pobj = find_vpid((int)pid_val);
	t = pobj ? pid_task(pobj, PIDTYPE_PID) : NULL;
	if (!t || (t->flags & PF_EXITING))
		return NULL;
	leader = t->group_leader;
	if (!leader || (leader->flags & PF_EXITING))
		return NULL;
	if (out_euid)
		*out_euid = from_kuid_munged(&init_user_ns, __task_cred(leader)->euid);
	return leader;
}

static int dijun_ucoll_handle_proc_count(void __user *uarg)
{
	struct task_struct *p;
	u32 count = 0U;

	rcu_read_lock();
	for_each_process(p) {
		if (!(p->flags & PF_EXITING) && task_tgid_vnr(p) > 0)
			count++;
	}
	rcu_read_unlock();

	if (copy_to_user(uarg, &count, sizeof(count)))
		return -EFAULT;
	return 0;
}

static int dijun_ucoll_handle_thread_count(
	const struct dijun_ucoll_caller_ctx *caller,
	bool app_self_only,
	void __user *uarg)
{
	struct dijun_ucoll_thread_count_req req;
	struct task_struct *leader;
	struct task_struct *t;
	u32 target_euid = 0U;
	u32 tcnt = 0U;
	int rc;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	if (app_self_only) {
		rc = dijun_ucoll_check_app_self(caller, req.pid);
		if (rc != 0)
			return rc;
	}

	rcu_read_lock();
	leader = dijun_ucoll_lookup_leader_rcu(req.pid, &target_euid);
	if (!leader) {
		rcu_read_unlock();
		return -ESRCH;
	}
	if (!app_self_only) {
		rc = dijun_ucoll_check_cross_pid(caller, req.pid, target_euid);
		if (rc != 0) {
			rcu_read_unlock();
			return rc;
		}
	}
	for_each_thread(leader, t) {
		if (!(t->flags & PF_EXITING))
			tcnt++;
	}
	rcu_read_unlock();

	req.thread_count = tcnt;
	if (copy_to_user(uarg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static void dijun_ucoll_sum_proc_rcu(
	struct task_struct *leader,
	u32 pid_val,
	struct dijun_ucoll_proc_item *item)
{
	struct task_struct *t;
	u32 tcnt = 0U;
	u64 utime_sum = 0ULL;
	u64 stime_sum = 0ULL;
	u64 rt_sum = 0ULL;

	for_each_thread(leader, t) {
		if (t->flags & PF_EXITING)
			continue;
		tcnt++;
		utime_sum += READ_ONCE(t->utime);
		stime_sum += READ_ONCE(t->stime);
		rt_sum += task_sched_runtime(t);
	}
	dijun_ucoll_fill_proc_item(item, pid_val, tcnt, utime_sum, stime_sum, rt_sum);
}

static int dijun_ucoll_handle_all_process(
	const struct dijun_ucoll_caller_ctx *caller,
	void __user *uarg)
{
	struct dijun_ucoll_hdr hdr;
	struct dijun_ucoll_proc_item *items;
	struct task_struct *p;
	size_t alloc_bytes = 0U;
	size_t copy_bytes = 0U;
	u32 cap;
	u32 written = 0U;
	int rc;

	if (copy_from_user(&hdr, uarg, sizeof(hdr)))
		return -EFAULT;
	/* Match sysmgr.elf @ 0x21a524: reset nonzero cur_count, clamp max_count. */
	hdr.cur_count = 0U;
	cap = dijun_ucoll_normalize_max_count(hdr.max_count, true);
	hdr.max_count = cap;
	if (cap == 0U) {
		if (copy_to_user(uarg, &hdr, sizeof(hdr)))
			return -EFAULT;
		return 0;
	}
	rc = dijun_ucoll_calc_payload_bytes(cap, sizeof(*items), &alloc_bytes);
	if (rc != 0)
		return rc;
	items = kvmalloc(alloc_bytes, GFP_KERNEL);
	if (!items)
		return -ENOMEM;

	rcu_read_lock();
	for_each_process(p) {
		int vpid;
		u32 target_euid;

		if (written >= cap)
			break;
		if (p->flags & PF_EXITING)
			continue;
		vpid = task_tgid_vnr(p);
		if (vpid <= 0)
			continue;
		target_euid = from_kuid_munged(&init_user_ns, __task_cred(p)->euid);
		if (!caller->privileged && target_euid != caller->euid &&
		    (u32)vpid != caller->tgid)
			continue;
		dijun_ucoll_sum_proc_rcu(p, (u32)vpid, &items[written]);
		written++;
	}
	rcu_read_unlock();

	hdr.cur_count = written;
	rc = dijun_ucoll_calc_payload_bytes(written, sizeof(*items), &copy_bytes);
	if (rc == 0 && copy_bytes > 0U &&
	    copy_to_user((u8 __user *)uarg + sizeof(hdr), items, copy_bytes))
		rc = -EFAULT;
	kvfree(items);
	if (rc != 0)
		return rc;
	if (copy_to_user(uarg, &hdr, sizeof(hdr)))
		return -EFAULT;
	return 0;
}

static int dijun_ucoll_handle_one_process(
	const struct dijun_ucoll_caller_ctx *caller,
	bool app_self_only,
	void __user *uarg)
{
	struct dijun_ucoll_one_proc_buf buf;
	struct task_struct *leader;
	u32 target_euid = 0U;
	int rc;

	memset(&buf, 0, sizeof(buf));
	if (copy_from_user(&buf.hdr, uarg, sizeof(buf.hdr)))
		return -EFAULT;
	if (buf.hdr.max_count == 0U)
		return -EINVAL;
	buf.hdr.cur_count = 0U;
	if (app_self_only) {
		rc = dijun_ucoll_check_app_self(caller, buf.hdr.pid);
		if (rc != 0)
			return rc;
	}

	rcu_read_lock();
	leader = dijun_ucoll_lookup_leader_rcu(buf.hdr.pid, &target_euid);
	if (!leader) {
		rcu_read_unlock();
		return -ESRCH;
	}
	if (!app_self_only) {
		rc = dijun_ucoll_check_cross_pid(caller, buf.hdr.pid, target_euid);
		if (rc != 0) {
			rcu_read_unlock();
			return rc;
		}
	}
	dijun_ucoll_sum_proc_rcu(leader, buf.hdr.pid, &buf.item);
	rcu_read_unlock();

	buf.hdr.cur_count = 1U;
	if (copy_to_user(uarg, &buf, sizeof(buf)))
		return -EFAULT;
	return 0;
}

static int dijun_ucoll_handle_threads(
	const struct dijun_ucoll_caller_ctx *caller,
	bool app_self_only,
	void __user *uarg)
{
	struct dijun_ucoll_hdr hdr;
	struct dijun_ucoll_thread_item *items;
	struct task_struct *leader;
	struct task_struct *t;
	size_t alloc_bytes = 0U;
	size_t copy_bytes = 0U;
	u32 target_euid = 0U;
	u32 cap;
	u32 written = 0U;
	int rc;

	if (copy_from_user(&hdr, uarg, sizeof(hdr)))
		return -EFAULT;
	hdr.cur_count = 0U;
	if (app_self_only) {
		rc = dijun_ucoll_check_app_self(caller, hdr.pid);
		if (rc != 0)
			return rc;
	}
	cap = dijun_ucoll_normalize_max_count(hdr.max_count, true);
	hdr.max_count = cap;
	if (cap == 0U) {
		if (copy_to_user(uarg, &hdr, sizeof(hdr)))
			return -EFAULT;
		return 0;
	}
	rc = dijun_ucoll_calc_payload_bytes(cap, sizeof(*items), &alloc_bytes);
	if (rc != 0)
		return rc;
	items = kvmalloc(alloc_bytes, GFP_KERNEL);
	if (!items)
		return -ENOMEM;

	rcu_read_lock();
	leader = dijun_ucoll_lookup_leader_rcu(hdr.pid, &target_euid);
	if (!leader) {
		rcu_read_unlock();
		kvfree(items);
		return -ESRCH;
	}
	if (!app_self_only) {
		rc = dijun_ucoll_check_cross_pid(caller, hdr.pid, target_euid);
		if (rc != 0) {
			rcu_read_unlock();
			kvfree(items);
			return rc;
		}
	}
	for_each_thread(leader, t) {
		char comm_copy[DIJUN_UCOLL_COMM_LEN];
		int vtid;

		if (written >= cap)
			break;
		if (t->flags & PF_EXITING)
			continue;
		vtid = task_pid_vnr(t);
		if (vtid <= 0)
			continue;
		memcpy(comm_copy, t->comm, DIJUN_UCOLL_COMM_LEN - 1U);
		comm_copy[DIJUN_UCOLL_COMM_LEN - 1U] = '\0';
		dijun_ucoll_fill_thread_item(
			&items[written],
			(u32)vtid,
			comm_copy,
			READ_ONCE(t->utime),
			READ_ONCE(t->stime),
			task_sched_runtime(t));
		written++;
	}
	rcu_read_unlock();

	hdr.cur_count = written;
	rc = dijun_ucoll_calc_payload_bytes(written, sizeof(*items), &copy_bytes);
	if (rc == 0 && copy_bytes > 0U &&
	    copy_to_user((u8 __user *)uarg + sizeof(hdr), items, copy_bytes))
		rc = -EFAULT;
	kvfree(items);
	if (rc != 0)
		return rc;
	if (copy_to_user(uarg, &hdr, sizeof(hdr)))
		return -EFAULT;
	return 0;
}

static long dijun_ucoll_do_ioctl(struct file *file, unsigned int cmd, void __user *uarg)
{
	struct dijun_ucoll_caller_ctx caller;

	(void)file;
	if (!uarg)
		return -EFAULT;
	if (_IOC_TYPE(cmd) != DIJUN_UCOLL_MAGIC)
		return -ENOTTY;

	dijun_ucoll_get_caller(&caller);

	switch (cmd) {
	case DIJUN_UCOLL_CMD_ALL_PROCESS:
		return dijun_ucoll_handle_all_process(&caller, uarg);
	case DIJUN_UCOLL_CMD_ONE_PROCESS:
		return dijun_ucoll_handle_one_process(&caller, false, uarg);
	case DIJUN_UCOLL_CMD_APP_PROCESS:
		return dijun_ucoll_handle_one_process(&caller, true, uarg);
	case DIJUN_UCOLL_CMD_PROC_COUNT:
		return dijun_ucoll_handle_proc_count(uarg);
	case DIJUN_UCOLL_CMD_THREAD_COUNT:
		return dijun_ucoll_handle_thread_count(&caller, false, uarg);
	case DIJUN_UCOLL_CMD_APP_THREAD:
		return dijun_ucoll_handle_threads(&caller, true, uarg);
	case DIJUN_UCOLL_CMD_ONE_THREAD:
		return dijun_ucoll_handle_threads(&caller, false, uarg);
	case DIJUN_UCOLL_CMD_APP_THREAD_COUNT:
		return dijun_ucoll_handle_thread_count(&caller, true, uarg);
	default:
		return -ENOTTY;
	}
}

static long dijun_ucoll_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_ucoll_do_ioctl(file, cmd, (void __user *)(uintptr_t)arg);
}

#ifdef CONFIG_COMPAT
static long dijun_ucoll_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_ucoll_do_ioctl(file, cmd, compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_ucoll_compat_ioctl dijun_ucoll_ioctl
#endif

static const struct file_operations g_ucoll_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = dijun_ucoll_ioctl,
	.compat_ioctl = dijun_ucoll_compat_ioctl,
};

static struct miscdevice g_ucoll_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "ucollection",
	.fops = &g_ucoll_fops,
	.mode = 0666,
};

static int __init dijun_hmos_ucollection_init(void)
{
	int rc;

	rc = misc_register(&g_ucoll_misc);
	if (rc != 0) {
		pr_err("dijun_hmos_ucollection: misc_register failed (%d)\n", rc);
		return rc;
	}
	pr_info("dijun_hmos_ucollection: loaded (/dev/ucollection minor=%d)\n",
		g_ucoll_misc.minor);
	return 0;
}

static void __exit dijun_hmos_ucollection_exit(void)
{
	misc_deregister(&g_ucoll_misc);
	pr_info("dijun_hmos_ucollection: unloaded cleanly\n");
}

module_init(dijun_hmos_ucollection_init);
module_exit(dijun_hmos_ucollection_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("HarmonyOS /dev/ucollection unified process/thread performance collector");
MODULE_VERSION("1.0-hmk1130");
