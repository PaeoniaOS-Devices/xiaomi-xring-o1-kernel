// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_vip_bridge.c - Frame-aware HarmonyOS RTG, QoS & Auth Control
 * Companion Kernel Module for Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Bridges HarmonyOS native /dev/qos_sched_ctrl (0xcc), /dev/sched_rtg_ctrl (0xab),
 * and /dev/auth_ctrl (0xcd) directly to stock OS4.0.5.0 & GKI 6.18 exported APIs:
 *   - os_cpu_vip_sched::set_vip_prio(struct task_struct *p, int prio, bool set_orig)
 *   - os_cpu_vip_sched::restore_vip_prio(struct task_struct *p)
 *   - perf-actuator::on_hwc_fence_signal(u64 timestamp, int fence_type)
 *   - vmlinux::sched_setattr_nocheck(struct task_struct *p, const struct sched_attr *attr)
 *   - vmlinux::set_user_nice(struct task_struct *p, long nice)
 *
 * Design guarantees:
 *   1. Zero task_struct mutation and zero private kernel struct assumptions.
 *   2. Strong extern bindings only (zero ARM64 GOT 311/312 relocations, zero __weak).
 *   3. Full 64-bit & 32-bit compat_ioctl support, task exit & fd close leak-free reaping.
 *   4. MISC_DYNAMIC_MINOR on all miscdevices to prevent minor -EBUSY collisions.
 */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/dijun_proc_sched.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <uapi/linux/sched/types.h>

#include "dijun_hmos_vip_bridge.h"

/*
 * Stock OS4.0.5.0 permanent vendor-module symbols (vendor-modules.symvers):
 *   - set_vip_prio        CRC 0x246f7f7e (6.18.32) / 0x32523539 (6.18.67) (os_cpu_vip_sched.ko)
 *   - restore_vip_prio    CRC 0x2f1f4e8a (6.18.32) / 0x4b5f0b33 (6.18.67) (os_cpu_vip_sched.ko)
 *   - on_hwc_fence_signal CRC 0xb86b0866 (perf-actuator.ko)
 *   - sched_set_group_id  CRC 0xd2f07436 (6.18.32) / 0xffc78f6b (6.18.67) (sched-walt.ko, dynamic groups 2..19, 0=detach)
 * Strong extern declarations guarantee direct R_AARCH64_CALL26 (GOT == 0).
 */
extern int set_vip_prio(struct task_struct *p, int prio, bool set_orig);
extern void restore_vip_prio(struct task_struct *p);
extern void on_hwc_fence_signal(u64 timestamp, int fence_type);
extern int sched_set_group_id(struct task_struct *p, unsigned int group_id);

static bool enable_vip_bridge = true;
module_param(enable_vip_bridge, bool, 0644);
MODULE_PARM_DESC(enable_vip_bridge, "Enable QoS/RTG -> os_cpu_vip_sched/uclamp/perf-actuator bridge");

static bool enable_walt_rtg = true;
module_param(enable_walt_rtg, bool, 0644);
MODULE_PARM_DESC(enable_walt_rtg, "Enable WALT RTG sched_set_group_id(2..19) colocation binding");

struct dijun_kslot_ref {
	struct pid *pid_ref;
	u64 start_time;
};

static DEFINE_MUTEX(g_vip_lock);
static struct dijun_vip_bridge_state g_vip_state;
static struct dijun_kslot_ref g_kslot_refs[DIJUN_VIP_TRACK_CAP];
static struct proc_dir_entry *g_vip_proc;
static bool g_auth_misc_registered;
static bool g_hisi_perf_misc_registered;

static void k_release_slot_ref(unsigned int slot_idx, void *ctx)
{
	(void)ctx;
	if (slot_idx >= DIJUN_VIP_TRACK_CAP)
		return;
	if (g_kslot_refs[slot_idx].pid_ref) {
		put_pid(g_kslot_refs[slot_idx].pid_ref);
		g_kslot_refs[slot_idx].pid_ref = NULL;
	}
	g_kslot_refs[slot_idx].start_time = 0ULL;
}

struct dijun_vip_pending_pid {
	int gtid;
	struct pid *pid_ref;
};

static struct dijun_vip_pending_pid g_pending_pids[DIJUN_RTG_MAX_TID_NUM];

static void dijun_vip_clear_pending_pids_locked(void)
{
	unsigned int i;

	for (i = 0U; i < DIJUN_RTG_MAX_TID_NUM; i++) {
		if (g_pending_pids[i].pid_ref) {
			put_pid(g_pending_pids[i].pid_ref);
			g_pending_pids[i].pid_ref = NULL;
		}
		g_pending_pids[i].gtid = 0;
	}
}

/* Resolve caller-namespace vpid to global init_pid_ns tid and cache struct pid* under g_vip_lock */
static int dijun_vip_resolve_utid_locked(int utid)
{
	struct pid *pobj;
	struct task_struct *t;
	int gtid = utid;
	unsigned int i;

	if (utid <= 0)
		return utid;

	rcu_read_lock();
	pobj = find_vpid(utid);
	t = pobj ? pid_task(pobj, PIDTYPE_PID) : NULL;
	if (t) {
		gtid = task_pid_nr(t);
		get_pid(pobj);
	} else {
		pobj = NULL;
	}
	rcu_read_unlock();

	if (!pobj)
		return -1;

	for (i = 0U; i < DIJUN_RTG_MAX_TID_NUM; i++) {
		if (g_pending_pids[i].pid_ref && g_pending_pids[i].gtid == gtid) {
			put_pid(pobj);
			return gtid;
		}
	}
	for (i = 0U; i < DIJUN_RTG_MAX_TID_NUM; i++) {
		if (!g_pending_pids[i].pid_ref) {
			g_pending_pids[i].gtid = gtid;
			g_pending_pids[i].pid_ref = pobj;
			return gtid;
		}
	}
	put_pid(pobj);
	return gtid;
}

static struct pid *k_lookup_pid_rcu_locked(int tid)
{
	unsigned int i;

	if (tid <= 0)
		return NULL;
	if (tid == task_pid_nr(current))
		return task_pid(current);
	for (i = 0U; i < DIJUN_RTG_MAX_TID_NUM; i++) {
		if (g_pending_pids[i].pid_ref && g_pending_pids[i].gtid == tid)
			return g_pending_pids[i].pid_ref;
	}
	for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
		if (g_vip_state.slots[i].active &&
		    g_vip_state.slots[i].tid == tid &&
		    g_kslot_refs[i].pid_ref)
			return g_kslot_refs[i].pid_ref;
	}
	return NULL;
}

static void k_bind_slot_ref(unsigned int slot_idx, int tid, u64 start_time, void *ctx)
{
	struct pid *pobj;

	(void)ctx;
	if (slot_idx >= DIJUN_VIP_TRACK_CAP)
		return;
	if (g_kslot_refs[slot_idx].pid_ref &&
	    g_kslot_refs[slot_idx].start_time == start_time &&
	    pid_nr(g_kslot_refs[slot_idx].pid_ref) == tid)
		return;

	k_release_slot_ref(slot_idx, ctx);
	rcu_read_lock();
	pobj = k_lookup_pid_rcu_locked(tid);
	if (pobj)
		get_pid(pobj);
	rcu_read_unlock();

	g_kslot_refs[slot_idx].pid_ref = pobj;
	g_kslot_refs[slot_idx].start_time = start_time;
}

static bool k_query_task(int tid, int *out_tgid, u32 *out_uid, u64 *out_start_time, void *ctx)
{
	struct pid *pid_obj;
	struct task_struct *task;
	bool alive = false;

	(void)ctx;
	if (tid <= 0)
		return false;

	rcu_read_lock();
	pid_obj = k_lookup_pid_rcu_locked(tid);
	task = pid_obj ? pid_task(pid_obj, PIDTYPE_PID) : NULL;
	if (task && !(task->flags & PF_EXITING)) {
		const struct cred *tcred = __task_cred(task);
		int target_tgid = task_tgid_nr(task);

		if (out_tgid)
			*out_tgid = target_tgid;
		if (out_uid) {
			if (target_tgid == task_tgid_nr(current)) {
				*out_uid = from_kuid_munged(&init_user_ns, tcred->euid);
			} else if (!uid_eq(tcred->uid, tcred->euid) ||
				   !uid_eq(tcred->uid, tcred->suid) ||
				   !gid_eq(tcred->gid, tcred->egid) ||
				   !gid_eq(tcred->gid, tcred->sgid) ||
				   !gid_eq(current_egid(), tcred->egid)) {
				/* Require privileged caller for setuid/setgid or cross-gid target */
				*out_uid = 0U;
			} else {
				*out_uid = from_kuid_munged(&init_user_ns, tcred->euid);
			}
		}
		if (out_start_time)
			*out_start_time = task->start_time;
		alive = true;
	}
	rcu_read_unlock();
	return alive;
}

static int k_apply_sched(int tid, const struct dijun_vip_sched_req *req, void *ctx)
{
	struct pid *pid_obj;
	struct task_struct *task;
	struct sched_attr attr;
	int vip_rc;
	int s_rc;
	bool nice_fallback = false;

	(void)ctx;
	if (!req)
		return -EINVAL;
	if (!READ_ONCE(enable_vip_bridge) && !req->reset_default)
		return -ENOSYS;

	rcu_read_lock();
	pid_obj = k_lookup_pid_rcu_locked(tid);
	task = pid_obj ? get_pid_task(pid_obj, PIDTYPE_PID) : NULL;
	rcu_read_unlock();

	if (!task)
		return -ESRCH;
	if (task->flags & PF_EXITING) {
		put_task_struct(task);
		return -ESRCH;
	}

	if (req->reset_default) {
		restore_vip_prio(task);
		vip_rc = set_vip_prio(task, 0, true);
	} else {
		vip_rc = set_vip_prio(task, req->vip_prio, true);
	}

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	if (!req->reset_default && req->rt_prio > 0 && req->rt_prio < 99) {
		attr.sched_policy = SCHED_FIFO;
		attr.sched_flags = SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_UTIL_CLAMP;
		attr.sched_priority = (u32)req->rt_prio;
		attr.sched_util_min = (u32)req->uclamp_min;
		attr.sched_util_max = (u32)req->uclamp_max;
	} else {
		attr.sched_policy = SCHED_NORMAL;
		attr.sched_flags = SCHED_FLAG_UTIL_CLAMP;
		attr.sched_nice = req->reset_default ? 0 : req->nice;
		attr.sched_util_min = req->reset_default ? 0U : (u32)req->uclamp_min;
		attr.sched_util_max = req->reset_default ? 1024U : (u32)req->uclamp_max;
	}

	s_rc = sched_setattr_nocheck(task, &attr);
	if (s_rc != 0) {
		/* Fallback to nice-only if task cannot accept uclamp/RT transition */
		set_user_nice(task, req->reset_default ? 0L : (long)req->nice);
		nice_fallback = true;
	}

	put_task_struct(task);
	return dijun_vip_combine_apply_rc(vip_rc, s_rc, nice_fallback);
}

static int k_set_task_min_util(int tid, unsigned int util, void *ctx)
{
	struct pid *pid_obj;
	struct task_struct *task;
	struct sched_attr attr;
	int rc;

	(void)ctx;
	if (!READ_ONCE(enable_vip_bridge) && !dijun_hisi_perf_allowed_when_disabled(util))
		return -ENOSYS;
	if (tid <= 0 || util > DIJUN_HISI_PERF_UTIL_MAX)
		return -EINVAL;

	rcu_read_lock();
	pid_obj = k_lookup_pid_rcu_locked(tid);
	task = pid_obj ? get_pid_task(pid_obj, PIDTYPE_PID) : NULL;
	rcu_read_unlock();

	if (!task)
		return -ESRCH;
	if (task->flags & PF_EXITING) {
		put_task_struct(task);
		return -ESRCH;
	}

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.sched_flags = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS |
			   SCHED_FLAG_UTIL_CLAMP_MIN;
	attr.sched_util_min = util;
	rc = sched_setattr_nocheck(task, &attr);
	put_task_struct(task);
	return rc;
}

static int k_set_task_max_util(int tid, unsigned int util, void *ctx)
{
	struct pid *pid_obj;
	struct task_struct *task;
	struct sched_attr attr;
	int rc;

	(void)ctx;
	if (!READ_ONCE(enable_vip_bridge) && util != DIJUN_HISI_PERF_UTIL_MAX)
		return -ENOSYS;
	if (tid <= 0 || util > DIJUN_HISI_PERF_UTIL_MAX)
		return -EINVAL;

	rcu_read_lock();
	pid_obj = k_lookup_pid_rcu_locked(tid);
	task = pid_obj ? get_pid_task(pid_obj, PIDTYPE_PID) : NULL;
	rcu_read_unlock();

	if (!task)
		return -ESRCH;
	if (task->flags & PF_EXITING) {
		put_task_struct(task);
		return -ESRCH;
	}

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.sched_flags = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS |
			   SCHED_FLAG_UTIL_CLAMP_MAX;
	attr.sched_util_max = util;
	rc = sched_setattr_nocheck(task, &attr);
	put_task_struct(task);
	return rc;
}

static int k_set_process_max_util(int pid, unsigned int util, void *ctx)
{
	struct pid *pid_obj;
	struct task_struct *leader;
	struct task_struct *t;
	struct task_struct **tasks;
	struct sched_attr attr;
	unsigned int count = 0U;
	unsigned int i;
	int rc = 0;

	(void)ctx;
	if (!READ_ONCE(enable_vip_bridge) && util != DIJUN_HISI_PERF_UTIL_MAX)
		return -ENOSYS;
	if (pid <= 0 || util > DIJUN_HISI_PERF_UTIL_MAX)
		return -EINVAL;

	tasks = kcalloc(DIJUN_HISI_PERF_PROC_MAX_THREADS, sizeof(*tasks), GFP_KERNEL);
	if (!tasks)
		return -ENOMEM;

	rcu_read_lock();
	pid_obj = k_lookup_pid_rcu_locked(pid);
	t = pid_obj ? pid_task(pid_obj, PIDTYPE_PID) : NULL;
	leader = (t && !(t->flags & PF_EXITING)) ? t->group_leader : NULL;
	if (leader && !(leader->flags & PF_EXITING)) {
		for_each_thread(leader, t) {
			if (count >= DIJUN_HISI_PERF_PROC_MAX_THREADS)
				break;
			if (t->flags & PF_EXITING)
				continue;
			get_task_struct(t);
			tasks[count++] = t;
		}
	}
	rcu_read_unlock();

	if (count == 0U) {
		kfree(tasks);
		return -ESRCH;
	}

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.sched_flags = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS |
			   SCHED_FLAG_UTIL_CLAMP_MAX;
	attr.sched_util_max = util;

	for (i = 0U; i < count; i++) {
		int trc;

		if (!(tasks[i]->flags & PF_EXITING)) {
			trc = sched_setattr_nocheck(tasks[i], &attr);
			if (trc != 0 && rc == 0)
				rc = trc;
		}
		put_task_struct(tasks[i]);
	}
	kfree(tasks);
	return rc;
}

static int k_set_task_rt_policy(int tid, u32 policy, u32 linux_rt_prio, void *ctx)
{
	struct pid *pid_obj;
	struct task_struct *task;
	struct sched_attr attr;
	int rc;

	(void)ctx;
	if (!READ_ONCE(enable_vip_bridge))
		return -ENOSYS;
	if (tid <= 0 || policy > 2U)
		return -EINVAL;

	rcu_read_lock();
	pid_obj = k_lookup_pid_rcu_locked(tid);
	task = pid_obj ? get_pid_task(pid_obj, PIDTYPE_PID) : NULL;
	rcu_read_unlock();

	if (!task)
		return -ESRCH;
	if (task->flags & PF_EXITING) {
		put_task_struct(task);
		return -ESRCH;
	}

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	if (policy == 0U) {
		attr.sched_policy = SCHED_NORMAL;
		attr.sched_priority = 0U;
	} else {
		if (linux_rt_prio < 1U || linux_rt_prio > 98U) {
			put_task_struct(task);
			return -EINVAL;
		}
		attr.sched_policy = (policy == 1U) ? SCHED_FIFO : SCHED_RR;
		attr.sched_flags = SCHED_FLAG_RESET_ON_FORK;
		attr.sched_priority = linux_rt_prio;
	}
	rc = sched_setattr_nocheck(task, &attr);
	put_task_struct(task);
	return rc;
}

static int k_set_walt_group(int tid, unsigned int group_id, void *ctx)
{
	struct pid *pid_obj;
	struct task_struct *task;
	int rc;

	(void)ctx;
	if ((!READ_ONCE(enable_vip_bridge) || !READ_ONCE(enable_walt_rtg)) && group_id != 0U)
		return -ENOSYS;
	/* walt.c: DEFAULT_CGROUP_COLOC_ID=1 is reserved (-EINVAL); valid dynamic range is 2..19 or 0 */
	if (group_id == 1U || group_id > (unsigned int)DIJUN_WALT_RTG_ID_MAX)
		return -EINVAL;

	rcu_read_lock();
	pid_obj = k_lookup_pid_rcu_locked(tid);
	task = pid_obj ? get_pid_task(pid_obj, PIDTYPE_PID) : NULL;
	rcu_read_unlock();

	if (!task)
		return -ESRCH;
	if (task->flags & PF_EXITING) {
		put_task_struct(task);
		return -ESRCH;
	}

	rc = sched_set_group_id(task, group_id);
	put_task_struct(task);
	return rc;
}

static int k_signal_hwc_fence(u64 ts_ns, int fence_type, void *ctx)
{
	(void)ctx;
	if (!READ_ONCE(enable_vip_bridge))
		return -ENOSYS;

	on_hwc_fence_signal(ts_ns, fence_type);
	return 0;
}

static u64 k_now_ns(void *ctx)
{
	(void)ctx;
	return ktime_get_mono_fast_ns();
}

static const struct dijun_vip_bridge_ops g_kops = {
	.apply_sched = k_apply_sched,
	.set_task_min_util = k_set_task_min_util,
	.set_walt_group = k_set_walt_group,
	.signal_hwc_fence = k_signal_hwc_fence,
	.query_task = k_query_task,
	.release_slot_ref = k_release_slot_ref,
	.bind_slot_ref = k_bind_slot_ref,
	.now_ns = k_now_ns,
	.ctx = NULL,
	.set_task_max_util = k_set_task_max_util,
	.set_process_max_util = k_set_process_max_util,
	.set_task_rt_policy = k_set_task_rt_policy,
};

static void dijun_fill_caller_ctx(struct file *file, struct dijun_vip_caller_ctx *out)
{
	out->tid = task_pid_nr(current);
	out->tgid = task_tgid_nr(current);
	out->uid = from_kuid_munged(&init_user_ns, current_euid());
	out->cap_sys_nice = capable(CAP_SYS_NICE);
	out->owner_tag = (u64)(uintptr_t)file;
}

static int dijun_copy_rtg_ustr(u64 uptr, int len, bool is_compat, char *kbuf, size_t kcap)
{
	const void __user *src;
	size_t clen;

	if (len < 0 || (size_t)len >= kcap)
		return -EINVAL;
	memset(kbuf, 0, kcap);
	if (len == 0)
		return 0;
	if (uptr == 0ULL)
		return -EFAULT;

#ifdef CONFIG_COMPAT
	src = is_compat ? compat_ptr((compat_uptr_t)uptr) : (const void __user *)(uintptr_t)uptr;
#else
	(void)is_compat;
	src = (const void __user *)(uintptr_t)uptr;
#endif
	clen = (size_t)len;
	if (copy_from_user(kbuf, src, clen))
		return -EFAULT;
	if (memchr(kbuf, '\0', clen) != NULL)
		return -EINVAL;
	kbuf[clen] = '\0';
	return 0;
}

static long dijun_qos71_do_ioctl(struct file *file, unsigned int cmd, void __user *uarg)
{
	struct dijun_vip_caller_ctx caller;
	unsigned int nr = _IOC_NR(cmd);
	int rc;

	dijun_fill_caller_ctx(file, &caller);

	switch (nr) {
	case 0x02U: { /* 0xc0087102 sched_set_thread_qos_stat */
		struct dijun_qos71_thread_stat req;
		struct dijun_qos_ctrl_data qd;

		if (cmd != DIJUN_QOS71_CMD_SET_THREAD_QOS)
			return -ENOTTY;
		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (!dijun_qos71_valid_thread_qos(req.qos)) {
			mutex_lock(&g_vip_lock);
			g_vip_state.qos_invalid++;
			mutex_unlock(&g_vip_lock);
			return -EINVAL;
		}
		memset(&qd, 0, sizeof(qd));
		qd.pid = req.tid;
		qd.type = (req.qos <= 0) ? DIJUN_QOS_OP_LEAVE : DIJUN_QOS_OP_APPLY;
		qd.level = dijun_qos71_map_to_level(req.qos);
		mutex_lock(&g_vip_lock);
		if (qd.pid > 0) {
			qd.pid = dijun_vip_resolve_utid_locked(qd.pid);
			if (qd.pid <= 0) {
				dijun_vip_clear_pending_pids_locked();
				mutex_unlock(&g_vip_lock);
				return -ESRCH;
			}
		}
		rc = dijun_vip_bridge_handle_qos_basic(&g_vip_state, &qd, &caller, &g_kops);
		if (rc == 0)
			g_vip_state.qos71_cmd_ok++;
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		if (rc == 0 && copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return rc;
	}
	case 0x04U: /* 0xc0087104 sched_set_proc_qos_stat (stub return 0 in sysmgr.elf) */
		if (cmd != DIJUN_QOS71_CMD_SET_PROC_QOS)
			return -ENOTTY;
		mutex_lock(&g_vip_lock);
		g_vip_state.qos71_cmd_ok++;
		mutex_unlock(&g_vip_lock);
		return 0;
	case 0x2dU: { /* 0x4008712d sched_load_trans */
		struct dijun_qos71_load_trans lt;
		int gtid;

		if (cmd != DIJUN_QOS71_CMD_LOAD_TRANS)
			return -ENOTTY;
		if (copy_from_user(&lt, uarg, sizeof(lt)))
			return -EFAULT;
		if (lt.tid <= 0)
			return -EINVAL;
		mutex_lock(&g_vip_lock);
		gtid = dijun_vip_resolve_utid_locked(lt.tid);
		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		if (!dijun_vip_is_privileged(&caller)) {
			int tgid = 0;
			u32 tuid = 0U;

			if (!k_query_task(gtid, &tgid, &tuid, NULL, NULL) ||
			    (tuid != caller.uid && tgid != caller.tgid)) {
				g_vip_state.qos_perm_denied++;
				dijun_vip_clear_pending_pids_locked();
				mutex_unlock(&g_vip_lock);
				return -EPERM;
			}
		}
		g_vip_state.qos71_cmd_ok++;
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		return 0;
	}
	case 0x65U: /* 0x40087165 sched_set_task_min_uclamp */
	case 0x66U: { /* 0x40087166 sched_set_task_max_uclamp */
		struct dijun_qos71_uclamp_req ur;
		struct dijun_hisi_perf_task_min_util mu;
		bool has_write = (file != NULL && (file->f_mode & FMODE_WRITE) != 0U);
		int gtid;

		if (cmd != DIJUN_QOS71_CMD_MIN_UCLAMP && cmd != DIJUN_QOS71_CMD_MAX_UCLAMP)
			return -ENOTTY;
		if (copy_from_user(&ur, uarg, sizeof(ur)))
			return -EFAULT;
		mu.pid = ur.tid;
		mu.util = ur.util;
		mutex_lock(&g_vip_lock);
		gtid = dijun_vip_resolve_utid_locked(mu.pid);
		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		mu.pid = gtid;
		if (nr == 0x65U)
			rc = dijun_vip_bridge_handle_hisi_perf_min_util_ex(
				&g_vip_state, &mu, &caller, &g_kops, has_write);
		else
			rc = dijun_vip_bridge_handle_hisi_perf_max_util_ex(
				&g_vip_state, &mu, false, &caller, &g_kops, has_write);
		if (rc == 0)
			g_vip_state.qos71_cmd_ok++;
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		return rc;
	}
	case 0x67U: { /* 0x400c7167 (.130) sched_set_task_rt_policy; 0x40087167 (8B) -> -EOPNOTSUPP */
		struct dijun_qos71_rt_policy rp;
		size_t copy_len = 0U;
		int gtid;

		rc = dijun_qos71_rt_policy_cmd_validate(cmd, &copy_len);
		if (rc != 0)
			return rc;
		if (copy_len != sizeof(rp) || copy_len > _IOC_SIZE(cmd))
			return -EINVAL;
		if (copy_from_user(&rp, uarg, copy_len))
			return -EFAULT;
		if (rp.tid <= 0)
			return -EINVAL;
		mutex_lock(&g_vip_lock);
		gtid = dijun_vip_resolve_utid_locked(rp.tid);
		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		rp.tid = gtid;
		rc = dijun_vip_bridge_handle_qos71_rt_policy(
			&g_vip_state, &rp, &caller, &g_kops);
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		return rc;
	}
	default:
		mutex_lock(&g_vip_lock);
		g_vip_state.qos_invalid++;
		mutex_unlock(&g_vip_lock);
		return -ENOTTY;
	}
}

static long dijun_qos_do_ioctl(struct file *file, unsigned int cmd, void __user *uarg)
{
	struct dijun_vip_caller_ctx caller;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (_IOC_TYPE(cmd) == DIJUN_QOS71_CTRL_MAGIC)
		return dijun_qos71_do_ioctl(file, cmd, uarg);
	if (_IOC_TYPE(cmd) != DIJUN_QOS_CTRL_MAGIC)
		return -ENOTTY;

	dijun_fill_caller_ctx(file, &caller);

	switch (cmd) {
	case DIJUN_QOS_CTRL_BASIC_OP: {
		struct dijun_qos_ctrl_data qd;
		int orig_pid;

		if (copy_from_user(&qd, uarg, sizeof(qd)))
			return -EFAULT;
		orig_pid = qd.pid;

		mutex_lock(&g_vip_lock);
		if (qd.pid > 0) {
			qd.pid = dijun_vip_resolve_utid_locked(qd.pid);
			if (qd.pid <= 0) {
				dijun_vip_clear_pending_pids_locked();
				mutex_unlock(&g_vip_lock);
				return -ESRCH;
			}
		}
		rc = dijun_vip_bridge_handle_qos_basic(&g_vip_state, &qd, &caller, &g_kops);
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);

		qd.pid = orig_pid;
		if (rc == 0 && copy_to_user(uarg, &qd, sizeof(qd)))
			return -EFAULT;
		return rc;
	}
	case DIJUN_QOS_CTRL_BASIC_OP_28: {
		struct dijun_qos_ctrl_data_28 qd28;
		struct dijun_qos_ctrl_data qd;

		if (copy_from_user(&qd28, uarg, sizeof(qd28)))
			return -EFAULT;
		qd.pid = qd28.pid;
		qd.type = qd28.type;
		qd.level = qd28.level;
		qd.qos = qd28.qos;

		mutex_lock(&g_vip_lock);
		if (qd.pid > 0) {
			qd.pid = dijun_vip_resolve_utid_locked(qd.pid);
			if (qd.pid <= 0) {
				dijun_vip_clear_pending_pids_locked();
				mutex_unlock(&g_vip_lock);
				return -ESRCH;
			}
		}
		rc = dijun_vip_bridge_handle_qos_basic(&g_vip_state, &qd, &caller, &g_kops);
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);

		if (rc == 0) {
			qd28.qos = qd.qos;
			qd28.static_qos = qd.qos;
			qd28.dynamic_qos = qd.qos;
			if (copy_to_user(uarg, &qd28, sizeof(qd28)))
				return -EFAULT;
		}
		return rc;
	}
	case DIJUN_QOS_CTRL_POLICY_OP: {
		struct dijun_qos_policy_datas pol;

		if (copy_from_user(&pol, uarg, sizeof(pol)))
			return -EFAULT;

		mutex_lock(&g_vip_lock);
		rc = dijun_vip_bridge_handle_qos_policy(&g_vip_state, &pol, &caller);
		mutex_unlock(&g_vip_lock);
		return rc;
	}
	default:
		mutex_lock(&g_vip_lock);
		g_vip_state.qos_invalid++;
		mutex_unlock(&g_vip_lock);
		return -ENOTTY;
	}
}

static long dijun_qos_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_qos_do_ioctl(file, cmd, (void __user *)(uintptr_t)arg);
}

#ifdef CONFIG_COMPAT
static long dijun_qos_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_qos_do_ioctl(file, cmd, compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_qos_compat_ioctl dijun_qos_ioctl
#endif

static long dijun_auth_do_ioctl(struct file *file, unsigned int cmd, void __user *uarg)
{
	struct dijun_vip_caller_ctx caller;
	struct dijun_auth_ctrl_data ad;
	int rc;

	if (cmd != DIJUN_AUTH_CTRL_BASIC_OP)
		return -ENOTTY;
	if (!uarg)
		return -EFAULT;

	if (copy_from_user(&ad, uarg, sizeof(ad)))
		return -EFAULT;

	dijun_fill_caller_ctx(file, &caller);

	{
		unsigned int orig_pid = ad.pid;

		mutex_lock(&g_vip_lock);
		if (ad.pid > 0U && ad.pid <= 0x7fffffffU) {
			int gtid = dijun_vip_resolve_utid_locked((int)ad.pid);

			if (gtid <= 0) {
				dijun_vip_clear_pending_pids_locked();
				mutex_unlock(&g_vip_lock);
				return -ESRCH;
			}
			ad.pid = (unsigned int)gtid;
		}
		rc = dijun_vip_bridge_handle_auth_ctrl(&g_vip_state, &ad, &caller, &g_kops);
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		ad.pid = orig_pid;
	}

	if (rc == 0 && copy_to_user(uarg, &ad, sizeof(ad)))
		return -EFAULT;
	return rc;
}

static long dijun_auth_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_auth_do_ioctl(file, cmd, (void __user *)(uintptr_t)arg);
}

#ifdef CONFIG_COMPAT
static long dijun_auth_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_auth_do_ioctl(file, cmd, compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_auth_compat_ioctl dijun_auth_ioctl
#endif

static long dijun_hisi_perf_do_ioctl(struct file *file, unsigned int cmd, void __user *uarg)
{
	struct dijun_vip_caller_ctx caller;
	unsigned int nr = _IOC_NR(cmd);
	bool has_write = (file != NULL && (file->f_mode & FMODE_WRITE) != 0U);
	int rc;

	if (_IOC_TYPE(cmd) != DIJUN_HISI_PERF_MAGIC || nr >= 0x40U) {
		mutex_lock(&g_vip_lock);
		g_vip_state.hisi_perf_unsupported++;
		mutex_unlock(&g_vip_lock);
		return -ENOTTY;
	}
	if (!uarg)
		return -EFAULT;

	dijun_fill_caller_ctx(file, &caller);

	switch (nr) {
	case DIJUN_HISI_PERF_NR_GET_DEV_CAP: {
		u64 cap = DIJUN_HISI_PERF_DEV_CAP_VAL;

		if (cmd != DIJUN_HISI_PERF_CMD_GET_DEV_CAP)
			return -ENOTTY;
		if (copy_to_user(uarg, &cap, sizeof(cap)))
			return -EFAULT;
		mutex_lock(&g_vip_lock);
		g_vip_state.hisi_perf_query_ok++;
		mutex_unlock(&g_vip_lock);
		return 0;
	}
	case DIJUN_HISI_PERF_NR_GET_TASK_PID: {
		struct dijun_hisi_perf_task_pid req;
		struct pid *pobj;
		struct task_struct *t;
		int tgid = 0;
		u32 tuid = 0U;

		if (cmd != DIJUN_HISI_PERF_CMD_GET_TASK_PID)
			return -ENOTTY;
		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (req.tid <= 0)
			return -EINVAL;
		rcu_read_lock();
		pobj = find_vpid(req.tid);
		t = pobj ? pid_task(pobj, PIDTYPE_PID) : NULL;
		if (t && !(t->flags & PF_EXITING)) {
			tgid = task_tgid_vnr(t);
			tuid = from_kuid_munged(&init_user_ns, __task_cred(t)->euid);
		}
		rcu_read_unlock();
		if (tgid <= 0)
			return -ESRCH;
		if (!dijun_vip_is_privileged(&caller) &&
		    tuid != caller.uid && tgid != caller.tgid) {
			mutex_lock(&g_vip_lock);
			g_vip_state.qos_perm_denied++;
			mutex_unlock(&g_vip_lock);
			return -EPERM;
		}
		req.tgid = tgid;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		mutex_lock(&g_vip_lock);
		g_vip_state.hisi_perf_query_ok++;
		mutex_unlock(&g_vip_lock);
		return 0;
	}
	case DIJUN_HISI_PERF_NR_RELATED_TID: {
		struct dijun_hisi_perf_related_tid *rt;
		struct pid *pobj;
		struct task_struct *t;
		struct task_struct *leader;
		u32 tuid = 0U;
		int target_tgid = 0;
		u32 num = 0U;

		if (cmd != DIJUN_HISI_PERF_CMD_RELATED_TID)
			return -ENOTTY;
		rt = kzalloc(sizeof(*rt), GFP_KERNEL);
		if (!rt)
			return -ENOMEM;
		if (copy_from_user(rt, uarg, sizeof(rt->pid))) {
			kfree(rt);
			return -EFAULT;
		}
		if (rt->pid <= 0) {
			kfree(rt);
			return -EINVAL;
		}
		rcu_read_lock();
		pobj = find_vpid(rt->pid);
		t = pobj ? pid_task(pobj, PIDTYPE_PID) : NULL;
		leader = (t && !(t->flags & PF_EXITING)) ? t->group_leader : NULL;
		if (leader && !(leader->flags & PF_EXITING)) {
			target_tgid = task_tgid_vnr(leader);
			tuid = from_kuid_munged(&init_user_ns, __task_cred(leader)->euid);
			if (dijun_vip_is_privileged(&caller) ||
			    tuid == caller.uid || target_tgid == caller.tgid) {
				for_each_thread(leader, t) {
					int vtid;

					if (num >= DIJUN_HISI_PERF_RELATED_MAX)
						break;
					if (t->flags & PF_EXITING)
						continue;
					vtid = task_pid_vnr(t);
					if (vtid > 0)
						rt->tids[num++] = vtid;
				}
			} else {
				rcu_read_unlock();
				kfree(rt);
				mutex_lock(&g_vip_lock);
				g_vip_state.qos_perm_denied++;
				mutex_unlock(&g_vip_lock);
				return -EPERM;
			}
		}
		rcu_read_unlock();
		if (target_tgid <= 0) {
			kfree(rt);
			return -ESRCH;
		}
		rt->num = num;
		rc = copy_to_user(uarg, rt, sizeof(*rt)) ? -EFAULT : 0;
		kfree(rt);
		if (rc == 0) {
			mutex_lock(&g_vip_lock);
			g_vip_state.hisi_perf_query_ok++;
			mutex_unlock(&g_vip_lock);
		}
		return rc;
	}
	case DIJUN_HISI_PERF_NR_MIN_UTIL:
	case DIJUN_HISI_PERF_NR_MAX_UTIL:
	case DIJUN_HISI_PERF_NR_PROC_MAX_UTIL: {
		struct dijun_hisi_perf_task_min_util mu;
		int gtid;

		if (_IOC_SIZE(cmd) != sizeof(mu))
			return -EINVAL;
		if (!has_write) {
			mutex_lock(&g_vip_lock);
			g_vip_state.qos_perm_denied++;
			mutex_unlock(&g_vip_lock);
			return -EPERM;
		}
		if (copy_from_user(&mu, uarg, sizeof(mu)))
			return -EFAULT;
		if (mu.pid <= 0 || mu.util > DIJUN_HISI_PERF_UTIL_MAX) {
			mutex_lock(&g_vip_lock);
			g_vip_state.qos_invalid++;
			mutex_unlock(&g_vip_lock);
			return -EINVAL;
		}
		mutex_lock(&g_vip_lock);
		gtid = dijun_vip_resolve_utid_locked(mu.pid);
		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		mu.pid = gtid;
		if (nr == DIJUN_HISI_PERF_NR_MIN_UTIL)
			rc = dijun_vip_bridge_handle_hisi_perf_min_util_ex(
				&g_vip_state, &mu, &caller, &g_kops, has_write);
		else
			rc = dijun_vip_bridge_handle_hisi_perf_max_util_ex(
				&g_vip_state, &mu,
				nr == DIJUN_HISI_PERF_NR_PROC_MAX_UTIL,
				&caller, &g_kops, has_write);
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		return rc;
	}
	case DIJUN_HISI_PERF_NR_SET_TASK_DDL: {
		struct dijun_hisi_perf_task_ddl ddl;
		int vip_p = 0;
		int umin = 0;
		int gtid;
		int target_tgid = 0;
		u32 target_uid = 0U;

		if (!has_write)
			return -EPERM;
		if (cmd != DIJUN_HISI_PERF_CMD_SET_TASK_DDL)
			return -ENOTTY;
		if (copy_from_user(&ddl, uarg, sizeof(ddl)))
			return -EFAULT;
		rc = dijun_hisi_perf_map_ddl_level(ddl.ddl_level, &vip_p, &umin);
		if (rc != 0 || ddl.pid <= 0) {
			mutex_lock(&g_vip_lock);
			g_vip_state.qos_invalid++;
			mutex_unlock(&g_vip_lock);
			return -EINVAL;
		}
		mutex_lock(&g_vip_lock);
		gtid = dijun_vip_resolve_utid_locked(ddl.pid);
		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		if (!k_query_task(gtid, &target_tgid, &target_uid, NULL, NULL)) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		if (!dijun_vip_is_privileged(&caller) &&
		    target_uid != caller.uid && target_tgid != caller.tgid) {
			g_vip_state.qos_perm_denied++;
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -EPERM;
		}
		{
			struct dijun_vip_sched_req req;

			memset(&req, 0, sizeof(req));
			req.vip_prio = vip_p;
			req.uclamp_min = umin;
			req.uclamp_max = 1024;
			req.reset_default = (ddl.ddl_level == 0U);
			rc = k_apply_sched(gtid, &req, NULL);
			if (rc >= 0) {
				g_vip_state.hisi_perf_ddl_ok++;
				rc = 0;
			}
		}
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		return rc;
	}
	case DIJUN_HISI_PERF_NR_RT_EXT_PRIO: {
		struct dijun_hisi_perf_task_val tv;
		int gtid;
		int target_tgid = 0;
		u32 target_uid = 0U;

		if (!has_write)
			return -EPERM;
		if (cmd != DIJUN_HISI_PERF_CMD_RT_EXT_PRIO)
			return -ENOTTY;
		if (copy_from_user(&tv, uarg, sizeof(tv)))
			return -EFAULT;
		if (tv.pid <= 0 || tv.val > 99U)
			return -EINVAL;
		mutex_lock(&g_vip_lock);
		gtid = dijun_vip_resolve_utid_locked(tv.pid);
		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		if (!k_query_task(gtid, &target_tgid, &target_uid, NULL, NULL)) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		if (!dijun_vip_is_privileged(&caller) &&
		    target_uid != caller.uid && target_tgid != caller.tgid) {
			g_vip_state.qos_perm_denied++;
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -EPERM;
		}
		{
			struct dijun_vip_sched_req req;

			memset(&req, 0, sizeof(req));
			/* Cap RT extend boost safely to XRING OS4 VIP levels 0..5. */
			req.vip_prio = (tv.val == 0U) ? 0 : (tv.val >= 10U ? 5 : (int)(tv.val / 2U));
			req.uclamp_max = 1024;
			req.reset_default = (tv.val == 0U);
			rc = k_apply_sched(gtid, &req, NULL);
			if (rc >= 0) {
				g_vip_state.hisi_perf_rt_ext_ok++;
				rc = 0;
			}
		}
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		return rc;
	}
	case DIJUN_HISI_PERF_NR_CLUSTER_FREQ: {
		struct dijun_hisi_perf_cluster_freq cf;

		if (cmd != DIJUN_HISI_PERF_CMD_CLUSTER_FREQ)
			return -ENOTTY;
		if (copy_from_user(&cf, uarg, sizeof(cf)))
			return -EFAULT;
		mutex_lock(&g_vip_lock);
		rc = dijun_vip_bridge_handle_hisi_perf_cluster_freq(
			&g_vip_state, &cf, &caller, has_write);
		mutex_unlock(&g_vip_lock);
		return rc;
	}
	case DIJUN_HISI_PERF_NR_NO_SMT:
	case DIJUN_HISI_PERF_NR_HIDE_RT: {
		struct dijun_hisi_perf_task_val tv;
		int gtid;
		int target_tgid = 0;
		u32 target_uid = 0U;

		if (_IOC_SIZE(cmd) != sizeof(tv))
			return -EINVAL;
		if (!has_write)
			return -EPERM;
		if (copy_from_user(&tv, uarg, sizeof(tv)))
			return -EFAULT;
		if (tv.pid <= 0)
			return -EINVAL;
		mutex_lock(&g_vip_lock);
		gtid = dijun_vip_resolve_utid_locked(tv.pid);
		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		if (!k_query_task(gtid, &target_tgid, &target_uid, NULL, NULL)) {
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -ESRCH;
		}
		if (!dijun_vip_is_privileged(&caller) &&
		    target_uid != caller.uid && target_tgid != caller.tgid) {
			g_vip_state.qos_perm_denied++;
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return -EPERM;
		}
		g_vip_state.hisi_perf_stub_ok++;
		dijun_vip_clear_pending_pids_locked();
		mutex_unlock(&g_vip_lock);
		return 0;
	}
	case DIJUN_HISI_PERF_NR_SET_FLO_CFG:
	case DIJUN_HISI_PERF_NR_SET_DDR_SCN:
	case DIJUN_HISI_PERF_NR_SET_MARCH:
	case DIJUN_HISI_PERF_NR_GET_TID_AMU:
		/*
		 * Hardware-owned FLO/DDR/MARCH/PMU-AMU interfaces: never return
		 * 0 with uninitialized uarg or unprivileged no-ops.
		 */
		mutex_lock(&g_vip_lock);
		g_vip_state.hisi_perf_unsupported++;
		mutex_unlock(&g_vip_lock);
		return -EOPNOTSUPP;
	default:
		mutex_lock(&g_vip_lock);
		g_vip_state.hisi_perf_unsupported++;
		mutex_unlock(&g_vip_lock);
		return -EOPNOTSUPP;
	}
}

static long dijun_hisi_perf_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_hisi_perf_do_ioctl(file, cmd, (void __user *)(uintptr_t)arg);
}

#ifdef CONFIG_COMPAT
static long dijun_hisi_perf_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_hisi_perf_do_ioctl(file, cmd, compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_hisi_perf_compat_ioctl dijun_hisi_perf_ioctl
#endif

static int dijun_rtg_exec_grp_locked(struct dijun_rtg_grp_data *gd,
				     const struct dijun_vip_caller_ctx *caller)
{
	int rc;

	if (gd->rtg_cmd == DIJUN_CMD_REMOVE_RTG_THREAD &&
	    gd->tid_num > 0 && gd->tid_num <= (int)DIJUN_RTG_MAX_TID_NUM) {
		struct dijun_rtg_grp_data eff = *gd;
		int k;
		int out_n = 0;

		if (!g_vip_state.rtg_enabled)
			return -EPERM;
		memset(eff.tids, 0, sizeof(eff.tids));
		for (k = 0; k < gd->tid_num; k++) {
			int gtid;

			if (gd->tids[k] <= 0) {
				g_vip_state.qos_invalid++;
				dijun_vip_clear_pending_pids_locked();
				return -EINVAL;
			}
			gtid = dijun_vip_resolve_utid_locked(gd->tids[k]);
			if (gtid > 0)
				eff.tids[out_n++] = gtid;
		}
		if (out_n == 0) {
			/* All positive target tids have already exited: reap stale slots cleanly */
			dijun_vip_bridge_reap_stale(&g_vip_state, &g_kops);
			g_vip_state.rtg_cmd_ok++;
			dijun_vip_clear_pending_pids_locked();
			return 0;
		}
		eff.tid_num = out_n;
		rc = dijun_vip_bridge_handle_rtg_grp(&g_vip_state, &eff, caller, &g_kops);
		dijun_vip_clear_pending_pids_locked();
		return rc;
	}

	if ((gd->rtg_cmd == DIJUN_CMD_CREATE_RTG_GRP ||
	     gd->rtg_cmd == DIJUN_CMD_ADD_RTG_THREAD) &&
	    gd->tid_num > 0 && gd->tid_num <= (int)DIJUN_RTG_MAX_TID_NUM) {
		struct dijun_rtg_grp_data eff = *gd;
		int k;
		int out_n = 0;

		if (!g_vip_state.rtg_enabled)
			return -EPERM;
		if (gd->rtg_cmd == DIJUN_CMD_ADD_RTG_THREAD && gd->grp_id <= 0) {
			g_vip_state.qos_invalid++;
			return -EINVAL;
		}
		memset(eff.tids, 0, sizeof(eff.tids));
		for (k = 0; k < gd->tid_num; k++) {
			int gtid;

			if (gd->tids[k] <= 0) {
				g_vip_state.qos_invalid++;
				dijun_vip_clear_pending_pids_locked();
				return -EINVAL;
			}
			gtid = dijun_vip_resolve_utid_locked(gd->tids[k]);
			if (gtid > 0)
				eff.tids[out_n++] = gtid;
		}
		if (out_n == 0) {
			dijun_vip_bridge_reap_stale(&g_vip_state, &g_kops);
			dijun_vip_clear_pending_pids_locked();
			return -ESRCH;
		}
		eff.tid_num = out_n;
		rc = dijun_vip_bridge_handle_rtg_grp(&g_vip_state, &eff, caller, &g_kops);
		dijun_vip_clear_pending_pids_locked();
		return rc;
	}

	rc = dijun_vip_bridge_handle_rtg_grp(&g_vip_state, gd, caller, &g_kops);
	dijun_vip_clear_pending_pids_locked();
	return rc;
}

static int dijun_rtg_exec_bind_str_locked(const char *kbuf,
					  const struct dijun_vip_caller_ctx *caller)
{
	int tid = 0;
	int grp_id = DIJUN_RTG_BASE_GRP_ID;
	char norm[48];
	int rc;

	if (strncmp(kbuf, "rtgId:", 6) == 0 || strncmp(kbuf, "rtgId=", 6) == 0)
		return dijun_vip_bridge_handle_rtg_attr(&g_vip_state, kbuf, caller, &g_kops);

	rc = dijun_vip_bridge_parse_tid_kv(kbuf, &tid, &grp_id);
	if (rc == -ERANGE) {
		g_vip_state.qos_invalid++;
		return -ERANGE;
	}
	if (rc == 0 && tid > 0) {
		int gtid = dijun_vip_resolve_utid_locked(tid);

		if (gtid <= 0) {
			dijun_vip_clear_pending_pids_locked();
			return -ESRCH;
		}
		scnprintf(norm, sizeof(norm), "tid:%d;grp:%d", gtid, grp_id);
		rc = dijun_vip_bridge_handle_rtg_bind_str(&g_vip_state, norm, caller, &g_kops);
		dijun_vip_clear_pending_pids_locked();
		return rc;
	}
	return dijun_vip_bridge_handle_rtg_bind_str(&g_vip_state, kbuf, caller, &g_kops);
}

static long dijun_rtg_do_ioctl(struct file *file, unsigned int cmd, void __user *uarg, bool is_compat)
{
	struct dijun_vip_caller_ctx caller;
	unsigned int nr = _IOC_NR(cmd);
	unsigned int sz = _IOC_SIZE(cmd);
	int rc;

	if (_IOC_TYPE(cmd) != DIJUN_RTG_CTRL_MAGIC)
		return -ENOTTY;
	if (!uarg)
		return -EFAULT;

	dijun_fill_caller_ctx(file, &caller);

	switch (nr) {
	case DIJUN_RTG_NR_SET_ENABLE:
	case DIJUN_RTG_NR_GET_ENABLE: {
		bool is_get = (nr == DIJUN_RTG_NR_GET_ENABLE);
		int en_val = 0;
		int len = 0;
		u64 ptr = 0ULL;
		char kbuf[DIJUN_RTG_STR_MAX];

		if (sz == sizeof(struct dijun_rtg_enable_data32)) {
			struct dijun_rtg_enable_data32 en32;

			if (copy_from_user(&en32, uarg, sizeof(en32)))
				return -EFAULT;
			en_val = en32.enable;
			len = en32.len;
			ptr = (u64)en32.data_ptr;
			if (!is_get && en_val != 0 && len != 0) {
				rc = dijun_copy_rtg_ustr(ptr, len, true, kbuf, sizeof(kbuf));
				if (rc != 0)
					return rc;
			} else {
				kbuf[0] = '\0';
			}
			mutex_lock(&g_vip_lock);
			rc = dijun_vip_bridge_handle_rtg_enable(
				&g_vip_state, &en_val, kbuf, is_get, &caller, &g_kops);
			mutex_unlock(&g_vip_lock);
			if (rc >= 0 && is_get) {
				en32.enable = en_val;
				if (copy_to_user(uarg, &en32, sizeof(en32)))
					return -EFAULT;
			}
			return rc;
		}
		if (sz == sizeof(struct dijun_rtg_enable_data)) {
			struct dijun_rtg_enable_data en64;

			if (copy_from_user(&en64, uarg, sizeof(en64)))
				return -EFAULT;
			en_val = en64.enable;
			len = en64.len;
			ptr = en64.data_ptr;
			if (!is_get && en_val != 0 && len != 0) {
				rc = dijun_copy_rtg_ustr(ptr, len, is_compat, kbuf, sizeof(kbuf));
				if (rc != 0)
					return rc;
			} else {
				kbuf[0] = '\0';
			}
			mutex_lock(&g_vip_lock);
			rc = dijun_vip_bridge_handle_rtg_enable(
				&g_vip_state, &en_val, kbuf, is_get, &caller, &g_kops);
			mutex_unlock(&g_vip_lock);
			if (rc >= 0 && is_get) {
				en64.enable = en_val;
				if (copy_to_user(uarg, &en64, sizeof(en64)))
					return -EFAULT;
			}
			return rc;
		}
		return -EINVAL;
	}

	case DIJUN_RTG_NR_SET_RTG: {
		/*
		 * Donor .115 libframe_ui_intf.z.so passes 40-byte struct rtg_grp_data
		 * under ioctl 0xc010ab02 (historical OHOS _IOWR(0xab, 2, rtg_str_data) size=16).
		 * Also support explicit 40-byte encoding and legacy 16/12-byte string bindings.
		 */
		if (sz == sizeof(struct dijun_rtg_grp_data)) {
			struct dijun_rtg_grp_data gd;

			if (copy_from_user(&gd, uarg, sizeof(gd)))
				return -EFAULT;
			mutex_lock(&g_vip_lock);
			rc = dijun_rtg_exec_grp_locked(&gd, &caller);
			mutex_unlock(&g_vip_lock);
			return rc;
		}
		if (sz == sizeof(struct dijun_rtg_str_data32)) {
			struct dijun_rtg_str_data32 sd32;
			char kbuf[DIJUN_RTG_STR_MAX];

			if (copy_from_user(&sd32, uarg, sizeof(sd32)))
				return -EFAULT;
			if (sd32.data_ptr >= 0x10000U && sd32.len > 0 && sd32.len < (int)sizeof(kbuf)) {
				rc = dijun_copy_rtg_ustr((u64)sd32.data_ptr, sd32.len, true, kbuf, sizeof(kbuf));
				if (rc != 0)
					return rc;
				mutex_lock(&g_vip_lock);
				rc = dijun_rtg_exec_bind_str_locked(kbuf, &caller);
				mutex_unlock(&g_vip_lock);
				return rc;
			} else {
				struct dijun_rtg_grp_data gd;

				if (copy_from_user(&gd, uarg, sizeof(gd)))
					return -EFAULT;
				mutex_lock(&g_vip_lock);
				rc = dijun_rtg_exec_grp_locked(&gd, &caller);
				mutex_unlock(&g_vip_lock);
				return rc;
			}
		}
		if (sz == sizeof(struct dijun_rtg_str_data)) {
			struct dijun_rtg_str_data sd;

			if (copy_from_user(&sd, uarg, sizeof(sd)))
				return -EFAULT;
			if (dijun_vip_looks_like_rtg_grp_64(&sd)) {
				struct dijun_rtg_grp_data gd;

				if (copy_from_user(&gd, uarg, sizeof(gd)) == 0UL) {
					mutex_lock(&g_vip_lock);
					rc = dijun_rtg_exec_grp_locked(&gd, &caller);
					mutex_unlock(&g_vip_lock);
					return rc;
				}
				if (!(sd.data_ptr >= 0x10000ULL && sd.len > 0 &&
				      sd.len < (int)DIJUN_RTG_STR_MAX))
					return -EFAULT;
			}
			if (sd.data_ptr >= 0x10000ULL && sd.len > 0 && sd.len < (int)DIJUN_RTG_STR_MAX) {
				char kbuf[DIJUN_RTG_STR_MAX];

				rc = dijun_copy_rtg_ustr(sd.data_ptr, sd.len, is_compat, kbuf, sizeof(kbuf));
				if (rc != 0)
					return rc;
				mutex_lock(&g_vip_lock);
				rc = dijun_rtg_exec_bind_str_locked(kbuf, &caller);
				mutex_unlock(&g_vip_lock);
				return rc;
			} else {
				struct dijun_rtg_grp_data gd;

				if (copy_from_user(&gd, uarg, sizeof(gd)))
					return -EFAULT;
				mutex_lock(&g_vip_lock);
				rc = dijun_rtg_exec_grp_locked(&gd, &caller);
				mutex_unlock(&g_vip_lock);
				return rc;
			}
		}
		return -EINVAL;
	}

	case DIJUN_RTG_NR_SET_CONFIG:
	case DIJUN_RTG_NR_SET_RTG_ATTR: {
		char kbuf[DIJUN_RTG_STR_MAX];
		int len = 0;
		u64 ptr = 0ULL;

		if (sz == sizeof(struct dijun_rtg_frame_data) && nr == DIJUN_RTG_NR_SET_RTG_ATTR) {
			/* Legacy NR=4 frame_data compat */
			struct dijun_rtg_frame_data fd;

			if (copy_from_user(&fd, uarg, sizeof(fd)))
				return -EFAULT;
			mutex_lock(&g_vip_lock);
			rc = dijun_vip_bridge_handle_rtg_state_cmd(
				&g_vip_state, DIJUN_RTG_NR_BEGIN_FRAME_FREQ,
				fd.group_id, fd.state, fd.fence_type, fd.timestamp_ns,
				&caller, &g_kops);
			mutex_unlock(&g_vip_lock);
			return rc;
		}
		if (sz == sizeof(struct dijun_rtg_str_data32)) {
			struct dijun_rtg_str_data32 sd32;

			if (copy_from_user(&sd32, uarg, sizeof(sd32)))
				return -EFAULT;
			len = sd32.len;
			ptr = (u64)sd32.data_ptr;
			rc = dijun_copy_rtg_ustr(ptr, len, true, kbuf, sizeof(kbuf));
			if (rc != 0)
				return rc;
		} else if (sz == sizeof(struct dijun_rtg_str_data)) {
			struct dijun_rtg_str_data sd;

			if (copy_from_user(&sd, uarg, sizeof(sd)))
				return -EFAULT;
			len = sd.len;
			ptr = sd.data_ptr;
			rc = dijun_copy_rtg_ustr(ptr, len, is_compat, kbuf, sizeof(kbuf));
			if (rc != 0)
				return rc;
		} else {
			return -EINVAL;
		}

		mutex_lock(&g_vip_lock);
		if (nr == DIJUN_RTG_NR_SET_CONFIG &&
		    strncmp(kbuf, "rtgId:", 6) != 0 && strncmp(kbuf, "tid:", 4) != 0) {
			if (!dijun_vip_is_privileged(&caller)) {
				g_vip_state.qos_perm_denied++;
				rc = -EPERM;
			} else {
				rc = dijun_vip_bridge_parse_kv_config(&g_vip_state, kbuf);
				if (rc == 0)
					g_vip_state.rtg_cmd_ok++;
				else
					g_vip_state.qos_invalid++;
			}
		} else if (nr == DIJUN_RTG_NR_SET_RTG_ATTR) {
			rc = dijun_vip_bridge_handle_rtg_attr(&g_vip_state, kbuf, &caller, &g_kops);
		} else {
			rc = dijun_rtg_exec_bind_str_locked(kbuf, &caller);
		}
		mutex_unlock(&g_vip_lock);
		return rc;
	}

	case DIJUN_RTG_NR_BEGIN_FRAME_FREQ:
	case DIJUN_RTG_NR_END_FRAME_FREQ:
	case DIJUN_RTG_NR_END_SCENE:
	case DIJUN_RTG_NR_SET_MIN_UTIL:
	case DIJUN_RTG_NR_SET_MARGIN:
	case DIJUN_RTG_NR_HWC_FENCE_SIGNAL: {
		if (sz == sizeof(struct dijun_rtg_proc_state_data)) {
			struct dijun_rtg_proc_state_data ps;

			if (copy_from_user(&ps, uarg, sizeof(ps)))
				return -EFAULT;
			mutex_lock(&g_vip_lock);
			rc = dijun_vip_bridge_handle_rtg_state_cmd(
				&g_vip_state, nr, ps.grp_id, ps.state_param, 0, 0ULL,
				&caller, &g_kops);
			mutex_unlock(&g_vip_lock);
			return rc;
		}
		if (sz == sizeof(int) && nr == DIJUN_RTG_NR_END_SCENE) {
			int gid = 0;

			if (copy_from_user(&gid, uarg, sizeof(gid)))
				return -EFAULT;
			mutex_lock(&g_vip_lock);
			rc = dijun_vip_bridge_handle_rtg_state_cmd(
				&g_vip_state, nr, gid, 0, 0, 0ULL, &caller, &g_kops);
			mutex_unlock(&g_vip_lock);
			return rc;
		}
		if (sz == sizeof(struct dijun_rtg_frame_data)) {
			struct dijun_rtg_frame_data fd;
			int param;

			if (copy_from_user(&fd, uarg, sizeof(fd)))
				return -EFAULT;
			param = (nr == DIJUN_RTG_NR_SET_MARGIN) ? fd.margin : fd.state;
			mutex_lock(&g_vip_lock);
			rc = dijun_vip_bridge_handle_rtg_state_cmd(
				&g_vip_state, nr, fd.group_id, param, fd.fence_type,
				fd.timestamp_ns, &caller, &g_kops);
			mutex_unlock(&g_vip_lock);
			return rc;
		}
		return -EINVAL;
	}

	case DIJUN_RTG_NR_LIST_RTG: {
		struct dijun_rtg_info_data info;

		if (sz != sizeof(info))
			return -EINVAL;
		mutex_lock(&g_vip_lock);
		rc = dijun_vip_bridge_list_rtg(&g_vip_state, &info);
		mutex_unlock(&g_vip_lock);
		if (rc == 0 && copy_to_user(uarg, &info, sizeof(info)))
			return -EFAULT;
		return rc;
	}

	case DIJUN_RTG_NR_LIST_RTG_THREAD: {
		struct dijun_rtg_grp_data gd;
		const struct dijun_rtg_group_entry *grp;
		int k, out_n = 0;

		if (sz != sizeof(gd))
			return -EINVAL;
		if (copy_from_user(&gd, uarg, sizeof(gd)))
			return -EFAULT;
		mutex_lock(&g_vip_lock);
		grp = dijun_vip_find_rtg_group(&g_vip_state, gd.grp_id);
		if (!grp) {
			mutex_unlock(&g_vip_lock);
			return -EINVAL;
		}
		if (!dijun_vip_is_privileged(&caller) &&
		    grp->owner_tgid > 0 && grp->owner_tgid != caller.tgid) {
			g_vip_state.qos_perm_denied++;
			mutex_unlock(&g_vip_lock);
			return -EPERM;
		}
		rc = dijun_vip_bridge_list_rtg_threads(&g_vip_state, &gd);
		if (rc == 0) {
			rcu_read_lock();
			for (k = 0; k < gd.tid_num && k < (int)DIJUN_RTG_MAX_TID_NUM; k++) {
				struct pid *pobj = k_lookup_pid_rcu_locked(gd.tids[k]);
				int vtid = pobj ? (int)pid_vnr(pobj) : 0;

				if (vtid > 0)
					gd.tids[out_n++] = vtid;
			}
			rcu_read_unlock();
			for (k = out_n; k < (int)DIJUN_RTG_MAX_TID_NUM; k++)
				gd.tids[k] = 0;
			gd.tid_num = out_n;
		}
		mutex_unlock(&g_vip_lock);
		if (rc == 0 && copy_to_user(uarg, &gd, sizeof(gd)))
			return -EFAULT;
		return rc;
	}

	case DIJUN_RTG_NR_SEARCH_RTG: {
		if (sz == sizeof(struct dijun_rtg_proc_state_data)) {
			struct dijun_rtg_proc_state_data ps;

			if (copy_from_user(&ps, uarg, sizeof(ps)))
				return -EFAULT;
			mutex_lock(&g_vip_lock);
			if (ps.state_param > 0) {
				int gtid = dijun_vip_resolve_utid_locked(ps.state_param);

				if (gtid <= 0) {
					g_vip_state.rtg_cmd_ok++;
					dijun_vip_clear_pending_pids_locked();
					mutex_unlock(&g_vip_lock);
					return 0;
				}
				ps.state_param = gtid;
			}
			rc = dijun_vip_bridge_handle_rtg_state_cmd(
				&g_vip_state, DIJUN_RTG_NR_SEARCH_RTG,
				ps.grp_id, ps.state_param, 0, 0ULL, &caller, &g_kops);
			dijun_vip_clear_pending_pids_locked();
			mutex_unlock(&g_vip_lock);
			return rc;
		}
		if (sz == sizeof(struct dijun_rtg_enable_data)) {
			/* Legacy NR=12 GET_ENABLE compatibility */
			struct dijun_rtg_enable_data en;
			int val = 0;

			if (copy_from_user(&en, uarg, sizeof(en)))
				return -EFAULT;
			mutex_lock(&g_vip_lock);
			rc = dijun_vip_bridge_handle_rtg_enable(
				&g_vip_state, &val, NULL, true, &caller, &g_kops);
			mutex_unlock(&g_vip_lock);
			en.enable = val;
			if (copy_to_user(uarg, &en, sizeof(en)))
				return -EFAULT;
			return 0;
		}
		return -EINVAL;
	}

	default:
		mutex_lock(&g_vip_lock);
		g_vip_state.qos_invalid++;
		mutex_unlock(&g_vip_lock);
		return -ENOTTY;
	}
}

static long dijun_rtg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_rtg_do_ioctl(file, cmd, (void __user *)(uintptr_t)arg, false);
}

#ifdef CONFIG_COMPAT
static long dijun_rtg_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_rtg_do_ioctl(file, cmd, compat_ptr((compat_uptr_t)arg), true);
}
#else
#define dijun_rtg_compat_ioctl dijun_rtg_ioctl
#endif

static int dijun_ctrl_open(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static int dijun_qos_release(struct inode *inode, struct file *file)
{
	(void)inode;
	mutex_lock(&g_vip_lock);
	dijun_vip_bridge_on_owner_close(&g_vip_state, (u64)(uintptr_t)file, false, &g_kops);
	mutex_unlock(&g_vip_lock);
	return 0;
}

static int dijun_rtg_release(struct inode *inode, struct file *file)
{
	(void)inode;
	mutex_lock(&g_vip_lock);
	dijun_vip_bridge_on_owner_close(&g_vip_state, (u64)(uintptr_t)file, true, &g_kops);
	mutex_unlock(&g_vip_lock);
	return 0;
}

static int dijun_ctrl_nop_release(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static const struct file_operations g_qos_fops = {
	.owner = THIS_MODULE,
	.open = dijun_ctrl_open,
	.release = dijun_qos_release,
	.unlocked_ioctl = dijun_qos_ioctl,
	.compat_ioctl = dijun_qos_compat_ioctl,
};

static const struct file_operations g_rtg_fops = {
	.owner = THIS_MODULE,
	.open = dijun_ctrl_open,
	.release = dijun_rtg_release,
	.unlocked_ioctl = dijun_rtg_ioctl,
	.compat_ioctl = dijun_rtg_compat_ioctl,
};

/*
 * /proc/{self,thread-self}/{sched_qos_ctrl,sched_rtg_ctrl} callers (libqos.z.so &
 * librtg_interface.z.so) open -> ioctl -> close on every operation, so release
 * must NOT tear down RTG groups or QoS boosts owned by the short-lived fd.
 */
static const struct file_operations g_proc_qos_fops = {
	.owner = THIS_MODULE,
	.open = dijun_ctrl_open,
	.release = dijun_ctrl_nop_release,
	.unlocked_ioctl = dijun_qos_ioctl,
	.compat_ioctl = dijun_qos_compat_ioctl,
};

static const struct file_operations g_proc_rtg_fops = {
	.owner = THIS_MODULE,
	.open = dijun_ctrl_open,
	.release = dijun_ctrl_nop_release,
	.unlocked_ioctl = dijun_rtg_ioctl,
	.compat_ioctl = dijun_rtg_compat_ioctl,
};

static const struct file_operations g_auth_fops = {
	.owner = THIS_MODULE,
	.open = dijun_ctrl_open,
	.release = dijun_ctrl_nop_release,
	.unlocked_ioctl = dijun_auth_ioctl,
	.compat_ioctl = dijun_auth_compat_ioctl,
};

static const struct file_operations g_hisi_perf_fops = {
	.owner = THIS_MODULE,
	.open = dijun_ctrl_open,
	.release = dijun_ctrl_nop_release,
	.unlocked_ioctl = dijun_hisi_perf_ioctl,
	.compat_ioctl = dijun_hisi_perf_compat_ioctl,
};

static struct miscdevice g_qos_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "qos_sched_ctrl",
	.fops = &g_qos_fops,
	.mode = 0666,
};

static struct miscdevice g_rtg_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "sched_rtg_ctrl",
	.fops = &g_rtg_fops,
	.mode = 0666,
};

static struct miscdevice g_auth_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "auth_ctrl",
	.fops = &g_auth_fops,
	.mode = 0660,
};

static struct miscdevice g_hisi_perf_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "hisi_perf_ctrl",
	.fops = &g_hisi_perf_fops,
	.mode = 0666,
};

static int dijun_vip_proc_show(struct seq_file *m, void *v)
{
	(void)v;
	mutex_lock(&g_vip_lock);
	dijun_vip_bridge_reap_stale(&g_vip_state, &g_kops);
	seq_printf(m,
		   "enabled=%d\n"
		   "enable_walt_rtg=%d\n"
		   "sym_set_vip_prio=%d\n"
		   "sym_sched_set_group_id=%d\n"
		   "sym_on_hwc_fence_signal=%d\n"
		   "sym_sched_setattr_nocheck=%d\n"
		   "rtg_enabled=%d\n"
		   "sched_cycle=%d\n"
		   "frame_max_util=%d\n"
		   "active_slots=%u\n"
		   "active_rtg_groups=%u\n"
		   "active_auth_entries=%u\n"
		   "qos_apply_ok=%llu\n"
		   "qos_leave_ok=%llu\n"
		   "qos_get_ok=%llu\n"
		   "qos_policy_ok=%llu\n"
		   "qos_perm_denied=%llu\n"
		   "qos_invalid=%llu\n"
		   "auth_cmd_ok=%llu\n"
		   "vip_direct_calls=%llu\n"
		   "vip_fallback_calls=%llu\n"
		   "sched_attr_calls=%llu\n"
		   "sched_nice_fallback_calls=%llu\n"
		   "sched_apply_failures=%llu\n"
		   "rtg_cmd_ok=%llu\n"
		   "rtg_grp_created=%llu\n"
		   "rtg_grp_destroyed=%llu\n"
		   "rtg_frame_begin_ok=%llu\n"
		   "rtg_frame_end_ok=%llu\n"
		   "rtg_margin_updates=%llu\n"
		   "rtg_min_util_updates=%llu\n"
		   "rtg_hwc_fence_calls=%llu\n"
		   "rtg_hwc_fallback_calls=%llu\n"
		   "reaped_exited_tasks=%llu\n"
		   "owner_close_reclaims=%llu\n"
		   "walt_rtg_bind_calls=%llu\n"
		   "walt_rtg_detach_calls=%llu\n"
		   "walt_rtg_fallback_calls=%llu\n"
		   "hisi_perf_min_util_ok=%llu\n"
		   "hisi_perf_max_util_ok=%llu\n"
		   "hisi_perf_proc_max_util_ok=%llu\n"
		   "hisi_perf_ddl_ok=%llu\n"
		   "hisi_perf_rt_ext_ok=%llu\n"
		   "hisi_perf_cluster_freq_recorded=%llu\n"
		   "hisi_perf_stub_ok=%llu\n"
		   "hisi_perf_query_ok=%llu\n"
		   "hisi_perf_unsupported=%llu\n"
		   "qos71_cmd_ok=%llu\n"
		   "qos71_rt_policy_ok=%llu\n",
		   READ_ONCE(enable_vip_bridge) ? 1 : 0,
		   READ_ONCE(enable_walt_rtg) ? 1 : 0,
		   1,
		   1,
		   1,
		   1,
		   g_vip_state.rtg_enabled ? 1 : 0,
		   g_vip_state.sched_cycle,
		   g_vip_state.frame_max_util,
		   g_vip_state.active_count,
		   g_vip_state.active_rtg_groups,
		   g_vip_state.active_auth_entries,
		   g_vip_state.qos_apply_ok,
		   g_vip_state.qos_leave_ok,
		   g_vip_state.qos_get_ok,
		   g_vip_state.qos_policy_ok,
		   g_vip_state.qos_perm_denied,
		   g_vip_state.qos_invalid,
		   g_vip_state.auth_cmd_ok,
		   g_vip_state.vip_direct_calls,
		   g_vip_state.vip_fallback_calls,
		   g_vip_state.sched_attr_calls,
		   g_vip_state.sched_nice_fallback_calls,
		   g_vip_state.sched_apply_failures,
		   g_vip_state.rtg_cmd_ok,
		   g_vip_state.rtg_grp_created,
		   g_vip_state.rtg_grp_destroyed,
		   g_vip_state.rtg_frame_begin_ok,
		   g_vip_state.rtg_frame_end_ok,
		   g_vip_state.rtg_margin_updates,
		   g_vip_state.rtg_min_util_updates,
		   g_vip_state.rtg_hwc_fence_calls,
		   g_vip_state.rtg_hwc_fallback_calls,
		   g_vip_state.reaped_exited_tasks,
		   g_vip_state.owner_close_reclaims,
		   g_vip_state.walt_rtg_bind_calls,
		   g_vip_state.walt_rtg_detach_calls,
		   g_vip_state.walt_rtg_fallback_calls,
		   g_vip_state.hisi_perf_min_util_ok,
		   g_vip_state.hisi_perf_max_util_ok,
		   g_vip_state.hisi_perf_proc_max_util_ok,
		   g_vip_state.hisi_perf_ddl_ok,
		   g_vip_state.hisi_perf_rt_ext_ok,
		   g_vip_state.hisi_perf_cluster_freq_recorded,
		   g_vip_state.hisi_perf_stub_ok,
		   g_vip_state.hisi_perf_query_ok,
		   g_vip_state.hisi_perf_unsupported,
		   g_vip_state.qos71_cmd_ok,
		   g_vip_state.qos71_rt_policy_ok);
	mutex_unlock(&g_vip_lock);
	return 0;
}

static int dijun_vip_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_vip_proc_show, pde_data(inode));
}

static const struct proc_ops g_vip_proc_ops = {
	.proc_open = dijun_vip_proc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int __init dijun_hmos_vip_bridge_init(void)
{
	int rc;

	memset(g_kslot_refs, 0, sizeof(g_kslot_refs));
	memset(g_pending_pids, 0, sizeof(g_pending_pids));
	dijun_vip_bridge_state_init(&g_vip_state);

	g_qos_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_qos_misc);
	if (rc != 0) {
		pr_err("dijun_hmos_vip_bridge: misc_register(qos_sched_ctrl) failed (%d)\n", rc);
		return rc;
	}

	g_rtg_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_rtg_misc);
	if (rc != 0) {
		pr_err("dijun_hmos_vip_bridge: misc_register(sched_rtg_ctrl) failed (%d)\n", rc);
		misc_deregister(&g_qos_misc);
		mutex_lock(&g_vip_lock);
		dijun_vip_clear_pending_pids_locked();
		dijun_vip_bridge_reset_all(&g_vip_state, &g_kops);
		mutex_unlock(&g_vip_lock);
		return rc;
	}

	g_auth_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_auth_misc);
	if (rc == 0) {
		g_auth_misc_registered = true;
	} else {
		pr_warn("dijun_hmos_vip_bridge: optional auth_ctrl skipped (%d)\n", rc);
		g_auth_misc_registered = false;
	}

	g_hisi_perf_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_hisi_perf_misc);
	if (rc == 0) {
		g_hisi_perf_misc_registered = true;
	} else {
		pr_warn("dijun_hmos_vip_bridge: optional hisi_perf_ctrl skipped (%d)\n", rc);
		g_hisi_perf_misc_registered = false;
	}

	g_vip_proc = proc_create("dijun_hmos_vip_bridge", 0444, NULL, &g_vip_proc_ops);
	(void)dijun_register_proc_sched_fops(&g_proc_qos_fops, &g_proc_rtg_fops);
	pr_info("dijun_hmos_vip_bridge: v2.5 loaded (/dev+/proc sched_qos_ctrl,sched_rtg_ctrl,walt_rtg=2..19,auth=%d,hisi_perf=%d)\n",
		g_auth_misc_registered ? 1 : 0,
		g_hisi_perf_misc_registered ? 1 : 0);
	return 0;
}

static void __exit dijun_hmos_vip_bridge_exit(void)
{
	dijun_unregister_proc_sched_fops();
	if (g_vip_proc) {
		proc_remove(g_vip_proc);
		g_vip_proc = NULL;
	}
	if (g_hisi_perf_misc_registered) {
		misc_deregister(&g_hisi_perf_misc);
		g_hisi_perf_misc_registered = false;
	}
	if (g_auth_misc_registered) {
		misc_deregister(&g_auth_misc);
		g_auth_misc_registered = false;
	}
	misc_deregister(&g_rtg_misc);
	misc_deregister(&g_qos_misc);

	mutex_lock(&g_vip_lock);
	dijun_vip_clear_pending_pids_locked();
	dijun_vip_bridge_reset_all(&g_vip_state, &g_kops);
	mutex_unlock(&g_vip_lock);

	pr_info("dijun_hmos_vip_bridge: unloaded cleanly (vip=%llu sched_attr=%llu hwc=%llu reaped=%llu)\n",
		g_vip_state.vip_direct_calls, g_vip_state.sched_attr_calls,
		g_vip_state.rtg_hwc_fence_calls, g_vip_state.reaped_exited_tasks);
}

module_init(dijun_hmos_vip_bridge_init);
module_exit(dijun_hmos_vip_bridge_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("Frame-aware HarmonyOS RTG, QoS and Auth Control to XRING OS4 VIP/WALT-RTG/uclamp bridge");
MODULE_VERSION("2.5-b000026-t4");
