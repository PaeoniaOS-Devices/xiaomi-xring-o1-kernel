// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_rekernel_hmos.c - v3.0 Companion Kernel Module
 *
 * cgroup freezer / binder frozen-process 1ms wakeup radar:
 *   - Hooks GKI-exported android_vh_binder_proc_transaction (zero private binder
 *     struct dereferences; receives caller_task, binder_proc_task, pending_async
 *     directly from kernel tracepoint signature).
 *   - Detects frozen targets via public Linux 6.18.32 APIs (cgroup_task_frozen,
 *     TASK_FROZEN, JOBCTL_TRAP_FREEZE).
 *   - Strictly deadlock-free: O(1) spin_lock_irqsave enqueue inside hook callback
 *     (zero sleep, zero blocking alloc), dispatched asynchronously via
 *     system_highpri_wq (<1ms latency) to Netlink + /dev/dijun_rekernel_hmos.
 *   - Standard Linux 6.18 Kbuild scripts/module.lds layout (.gnu.linkonce.this_module Size == 0x680).
 *   - 100% reversible rmmod cleanly unregisters hook, synchronizes tracepoint,
 *     cancels work, and releases Netlink / miscdevice / procfs resources.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/sched.h>
#include <linux/sched/jobctl.h>
#include <linux/cgroup.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/wait.h>
#include <linux/poll.h>
#include <linux/miscdevice.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/ktime.h>
#include <linux/netlink.h>
#include <net/sock.h>
#include <net/net_namespace.h>
#include <trace/hooks/binder.h>
#include <trace/hooks/signal.h>

#include "dijun_rekernel_hmos.h"
#include "dijun_kstate_nl30.h"

static bool enable_radar = true;
module_param(enable_radar, bool, 0644);
MODULE_PARM_DESC(enable_radar, "Enable frozen binder transaction 1ms wakeup radar");

static bool report_async_txns = false;
static bool enable_signal_radar = false;
module_param(enable_signal_radar, bool, 0644);
MODULE_PARM_DESC(enable_signal_radar, "Optional: also wake frozen targets on critical signals");
module_param(report_async_txns, bool, 0644);
MODULE_PARM_DESC(report_async_txns, "Also report oneway/async transactions to frozen targets");

static unsigned int cooldown_ms = 50U;
module_param(cooldown_ms, uint, 0644);
MODULE_PARM_DESC(cooldown_ms, "Per-target dedup cooldown in milliseconds (0..5000)");

static DEFINE_SPINLOCK(g_rk_lock);
static struct dijun_rekernel_core g_rk_core;
static struct dijun_rekernel_core g_dev_core;
static DECLARE_WAIT_QUEUE_HEAD(g_dev_waitq);
static struct work_struct g_nl_work;

static struct sock *g_nl_sock;
static int g_nl_unit = -1;
static u32 g_nl_client_portid;
static u64 g_nl_sent;
static u64 g_dev_reads;
static bool g_hook_registered;
static bool g_sig_hook_registered;
static struct proc_dir_entry *g_rk_proc;

/* HarmonyOS SUSPEND_MANAGER (SA 1910) Netlink protocol 30 (kstate) */
static DEFINE_SPINLOCK(g_kstate_lock);
static struct dijun_kstate_state g_kstate;
static struct sock *g_kstate_nl_sock;
static struct proc_dir_entry *g_kstate_proc;

static inline bool dijun_task_is_frozen_safe(struct task_struct *p)
{
	unsigned int st;
	unsigned long jc;

	if (!p)
		return false;
	if (cgroup_task_frozen(p))
		return true;
	st = READ_ONCE(p->__state);
	if (st & TASK_FROZEN)
		return true;
	jc = READ_ONCE(p->jobctl);
	return (jc & JOBCTL_TRAP_FREEZE) != 0UL;
}

static inline u32 dijun_task_uid_safe(struct task_struct *p)
{
	const struct cred *cred;
	u32 uid = 0U;

	if (!p)
		return 0U;
	rcu_read_lock();
	cred = __task_cred(p);
	if (cred)
		uid = from_kuid_munged(&init_user_ns, cred->uid);
	rcu_read_unlock();
	return uid;
}

static void dijun_rekernel_nl_send_event(const struct dijun_rekernel_event *ev)
{
	char msg[DIJUN_REKERNEL_MSG_MAX];
	struct sk_buff *skb;
	struct nlmsghdr *nlh;
	u32 portid;
	int len;

	if (!g_nl_sock || !ev)
		return;

	portid = READ_ONCE(g_nl_client_portid);
	if (portid == 0U)
		return;

	len = dijun_rekernel_format_nl_msg(ev, msg, sizeof(msg));
	if (len <= 0 || len >= (int)sizeof(msg))
		return;

	skb = nlmsg_new((size_t)len + 1U, GFP_KERNEL);
	if (!skb)
		return;

	nlh = nlmsg_put(skb, 0, 0, NLMSG_DONE, len + 1, 0);
	if (!nlh) {
		kfree_skb(skb);
		return;
	}
	memcpy(nlmsg_data(nlh), msg, (size_t)len + 1U);

	{
		int rc = netlink_unicast(g_nl_sock, skb, portid, MSG_DONTWAIT);

		if (rc >= 0) {
			unsigned long flags;
			spin_lock_irqsave(&g_rk_lock, flags);
			g_nl_sent++;
			spin_unlock_irqrestore(&g_rk_lock, flags);
		} else if (rc == -ECONNREFUSED) {
			/* Clear dead listener portid so an unprivileged peer cannot reclaim it */
			(void)cmpxchg(&g_nl_client_portid, portid, 0U);
		}
	}
}

static void dijun_rekernel_work_fn(struct work_struct *work)
{
	struct dijun_rekernel_event ev;
	unsigned long flags;
	bool has_ev;

	(void)work;
	for (;;) {
		spin_lock_irqsave(&g_rk_lock, flags);
		has_ev = dijun_rekernel_pop_event(&g_rk_core, &ev);
		spin_unlock_irqrestore(&g_rk_lock, flags);
		if (!has_ev)
			break;
		dijun_rekernel_nl_send_event(&ev);
	}
}

/*
 * GKI vendor hook callback: invoked during binder_proc_transaction.
 * MUST NOT sleep or perform blocking allocation (caller may hold binder locks).
 */
static void dijun_rekernel_binder_txn_vh(
	void *data,
	struct task_struct *caller_task,
	struct task_struct *binder_proc_task,
	struct task_struct *binder_th_task,
	int node_debug_id,
	struct binder_transaction *t,
	bool pending_async)
{
	struct task_struct *target;
	struct task_struct *caller;
	bool frozen_now;
	int caller_pid;
	int target_pid;
	u32 caller_uid;
	u32 target_uid;
	u64 now_ns;
	unsigned long flags;
	int queued_nl;
	int queued_dev;

	(void)data;
	(void)t;
	if (!READ_ONCE(enable_radar))
		return;

	target = binder_th_task ? binder_th_task : binder_proc_task;
	if (!target || (target->flags & PF_KTHREAD))
		return;

	frozen_now = dijun_task_is_frozen_safe(target);
	if (!frozen_now && binder_proc_task && binder_proc_task != target)
		frozen_now = dijun_task_is_frozen_safe(binder_proc_task);
	if (!frozen_now)
		return;

	caller = caller_task ? caller_task : current;
	caller_pid = caller ? task_tgid_nr(caller) : 0;
	target_pid = task_tgid_nr(binder_proc_task ? binder_proc_task : target);
	if (caller_pid <= 0 || target_pid <= 0 || caller_pid == target_pid)
		return;

	caller_uid = dijun_task_uid_safe(caller);
	target_uid = dijun_task_uid_safe(binder_proc_task ? binder_proc_task : target);
	now_ns = ktime_get_mono_fast_ns();

	spin_lock_irqsave(&g_rk_lock, flags);
	{
		unsigned int cd_now = READ_ONCE(cooldown_ms);

		g_rk_core.enabled = READ_ONCE(enable_radar);
		g_rk_core.report_async = READ_ONCE(report_async_txns);
		g_rk_core.cooldown_ns = (u64)(cd_now <= 5000U ? cd_now : 5000U) * 1000000ULL;
	}
	g_dev_core.enabled = g_rk_core.enabled;
	g_dev_core.report_async = g_rk_core.report_async;
	g_dev_core.cooldown_ns = g_rk_core.cooldown_ns;

	queued_nl = dijun_rekernel_record_txn(
		&g_rk_core, caller_pid, caller_uid, target_pid, target_uid,
		node_debug_id, pending_async, true, false, now_ns);
	queued_dev = dijun_rekernel_record_txn(
		&g_dev_core, caller_pid, caller_uid, target_pid, target_uid,
		node_debug_id, pending_async, true, false, now_ns);
	spin_unlock_irqrestore(&g_rk_lock, flags);

	if (queued_nl > 0)
		queue_work(system_highpri_wq, &g_nl_work);
	if (queued_dev > 0)
		wake_up_interruptible(&g_dev_waitq);
}

static void dijun_rekernel_sig_vh(void *data, int sig, struct task_struct *killer,
				  struct task_struct *dst)
{
	unsigned long flags;
	int caller_pid, target_pid, q1, q2;
	u32 caller_uid, target_uid;
	u64 now_ns;

	(void)data;
	if (!READ_ONCE(enable_radar) || !READ_ONCE(enable_signal_radar))
		return;
	if (sig != SIGKILL && sig != SIGTERM && sig != SIGABRT &&
	    sig != SIGUSR1 && sig != SIGUSR2)
		return;
	if (!dst || (dst->flags & PF_KTHREAD) || !dijun_task_is_frozen_safe(dst))
		return;

	caller_pid = killer ? task_tgid_nr(killer) : task_tgid_nr(current);
	target_pid = task_tgid_nr(dst);
	if (caller_pid <= 0 || target_pid <= 0 || caller_pid == target_pid)
		return;

	caller_uid = dijun_task_uid_safe(killer ? killer : current);
	target_uid = dijun_task_uid_safe(dst);
	now_ns = ktime_get_mono_fast_ns();

	spin_lock_irqsave(&g_rk_lock, flags);
	{
		unsigned int cd_now = READ_ONCE(cooldown_ms);

		g_rk_core.enabled = READ_ONCE(enable_radar);
		g_rk_core.cooldown_ns = (u64)(cd_now <= 5000U ? cd_now : 5000U) * 1000000ULL;
	}
	g_dev_core.enabled = g_rk_core.enabled;
	g_dev_core.cooldown_ns = g_rk_core.cooldown_ns;
	q1 = dijun_rekernel_record_txn(&g_rk_core, caller_pid, caller_uid,
				       target_pid, target_uid, sig, false, true, false, now_ns);
	if (q1 > 0)
		g_rk_core.ring[(g_rk_core.head - 1U) & DIJUN_REKERNEL_RING_MASK].flags |= DIJUN_REKERNEL_FLAG_SIGNAL;
	q2 = dijun_rekernel_record_txn(&g_dev_core, caller_pid, caller_uid,
				       target_pid, target_uid, sig, false, true, false, now_ns);
	if (q2 > 0)
		g_dev_core.ring[(g_dev_core.head - 1U) & DIJUN_REKERNEL_RING_MASK].flags |= DIJUN_REKERNEL_FLAG_SIGNAL;
	spin_unlock_irqrestore(&g_rk_lock, flags);

	if (q1 > 0)
		queue_work(system_highpri_wq, &g_nl_work);
	if (q2 > 0)
		wake_up_interruptible(&g_dev_waitq);
}

static void dijun_rekernel_nl_recv(struct sk_buff *skb)
{
	u32 portid;

	if (!skb || skb->len < nlmsg_total_size(0))
		return;
	if (!netlink_capable(skb, CAP_SYS_ADMIN) && !netlink_capable(skb, CAP_NET_ADMIN))
		return;
	portid = NETLINK_CB(skb).portid;
	if (portid != 0U)
		WRITE_ONCE(g_nl_client_portid, portid);
}

static void dijun_kstate_send_validate_ack(struct sock *ksk, u32 portid)
{
	struct sk_buff *reply;
	struct nlmsghdr *nlh;
	struct dijun_ksmsg_hdr ack;
	unsigned long flags;
	int rc;

	if (!ksk || portid == 0U)
		return;

	reply = nlmsg_new(sizeof(ack), GFP_KERNEL);
	if (!reply) {
		spin_lock_irqsave(&g_kstate_lock, flags);
		g_kstate.validate_ack_err++;
		spin_unlock_irqrestore(&g_kstate_lock, flags);
		return;
	}
	nlh = nlmsg_put(reply, 0, 0, NLMSG_DONE, sizeof(ack), 0);
	if (!nlh) {
		kfree_skb(reply);
		spin_lock_irqsave(&g_kstate_lock, flags);
		g_kstate.validate_ack_err++;
		spin_unlock_irqrestore(&g_kstate_lock, flags);
		return;
	}
	ack.tag = DIJUN_KSMSG_TAG_VALIDATE;
	ack.src = 0;
	ack.dst = 0;
	ack.length = 0;
	memcpy(nlmsg_data(nlh), &ack, sizeof(ack));

	rc = netlink_unicast(ksk, reply, portid, MSG_DONTWAIT);
	spin_lock_irqsave(&g_kstate_lock, flags);
	if (rc >= 0) {
		g_kstate.validate_ack_tx++;
	} else {
		g_kstate.validate_ack_err++;
		if (rc == -ECONNREFUSED && g_kstate.client_portid == portid) {
			g_kstate.client_portid = 0U;
			g_kstate.connected = false;
		}
	}
	spin_unlock_irqrestore(&g_kstate_lock, flags);
}

static void dijun_kstate_nl_recv(struct sk_buff *skb)
{
	struct nlmsghdr *nlh;
	struct dijun_ksmsg_hdr hdr;
	const u8 *payload = NULL;
	u32 data_len = 0U;
	u32 portid;
	u32 sender_uid;
	bool send_ack = false;
	unsigned long flags;
	int rc;

	if (!skb)
		return;

	sender_uid = from_kuid_munged(&init_user_ns, current_euid());
	if (!dijun_kstate_sender_allowed(sender_uid, false) &&
	    !dijun_kstate_sender_allowed(sender_uid, netlink_capable(skb, CAP_SYS_ADMIN))) {
		spin_lock_irqsave(&g_kstate_lock, flags);
		g_kstate.auth_rejected++;
		spin_unlock_irqrestore(&g_kstate_lock, flags);
		return;
	}

	if (skb->len < NLMSG_HDRLEN + sizeof(hdr) ||
	    skb_headlen(skb) < NLMSG_HDRLEN + sizeof(hdr)) {
		spin_lock_irqsave(&g_kstate_lock, flags);
		g_kstate.malformed_rx++;
		spin_unlock_irqrestore(&g_kstate_lock, flags);
		return;
	}

	nlh = nlmsg_hdr(skb);
	memcpy(&hdr, nlmsg_data(nlh), sizeof(hdr));
	rc = dijun_kstate_validate_frame(skb_headlen(skb), nlh->nlmsg_len, &hdr, &data_len);
	if (rc != 0) {
		spin_lock_irqsave(&g_kstate_lock, flags);
		g_kstate.malformed_rx++;
		spin_unlock_irqrestore(&g_kstate_lock, flags);
		return;
	}

	if (data_len > 0U)
		payload = (const u8 *)nlmsg_data(nlh) + sizeof(hdr);
	portid = NETLINK_CB(skb).portid;

	spin_lock_irqsave(&g_kstate_lock, flags);
	(void)dijun_kstate_handle_msg(&g_kstate, portid, &hdr, payload, data_len, &send_ack);
	spin_unlock_irqrestore(&g_kstate_lock, flags);

	if (send_ack)
		dijun_kstate_send_validate_ack(skb->sk ? skb->sk : READ_ONCE(g_kstate_nl_sock), portid);
}

static int dijun_kstate_proc_show(struct seq_file *m, void *v)
{
	struct dijun_kstate_state snap;
	unsigned long flags;

	(void)v;
	spin_lock_irqsave(&g_kstate_lock, flags);
	snap = g_kstate;
	spin_unlock_irqrestore(&g_kstate_lock, flags);

	seq_printf(m,
		   "proto=%d\n"
		   "sock_active=%d\n"
		   "connected=%d\n"
		   "client_portid=%u\n"
		   "event_mask=0x%08x\n"
		   "validate_rx=%llu\n"
		   "validate_ack_tx=%llu\n"
		   "validate_ack_err=%llu\n"
		   "mask_rx=%llu\n"
		   "cmd_rx=%llu\n"
		   "unknown_tag_rx=%llu\n"
		   "auth_rejected=%llu\n"
		   "malformed_rx=%llu\n"
		   "last_cmd_type=%u\n"
		   "last_cmd_val=%u\n"
		   "last_cmd_text=%s\n",
		   DIJUN_KSTATE_NETLINK_PROTO,
		   READ_ONCE(g_kstate_nl_sock) ? 1 : 0,
		   snap.connected ? 1 : 0,
		   snap.client_portid,
		   snap.event_mask,
		   (unsigned long long)snap.validate_rx,
		   (unsigned long long)snap.validate_ack_tx,
		   (unsigned long long)snap.validate_ack_err,
		   (unsigned long long)snap.mask_rx,
		   (unsigned long long)snap.cmd_rx,
		   (unsigned long long)snap.unknown_tag_rx,
		   (unsigned long long)snap.auth_rejected,
		   (unsigned long long)snap.malformed_rx,
		   (unsigned int)snap.last_cmd_type,
		   (unsigned int)snap.last_cmd_val,
		   snap.last_cmd_text);
	return 0;
}

static int dijun_kstate_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_kstate_proc_show, pde_data(inode));
}

static const struct proc_ops g_kstate_proc_ops = {
	.proc_open    = dijun_kstate_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static bool dijun_rk_dev_pending(void)
{
	unsigned long flags;
	bool pending;

	spin_lock_irqsave(&g_rk_lock, flags);
	pending = (dijun_rekernel_pending_count(&g_dev_core) > 0U);
	spin_unlock_irqrestore(&g_rk_lock, flags);
	return pending;
}

static ssize_t dijun_rk_dev_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct dijun_rekernel_event ev;
	char msg[DIJUN_REKERNEL_MSG_MAX];
	unsigned long flags;
	bool has_ev;
	int len = 0;
	int err = 0;

	(void)ppos;
	if (!buf)
		return -EFAULT;
	if (count < 64U)
		return -EINVAL;

	for (;;) {
		spin_lock_irqsave(&g_rk_lock, flags);
		has_ev = dijun_rekernel_peek_event(&g_dev_core, &ev);
		if (has_ev) {
			len = dijun_rekernel_format_nl_msg(&ev, msg, sizeof(msg));
			if (len <= 0 || len >= (int)sizeof(msg)) {
				err = -EIO;
			} else if ((size_t)len + 1U > count) {
				err = -EINVAL;
			} else {
				(void)dijun_rekernel_pop_event(&g_dev_core, &ev);
			}
		}
		spin_unlock_irqrestore(&g_rk_lock, flags);

		if (err != 0)
			return err;
		if (has_ev)
			break;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		if (wait_event_interruptible(g_dev_waitq, dijun_rk_dev_pending()))
			return -ERESTARTSYS;
	}

	msg[len] = '\n';
	if (copy_to_user(buf, msg, (size_t)len + 1U)) {
		bool requeued;

		spin_lock_irqsave(&g_rk_lock, flags);
		requeued = dijun_rekernel_push_front_event(&g_dev_core, &ev);
		spin_unlock_irqrestore(&g_rk_lock, flags);
		if (!requeued)
			pr_warn_ratelimited("dijun_rekernel_hmos: dev requeue dropped event target_pid=%d (ring+stash full)\n",
					    ev.target_pid);
		wake_up_interruptible(&g_dev_waitq);
		return -EFAULT;
	}

	spin_lock_irqsave(&g_rk_lock, flags);
	g_dev_reads++;
	spin_unlock_irqrestore(&g_rk_lock, flags);
	return (ssize_t)len + 1;
}

static __poll_t dijun_rk_dev_poll(struct file *file, poll_table *wait)
{
	__poll_t mask = 0;

	poll_wait(file, &g_dev_waitq, wait);
	if (dijun_rk_dev_pending())
		mask |= EPOLLIN | EPOLLRDNORM;
	return mask;
}

static long dijun_rk_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)(uintptr_t)arg;
	unsigned long flags;

	(void)file;

	switch (cmd) {
	case DIJUN_REKERNEL_IOC_GET_STATS: {
		struct dijun_rekernel_stats st;

		if (!uarg)
			return -EFAULT;
		memset(&st, 0, sizeof(st));
		spin_lock_irqsave(&g_rk_lock, flags);
		st.events_emitted = g_rk_core.events_emitted;
		st.sync_wakeups = g_rk_core.sync_wakeups;
		st.async_wakeups = g_rk_core.async_wakeups;
		st.dedup_suppressed = g_rk_core.dedup_suppressed;
		st.ring_overflows = g_rk_core.ring_overflows;
		st.netlink_sent = g_nl_sent;
		st.dev_read_count = g_dev_reads;
		st.ring_pending = dijun_rekernel_pending_count(&g_dev_core);
		st.netlink_unit = g_nl_unit;
		st.enabled = READ_ONCE(enable_radar) ? 1U : 0U;
		st.report_async = READ_ONCE(report_async_txns) ? 1U : 0U;
		st.cooldown_ms = READ_ONCE(cooldown_ms);
		spin_unlock_irqrestore(&g_rk_lock, flags);

		if (copy_to_user(uarg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case DIJUN_REKERNEL_IOC_GET_STATS_V2: {
		struct dijun_rekernel_stats_v2 st2;

		if (!uarg)
			return -EFAULT;
		memset(&st2, 0, sizeof(st2));
		spin_lock_irqsave(&g_rk_lock, flags);
		st2.base.events_emitted = g_rk_core.events_emitted;
		st2.base.sync_wakeups = g_rk_core.sync_wakeups;
		st2.base.async_wakeups = g_rk_core.async_wakeups;
		st2.base.dedup_suppressed = g_rk_core.dedup_suppressed;
		st2.base.ring_overflows = g_rk_core.ring_overflows;
		st2.base.netlink_sent = g_nl_sent;
		st2.base.dev_read_count = g_dev_reads;
		st2.base.ring_pending = dijun_rekernel_pending_count(&g_dev_core);
		st2.base.netlink_unit = g_nl_unit;
		st2.base.enabled = READ_ONCE(enable_radar) ? 1U : 0U;
		st2.base.report_async = READ_ONCE(report_async_txns) ? 1U : 0U;
		st2.base.cooldown_ms = READ_ONCE(cooldown_ms);
		st2.dev_ring_overflows = g_dev_core.ring_overflows;
		st2.dev_requeue_drops = g_dev_core.requeue_drops;
		st2.dev_stashed_pending = g_dev_core.has_requeue_stash ? 1U : 0U;
		spin_unlock_irqrestore(&g_rk_lock, flags);

		if (copy_to_user(uarg, &st2, sizeof(st2)))
			return -EFAULT;
		return 0;
	}
	case DIJUN_REKERNEL_IOC_SET_COOLDOWN: {
		u32 cd = 0U;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (!uarg)
			return -EFAULT;
		if (copy_from_user(&cd, uarg, sizeof(cd)))
			return -EFAULT;
		if (cd > 5000U)
			return -EINVAL;
		spin_lock_irqsave(&g_rk_lock, flags);
		WRITE_ONCE(cooldown_ms, cd);
		g_rk_core.cooldown_ns = (u64)cd * 1000000ULL;
		g_dev_core.cooldown_ns = g_rk_core.cooldown_ns;
		spin_unlock_irqrestore(&g_rk_lock, flags);
		return 0;
	}
	case DIJUN_REKERNEL_IOC_INJECT_PROBE: {
		struct dijun_rekernel_event ev;
		unsigned int cd_now;
		u64 now_ns;
		int q1, q2;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (!uarg)
			return -EFAULT;
		if (copy_from_user(&ev, uarg, sizeof(ev)))
			return -EFAULT;
		now_ns = ktime_get_mono_fast_ns();
		cd_now = READ_ONCE(cooldown_ms);
		spin_lock_irqsave(&g_rk_lock, flags);
		g_rk_core.enabled = READ_ONCE(enable_radar);
		g_rk_core.report_async = READ_ONCE(report_async_txns);
		g_rk_core.cooldown_ns = (u64)(cd_now <= 5000U ? cd_now : 5000U) * 1000000ULL;
		g_dev_core.enabled = g_rk_core.enabled;
		g_dev_core.report_async = g_rk_core.report_async;
		g_dev_core.cooldown_ns = g_rk_core.cooldown_ns;
		q1 = dijun_rekernel_record_txn(
			&g_rk_core, ev.caller_pid, ev.caller_uid, ev.target_pid, ev.target_uid,
			ev.node_debug_id, (ev.flags & DIJUN_REKERNEL_FLAG_ONEWAY) != 0U,
			true, true, now_ns);
		q2 = dijun_rekernel_record_txn(
			&g_dev_core, ev.caller_pid, ev.caller_uid, ev.target_pid, ev.target_uid,
			ev.node_debug_id, (ev.flags & DIJUN_REKERNEL_FLAG_ONEWAY) != 0U,
			true, true, now_ns);
		spin_unlock_irqrestore(&g_rk_lock, flags);
		if (q1 > 0)
			queue_work(system_highpri_wq, &g_nl_work);
		if (q2 > 0)
			wake_up_interruptible(&g_dev_waitq);
		return (q1 > 0 || q2 > 0) ? 0 : -EINVAL;
	}
	default:
		return -ENOTTY;
	}
}

#ifdef CONFIG_COMPAT
static long dijun_rk_dev_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_rk_dev_ioctl(file, cmd, (unsigned long)compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_rk_dev_compat_ioctl dijun_rk_dev_ioctl
#endif

static const struct file_operations g_rk_dev_fops = {
	.owner = THIS_MODULE,
	.read = dijun_rk_dev_read,
	.poll = dijun_rk_dev_poll,
	.unlocked_ioctl = dijun_rk_dev_ioctl,
	.compat_ioctl = dijun_rk_dev_compat_ioctl,
};

static struct miscdevice g_rk_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "dijun_rekernel_hmos",
	.fops = &g_rk_dev_fops,
	.mode = 0660,
};

static int dijun_rk_proc_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	u64 emitted, sync_w, async_w, dedup, overflow;
	u64 nl_s, dev_r, dev_ovf, dev_rq_drops;
	u32 pend, stashed;

	(void)v;
	spin_lock_irqsave(&g_rk_lock, flags);
	emitted = g_rk_core.events_emitted;
	sync_w = g_rk_core.sync_wakeups;
	async_w = g_rk_core.async_wakeups;
	dedup = g_rk_core.dedup_suppressed;
	overflow = g_rk_core.ring_overflows;
	nl_s = g_nl_sent;
	dev_r = g_dev_reads;
	pend = dijun_rekernel_pending_count(&g_dev_core);
	dev_ovf = g_dev_core.ring_overflows;
	dev_rq_drops = g_dev_core.requeue_drops;
	stashed = g_dev_core.has_requeue_stash ? 1U : 0U;
	spin_unlock_irqrestore(&g_rk_lock, flags);

	seq_printf(m,
		   "enabled=%d\n"
		   "netlink_unit=%d\n"
		   "netlink_client_portid=%u\n"
		   "hook_registered=%d\n"
		   "report_async=%d\n"
		   "cooldown_ms=%u\n"
		   "events_emitted=%llu\n"
		   "sync_wakeups=%llu\n"
		   "async_wakeups=%llu\n"
		   "dedup_suppressed=%llu\n"
		   "ring_overflows=%llu\n"
		   "netlink_sent=%llu\n"
		   "dev_read_count=%llu\n"
		   "dev_ring_pending=%u\n"
		   "dev_ring_overflows=%llu\n"
		   "dev_requeue_drops=%llu\n"
		   "dev_stashed_pending=%u\n",
		   READ_ONCE(enable_radar) ? 1 : 0,
		   g_nl_unit,
		   READ_ONCE(g_nl_client_portid),
		   g_hook_registered ? 1 : 0,
		   READ_ONCE(report_async_txns) ? 1 : 0,
		   READ_ONCE(cooldown_ms),
		   emitted,
		   sync_w,
		   async_w,
		   dedup,
		   overflow,
		   nl_s,
		   dev_r,
		   pend,
		   dev_ovf,
		   dev_rq_drops,
		   stashed);
	return 0;
}

static int dijun_rk_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_rk_proc_show, pde_data(inode));
}

static const struct proc_ops g_rk_proc_ops = {
	.proc_open = dijun_rk_proc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int __init dijun_rekernel_hmos_init(void)
{
	struct netlink_kernel_cfg cfg = {
		.input = dijun_rekernel_nl_recv,
	};
	struct netlink_kernel_cfg kstate_cfg = {
		.input = dijun_kstate_nl_recv,
	};
	int unit;
	int rc;

	dijun_rekernel_core_init(&g_rk_core);
	dijun_rekernel_core_init(&g_dev_core);
	dijun_kstate_state_init(&g_kstate);
	INIT_WORK(&g_nl_work, dijun_rekernel_work_fn);

	/* Reserve Netlink unit 30 exclusively for HarmonyOS SUSPEND_MANAGER (kstate) */
	g_kstate_nl_sock = netlink_kernel_create(&init_net, DIJUN_KSTATE_NETLINK_PROTO, &kstate_cfg);
	if (!g_kstate_nl_sock)
		pr_warn("dijun_rekernel_hmos: Netlink proto %d (kstate) unavailable\n",
			DIJUN_KSTATE_NETLINK_PROTO);

	for (unit = DIJUN_REKERNEL_MIN_UNIT; unit <= DIJUN_REKERNEL_MAX_UNIT; unit++) {
		if (unit == DIJUN_KSTATE_NETLINK_PROTO)
			continue;
		g_nl_sock = netlink_kernel_create(&init_net, unit, &cfg);
		if (g_nl_sock) {
			g_nl_unit = unit;
			break;
		}
	}

	g_rk_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_rk_misc);
	if (rc != 0) {
		pr_err("dijun_rekernel_hmos: misc_register failed (%d)\n", rc);
		if (g_nl_sock) {
			netlink_kernel_release(g_nl_sock);
			g_nl_sock = NULL;
			g_nl_unit = -1;
		}
		if (g_kstate_nl_sock) {
			netlink_kernel_release(g_kstate_nl_sock);
			g_kstate_nl_sock = NULL;
		}
		return rc;
	}

	rc = register_trace_android_vh_binder_proc_transaction(dijun_rekernel_binder_txn_vh, NULL);
	if (rc == 0) {
		g_hook_registered = true;
	} else {
		pr_warn("dijun_rekernel_hmos: binder vendor hook unavailable (%d), probe-only mode\n", rc);
	}

	if (register_trace_android_vh_do_send_sig_info(dijun_rekernel_sig_vh, NULL) == 0)
		g_sig_hook_registered = true;
	g_rk_proc = proc_create("dijun_rekernel_hmos", 0444, NULL, &g_rk_proc_ops);
	g_kstate_proc = proc_create("dijun_kstate_nl30", 0444, NULL, &g_kstate_proc_ops);
	pr_info("dijun_rekernel_hmos: loaded (nl_unit=%d kstate_nl30=%d hook=%d sig_hook=%d cooldown_ms=%u)\n",
		g_nl_unit, g_kstate_nl_sock ? 1 : 0, g_hook_registered ? 1 : 0,
		g_sig_hook_registered ? 1 : 0, cooldown_ms);
	return 0;
}

static void __exit dijun_rekernel_hmos_exit(void)
{
	bool need_sync = false;

	if (g_sig_hook_registered) {
		unregister_trace_android_vh_do_send_sig_info(dijun_rekernel_sig_vh, NULL);
		g_sig_hook_registered = false;
		need_sync = true;
	}
	if (g_hook_registered) {
		unregister_trace_android_vh_binder_proc_transaction(dijun_rekernel_binder_txn_vh, NULL);
		g_hook_registered = false;
		need_sync = true;
	}
	if (need_sync)
		tracepoint_synchronize_unregister();
	if (g_kstate_proc) {
		proc_remove(g_kstate_proc);
		g_kstate_proc = NULL;
	}
	if (g_rk_proc) {
		proc_remove(g_rk_proc);
		g_rk_proc = NULL;
	}
	misc_deregister(&g_rk_misc);
	cancel_work_sync(&g_nl_work);
	if (g_nl_sock) {
		netlink_kernel_release(g_nl_sock);
		g_nl_sock = NULL;
		g_nl_unit = -1;
	}
	if (g_kstate_nl_sock) {
		struct sock *ksk = g_kstate_nl_sock;

		WRITE_ONCE(g_kstate_nl_sock, NULL);
		netlink_kernel_release(ksk);
	}
	pr_info("dijun_rekernel_hmos: unloaded (emitted=%llu sync=%llu dedup=%llu)\n",
		g_rk_core.events_emitted, g_rk_core.sync_wakeups, g_rk_core.dedup_suppressed);
}

module_init(dijun_rekernel_hmos_init);
module_exit(dijun_rekernel_hmos_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("paeoniaos-bsp");
MODULE_DESCRIPTION("HarmonyOS cgroup freezer and binder 1ms wakeup radar");
MODULE_VERSION("1.1-opt4");
