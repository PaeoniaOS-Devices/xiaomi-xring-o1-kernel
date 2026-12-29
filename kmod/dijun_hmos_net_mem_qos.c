// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_net_mem_qos.c - HarmonyOS NEXT 7.0 Foreground Network Low-Latency
 * QoS + Real-Time MGLRU Memory Ledger, protect_lru & workingset Companion
 * Kernel Module for Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Sub-features:
 *   A. Foreground Low-Latency Network Priority:
 *      - Registers /proc/net/foreground_uid, /proc/net/dpa_uid, and
 *        /proc/net/aware/{fg_uids,fg_uid,bg_uids,bg_uid,bg_pids,aware_ctrl}
 *        under init_net.proc_net (matching .115 genfscon proc "/net" proc_net);
 *      - Uses RCU + spinlock_t copy-on-write UID snapshots and attaches
 *        lightweight NF_INET_LOCAL_OUT hooks (IPv4 + IPv6) on init_net via
 *        nf_register_net_hooks(): marks foreground sockets TC_PRIO_INTERACTIVE (6)
 *        and background-throttled sockets TC_PRIO_FILLER (1) for local qdisc
 *        scheduling without mutating IP DSCP/headers or payload.
 *   B. Real-Time MGLRU Memory Ledger, protect_lru & /dev/workingset:
 *      - Registers /proc/protect_lru + /proc/sys/vm/protect_lru/<node> for font and
 *        critical file-cache keepalive policy & bounded budget tracking;
 *      - Registers /proc/sys/vm/memctrl/{mem_slice,slab_leakage_threshold,
 *        memmgr_ctrl,seczone_kill_min_adj,mem_ledger/mem_ledger_event} backed
 *        100% by live kernel si_meminfo / si_swapinfo / si_mem_available /
 *        vm_node_stat / vm_zone_stat telemetry (zero hardcoded fake numbers);
 *      - Registers /dev/workingset with MISC_DYNAMIC_MINOR for cold-boot
 *        working-set state & preread hints.
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/eventfd.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/memcontrol.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/ratelimit.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/shrinker.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/swap.h>
#include <linux/sysctl.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/vmstat.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <uapi/linux/pkt_sched.h>

#include "dijun_hmos_net_mem_qos.h"

static bool enable_net_qos = true;
module_param(enable_net_qos, bool, 0644);
MODULE_PARM_DESC(enable_net_qos, "Enable NF_INET_LOCAL_OUT foreground/background skb priority tagging");

static bool enable_workingset_dev = true;
module_param(enable_workingset_dev, bool, 0644);
MODULE_PARM_DESC(enable_workingset_dev, "Register /dev/dijun_workingset miscdevice (MISC_DYNAMIC_MINOR)");

struct dijun_net_qos_rcu_snap {
	struct rcu_head rcu;
	struct dijun_net_uid_set set;
};

static DEFINE_SPINLOCK(g_net_lock);
static struct dijun_net_uid_set g_net_mutable;
static struct dijun_net_qos_rcu_snap __rcu *g_net_snap;

static atomic64_t g_nf_fg_prio_pkts  = ATOMIC64_INIT(0);
static atomic64_t g_nf_bg_prio_pkts  = ATOMIC64_INIT(0);
static atomic64_t g_nf_neutral_pkts  = ATOMIC64_INIT(0);
static atomic64_t g_nf_no_sk_pkts    = ATOMIC64_INIT(0);
static atomic64_t g_nf_ipv4_pkts     = ATOMIC64_INIT(0);
static atomic64_t g_nf_ipv6_pkts     = ATOMIC64_INIT(0);
static atomic64_t g_nf_fg_bytes      = ATOMIC64_INIT(0);
static atomic64_t g_nf_bg_bytes      = ATOMIC64_INIT(0);

static DEFINE_SPINLOCK(g_mem_lock);
static struct dijun_protect_lru_state g_protect_lru;
static struct dijun_memctrl_cfg g_memctrl_cfg;
static struct dijun_workingset_state g_workingset;
static struct dijun_reclaim_mm_state g_reclaim_mm;
static struct dijun_dma_reclaim_state g_dma_reclaim;
static DEFINE_RATELIMIT_STATE(g_reclaim_mm_rs, 2 * HZ, 2);
static DEFINE_RATELIMIT_STATE(g_dma_pressure_rs, HZ, 2);

static struct proc_dir_entry *g_proc_fg_uid;
static struct proc_dir_entry *g_proc_dpa_uid;
static struct proc_dir_entry *g_proc_aware_dir;
static struct proc_dir_entry *g_proc_protect_lru;
static struct proc_dir_entry *g_proc_diag;

static struct ctl_table_header *g_sysctl_memctrl_hdr;
static struct ctl_table_header *g_sysctl_memledger_hdr;
static struct ctl_table_header *g_sysctl_protectlru_hdr;
static struct ctl_table_header *g_sysctl_vm_ext_hdr;

static bool g_nf_hooks_registered;
static bool g_ws_misc_registered;
static bool g_dma_reclaim_registered;

/* -------------------------------------------------------------------------
 * RCU Snapshot Publication & Netfilter NF_INET_LOCAL_OUT Hook
 * ------------------------------------------------------------------------- */
static void dijun_free_net_snap_rcu(struct rcu_head *rcu)
{
	struct dijun_net_qos_rcu_snap *s =
		container_of(rcu, struct dijun_net_qos_rcu_snap, rcu);

	kfree(s);
}

typedef int (*dijun_net_mutator_t)(struct dijun_net_uid_set *ns, const char *kbuf);

static int dijun_update_net_snapshot(dijun_net_mutator_t mutator, const char *kbuf)
{
	struct dijun_net_qos_rcu_snap *next_snap;
	struct dijun_net_qos_rcu_snap *old_snap;
	int rc;

	next_snap = kzalloc(sizeof(*next_snap), GFP_KERNEL);
	if (!next_snap)
		return -ENOMEM;

	spin_lock_bh(&g_net_lock);
	next_snap->set = g_net_mutable;
	rc = mutator(&next_snap->set, kbuf);
	if (rc != 0) {
		spin_unlock_bh(&g_net_lock);
		kfree(next_snap);
		return rc;
	}
	g_net_mutable = next_snap->set;
	old_snap = rcu_dereference_protected(g_net_snap, lockdep_is_held(&g_net_lock));
	rcu_assign_pointer(g_net_snap, next_snap);
	spin_unlock_bh(&g_net_lock);

	if (old_snap)
		call_rcu(&old_snap->rcu, dijun_free_net_snap_rcu);
	return 0;
}

static int dijun_mut_fg_uids(struct dijun_net_uid_set *ns, const char *kbuf)
{
	return dijun_net_parse_uid_list(kbuf, ns->fg_uids,
					DIJUN_AWARE_UID_CAP, &ns->fg_count);
}

static int dijun_mut_bg_uids(struct dijun_net_uid_set *ns, const char *kbuf)
{
	return dijun_net_parse_uid_list(kbuf, ns->bg_uids,
					DIJUN_AWARE_UID_CAP, &ns->bg_count);
}

static int dijun_mut_bg_pids(struct dijun_net_uid_set *ns, const char *kbuf)
{
	return dijun_net_parse_pid_list(kbuf, ns->bg_pids,
					DIJUN_AWARE_UID_CAP, &ns->bg_pid_count);
}

static unsigned int dijun_nf_local_out_hook(void *priv,
					    struct sk_buff *skb,
					    const struct nf_hook_state *state)
{
	const struct dijun_net_qos_rcu_snap *snap;
	struct sock *sk;
	u32 sk_uid;
	enum dijun_net_pkt_verdict verdict = DIJUN_NET_VERDICT_NEUTRAL;
	u32 new_prio;

	(void)priv;
	if (!READ_ONCE(enable_net_qos) || !skb)
		return NF_ACCEPT;

	if (state) {
		if (state->pf == NFPROTO_IPV4)
			atomic64_inc(&g_nf_ipv4_pkts);
		else if (state->pf == NFPROTO_IPV6)
			atomic64_inc(&g_nf_ipv6_pkts);
	}

	sk = skb->sk;
	if (!sk || !sk_fullsock(sk)) {
		atomic64_inc(&g_nf_no_sk_pkts);
		return NF_ACCEPT;
	}

	sk_uid = from_kuid_munged(&init_user_ns, READ_ONCE(sk->sk_uid));

	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap) {
		new_prio = dijun_net_classify_skb_prio(
			&snap->set, sk_uid, skb->priority, &verdict);
		if (verdict == DIJUN_NET_VERDICT_FG_HIGH) {
			skb->priority = new_prio;
			atomic64_inc(&g_nf_fg_prio_pkts);
			atomic64_add((s64)skb->len, &g_nf_fg_bytes);
		} else if (verdict == DIJUN_NET_VERDICT_BG_LOW) {
			skb->priority = new_prio;
			atomic64_inc(&g_nf_bg_prio_pkts);
			atomic64_add((s64)skb->len, &g_nf_bg_bytes);
		} else {
			atomic64_inc(&g_nf_neutral_pkts);
		}
	}
	rcu_read_unlock();

	return NF_ACCEPT;
}

static const struct nf_hook_ops g_nf_hooks[] = {
	{
		.hook     = dijun_nf_local_out_hook,
		.pf       = NFPROTO_IPV4,
		.hooknum  = NF_INET_LOCAL_OUT,
		.priority = NF_IP_PRI_MANGLE,
	},
	{
		.hook     = dijun_nf_local_out_hook,
		.pf       = NFPROTO_IPV6,
		.hooknum  = NF_INET_LOCAL_OUT,
		.priority = NF_IP_PRI_MANGLE,
	},
};

/* -------------------------------------------------------------------------
 * /proc/net/{foreground_uid,dpa_uid,aware/<node>} Handlers
 * ------------------------------------------------------------------------- */
static int dijun_nmq_check_ppos(const loff_t *ppos, size_t n, loff_t *next_pos)
{
	if (!ppos)
		return 0;
	if (*ppos < 0)
		return -EINVAL;
	if (check_add_overflow(*ppos, (loff_t)n, next_pos))
		return -EOVERFLOW;
	return 0;
}

static int dijun_copy_proc_write_buf(const char __user *ubuf, size_t count,
				     char *kbuf, size_t kcap)
{
	if (!ubuf)
		return -EFAULT;
	if (count == 0U || count >= kcap)
		return -EINVAL;
	if (copy_from_user(kbuf, ubuf, count))
		return -EFAULT;
	if (memchr(kbuf, '\0', count) != NULL)
		return -EINVAL;
	kbuf[count] = '\0';
	return 0;
}

static int dijun_fg_uid_show(struct seq_file *m, void *v)
{
	const struct dijun_net_qos_rcu_snap *snap;
	u32 uid = 0U;

	(void)v;
	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap && snap->set.has_primary_fg)
		uid = snap->set.primary_fg_uid;
	rcu_read_unlock();

	seq_printf(m, "%u\n", uid);
	return 0;
}

static int dijun_fg_uid_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_fg_uid_show, pde_data(inode));
}

static ssize_t dijun_fg_uid_write(struct file *file, const char __user *ubuf,
				  size_t count, loff_t *ppos)
{
	char kbuf[64];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	rc = dijun_update_net_snapshot(dijun_net_parse_foreground_uid, kbuf);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_proc_fg_uid_ops = {
	.proc_open    = dijun_fg_uid_open,
	.proc_read    = seq_read,
	.proc_write   = dijun_fg_uid_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int dijun_dpa_uid_show(struct seq_file *m, void *v)
{
	const struct dijun_net_qos_rcu_snap *snap;
	u32 wifi_sw = 0U, sup_wifi = 0U, bypass = 0U, dpa_cnt = 0U;
	u32 uids[DIJUN_DPA_UID_CAP];
	u32 opts[DIJUN_DPA_UID_CAP];
	unsigned int i;

	(void)v;
	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap) {
		wifi_sw = snap->set.dpa_wifi_switch;
		sup_wifi = snap->set.dpa_support_wifi;
		bypass = snap->set.dpa_stack_bypass;
		dpa_cnt = snap->set.dpa_count;
		if (dpa_cnt > DIJUN_DPA_UID_CAP)
			dpa_cnt = DIJUN_DPA_UID_CAP;
		if (dpa_cnt > 0U) {
			memcpy(uids, snap->set.dpa_uids, dpa_cnt * sizeof(uids[0]));
			memcpy(opts, snap->set.dpa_opts, dpa_cnt * sizeof(opts[0]));
		}
	}
	rcu_read_unlock();

	seq_puts(m, "*************************************\n");
	seq_puts(m, "        dpa wifi switch\n");
	seq_puts(m, "*************************************\n");
	seq_printf(m, "         wifi status: %u\n\n", wifi_sw);
	seq_puts(m, "*************************************\n");
	seq_printf(m, "         dpa stack support wifi: %u\n\n", sup_wifi);
	seq_puts(m, "*************************************\n");
	seq_puts(m, "        dpa stack bypass status\n");
	seq_puts(m, "*************************************\n");
	seq_printf(m, "         bypass status: %u\n\n", bypass);
	if (dpa_cnt > 0U) {
		seq_puts(m, "*************************************\n");
		seq_printf(m, "        uid  sockopt  list-cnt(%u)\n", dpa_cnt);
		seq_puts(m, "*************************************\n");
		for (i = 0U; i < dpa_cnt; i++)
			seq_printf(m, "%11u  %7u\n", uids[i], opts[i]);
	}
	return 0;
}

static int dijun_dpa_uid_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_dpa_uid_show, pde_data(inode));
}

static ssize_t dijun_dpa_uid_write(struct file *file, const char __user *ubuf,
				   size_t count, loff_t *ppos)
{
	char kbuf[DIJUN_AWARE_BUF_MAX];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	rc = dijun_update_net_snapshot(dijun_net_parse_dpa_cmd, kbuf);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_proc_dpa_uid_ops = {
	.proc_open    = dijun_dpa_uid_open,
	.proc_read    = seq_read,
	.proc_write   = dijun_dpa_uid_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int dijun_aware_fg_uids_show(struct seq_file *m, void *v)
{
	const struct dijun_net_qos_rcu_snap *snap;
	unsigned int i;

	(void)v;
	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap) {
		for (i = 0U; i < snap->set.fg_count; i++)
			seq_printf(m, "fg_uids[%u]: %u\n", i, snap->set.fg_uids[i]);
	}
	rcu_read_unlock();
	return 0;
}

static int dijun_aware_fg_uids_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_aware_fg_uids_show, pde_data(inode));
}

static ssize_t dijun_aware_fg_uids_write(struct file *file, const char __user *ubuf,
					 size_t count, loff_t *ppos)
{
	char kbuf[DIJUN_AWARE_BUF_MAX];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	rc = dijun_update_net_snapshot(dijun_mut_fg_uids, kbuf);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_proc_aware_fg_ops = {
	.proc_open    = dijun_aware_fg_uids_open,
	.proc_read    = seq_read,
	.proc_write   = dijun_aware_fg_uids_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int dijun_aware_bg_uids_show(struct seq_file *m, void *v)
{
	const struct dijun_net_qos_rcu_snap *snap;
	unsigned int i;
	int bg_is_limit = 0;

	(void)v;
	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap) {
		for (i = 0U; i < snap->set.bg_count; i++)
			seq_printf(m, "bg_uids[%u]: %u\n", i, snap->set.bg_uids[i]);
		bg_is_limit = (snap->set.enabled && snap->set.bg_count > 0U) ? 1 : 0;
	}
	rcu_read_unlock();
	seq_printf(m, "bg_is_limit:%d\n", bg_is_limit);
	return 0;
}

static int dijun_aware_bg_uids_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_aware_bg_uids_show, pde_data(inode));
}

static ssize_t dijun_aware_bg_uids_write(struct file *file, const char __user *ubuf,
					 size_t count, loff_t *ppos)
{
	char kbuf[DIJUN_AWARE_BUF_MAX];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	rc = dijun_update_net_snapshot(dijun_mut_bg_uids, kbuf);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_proc_aware_bg_ops = {
	.proc_open    = dijun_aware_bg_uids_open,
	.proc_read    = seq_read,
	.proc_write   = dijun_aware_bg_uids_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int dijun_aware_bg_pids_show(struct seq_file *m, void *v)
{
	const struct dijun_net_qos_rcu_snap *snap;
	unsigned int i;
	int bg_is_limit = 0;

	(void)v;
	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap) {
		for (i = 0U; i < snap->set.bg_pid_count; i++)
			seq_printf(m, "bg_pids[%u]: %d\n", i, snap->set.bg_pids[i]);
		bg_is_limit = (snap->set.enabled && snap->set.bg_pid_count > 0U) ? 1 : 0;
	}
	rcu_read_unlock();
	seq_printf(m, "bg_is_limit:%d\n", bg_is_limit);
	return 0;
}

static int dijun_aware_bg_pids_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_aware_bg_pids_show, pde_data(inode));
}

static ssize_t dijun_aware_bg_pids_write(struct file *file, const char __user *ubuf,
					 size_t count, loff_t *ppos)
{
	char kbuf[DIJUN_AWARE_BUF_MAX];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	rc = dijun_update_net_snapshot(dijun_mut_bg_pids, kbuf);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_proc_aware_bg_pids_ops = {
	.proc_open    = dijun_aware_bg_pids_open,
	.proc_read    = seq_read,
	.proc_write   = dijun_aware_bg_pids_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int dijun_aware_ctrl_show(struct seq_file *m, void *v)
{
	const struct dijun_net_qos_rcu_snap *snap;
	bool enabled = true;
	int mode = 1, limit_rate = 1, limit_ratio = 100, pkg_ratio = 100;

	(void)v;
	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap) {
		enabled = snap->set.enabled;
		mode = snap->set.mode;
		limit_rate = snap->set.limit_rate;
		limit_ratio = snap->set.limit_ratio;
		pkg_ratio = snap->set.package_ratio;
	}
	rcu_read_unlock();

	seq_printf(m,
		   "aware_ctrl enable:%d mode:%d limit_rate:%dk limit_ratio:%d package_ratio:%d\n"
		   "nf_stats fg_prio_pkts:%lld bg_prio_pkts:%lld neutral_pkts:%lld "
		   "ipv4_pkts:%lld ipv6_pkts:%lld fg_bytes:%lld bg_bytes:%lld\n",
		   enabled ? 1 : 0,
		   mode,
		   limit_rate,
		   limit_ratio,
		   pkg_ratio,
		   (long long)atomic64_read(&g_nf_fg_prio_pkts),
		   (long long)atomic64_read(&g_nf_bg_prio_pkts),
		   (long long)atomic64_read(&g_nf_neutral_pkts),
		   (long long)atomic64_read(&g_nf_ipv4_pkts),
		   (long long)atomic64_read(&g_nf_ipv6_pkts),
		   (long long)atomic64_read(&g_nf_fg_bytes),
		   (long long)atomic64_read(&g_nf_bg_bytes));
	return 0;
}

static int dijun_aware_ctrl_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_aware_ctrl_show, pde_data(inode));
}

static ssize_t dijun_aware_ctrl_write(struct file *file, const char __user *ubuf,
				      size_t count, loff_t *ppos)
{
	char kbuf[DIJUN_AWARE_BUF_MAX];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	rc = dijun_update_net_snapshot(dijun_net_parse_aware_ctrl, kbuf);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_proc_aware_ctrl_ops = {
	.proc_open    = dijun_aware_ctrl_open,
	.proc_read    = seq_read,
	.proc_write   = dijun_aware_ctrl_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* -------------------------------------------------------------------------
 * Real-Time Kernel MGLRU / VM Memory Ledger Sampling & Sysctl Handlers
 * ------------------------------------------------------------------------- */
static void dijun_sample_live_mem_ledger(struct dijun_mem_ledger_sample *out)
{
	struct sysinfo si;
	unsigned long page_kb = (unsigned long)(PAGE_SIZE >> 10);
	long avail_pages;
	unsigned long slab_rec_b;
	unsigned long slab_unrec_b;
	unsigned long misc_rec_pages;

	memset(out, 0, sizeof(*out));
	si_meminfo(&si);
	si_swapinfo(&si);

	avail_pages = si_mem_available();
	if (avail_pages < 0)
		avail_pages = 0;

	if (si.mem_unit > 0 && si.mem_unit < 1024) {
		out->mem_total_kb = ((u64)si.totalram * (u64)si.mem_unit) >> 10;
		out->mem_free_kb = ((u64)si.freeram * (u64)si.mem_unit) >> 10;
		out->buffers_kb = ((u64)si.bufferram * (u64)si.mem_unit) >> 10;
		out->swap_total_kb = ((u64)si.totalswap * (u64)si.mem_unit) >> 10;
		out->swap_free_kb = ((u64)si.freeswap * (u64)si.mem_unit) >> 10;
	} else {
		u64 unit_kb = (u64)(si.mem_unit >> 10);

		if (unit_kb == 0ULL)
			unit_kb = (u64)page_kb;
		out->mem_total_kb = (u64)si.totalram * unit_kb;
		out->mem_free_kb = (u64)si.freeram * unit_kb;
		out->buffers_kb = (u64)si.bufferram * unit_kb;
		out->swap_total_kb = (u64)si.totalswap * unit_kb;
		out->swap_free_kb = (u64)si.freeswap * unit_kb;
	}
	out->mem_avail_kb = (u64)avail_pages * (u64)page_kb;
	out->swap_used_kb = (out->swap_total_kb >= out->swap_free_kb) ?
			    (out->swap_total_kb - out->swap_free_kb) : 0ULL;

	out->anon_kb          = (u64)global_node_page_state(NR_ANON_MAPPED) * (u64)page_kb;
	out->active_anon_kb   = (u64)global_node_page_state(NR_ACTIVE_ANON) * (u64)page_kb;
	out->inactive_anon_kb = (u64)global_node_page_state(NR_INACTIVE_ANON) * (u64)page_kb;
	out->file_kb          = (u64)global_node_page_state(NR_FILE_PAGES) * (u64)page_kb;
	out->active_file_kb   = (u64)global_node_page_state(NR_ACTIVE_FILE) * (u64)page_kb;
	out->inactive_file_kb = (u64)global_node_page_state(NR_INACTIVE_FILE) * (u64)page_kb;
	out->file_mapped_kb   = (u64)global_node_page_state(NR_FILE_MAPPED) * (u64)page_kb;
	out->shmem_kb         = (u64)global_node_page_state(NR_SHMEM) * (u64)page_kb;
	out->unevictable_kb   = (u64)global_node_page_state(NR_UNEVICTABLE) * (u64)page_kb;
	out->cached_kb        = (out->file_kb > out->buffers_kb) ?
				(out->file_kb - out->buffers_kb) : out->file_kb;

	/* Note: NR_SLAB_*_B are measured in bytes; use _pages() to avoid VM_WARN_ON_ONCE */
	slab_rec_b   = global_node_page_state_pages(NR_SLAB_RECLAIMABLE_B);
	slab_unrec_b = global_node_page_state_pages(NR_SLAB_UNRECLAIMABLE_B);
	misc_rec_pages = global_node_page_state(NR_KERNEL_MISC_RECLAIMABLE);

	out->slab_reclaim_kb   = (u64)(slab_rec_b >> 10);
	out->slab_unreclaim_kb = (u64)(slab_unrec_b >> 10);
	out->slab_total_kb     = out->slab_reclaim_kb + out->slab_unreclaim_kb;
	out->kreclaimable_kb   = out->slab_reclaim_kb + (u64)misc_rec_pages * (u64)page_kb;
	out->kernel_stack_kb   = (u64)global_node_page_state_pages(NR_KERNEL_STACK_KB);
	out->pagetables_kb     = (u64)global_node_page_state(NR_PAGETABLE) * (u64)page_kb;

#if IS_ENABLED(CONFIG_ZSMALLOC)
	out->zram_zspages_kb   = (u64)global_zone_page_state(NR_ZSPAGES) * (u64)page_kb;
#endif
	out->ws_nodes          = (u64)global_node_page_state_pages(WORKINGSET_NODES);
	out->ws_refault_anon   = (u64)global_node_page_state_pages(WORKINGSET_REFAULT_ANON);
	out->ws_refault_file   = (u64)global_node_page_state_pages(WORKINGSET_REFAULT_FILE);
	out->ws_activate_anon  = (u64)global_node_page_state_pages(WORKINGSET_ACTIVATE_ANON);
	out->ws_activate_file  = (u64)global_node_page_state_pages(WORKINGSET_ACTIVATE_FILE);

	spin_lock(&g_mem_lock);
	out->protect_lru_bytes = g_protect_lru.total_bytes;
	spin_unlock(&g_mem_lock);
}

static int dijun_sysctl_emit_str(const char *src, size_t src_len,
				 void *buffer, size_t *lenp, loff_t *ppos)
{
	size_t avail;

	if (!buffer || !lenp || !ppos || *ppos < 0)
		return -EINVAL;
	if ((size_t)*ppos >= src_len) {
		*lenp = 0U;
		return 0;
	}
	avail = src_len - (size_t)*ppos;
	if (avail > *lenp)
		avail = *lenp;
	memcpy(buffer, src + (size_t)*ppos, avail);
	*lenp = avail;
	*ppos += (loff_t)avail;
	return 0;
}

static bool dijun_nmq_current_memctrl_allowed(enum dijun_memctrl_node_id node)
{
	u32 euid = from_kuid_munged(&init_user_ns, current_euid());

	if (dijun_nmq_memctrl_write_allowed(euid, false, node))
		return true;
	return dijun_nmq_memctrl_write_allowed(euid, capable(CAP_SYS_ADMIN), node);
}

static bool dijun_memcg_current_write_allowed(void)
{
	u32 euid = from_kuid_munged(&init_user_ns, current_euid());

	if (dijun_memcg_write_allowed(euid, false))
		return true;
	return dijun_memcg_write_allowed(euid, capable(CAP_SYS_ADMIN));
}

static int dijun_sysctl_mem_slice(const struct ctl_table *ctl, int write,
				  void *buffer, size_t *lenp, loff_t *ppos)
{
	struct dijun_mem_ledger_sample sample;
	struct dijun_memctrl_cfg cfg_snap;
	char *kbuf;
	size_t flen;
	int rc;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char wbuf[32];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		const char *p = wbuf;

		if (!dijun_nmq_current_memctrl_allowed(DIJUN_MEMCTRL_NODE_MEM_SLICE))
			return -EACCES;
		rc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (rc != 0)
			return rc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		rc = dijun_memcg_validate_write_buf(wbuf, wlen, sizeof(wbuf), NULL);
		if (rc != 0)
			return rc;
		dijun_nmq_skip_ws(&p);
		if (strncmp(p, "refresh", 7) == 0 || strncmp(p, "1", 1) == 0) {
			p += (p[0] == 'r') ? 7 : 1;
			dijun_nmq_skip_ws(&p);
			if (*p != '\0')
				return -EINVAL;
			spin_lock(&g_mem_lock);
			g_memctrl_cfg.ledger_seq++;
			spin_unlock(&g_mem_lock);
			*ppos = next_pos;
			return 0;
		}
		return -EINVAL;
	}

	kbuf = kmalloc(2048U, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	dijun_sample_live_mem_ledger(&sample);
	spin_lock(&g_mem_lock);
	g_memctrl_cfg.ledger_seq++;
	cfg_snap = g_memctrl_cfg;
	spin_unlock(&g_mem_lock);

	flen = dijun_mem_ledger_format(&sample, &cfg_snap, kbuf, 2048U);
	rc = dijun_sysctl_emit_str(kbuf, flen, buffer, lenp, ppos);
	kfree(kbuf);
	return rc;
}

static int dijun_sysctl_slab_threshold(const struct ctl_table *ctl, int write,
				       void *buffer, size_t *lenp, loff_t *ppos)
{
	char out[48];
	u64 val;
	int len;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char wbuf[32];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		int prc;

		if (!dijun_nmq_current_memctrl_allowed(DIJUN_MEMCTRL_NODE_SLAB_THRESHOLD))
			return -EACCES;
		prc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		prc = dijun_memcg_validate_write_buf(wbuf, wlen, sizeof(wbuf), NULL);
		if (prc != 0)
			return prc;
		if (dijun_nmq_parse_u64_exact(wbuf, 0ULL, DIJUN_SLAB_THRESH_MAX_KB, &val) != 0)
			return -EINVAL;
		spin_lock(&g_mem_lock);
		g_memctrl_cfg.slab_leakage_threshold_kb = val;
		spin_unlock(&g_mem_lock);
		*ppos = next_pos;
		return 0;
	}

	spin_lock(&g_mem_lock);
	val = g_memctrl_cfg.slab_leakage_threshold_kb;
	spin_unlock(&g_mem_lock);

	len = scnprintf(out, sizeof(out), "%llu\n", (unsigned long long)val);
	return dijun_sysctl_emit_str(out, (size_t)len, buffer, lenp, ppos);
}

static int dijun_sysctl_seczone_adj(const struct ctl_table *ctl, int write,
				    void *buffer, size_t *lenp, loff_t *ppos)
{
	char out[32];
	s32 val;
	int len;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char wbuf[32];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		int prc;

		if (!dijun_nmq_current_memctrl_allowed(DIJUN_MEMCTRL_NODE_SECZONE_ADJ))
			return -EACCES;
		prc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		prc = dijun_memcg_validate_write_buf(wbuf, wlen, sizeof(wbuf), NULL);
		if (prc != 0)
			return prc;
		if (dijun_nmq_parse_s32_exact(wbuf, -1000, 1000, &val) != 0)
			return -EINVAL;
		spin_lock(&g_mem_lock);
		g_memctrl_cfg.seczone_kill_min_adj = val;
		spin_unlock(&g_mem_lock);
		*ppos = next_pos;
		return 0;
	}

	spin_lock(&g_mem_lock);
	val = g_memctrl_cfg.seczone_kill_min_adj;
	spin_unlock(&g_mem_lock);

	len = scnprintf(out, sizeof(out), "%d\n", val);
	return dijun_sysctl_emit_str(out, (size_t)len, buffer, lenp, ppos);
}

static int dijun_sysctl_memmgr_ctrl(const struct ctl_table *ctl, int write,
				    void *buffer, size_t *lenp, loff_t *ppos)
{
	struct dijun_mem_ledger_sample sample;
	struct dijun_memctrl_cfg cfg;
	char out[384];
	int len;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char wbuf[64];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		const char *p = wbuf;
		u64 v = 0ULL;
		int prc;

		if (!dijun_nmq_current_memctrl_allowed(DIJUN_MEMCTRL_NODE_MEMMGR_CTRL))
			return -EACCES;
		prc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		prc = dijun_memcg_validate_write_buf(wbuf, wlen, sizeof(wbuf), NULL);
		if (prc != 0)
			return prc;
		dijun_nmq_skip_ws(&p);

		if (strncmp(p, "clear_pool", 10) == 0 || strncmp(p, "gpu_clearpool", 13) == 0) {
			p += (p[0] == 'c') ? 10 : 13;
			dijun_nmq_skip_ws(&p);
			if (*p != '\0')
				return -EINVAL;
			spin_lock(&g_mem_lock);
			g_memctrl_cfg.clear_pool_events++;
			spin_unlock(&g_mem_lock);
		} else if (strncmp(p, "zswapd_adaptive:", 16) == 0) {
			if (dijun_nmq_parse_u64_exact(p + 16, 0ULL, 1ULL, &v) != 0)
				return -EINVAL;
			spin_lock(&g_mem_lock);
			g_memctrl_cfg.zswapd_adaptive = (u32)v;
			spin_unlock(&g_mem_lock);
		} else if (strncmp(p, "enable:", 7) == 0) {
			if (dijun_nmq_parse_u64_exact(p + 7, 0ULL, 1ULL, &v) != 0)
				return -EINVAL;
			spin_lock(&g_mem_lock);
			g_memctrl_cfg.memmgr_enable = (u32)v;
			spin_unlock(&g_mem_lock);
		} else if (dijun_nmq_parse_u64_exact(p, 0ULL, 1ULL, &v) == 0) {
			spin_lock(&g_mem_lock);
			g_memctrl_cfg.memmgr_enable = (u32)v;
			spin_unlock(&g_mem_lock);
		} else {
			return -EINVAL;
		}
		*ppos = next_pos;
		return 0;
	}

	dijun_sample_live_mem_ledger(&sample);
	spin_lock(&g_mem_lock);
	cfg = g_memctrl_cfg;
	spin_unlock(&g_mem_lock);

	len = scnprintf(out, sizeof(out),
			"enable=%u\nzswapd_adaptive=%u\nslab_breach=%d\n"
			"clear_pool_events=%llu\nmem_avail_kb=%llu\n"
			"anon_kb=%llu\nfile_kb=%llu\nshmem_kb=%llu\n"
			"slab_kb=%llu\nswap_used_kb=%llu\n",
			cfg.memmgr_enable,
			cfg.zswapd_adaptive,
			(cfg.slab_leakage_threshold_kb > 0ULL &&
			 sample.slab_unreclaim_kb > cfg.slab_leakage_threshold_kb) ? 1 : 0,
			(unsigned long long)cfg.clear_pool_events,
			(unsigned long long)sample.mem_avail_kb,
			(unsigned long long)sample.anon_kb,
			(unsigned long long)sample.file_kb,
			(unsigned long long)sample.shmem_kb,
			(unsigned long long)sample.slab_total_kb,
			(unsigned long long)sample.swap_used_kb);
	return dijun_sysctl_emit_str(out, (size_t)len, buffer, lenp, ppos);
}

static int dijun_sysctl_mem_ledger_event(const struct ctl_table *ctl, int write,
					 void *buffer, size_t *lenp, loff_t *ppos)
{
	struct dijun_mem_ledger_sample sample;
	struct dijun_memctrl_cfg cfg;
	char *out;
	int len;
	int rc;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char wbuf[DIJUN_MEM_EVENT_TAG_MAX];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		const char *p = wbuf;
		size_t k = 0U;
		char clean[DIJUN_MEM_EVENT_TAG_MAX];

		if (!dijun_nmq_current_memctrl_allowed(DIJUN_MEMCTRL_NODE_MEM_LEDGER_EVENT))
			return -EACCES;
		rc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (rc != 0)
			return rc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		rc = dijun_memcg_validate_write_buf(wbuf, wlen, sizeof(wbuf), NULL);
		if (rc != 0)
			return rc;
		dijun_nmq_skip_ws(&p);
		if (strncmp(p, "-event", 6) == 0) {
			p += 6;
			dijun_nmq_skip_ws(&p);
		}
		while (p[k] != '\0' && p[k] != '\r' && p[k] != '\n') {
			if ((unsigned char)p[k] < 0x20U || (unsigned char)p[k] > 0x7eU)
				return -EINVAL;
			clean[k] = p[k];
			k++;
		}
		clean[k] = '\0';
		p += k;
		dijun_nmq_skip_ws(&p);
		if (k == 0U || *p != '\0')
			return -EINVAL;

		spin_lock(&g_mem_lock);
		g_memctrl_cfg.ledger_events++;
		memcpy(g_memctrl_cfg.last_event, clean, k + 1U);
		spin_unlock(&g_mem_lock);
		*ppos = next_pos;
		return 0;
	}

	out = kmalloc(512U, GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	dijun_sample_live_mem_ledger(&sample);
	spin_lock(&g_mem_lock);
	cfg = g_memctrl_cfg;
	spin_unlock(&g_mem_lock);

	len = scnprintf(out, 512U,
			"events=%llu last_event=%s total_kb=%llu avail_kb=%llu "
			"anon_kb=%llu file_kb=%llu shmem_kb=%llu slab_kb=%llu "
			"swap_used_kb=%llu zram_zspages_kb=%llu\n",
			(unsigned long long)cfg.ledger_events,
			cfg.last_event,
			(unsigned long long)sample.mem_total_kb,
			(unsigned long long)sample.mem_avail_kb,
			(unsigned long long)sample.anon_kb,
			(unsigned long long)sample.file_kb,
			(unsigned long long)sample.shmem_kb,
			(unsigned long long)sample.slab_total_kb,
			(unsigned long long)sample.swap_used_kb,
			(unsigned long long)sample.zram_zspages_kb);
	rc = dijun_sysctl_emit_str(out, (size_t)len, buffer, lenp, ppos);
	kfree(out);
	return rc;
}

enum dijun_plru_sysctl_field {
	DIJUN_PLRU_SYSCTL_ENABLE = 1,
	DIJUN_PLRU_SYSCTL_LEVEL_ENABLE = 2,
	DIJUN_PLRU_SYSCTL_RECLAIM_RATIO = 3,
	DIJUN_PLRU_SYSCTL_MAX_MBYTES = 4,
};

static int dijun_sysctl_protect_lru_u32(const struct ctl_table *ctl, int write,
					void *buffer, size_t *lenp, loff_t *ppos)
{
	uintptr_t which = (uintptr_t)ctl->extra1;
	u64 max_v = 1ULL;
	u32 cur_v = 0U;
	char out[32];
	int len;

	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	switch (which) {
	case DIJUN_PLRU_SYSCTL_ENABLE:
		max_v = 1ULL;
		break;
	case DIJUN_PLRU_SYSCTL_LEVEL_ENABLE:
		max_v = 7ULL;
		break;
	case DIJUN_PLRU_SYSCTL_RECLAIM_RATIO:
		max_v = 100ULL;
		break;
	case DIJUN_PLRU_SYSCTL_MAX_MBYTES:
		max_v = DIJUN_PROTECT_HARD_MAX_MB;
		break;
	default:
		return -EINVAL;
	}

	if (write) {
		char wbuf[32];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		u64 v = 0ULL;
		int prc;

		prc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		if (memchr(wbuf, '\0', wlen) != NULL)
			return -EINVAL;
		wbuf[wlen] = '\0';
		if (dijun_nmq_parse_u64_exact(wbuf, 0ULL, max_v, &v) != 0)
			return -EINVAL;

		spin_lock(&g_mem_lock);
		if (which == DIJUN_PLRU_SYSCTL_MAX_MBYTES &&
		    g_protect_lru.total_bytes > v * 1048576ULL) {
			spin_unlock(&g_mem_lock);
			return -EBUSY;
		}
		if (which == DIJUN_PLRU_SYSCTL_ENABLE)
			g_protect_lru.enable = (u32)v;
		else if (which == DIJUN_PLRU_SYSCTL_LEVEL_ENABLE)
			g_protect_lru.level_enable = (u32)v;
		else if (which == DIJUN_PLRU_SYSCTL_RECLAIM_RATIO)
			g_protect_lru.reclaim_ratio = (u32)v;
		else
			g_protect_lru.max_mbytes = (u32)v;
		spin_unlock(&g_mem_lock);

		*ppos = next_pos;
		return 0;
	}

	spin_lock(&g_mem_lock);
	if (which == DIJUN_PLRU_SYSCTL_ENABLE)
		cur_v = g_protect_lru.enable;
	else if (which == DIJUN_PLRU_SYSCTL_LEVEL_ENABLE)
		cur_v = g_protect_lru.level_enable;
	else if (which == DIJUN_PLRU_SYSCTL_RECLAIM_RATIO)
		cur_v = g_protect_lru.reclaim_ratio;
	else
		cur_v = g_protect_lru.max_mbytes;
	spin_unlock(&g_mem_lock);

	len = scnprintf(out, sizeof(out), "%u\n", cur_v);
	return dijun_sysctl_emit_str(out, (size_t)len, buffer, lenp, ppos);
}

static int dijun_sysctl_membuf_usage(const struct ctl_table *ctl, int write,
				     void *buffer, size_t *lenp, loff_t *ppos)
{
	struct dijun_mem_ledger_sample sample;
	char out[384];
	int len;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;
	if (write)
		return -EACCES;

	dijun_sample_live_mem_ledger(&sample);
	len = scnprintf(out, sizeof(out),
			"mem_total_kb=%llu\nmem_avail_kb=%llu\n"
			"anon_kb=%llu\nfile_kb=%llu\nshmem_kb=%llu\n"
			"slab_reclaim_kb=%llu\nslab_unreclaim_kb=%llu\n"
			"zram_zspages_kb=%llu\nprotect_lru_bytes=%llu\n",
			(unsigned long long)sample.mem_total_kb,
			(unsigned long long)sample.mem_avail_kb,
			(unsigned long long)sample.anon_kb,
			(unsigned long long)sample.file_kb,
			(unsigned long long)sample.shmem_kb,
			(unsigned long long)sample.slab_reclaim_kb,
			(unsigned long long)sample.slab_unreclaim_kb,
			(unsigned long long)sample.zram_zspages_kb,
			(unsigned long long)sample.protect_lru_bytes);
	return dijun_sysctl_emit_str(out, (size_t)len, buffer, lenp, ppos);
}

static int dijun_sysctl_compact_async_initiative(const struct ctl_table *ctl, int write,
						 void *buffer, size_t *lenp, loff_t *ppos)
{
	static const char nosys_msg[] = "nosys\n";

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;
	if (write)
		return -ENOSYS;
	return dijun_sysctl_emit_str(nosys_msg, sizeof(nosys_msg) - 1U,
				     buffer, lenp, ppos);
}

static unsigned long dijun_safe_slab_reclaim(void)
{
	/* Exported in 6.18.67 KMI-6 (0x3739a2b7); prototyped in mm/internal.h. */
	extern unsigned long shrink_slab(gfp_t gfp_mask, int nid,
					 struct mem_cgroup *memcg,
					 int priority);
	struct mem_cgroup *mc;
	struct mem_cgroup *prev = NULL;
	unsigned long freed = 0UL;
	u32 iter_guard = 0U;

	/*
	 * Walk mem_cgroup_iter() to completion so every css ref is released
	 * without needing unexported mem_cgroup_iter_break().
	 */
	while ((mc = mem_cgroup_iter(NULL, prev, NULL)) != NULL) {
		if (iter_guard < 32U)
			freed += shrink_slab(GFP_KERNEL, 0, mc, 10);
		iter_guard++;
		prev = mc;
	}
	return freed;
}

static int dijun_sysctl_reclaim_mm(const struct ctl_table *ctl, int write,
				   void *buffer, size_t *lenp, loff_t *ppos)
{
	struct dijun_mem_ledger_sample sample;
	struct dijun_reclaim_mm_state snap;
	char *out;
	size_t len;
	int rc;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char wbuf[96];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		u32 mod_id = 0U;
		s32 target_pid = 0;
		u64 pages = 0ULL;
		u64 t0, t1;
		unsigned long reclaimed = 0UL;

		if (!dijun_nmq_current_memctrl_allowed(DIJUN_MEMCTRL_NODE_MEMMGR_CTRL))
			return -EACCES;
		rc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (rc != 0)
			return rc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		rc = dijun_memcg_validate_write_buf(wbuf, wlen, sizeof(wbuf), NULL);
		if (rc != 0)
			return rc;
		rc = dijun_reclaim_mm_parse_cmd(wbuf, &mod_id, &target_pid, &pages);
		if (rc != 0)
			return rc;

		if (!__ratelimit(&g_reclaim_mm_rs)) {
			spin_lock(&g_mem_lock);
			g_reclaim_mm.rate_limited_drops++;
			spin_unlock(&g_mem_lock);
			return -EBUSY;
		}

		if (target_pid > 0) {
			bool found;

			rcu_read_lock();
			found = (pid_task(find_vpid(target_pid), PIDTYPE_PID) != NULL);
			rcu_read_unlock();
			if (!found)
				return -ESRCH;
		}

		t0 = ktime_get_mono_fast_ns();
		if (mod_id == 0U)
			reclaimed = dijun_safe_slab_reclaim();
		t1 = ktime_get_mono_fast_ns();

		spin_lock(&g_mem_lock);
		g_reclaim_mm.last_id = mod_id;
		g_reclaim_mm.last_pid = target_pid;
		g_reclaim_mm.target_pages = pages;
		g_reclaim_mm.reclaimed_pages = (u64)reclaimed;
		g_reclaim_mm.total_us = (t1 >= t0) ? ((t1 - t0) / 1000ULL) : 0ULL;
		g_reclaim_mm.total_triggers++;
		spin_unlock(&g_mem_lock);

		*ppos = next_pos;
		return 0;
	}

	out = kmalloc(1024U, GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	dijun_sample_live_mem_ledger(&sample);
	spin_lock(&g_mem_lock);
	snap = g_reclaim_mm;
	g_reclaim_mm.last_id = DIJUN_RECLAIM_MM_MOD_COUNT;
	spin_unlock(&g_mem_lock);

	len = dijun_reclaim_mm_format(&snap, &sample, out, 1024U);
	rc = dijun_sysctl_emit_str(out, len, buffer, lenp, ppos);
	kfree(out);
	return rc;
}

static int dijun_dma_reclaim_show(struct seq_file *m, void *v)
{
	struct dijun_mem_ledger_sample sample;
	struct dijun_dma_reclaim_state st;
	u32 lvl;

	(void)v;
	dijun_sample_live_mem_ledger(&sample);
	lvl = dijun_dma_reclaim_pressure_level(sample.mem_total_kb, sample.mem_avail_kb);
	spin_lock(&g_mem_lock);
	g_dma_reclaim.last_pressure_level = lvl;
	st = g_dma_reclaim;
	spin_unlock(&g_mem_lock);

	seq_printf(m,
		   "hyperhold=disabled\n"
		   "memcg_v1=disabled\n"
		   "mem_total_kb=%llu\n"
		   "mem_avail_kb=%llu\n"
		   "pressure_level=%u\n"
		   "eswap_hint_bytes=%llu\n"
		   "init_switch=%u\n"
		   "resume_batch_switch=%u\n"
		   "diff_reclaim_switch=%u\n"
		   "consistency_check_lvl=%u\n"
		   "init_ops=%llu\n"
		   "swapout_reqs=%llu\n"
		   "swapin_reqs=%llu\n"
		   "clear_reqs=%llu\n"
		   "codec_swapout_reqs=%llu\n"
		   "swapin_fd_reqs=%llu\n"
		   "unsupported_ops=%llu\n"
		   "pressure_events=%llu\n",
		   (unsigned long long)sample.mem_total_kb,
		   (unsigned long long)sample.mem_avail_kb,
		   lvl,
		   (unsigned long long)st.eswap_hint_bytes,
		   st.init_switch,
		   st.resume_batch_switch,
		   st.diff_reclaim_switch,
		   st.consistency_check_lvl,
		   (unsigned long long)st.init_ops,
		   (unsigned long long)st.swapout_reqs,
		   (unsigned long long)st.swapin_reqs,
		   (unsigned long long)st.clear_reqs,
		   (unsigned long long)st.codec_swapout_reqs,
		   (unsigned long long)st.swapin_fd_reqs,
		   (unsigned long long)st.unsupported_ops,
		   (unsigned long long)st.pressure_events);
	return 0;
}

static int dijun_dma_reclaim_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_dma_reclaim_show, inode);
}

static void dijun_dma_reclaim_maybe_notify(void)
{
	struct dijun_mem_ledger_sample sample;
	u32 lvl;

	dijun_sample_live_mem_ledger(&sample);
	lvl = dijun_dma_reclaim_pressure_level(sample.mem_total_kb, sample.mem_avail_kb);
	if (lvl == 0U || !__ratelimit(&g_dma_pressure_rs))
		return;
	spin_lock(&g_mem_lock);
	g_dma_reclaim.last_pressure_level = lvl;
	g_dma_reclaim.pressure_events++;
	spin_unlock(&g_mem_lock);
}

static long dijun_dma_reclaim_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	uid_t euid = from_kuid(&init_user_ns, current_euid());
	bool is_admin = capable(CAP_SYS_ADMIN);

	(void)file;
	switch (cmd) {
	case DIJUN_DMA_RECLAIM_IOC_INIT_ESWAP:
		if (!dijun_dma_reclaim_global_allowed(euid, is_admin))
			return -EACCES;
		spin_lock(&g_mem_lock);
		g_dma_reclaim.eswap_hint_bytes = (u64)arg;
		g_dma_reclaim.init_switch = 1U;
		g_dma_reclaim.init_ops++;
		spin_unlock(&g_mem_lock);
		return 0;
	case DIJUN_DMA_RECLAIM_IOC_DEINIT_ESWAP:
		if (!dijun_dma_reclaim_global_allowed(euid, is_admin))
			return -EACCES;
		spin_lock(&g_mem_lock);
		g_dma_reclaim.init_switch = 0U;
		g_dma_reclaim.init_ops++;
		spin_unlock(&g_mem_lock);
		return 0;
	case DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH:
		if (!dijun_dma_reclaim_global_allowed(euid, is_admin))
			return -EACCES;
		if (dijun_dma_reclaim_validate_scalar(cmd, arg) != 0)
			return -EINVAL;
		spin_lock(&g_mem_lock);
		g_dma_reclaim.resume_batch_switch = (u32)arg;
		spin_unlock(&g_mem_lock);
		return 0;
	case DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM:
		if (!dijun_dma_reclaim_global_allowed(euid, is_admin))
			return -EACCES;
		if (dijun_dma_reclaim_validate_scalar(cmd, arg) != 0)
			return -EINVAL;
		spin_lock(&g_mem_lock);
		g_dma_reclaim.diff_reclaim_switch = (u32)arg;
		spin_unlock(&g_mem_lock);
		return 0;
	case DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL:
		if (!dijun_dma_reclaim_global_allowed(euid, is_admin))
			return -EACCES;
		if (dijun_dma_reclaim_validate_scalar(cmd, arg) != 0)
			return -EINVAL;
		spin_lock(&g_mem_lock);
		g_dma_reclaim.consistency_check_lvl = (u32)arg;
		spin_unlock(&g_mem_lock);
		return 0;
	case DIJUN_DMA_RECLAIM_IOC_SWAPOUT:
	case DIJUN_DMA_RECLAIM_IOC_SWAPIN:
	case DIJUN_DMA_RECLAIM_IOC_CLEAR:
	case DIJUN_DMA_RECLAIM_IOC_CODEC_SWAPOUT:
	case DIJUN_DMA_RECLAIM_IOC_SWAPIN_BY_FD: {
		void __user *uarg = (void __user *)(uintptr_t)arg;
		s32 pid_or_fd = 0;

		if (!uarg)
			return -EINVAL;
		/* Never copy more than _IOC_SIZE(cmd) == 4 bytes (offset 0 = pid_or_fd). */
		if (!dijun_dma_reclaim_copy_len_valid(cmd, sizeof(pid_or_fd)))
			return -EINVAL;
		if (copy_from_user(&pid_or_fd, uarg, sizeof(pid_or_fd)))
			return -EFAULT;
		if (cmd == DIJUN_DMA_RECLAIM_IOC_CODEC_SWAPOUT ||
		    cmd == DIJUN_DMA_RECLAIM_IOC_SWAPIN_BY_FD) {
			struct file *target_file;

			if (pid_or_fd < 0)
				return -EINVAL;
			target_file = fget(pid_or_fd);
			if (!target_file)
				return -EBADF;
			fput(target_file);
		} else {
			struct pid *pobj;
			struct task_struct *t;
			s32 target_tgid = 0;
			u32 target_euid = 0U;
			bool found = false;

			if (pid_or_fd <= 0)
				return -EINVAL;
			rcu_read_lock();
			pobj = find_vpid(pid_or_fd);
			t = pobj ? pid_task(pobj, PIDTYPE_PID) : NULL;
			if (t && !(t->flags & PF_EXITING)) {
				target_tgid = (s32)task_tgid_vnr(t);
				target_euid = from_kuid(&init_user_ns, __task_cred(t)->euid);
				found = (target_tgid > 0);
			}
			rcu_read_unlock();
			if (!found)
				return -ESRCH;
			if (!dijun_dma_reclaim_pid_allowed(euid, is_admin,
							   (s32)task_tgid_vnr(current),
							   target_tgid, target_euid))
				return -EPERM;
		}
		spin_lock(&g_mem_lock);
		if (cmd == DIJUN_DMA_RECLAIM_IOC_SWAPOUT)
			g_dma_reclaim.swapout_reqs++;
		else if (cmd == DIJUN_DMA_RECLAIM_IOC_SWAPIN)
			g_dma_reclaim.swapin_reqs++;
		else if (cmd == DIJUN_DMA_RECLAIM_IOC_CLEAR)
			g_dma_reclaim.clear_reqs++;
		else if (cmd == DIJUN_DMA_RECLAIM_IOC_CODEC_SWAPOUT)
			g_dma_reclaim.codec_swapout_reqs++;
		else
			g_dma_reclaim.swapin_fd_reqs++;
		if (cmd != DIJUN_DMA_RECLAIM_IOC_CLEAR)
			g_dma_reclaim.unsupported_ops++;
		spin_unlock(&g_mem_lock);
		if (cmd == DIJUN_DMA_RECLAIM_IOC_SWAPOUT ||
		    cmd == DIJUN_DMA_RECLAIM_IOC_CODEC_SWAPOUT)
			dijun_dma_reclaim_maybe_notify();
		/* No Hyperhold / CONFIG_MEMCG_V1 swap backend in 6.18.70 KMI-6. */
		return (cmd == DIJUN_DMA_RECLAIM_IOC_CLEAR) ? 0 : -EOPNOTSUPP;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations g_dma_reclaim_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_dma_reclaim_open,
	.read           = seq_read,
	.llseek         = seq_lseek,
	.release        = single_release,
	.unlocked_ioctl = dijun_dma_reclaim_ioctl,
	.compat_ioctl   = compat_ptr_ioctl,
};

static struct miscdevice g_dma_reclaim_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "dma_reclaim",
	.fops  = &g_dma_reclaim_fops,
	.mode  = 0660,
};

static const struct ctl_table g_memctrl_sysctl_table[] = {
	{
		.procname     = "mem_slice",
		.maxlen       = 2048,
		.mode         = 0666,
		.proc_handler = dijun_sysctl_mem_slice,
	},
	{
		.procname     = "slab_leakage_threshold",
		.maxlen       = 32,
		.mode         = 0666,
		.proc_handler = dijun_sysctl_slab_threshold,
	},
	{
		.procname     = "memmgr_ctrl",
		.maxlen       = 384,
		.mode         = 0666,
		.proc_handler = dijun_sysctl_memmgr_ctrl,
	},
	{
		.procname     = "seczone_kill_min_adj",
		.maxlen       = 32,
		.mode         = 0666,
		.proc_handler = dijun_sysctl_seczone_adj,
	},
	{
		.procname     = "membuf_usage",
		.maxlen       = 512,
		.mode         = 0444,
		.proc_handler = dijun_sysctl_membuf_usage,
	},
};

static const struct ctl_table g_vm_ext_sysctl_table[] = {
	{
		.procname     = "reclaim_mm",
		.maxlen       = 1024,
		.mode         = 0660,
		.proc_handler = dijun_sysctl_reclaim_mm,
	},
	{
		.procname     = "compact_async_initiative",
		.maxlen       = 32,
		.mode         = 0444,
		.proc_handler = dijun_sysctl_compact_async_initiative,
	},
};

static const struct ctl_table g_memledger_sysctl_table[] = {
	{
		.procname     = "mem_ledger_event",
		.maxlen       = 512,
		.mode         = 0666,
		.proc_handler = dijun_sysctl_mem_ledger_event,
	},
};

static const struct ctl_table g_protectlru_sysctl_table[] = {
	{
		.procname     = "protect_lru_enable",
		.maxlen       = 16,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_protect_lru_u32,
		.extra1       = (void *)(uintptr_t)DIJUN_PLRU_SYSCTL_ENABLE,
	},
	{
		.procname     = "protect_lru_level_enable",
		.maxlen       = 16,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_protect_lru_u32,
		.extra1       = (void *)(uintptr_t)DIJUN_PLRU_SYSCTL_LEVEL_ENABLE,
	},
	{
		.procname     = "protect_reclaim_ratio",
		.maxlen       = 16,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_protect_lru_u32,
		.extra1       = (void *)(uintptr_t)DIJUN_PLRU_SYSCTL_RECLAIM_RATIO,
	},
	{
		.procname     = "protect_max_mbytes",
		.maxlen       = 16,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_protect_lru_u32,
		.extra1       = (void *)(uintptr_t)DIJUN_PLRU_SYSCTL_MAX_MBYTES,
	},
};

/* -------------------------------------------------------------------------
 * /proc/protect_lru & /dev/workingset & /proc/dijun_hmos_net_mem_qos
 * ------------------------------------------------------------------------- */
static int dijun_protect_lru_show(struct seq_file *m, void *v)
{
	unsigned int i;

	(void)v;
	spin_lock(&g_mem_lock);
	seq_printf(m,
		   "protect_lru_enable=%u\n"
		   "protect_lru_level_enable=%u\n"
		   "protect_reclaim_ratio=%u\n"
		   "protect_max_mbytes=%u\n"
		   "protected_entries=%u\n"
		   "protected_bytes=%llu\n"
		   "add_ops=%llu\n"
		   "del_ops=%llu\n"
		   "reject_ops=%llu\n",
		   g_protect_lru.enable,
		   g_protect_lru.level_enable,
		   g_protect_lru.reclaim_ratio,
		   g_protect_lru.max_mbytes,
		   g_protect_lru.count,
		   (unsigned long long)g_protect_lru.total_bytes,
		   (unsigned long long)g_protect_lru.add_ops,
		   (unsigned long long)g_protect_lru.del_ops,
		   (unsigned long long)g_protect_lru.reject_ops);
	for (i = 0U; i < DIJUN_PROTECT_LRU_CAP; i++) {
		if (g_protect_lru.entries[i].active) {
			seq_printf(m, "entry[%u] level=%u bytes=%llu tag=%s\n",
				   i,
				   g_protect_lru.entries[i].level,
				   (unsigned long long)g_protect_lru.entries[i].bytes,
				   g_protect_lru.entries[i].tag);
		}
	}
	spin_unlock(&g_mem_lock);
	return 0;
}

static int dijun_protect_lru_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_protect_lru_show, pde_data(inode));
}

static ssize_t dijun_protect_lru_write(struct file *file, const char __user *ubuf,
				       size_t count, loff_t *ppos)
{
	char kbuf[192];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	spin_lock(&g_mem_lock);
	rc = dijun_protect_lru_handle_write(&g_protect_lru, kbuf);
	spin_unlock(&g_mem_lock);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_proc_protect_lru_ops = {
	.proc_open    = dijun_protect_lru_open,
	.proc_read    = seq_read,
	.proc_write   = dijun_protect_lru_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int dijun_ws_show(struct seq_file *m, void *v)
{
	unsigned int i;
	u64 rf_anon = (u64)global_node_page_state_pages(WORKINGSET_REFAULT_ANON);
	u64 rf_file = (u64)global_node_page_state_pages(WORKINGSET_REFAULT_FILE);
	u64 ac_anon = (u64)global_node_page_state_pages(WORKINGSET_ACTIVATE_ANON);
	u64 ac_file = (u64)global_node_page_state_pages(WORKINGSET_ACTIVATE_FILE);

	(void)v;
	spin_lock(&g_mem_lock);
	seq_printf(m,
		   "state=%u\n"
		   "active_records=%u\n"
		   "preread_hints=%llu\n"
		   "total_hint_pages=%llu\n"
		   "clear_record_count=%llu\n"
		   "clear_young_count=%llu\n"
		   "kernel_refault_anon=%llu\n"
		   "kernel_refault_file=%llu\n"
		   "kernel_activate_anon=%llu\n"
		   "kernel_activate_file=%llu\n",
		   g_workingset.state,
		   g_workingset.active_records,
		   (unsigned long long)g_workingset.preread_hints,
		   (unsigned long long)g_workingset.total_hint_pages,
		   (unsigned long long)g_workingset.clear_record_count,
		   (unsigned long long)g_workingset.clear_young_count,
		   (unsigned long long)rf_anon,
		   (unsigned long long)rf_file,
		   (unsigned long long)ac_anon,
		   (unsigned long long)ac_file);
	for (i = 0U; i < DIJUN_WORKINGSET_RECORD_CAP; i++) {
		if (g_workingset.records[i].active) {
			seq_printf(m, "record[%u] uid=%u pages=%u bundle=%s\n",
				   i,
				   g_workingset.records[i].uid,
				   g_workingset.records[i].hint_pages,
				   g_workingset.records[i].bundle_name);
		}
	}
	spin_unlock(&g_mem_lock);
	return 0;
}

static int dijun_ws_open(struct inode *inode, struct file *file)
{
	(void)inode;
	/* misc_open() presets file->private_data; clear before seq_open() WARN_ON */
	file->private_data = NULL;
	return single_open(file, dijun_ws_show, NULL);
}

static ssize_t dijun_ws_write(struct file *file, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char kbuf[160];
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	rc = dijun_copy_proc_write_buf(ubuf, count, kbuf, sizeof(kbuf));
	if (rc != 0)
		return rc;

	spin_lock(&g_mem_lock);
	rc = dijun_workingset_handle_write(&g_workingset, kbuf);
	spin_unlock(&g_mem_lock);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static long dijun_ws_do_ioctl(struct file *file, unsigned int cmd, void __user *uarg)
{
	int rc;

	(void)file;
	if (_IOC_TYPE(cmd) != DIJUN_WORKINGSET_IOC_MAGIC)
		return -ENOTTY;
	if (!uarg)
		return -EFAULT;

	switch (cmd) {
	case DIJUN_WS_IOC_SET_STATE:
	case DIJUN_WS_IOC_PREREAD_HINT: {
		struct dijun_workingset_req req;
		bool is_pre = (cmd == DIJUN_WS_IOC_PREREAD_HINT);

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		spin_lock(&g_mem_lock);
		rc = dijun_workingset_apply_req(&g_workingset, &req, is_pre);
		spin_unlock(&g_mem_lock);
		return rc;
	}
	case DIJUN_WS_IOC_GET_STATUS: {
		struct dijun_workingset_status st;

		memset(&st, 0, sizeof(st));
		st.kernel_refault_anon  = (u64)global_node_page_state_pages(WORKINGSET_REFAULT_ANON);
		st.kernel_refault_file  = (u64)global_node_page_state_pages(WORKINGSET_REFAULT_FILE);
		st.kernel_activate_anon = (u64)global_node_page_state_pages(WORKINGSET_ACTIVATE_ANON);
		st.kernel_activate_file = (u64)global_node_page_state_pages(WORKINGSET_ACTIVATE_FILE);

		spin_lock(&g_mem_lock);
		st.state              = g_workingset.state;
		st.active_records     = g_workingset.active_records;
		st.preread_hints      = g_workingset.preread_hints;
		st.total_hint_pages   = g_workingset.total_hint_pages;
		st.clear_record_count = g_workingset.clear_record_count;
		st.clear_young_count  = g_workingset.clear_young_count;
		spin_unlock(&g_mem_lock);

		if (copy_to_user(uarg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case DIJUN_WS_IOC_CLEAR: {
		u32 mode = 0U;

		if (copy_from_user(&mode, uarg, sizeof(mode)))
			return -EFAULT;
		if (mode > 1U)
			return -EINVAL;
		spin_lock(&g_mem_lock);
		if (mode == 0U) {
			memset(g_workingset.records, 0, sizeof(g_workingset.records));
			g_workingset.active_records = 0U;
			g_workingset.clear_record_count++;
		} else {
			g_workingset.clear_young_count++;
		}
		spin_unlock(&g_mem_lock);
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static long dijun_ws_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_ws_do_ioctl(file, cmd, (void __user *)(uintptr_t)arg);
}

#ifdef CONFIG_COMPAT
static long dijun_ws_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_ws_do_ioctl(file, cmd, compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_ws_compat_ioctl dijun_ws_ioctl
#endif

static const struct file_operations g_ws_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_ws_open,
	.read           = seq_read,
	.write          = dijun_ws_write,
	.llseek         = seq_lseek,
	.release        = single_release,
	.unlocked_ioctl = dijun_ws_ioctl,
	.compat_ioctl   = dijun_ws_compat_ioctl,
};

static struct miscdevice g_ws_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "dijun_workingset",
	.fops  = &g_ws_fops,
	.mode  = 0660,
};

static bool g_memcg_fs_registered;
static atomic_t g_memcg_mounts = ATOMIC_INIT(0);

static int dijun_diag_show(struct seq_file *m, void *v)
{
	const struct dijun_net_qos_rcu_snap *snap;
	unsigned int fg_cnt = 0U, bg_cnt = 0U, dpa_cnt = 0U;
	u32 p_fg = 0U;

	(void)v;
	rcu_read_lock();
	snap = rcu_dereference(g_net_snap);
	if (snap) {
		fg_cnt  = snap->set.fg_count;
		bg_cnt  = snap->set.bg_count;
		dpa_cnt = snap->set.dpa_count;
		p_fg    = snap->set.has_primary_fg ? snap->set.primary_fg_uid : 0U;
	}
	rcu_read_unlock();

	seq_printf(m,
		   "version=1.1-opt4\n"
		   "net_qos_enabled=%d\n"
		   "nf_hooks_registered=%d\n"
		   "primary_fg_uid=%u\n"
		   "aware_fg_count=%u\n"
		   "aware_bg_count=%u\n"
		   "dpa_uid_count=%u\n"
		   "nf_fg_prio_pkts=%lld\n"
		   "nf_bg_prio_pkts=%lld\n"
		   "nf_neutral_pkts=%lld\n"
		   "workingset_dev=%d\n"
		   "memcg_fs=%d\n"
		   "memcg_mounts=%d\n",
		   READ_ONCE(enable_net_qos) ? 1 : 0,
		   g_nf_hooks_registered ? 1 : 0,
		   p_fg,
		   fg_cnt,
		   bg_cnt,
		   dpa_cnt,
		   (long long)atomic64_read(&g_nf_fg_prio_pkts),
		   (long long)atomic64_read(&g_nf_bg_prio_pkts),
		   (long long)atomic64_read(&g_nf_neutral_pkts),
		   g_ws_misc_registered ? 1 : 0,
		   g_memcg_fs_registered ? 1 : 0,
		   atomic_read(&g_memcg_mounts));
	return 0;
}

static int dijun_diag_open(struct inode *inode, struct file *file)
{
	return single_open(file, dijun_diag_show, pde_data(inode));
}

static const struct proc_ops g_proc_diag_ops = {
	.proc_open    = dijun_diag_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* -------------------------------------------------------------------------
 * Sub-feature C: Zero-KMI dijun_memcg Pseudofs (/dev/memcg)
 * Satisfies HarmonyOS memmgrservice ReclaimStrategyManager without enabling
 * CONFIG_MEMCG_V1 (preserving 6.18.67-4k 275-module KMI & zero mem regress).
 * ------------------------------------------------------------------------- */
#define DIJUN_MEMCG_SUPER_MAGIC 0x444d4347UL /* "DMCG" */

enum dijun_memcg_file_id {
	DIJUN_MCGF_NAME = 0,
	DIJUN_MCGF_APP_SCORE,
	DIJUN_MCGF_SINGLE_PARAM,
	DIJUN_MCGF_SOFT_LIMIT_PARAM,
	DIJUN_MCGF_SOFT_LIMIT_BYTES,
	DIJUN_MCGF_LIMIT_BYTES,
	DIJUN_MCGF_MEMSW_LIMIT_BYTES,
	DIJUN_MCGF_AVAIL_LRU_ANON_WMARK,
	DIJUN_MCGF_AVAIL_BUFFERS,
	DIJUN_MCGF_ZSWAPD_ADAPTIVE,
	DIJUN_MCGF_FORCE_SHRINK_ANON_BYCOUNT,
	DIJUN_MCGF_FORCE_SHRINK_ANON,
	DIJUN_MCGF_FORCE_SHRINK_ALL,
	DIJUN_MCGF_FORCE_SHRINK_FILE,
	DIJUN_MCGF_FORCE_SWAPOUT,
	DIJUN_MCGF_RECLAIM_WMARK_SWAP,
	DIJUN_MCGF_TOTAL_INFO_PER_APP,
	DIJUN_MCGF_STAT,
	DIJUN_MCGF_ZSWAPD_PRESURE_SHOW,
	DIJUN_MCGF_ZSWAPD_PRESSURE,
	DIJUN_MCGF_LEDGER_PRESSURE,
	DIJUN_MCGF_ESWAP_INFO,
	DIJUN_MCGF_SPACE_INFO,
	DIJUN_MCGF_PSI_HEALTH_INFO,
	DIJUN_MCGF_PSI_REPORT_DYNAMIC_PARAM,
	DIJUN_MCGF_OOM_CONTROL,
	DIJUN_MCGF_PRESSURE_LEVEL,
	DIJUN_MCGF_CGROUP_PROCS,
	DIJUN_MCGF_TASKS,
	DIJUN_MCGF_EVENT_CONTROL,
	DIJUN_MCGF_CGROUP_PROCS_INFO,
	DIJUN_MCGF_ANON_REFAULT,
	DIJUN_MCGF_FORCE_SHRINK_PURGEABLE,
	DIJUN_MCGF_FORCE_SOFT_LIMIT_RECLAIM,
	DIJUN_MCGF_FORCE_SWAPIN,
	DIJUN_MCGF_GPU_RECLAIMED,
	DIJUN_MCGF_LEDGER_LIMIT,
	DIJUN_MCGF_LEDGER_STAT,
	DIJUN_MCGF_PRE_DECOMPRESS_ENABLE,
	DIJUN_MCGF_SWAP_FULL_RATIO,
	DIJUN_MCGF_UB_UFS2ZRAM_RATIO,
	DIJUN_MCGF_ZRAM_WM_RATIO,
	DIJUN_MCGF_COUNT
};

static const char *const g_dijun_memcg_ctl_names[DIJUN_MCGF_COUNT] = {
	[DIJUN_MCGF_NAME]                      = "memory.name",
	[DIJUN_MCGF_APP_SCORE]                 = "memory.app_score",
	[DIJUN_MCGF_SINGLE_PARAM]              = "memory.zswapd_single_memcg_param",
	[DIJUN_MCGF_SOFT_LIMIT_PARAM]          = "memory.soft_limit_param",
	[DIJUN_MCGF_SOFT_LIMIT_BYTES]          = "memory.soft_limit_in_bytes",
	[DIJUN_MCGF_LIMIT_BYTES]               = "memory.limit_in_bytes",
	[DIJUN_MCGF_MEMSW_LIMIT_BYTES]         = "memory.memsw.limit_in_bytes",
	[DIJUN_MCGF_AVAIL_LRU_ANON_WMARK]      = "memory.avail_lru_anon_wmark",
	[DIJUN_MCGF_AVAIL_BUFFERS]             = "memory.avail_buffers",
	[DIJUN_MCGF_ZSWAPD_ADAPTIVE]           = "memory.zswapd_adaptive_enable",
	[DIJUN_MCGF_FORCE_SHRINK_ANON_BYCOUNT] = "memory.force_shrink_anon_bycount",
	[DIJUN_MCGF_FORCE_SHRINK_ANON]         = "memory.force_shrink_anon",
	[DIJUN_MCGF_FORCE_SHRINK_ALL]          = "memory.force_shrink_all",
	[DIJUN_MCGF_FORCE_SHRINK_FILE]         = "memory.force_shrink_file",
	[DIJUN_MCGF_FORCE_SWAPOUT]             = "memory.force_swapout",
	[DIJUN_MCGF_RECLAIM_WMARK_SWAP]        = "memory.reclaim_wmark_swap",
	[DIJUN_MCGF_TOTAL_INFO_PER_APP]        = "memory.total_info_per_app",
	[DIJUN_MCGF_STAT]                      = "memory.stat",
	[DIJUN_MCGF_ZSWAPD_PRESURE_SHOW]       = "memory.zswapd_presure_show",
	[DIJUN_MCGF_ZSWAPD_PRESSURE]           = "memory.zswapd_pressure",
	[DIJUN_MCGF_LEDGER_PRESSURE]           = "memory.ledger_pressure",
	[DIJUN_MCGF_ESWAP_INFO]                = "memory.eswap_info",
	[DIJUN_MCGF_SPACE_INFO]                = "memory.space_info",
	[DIJUN_MCGF_PSI_HEALTH_INFO]           = "memory.psi_health_info",
	[DIJUN_MCGF_PSI_REPORT_DYNAMIC_PARAM]  = "memory.psi_report_dynamic_param",
	[DIJUN_MCGF_OOM_CONTROL]               = "memory.oom_control",
	[DIJUN_MCGF_PRESSURE_LEVEL]            = "memory.pressure_level",
	[DIJUN_MCGF_CGROUP_PROCS]              = "cgroup.procs",
	[DIJUN_MCGF_TASKS]                     = "tasks",
	[DIJUN_MCGF_EVENT_CONTROL]             = "cgroup.event_control",
	[DIJUN_MCGF_CGROUP_PROCS_INFO]         = "cgroup.procs_info",
	[DIJUN_MCGF_ANON_REFAULT]              = "memory.anon_refault",
	[DIJUN_MCGF_FORCE_SHRINK_PURGEABLE]    = "memory.force_shrink_purgeable_bysize",
	[DIJUN_MCGF_FORCE_SOFT_LIMIT_RECLAIM]  = "memory.force_soft_limit_reclaim",
	[DIJUN_MCGF_FORCE_SWAPIN]              = "memory.force_swapin",
	[DIJUN_MCGF_GPU_RECLAIMED]             = "memory.gpu_reclaimed",
	[DIJUN_MCGF_LEDGER_LIMIT]              = "memory.ledger_limit",
	[DIJUN_MCGF_LEDGER_STAT]               = "memory.ledger_stat",
	[DIJUN_MCGF_PRE_DECOMPRESS_ENABLE]     = "memory.pre_decompress_enable",
	[DIJUN_MCGF_SWAP_FULL_RATIO]           = "memory.swap_full_ratio",
	[DIJUN_MCGF_UB_UFS2ZRAM_RATIO]         = "memory.ub_ufs2zram_ratio",
	[DIJUN_MCGF_ZRAM_WM_RATIO]             = "memory.zram_wm_ratio",
};

struct dijun_memcg_sb_state;

struct dijun_memcg_group {
	struct kref ref;
	struct list_head sb_node;
	struct dijun_memcg_sb_state *sb_state;
	struct dijun_memcg_group *parent;
	spinlock_t lock;
	unsigned int depth;
	unsigned int child_dir_count;
	bool unlinked;
	struct dijun_memcg_group_cfg cfg;
	struct eventfd_ctx *zswapd_efds[DIJUN_MEMCG_PRESSURE_SLOTS];
	struct eventfd_ctx *ledger_efds[DIJUN_MEMCG_PRESSURE_SLOTS];
	struct dentry *ctl_dentries[DIJUN_MCGF_COUNT];
};

struct dijun_memcg_sb_state {
	spinlock_t lock;
	struct list_head groups;
	unsigned int group_count;
	atomic64_t next_ino;
};

struct dijun_memcg_inode_priv {
	struct dijun_memcg_group *grp;
	int file_id; /* -1 for directory, 0..DIJUN_MCGF_COUNT-1 for control file */
};

static void dijun_memcg_group_release(struct kref *kref)
{
	struct dijun_memcg_group *grp = container_of(kref, struct dijun_memcg_group, ref);
	struct dijun_memcg_group *parent = grp->parent;
	unsigned int i;

	for (i = 0U; i < DIJUN_MEMCG_PRESSURE_SLOTS; i++) {
		if (grp->zswapd_efds[i]) {
			eventfd_ctx_put(grp->zswapd_efds[i]);
			grp->zswapd_efds[i] = NULL;
		}
		if (grp->ledger_efds[i]) {
			eventfd_ctx_put(grp->ledger_efds[i]);
			grp->ledger_efds[i] = NULL;
		}
	}
	kfree(grp);
	if (parent)
		kref_put(&parent->ref, dijun_memcg_group_release);
}

static void dijun_memcg_sample_group_rss(const s32 *pids, unsigned int pid_cnt,
					 u64 *out_anon_kb, u64 *out_file_kb,
					 u64 *out_swap_kb)
{
	u64 anon_pages = 0ULL;
	u64 file_pages = 0ULL;
	u64 swap_pages = 0ULL;
	unsigned int i;

	rcu_read_lock();
	for (i = 0U; i < pid_cnt; i++) {
		struct pid *vp;
		struct task_struct *t;
		struct mm_struct *mm;

		if (pids[i] <= 0)
			continue;
		vp = find_vpid(pids[i]);
		if (!vp)
			continue;
		t = pid_task(vp, PIDTYPE_PID);
		if (!t)
			continue;
		task_lock(t);
		mm = t->mm;
		if (mm) {
			anon_pages += (u64)percpu_counter_read_positive(&mm->rss_stat[MM_ANONPAGES]);
			file_pages += (u64)percpu_counter_read_positive(&mm->rss_stat[MM_FILEPAGES]);
			swap_pages += (u64)percpu_counter_read_positive(&mm->rss_stat[MM_SWAPENTS]);
		}
		task_unlock(t);
	}
	rcu_read_unlock();

	*out_anon_kb = anon_pages << (PAGE_SHIFT - 10);
	*out_file_kb = file_pages << (PAGE_SHIFT - 10);
	*out_swap_kb = swap_pages << (PAGE_SHIFT - 10);
}

static int dijun_memcg_file_open(struct inode *inode, struct file *file)
{
	struct dijun_memcg_inode_priv *priv = inode->i_private;

	if (!priv || !priv->grp)
		return -ENOENT;
	kref_get(&priv->grp->ref);
	file->private_data = priv;
	return 0;
}

static int dijun_memcg_file_release(struct inode *inode, struct file *file)
{
	struct dijun_memcg_inode_priv *priv = file->private_data;

	(void)inode;
	if (priv && priv->grp)
		kref_put(&priv->grp->ref, dijun_memcg_group_release);
	return 0;
}

static ssize_t dijun_memcg_read_total_info(struct dijun_memcg_sb_state *st,
					   char __user *ubuf, size_t count, loff_t *ppos)
{
	struct dijun_memcg_group **snap_grps;
	unsigned int ngrps = 0U;
	unsigned int i;
	struct dijun_memcg_group *g;
	char *out;
	size_t out_cap = 24576U;
	size_t pos = 0U;
	ssize_t ret;

	snap_grps = kcalloc(DIJUN_MEMCG_MAX_GROUPS, sizeof(*snap_grps), GFP_KERNEL);
	if (!snap_grps)
		return -ENOMEM;
	out = kmalloc(out_cap, GFP_KERNEL);
	if (!out) {
		kfree(snap_grps);
		return -ENOMEM;
	}

	spin_lock(&st->lock);
	list_for_each_entry(g, &st->groups, sb_node) {
		if (ngrps >= DIJUN_MEMCG_MAX_GROUPS)
			break;
		if (!kref_get_unless_zero(&g->ref))
			continue;
		snap_grps[ngrps++] = g;
	}
	spin_unlock(&st->lock);

	for (i = 0U; i < ngrps && pos + 96U < out_cap; i++) {
		char gname[DIJUN_MEMCG_NAME_MAX];
		s32 score;
		s32 pids_copy[DIJUN_MEMCG_PIDS_PER_GROUP];
		unsigned int pcnt;
		u64 anon_kb = 0ULL, file_kb = 0ULL, swap_kb = 0ULL;

		g = snap_grps[i];
		spin_lock(&g->lock);
		memcpy(gname, g->cfg.name, sizeof(gname));
		score = g->cfg.app_score;
		pcnt = g->cfg.pid_count;
		if (pcnt > DIJUN_MEMCG_PIDS_PER_GROUP)
			pcnt = DIJUN_MEMCG_PIDS_PER_GROUP;
		if (pcnt > 0U)
			memcpy(pids_copy, g->cfg.pids, pcnt * sizeof(s32));
		spin_unlock(&g->lock);

		if (pcnt > 0U)
			dijun_memcg_sample_group_rss(pids_copy, pcnt, &anon_kb, &file_kb, &swap_kb);
		pos += dijun_memcg_format_total_info_line(
			gname, score, anon_kb, swap_kb, 0ULL,
			out + pos, out_cap - pos);
		kref_put(&g->ref, dijun_memcg_group_release);
	}
	for (; i < ngrps; i++)
		kref_put(&snap_grps[i]->ref, dijun_memcg_group_release);

	ret = simple_read_from_buffer(ubuf, count, ppos, out, pos);
	kfree(out);
	kfree(snap_grps);
	return ret;
}

static ssize_t dijun_memcg_file_read(struct file *file, char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct dijun_memcg_inode_priv *priv = file->private_data;
	struct dijun_memcg_group *grp;
	char *kbuf;
	size_t kcap;
	size_t len = 0U;
	ssize_t ret;

	if (!priv || !priv->grp)
		return -ENOENT;
	grp = priv->grp;

	if (priv->file_id == DIJUN_MCGF_TOTAL_INFO_PER_APP)
		return dijun_memcg_read_total_info(grp->sb_state, ubuf, count, ppos);

	if (priv->file_id == DIJUN_MCGF_CGROUP_PROCS_INFO) {
		kcap = 4096U;
		kbuf = kmalloc(4096U, GFP_KERNEL);
	} else {
		kcap = 2048U;
		kbuf = kmalloc(2048U, GFP_KERNEL);
	}
	if (!kbuf)
		return -ENOMEM;

	switch (priv->file_id) {
	case DIJUN_MCGF_NAME:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%s\n", grp->cfg.name);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_APP_SCORE:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%d\n", grp->cfg.app_score);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_SINGLE_PARAM:
		spin_lock(&grp->lock);
		len = dijun_memcg_format_single_param(&grp->cfg, kbuf, 2048U);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_SOFT_LIMIT_PARAM:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%s\n", grp->cfg.soft_limit_param);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_SOFT_LIMIT_BYTES:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%llu\n",
					(unsigned long long)grp->cfg.soft_limit_bytes);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_LIMIT_BYTES:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%llu\n",
					(unsigned long long)grp->cfg.limit_bytes);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_MEMSW_LIMIT_BYTES:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%llu\n",
					(unsigned long long)grp->cfg.memsw_limit_bytes);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_AVAIL_LRU_ANON_WMARK:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%u\n", grp->cfg.avail_lru_anon_wmark);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_AVAIL_BUFFERS:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%s\n", grp->cfg.avail_buffers);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_ZSWAPD_ADAPTIVE:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%u\n", grp->cfg.zswapd_adaptive_enable);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_STAT: {
		struct dijun_mem_ledger_sample sample;
		s32 pids_copy[DIJUN_MEMCG_PIDS_PER_GROUP];
		unsigned int pcnt;
		u64 g_anon_kb = 0ULL, g_file_kb = 0ULL, g_swap_kb = 0ULL;

		dijun_sample_live_mem_ledger(&sample);
		spin_lock(&grp->lock);
		pcnt = grp->cfg.pid_count;
		if (pcnt > DIJUN_MEMCG_PIDS_PER_GROUP)
			pcnt = DIJUN_MEMCG_PIDS_PER_GROUP;
		if (pcnt > 0U)
			memcpy(pids_copy, grp->cfg.pids, pcnt * sizeof(s32));
		spin_unlock(&grp->lock);
		if (pcnt > 0U)
			dijun_memcg_sample_group_rss(pids_copy, pcnt, &g_anon_kb, &g_file_kb, &g_swap_kb);
		else if (!grp->parent) {
			g_anon_kb = sample.anon_kb;
			g_file_kb = sample.file_kb;
			g_swap_kb = sample.swap_used_kb;
		}
		len = dijun_memcg_format_stat(g_anon_kb, g_file_kb, g_swap_kb,
					      &sample, kbuf, 2048U);
		break;
	}
	case DIJUN_MCGF_ZSWAPD_PRESURE_SHOW: {
		struct dijun_mem_ledger_sample sample;
		u64 shrink_ops, swap_ops;

		dijun_sample_live_mem_ledger(&sample);
		spin_lock(&grp->lock);
		shrink_ops = grp->cfg.force_shrink_ops;
		swap_ops = grp->cfg.force_swapout_ops;
		spin_unlock(&grp->lock);
		len = (size_t)scnprintf(
			kbuf, 2048U,
			"buffer_size: %llu\n"
			"buffer_size_mb: %llu\n"
			"recent_refault: %llu\n"
			"inactive_anon: %llu\n"
			"active_anon: %llu\n"
			"zswapd_wake_up: %llu\n"
			"zswapd_swapout: %llu\n"
			"zswapd_memcg_ratio_skip: 0\n"
			"zswapd_swapout_size: %llu\n"
			"gpu_curr_reclaim_size: 0\n"
			"gpu_total_reclaim_size: 0\n",
			(unsigned long long)(sample.mem_avail_kb >> 10),
			(unsigned long long)(sample.mem_avail_kb >> 10),
			(unsigned long long)sample.ws_refault_anon,
			(unsigned long long)(sample.inactive_anon_kb >> 10),
			(unsigned long long)(sample.active_anon_kb >> 10),
			(unsigned long long)shrink_ops,
			(unsigned long long)swap_ops,
			(unsigned long long)sample.swap_used_kb);
		break;
	}
	case DIJUN_MCGF_ESWAP_INFO:
		len = (size_t)scnprintf(kbuf, 2048U,
					"Total Swapout Size: 0 kB\n"
					"eswap_used_kb: 0\n"
					"eswap_total_kb: 0\n");
		break;
	case DIJUN_MCGF_SPACE_INFO: {
		struct dijun_mem_ledger_sample sample;

		dijun_sample_live_mem_ledger(&sample);
		len = (size_t)scnprintf(kbuf, 2048U,
					"zram_total_kb: %llu\nzram_used_kb: %llu\neswap_total_kb: 0\n",
					(unsigned long long)sample.swap_total_kb,
					(unsigned long long)sample.swap_used_kb);
		break;
	}
	case DIJUN_MCGF_PSI_HEALTH_INFO: {
		u64 shrink_ops;

		spin_lock(&grp->lock);
		shrink_ops = grp->cfg.force_shrink_ops;
		spin_unlock(&grp->lock);
		len = dijun_memcg_format_psi_health_info(shrink_ops, kbuf, 2048U);
		break;
	}
	case DIJUN_MCGF_LEDGER_STAT: {
		struct dijun_mem_ledger_sample sample;
		s32 pids_copy[DIJUN_MEMCG_PIDS_PER_GROUP];
		unsigned int pcnt;
		u64 g_anon_kb = 0ULL, g_file_kb = 0ULL, g_swap_kb = 0ULL;

		dijun_sample_live_mem_ledger(&sample);
		spin_lock(&grp->lock);
		pcnt = grp->cfg.pid_count;
		if (pcnt > DIJUN_MEMCG_PIDS_PER_GROUP)
			pcnt = DIJUN_MEMCG_PIDS_PER_GROUP;
		if (pcnt > 0U)
			memcpy(pids_copy, grp->cfg.pids, pcnt * sizeof(s32));
		spin_unlock(&grp->lock);
		if (pcnt > 0U) {
			dijun_memcg_sample_group_rss(pids_copy, pcnt, &g_anon_kb, &g_file_kb, &g_swap_kb);
		} else if (!grp->parent) {
			g_anon_kb = sample.anon_kb;
			g_swap_kb = sample.swap_used_kb;
		}
		len = dijun_memcg_format_ledger_stat(g_anon_kb, g_swap_kb, 0ULL, 0ULL, 0ULL, kbuf, 2048U);
		break;
	}
	case DIJUN_MCGF_LEDGER_LIMIT: {
		u64 lim;

		spin_lock(&grp->lock);
		lim = grp->cfg.ledger_limit_bytes;
		spin_unlock(&grp->lock);
		if (lim == ~0ULL)
			len = (size_t)scnprintf(kbuf, 2048U, "max\n");
		else
			len = (size_t)scnprintf(kbuf, 2048U, "%llu\n", (unsigned long long)lim);
		break;
	}
	case DIJUN_MCGF_ANON_REFAULT: {
		struct dijun_mem_ledger_sample sample;

		dijun_sample_live_mem_ledger(&sample);
		len = (size_t)scnprintf(kbuf, 2048U, "%llu\n",
					(unsigned long long)sample.ws_refault_anon);
		break;
	}
	case DIJUN_MCGF_GPU_RECLAIMED:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%s\n", grp->cfg.gpu_reclaimed);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_ZRAM_WM_RATIO:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%u\n", grp->cfg.zram_wm_ratio);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_UB_UFS2ZRAM_RATIO:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%u\n", grp->cfg.ub_ufs2zram_ratio);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_SWAP_FULL_RATIO:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%u\n", grp->cfg.swap_full_ratio);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_PRE_DECOMPRESS_ENABLE:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%u\n", grp->cfg.pre_decompress_enable);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_CGROUP_PROCS_INFO: {
		s32 pids_copy[DIJUN_MEMCG_PIDS_PER_GROUP];
		unsigned int pcnt, i;

		spin_lock(&grp->lock);
		pcnt = grp->cfg.pid_count;
		if (pcnt > DIJUN_MEMCG_PIDS_PER_GROUP)
			pcnt = DIJUN_MEMCG_PIDS_PER_GROUP;
		if (pcnt > 0U)
			memcpy(pids_copy, grp->cfg.pids, pcnt * sizeof(s32));
		spin_unlock(&grp->lock);

		for (i = 0U; i < pcnt && len + 34U <= kcap; i++) {
			char comm[TASK_COMM_LEN];
			short oom_adj = 0;
			bool alive = false;

			rcu_read_lock();
			{
				struct pid *vp = find_vpid(pids_copy[i]);
				struct task_struct *t = vp ? pid_task(vp, PIDTYPE_PID) : NULL;

				if (t) {
					struct signal_struct *sig;

					task_lock(t);
					strscpy(comm, t->comm, sizeof(comm));
					sig = READ_ONCE(t->signal);
					if (sig)
						oom_adj = READ_ONCE(sig->oom_score_adj);
					task_unlock(t);
					alive = true;
				}
			}
			rcu_read_unlock();
			if (alive)
				len += (size_t)scnprintf(kbuf + len, kcap - len, "%d %hd %s\n",
							 pids_copy[i], oom_adj, comm);
		}
		break;
	}
	case DIJUN_MCGF_PSI_REPORT_DYNAMIC_PARAM:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%s\n", grp->cfg.psi_report_dynamic_param);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_OOM_CONTROL:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "oom_kill_disable %u\nunder_oom 0\n",
					grp->cfg.oom_kill_disable);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_PRESSURE_LEVEL:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U, "%s\n", grp->cfg.pressure_level);
		spin_unlock(&grp->lock);
		break;
	case DIJUN_MCGF_CGROUP_PROCS:
	case DIJUN_MCGF_TASKS: {
		s32 pids_copy[DIJUN_MEMCG_PIDS_PER_GROUP];
		unsigned int pcnt, i;

		spin_lock(&grp->lock);
		pcnt = grp->cfg.pid_count;
		if (pcnt > DIJUN_MEMCG_PIDS_PER_GROUP)
			pcnt = DIJUN_MEMCG_PIDS_PER_GROUP;
		if (pcnt > 0U)
			memcpy(pids_copy, grp->cfg.pids, pcnt * sizeof(s32));
		spin_unlock(&grp->lock);

		for (i = 0U; i < pcnt && len + 16U < 2048U; i++) {
			rcu_read_lock();
			if (find_vpid(pids_copy[i]))
				len += (size_t)scnprintf(kbuf + len, 2048U - len, "%d\n", pids_copy[i]);
			rcu_read_unlock();
		}
		break;
	}
	case DIJUN_MCGF_FORCE_SHRINK_ANON_BYCOUNT:
	case DIJUN_MCGF_FORCE_SHRINK_ANON:
	case DIJUN_MCGF_FORCE_SHRINK_ALL:
	case DIJUN_MCGF_FORCE_SHRINK_FILE:
	case DIJUN_MCGF_FORCE_SWAPOUT:
	case DIJUN_MCGF_RECLAIM_WMARK_SWAP:
	case DIJUN_MCGF_FORCE_SHRINK_PURGEABLE:
	case DIJUN_MCGF_FORCE_SOFT_LIMIT_RECLAIM:
	case DIJUN_MCGF_FORCE_SWAPIN:
		spin_lock(&grp->lock);
		len = (size_t)scnprintf(kbuf, 2048U,
					"shrink=%llu swapout=%llu wmark_swap=%llu swapin=%llu soft_limit=%llu purgeable=%llu\n",
					(unsigned long long)grp->cfg.force_shrink_ops,
					(unsigned long long)grp->cfg.force_swapout_ops,
					(unsigned long long)grp->cfg.reclaim_wmark_swap_ops,
					(unsigned long long)grp->cfg.force_swapin_ops,
					(unsigned long long)grp->cfg.force_soft_limit_ops,
					(unsigned long long)grp->cfg.force_shrink_purgeable_ops);
		spin_unlock(&grp->lock);
		break;
	default:
		len = (size_t)scnprintf(kbuf, 2048U, "0\n");
		break;
	}

	ret = simple_read_from_buffer(ubuf, count, ppos, kbuf, len);
	kfree(kbuf);
	return ret;
}

static int dijun_memcg_attach_pid(struct dijun_memcg_group *target, s32 pid)
{
	struct dijun_memcg_sb_state *st = target->sb_state;
	struct dijun_memcg_group *g;
	s32 root_pid = 0;
	int rc;

	if (pid < 0)
		return -EINVAL;
	if (pid == 0) {
		root_pid = (s32)task_tgid_nr(current);
	} else {
		struct pid *vp;

		rcu_read_lock();
		vp = find_vpid(pid);
		if (vp)
			root_pid = (s32)pid_nr(vp);
		rcu_read_unlock();
	}
	if (root_pid <= 0)
		return -ESRCH;

	/*
	 * Insert into target FIRST before detaching from any previous group so
	 * an -ENOSPC failure never orphans pid from its prior memcg. Preserves
	 * strict st->lock -> grp->lock ordering with zero nested grp locks.
	 */
	spin_lock(&st->lock);
	if (target->unlinked) {
		spin_unlock(&st->lock);
		return -ENOENT;
	}
	spin_lock(&target->lock);
	rc = dijun_memcg_pid_add(&target->cfg, root_pid);
	if (rc == -ENOSPC && task_tgid_nr(current) == task_tgid_vnr(current)) {
		/* Prune exited root-ns PIDs (only when caller is in root pid_ns) and retry once */
		unsigned int i = 0U;

		rcu_read_lock();
		while (i < target->cfg.pid_count) {
			if (!find_vpid(target->cfg.pids[i])) {
				(void)dijun_memcg_pid_remove(&target->cfg, target->cfg.pids[i]);
				continue;
			}
			i++;
		}
		rcu_read_unlock();
		rc = dijun_memcg_pid_add(&target->cfg, root_pid);
	}
	spin_unlock(&target->lock);
	if (rc != 0) {
		spin_unlock(&st->lock);
		return rc;
	}
	list_for_each_entry(g, &st->groups, sb_node) {
		if (g == target)
			continue;
		spin_lock(&g->lock);
		(void)dijun_memcg_pid_remove(&g->cfg, root_pid);
		spin_unlock(&g->lock);
	}
	spin_unlock(&st->lock);
	return 0;
}

static ssize_t dijun_memcg_file_write(struct file *file, const char __user *ubuf,
				      size_t count, loff_t *ppos)
{
	struct dijun_memcg_inode_priv *priv = file->private_data;
	struct dijun_memcg_group *grp;
	char kbuf[DIJUN_MEMCG_PARAM_BUF_MAX];
	loff_t next_pos = 0;
	int rc = 0;

	if (!priv || !priv->grp)
		return -ENOENT;
	if (!dijun_memcg_current_write_allowed())
		return -EACCES;
	rc = dijun_nmq_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	if (count == 0U || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, ubuf, count))
		return -EFAULT;
	rc = dijun_memcg_validate_write_buf(kbuf, count, sizeof(kbuf), NULL);
	if (rc != 0)
		return rc;

	grp = priv->grp;

	/*
	 * Eventfd registration and PID attachment acquire external/parent locks
	 * or may sleep before updating grp; both enforce authoritative unlinked
	 * checks under their final critical sections to close rmdir TOCTOU.
	 */
	if (priv->file_id == DIJUN_MCGF_ZSWAPD_PRESSURE ||
	    priv->file_id == DIJUN_MCGF_LEDGER_PRESSURE) {
		int efd = -1;
		u32 lvl = 0U;
		struct eventfd_ctx *ctx;
		struct eventfd_ctx *old = NULL;

		spin_lock(&grp->lock);
		if (grp->unlinked) {
			spin_unlock(&grp->lock);
			return -ENOENT;
		}
		spin_unlock(&grp->lock);

		if (priv->file_id == DIJUN_MCGF_LEDGER_PRESSURE)
			rc = dijun_memcg_parse_ledger_pressure_reg(kbuf, &efd, &lvl);
		else
			rc = dijun_memcg_parse_pressure_reg(kbuf, &efd, &lvl);
		if (rc != 0)
			return rc;
		ctx = eventfd_ctx_fdget(efd);
		if (IS_ERR(ctx))
			return PTR_ERR(ctx);
		spin_lock(&grp->lock);
		if (grp->unlinked) {
			spin_unlock(&grp->lock);
			eventfd_ctx_put(ctx);
			return -ENOENT;
		}
		if (priv->file_id == DIJUN_MCGF_ZSWAPD_PRESSURE) {
			old = grp->zswapd_efds[lvl % DIJUN_MEMCG_PRESSURE_SLOTS];
			grp->zswapd_efds[lvl % DIJUN_MEMCG_PRESSURE_SLOTS] = ctx;
		} else {
			old = grp->ledger_efds[lvl % DIJUN_MEMCG_PRESSURE_SLOTS];
			grp->ledger_efds[lvl % DIJUN_MEMCG_PRESSURE_SLOTS] = ctx;
		}
		spin_unlock(&grp->lock);
		if (old)
			eventfd_ctx_put(old);
		if (ppos)
			*ppos = next_pos;
		return (ssize_t)count;
	}

	if (priv->file_id == DIJUN_MCGF_CGROUP_PROCS ||
	    priv->file_id == DIJUN_MCGF_TASKS) {
		s32 pid = 0;

		spin_lock(&grp->lock);
		if (grp->unlinked) {
			spin_unlock(&grp->lock);
			return -ENOENT;
		}
		spin_unlock(&grp->lock);

		rc = dijun_nmq_parse_s32_exact(kbuf, 0, INT_MAX, &pid);
		if (rc == 0)
			rc = dijun_memcg_attach_pid(grp, pid);
		if (rc == 0 && ppos)
			*ppos = next_pos;
		return (rc == 0) ? (ssize_t)count : (ssize_t)rc;
	}

	/*
	 * All remaining control writes execute non-sleeping parsing and cfg
	 * assignment under a single grp->lock hold with authoritative unlinked
	 * verification (zero TOCTOU dirty writes vs concurrent dijun_memcg_rmdir).
	 */
	spin_lock(&grp->lock);
	if (grp->unlinked) {
		spin_unlock(&grp->lock);
		return -ENOENT;
	}

	switch (priv->file_id) {
	case DIJUN_MCGF_NAME:
		rc = dijun_memcg_parse_name(&grp->cfg, kbuf);
		break;
	case DIJUN_MCGF_APP_SCORE:
		rc = dijun_memcg_parse_score(&grp->cfg, kbuf);
		break;
	case DIJUN_MCGF_SINGLE_PARAM:
		rc = dijun_memcg_parse_single_param(&grp->cfg, kbuf);
		break;
	case DIJUN_MCGF_SOFT_LIMIT_PARAM:
		rc = dijun_memcg_parse_text_param(grp->cfg.soft_limit_param,
						  sizeof(grp->cfg.soft_limit_param), kbuf);
		break;
	case DIJUN_MCGF_SOFT_LIMIT_BYTES: {
		u64 uv = 0ULL;

		rc = dijun_memcg_parse_limit_bytes(kbuf, &uv);
		if (rc == 0)
			grp->cfg.soft_limit_bytes = uv;
		break;
	}
	case DIJUN_MCGF_LIMIT_BYTES: {
		u64 uv = 0ULL;

		rc = dijun_memcg_parse_limit_bytes(kbuf, &uv);
		if (rc == 0)
			grp->cfg.limit_bytes = uv;
		break;
	}
	case DIJUN_MCGF_MEMSW_LIMIT_BYTES: {
		u64 uv = 0ULL;

		rc = dijun_memcg_parse_limit_bytes(kbuf, &uv);
		if (rc == 0)
			grp->cfg.memsw_limit_bytes = uv;
		break;
	}
	case DIJUN_MCGF_AVAIL_LRU_ANON_WMARK: {
		u64 v = 0ULL;

		rc = dijun_nmq_parse_u64_exact(kbuf, 0ULL, 1048576ULL, &v);
		if (rc == 0)
			grp->cfg.avail_lru_anon_wmark = (u32)v;
		break;
	}
	case DIJUN_MCGF_AVAIL_BUFFERS:
		rc = dijun_memcg_parse_text_param(grp->cfg.avail_buffers,
						  sizeof(grp->cfg.avail_buffers), kbuf);
		break;
	case DIJUN_MCGF_ZSWAPD_ADAPTIVE: {
		u64 v = 0ULL;

		rc = dijun_nmq_parse_u64_exact(kbuf, 0ULL, 1ULL, &v);
		if (rc == 0)
			grp->cfg.zswapd_adaptive_enable = (u32)v;
		break;
	}
	case DIJUN_MCGF_FORCE_SHRINK_ANON_BYCOUNT:
	case DIJUN_MCGF_FORCE_SHRINK_ANON:
	case DIJUN_MCGF_FORCE_SHRINK_ALL:
	case DIJUN_MCGF_FORCE_SHRINK_FILE: {
		char tmp[DIJUN_MEMCG_PARAM_BUF_MAX];

		rc = dijun_memcg_parse_text_param(tmp, sizeof(tmp), kbuf);
		if (rc == 0)
			grp->cfg.force_shrink_ops++;
		break;
	}
	case DIJUN_MCGF_FORCE_SWAPOUT: {
		char tmp[DIJUN_MEMCG_PARAM_BUF_MAX];

		rc = dijun_memcg_parse_text_param(tmp, sizeof(tmp), kbuf);
		if (rc == 0)
			grp->cfg.force_swapout_ops++;
		break;
	}
	case DIJUN_MCGF_RECLAIM_WMARK_SWAP: {
		char tmp[DIJUN_MEMCG_PARAM_BUF_MAX];

		rc = dijun_memcg_parse_text_param(tmp, sizeof(tmp), kbuf);
		if (rc == 0)
			grp->cfg.reclaim_wmark_swap_ops++;
		break;
	}
	case DIJUN_MCGF_PSI_REPORT_DYNAMIC_PARAM:
		rc = dijun_memcg_parse_text_param(grp->cfg.psi_report_dynamic_param,
						  sizeof(grp->cfg.psi_report_dynamic_param), kbuf);
		break;
	case DIJUN_MCGF_OOM_CONTROL: {
		u64 v = 0ULL;

		rc = dijun_nmq_parse_u64_exact(kbuf, 0ULL, 1ULL, &v);
		if (rc == 0)
			grp->cfg.oom_kill_disable = (u32)v;
		break;
	}
	case DIJUN_MCGF_PRESSURE_LEVEL:
		rc = dijun_memcg_parse_text_param(grp->cfg.pressure_level,
						  sizeof(grp->cfg.pressure_level), kbuf);
		break;
	case DIJUN_MCGF_EVENT_CONTROL: {
		char tmp[DIJUN_MEMCG_PARAM_BUF_MAX];

		rc = dijun_memcg_parse_text_param(tmp, sizeof(tmp), kbuf);
		break;
	}
	case DIJUN_MCGF_LEDGER_LIMIT: {
		u64 lim = ~0ULL;

		rc = dijun_memcg_parse_ledger_limit(kbuf, &lim);
		if (rc == 0)
			grp->cfg.ledger_limit_bytes = lim;
		break;
	}
	case DIJUN_MCGF_GPU_RECLAIMED:
		rc = dijun_memcg_parse_text_param(grp->cfg.gpu_reclaimed,
						  sizeof(grp->cfg.gpu_reclaimed), kbuf);
		break;
	case DIJUN_MCGF_ZRAM_WM_RATIO: {
		u64 v = 0ULL;

		rc = dijun_nmq_parse_u64_exact(kbuf, 0ULL, 100ULL, &v);
		if (rc == 0)
			grp->cfg.zram_wm_ratio = (u32)v;
		break;
	}
	case DIJUN_MCGF_UB_UFS2ZRAM_RATIO: {
		u64 v = 0ULL;

		rc = dijun_nmq_parse_u64_exact(kbuf, 0ULL, 100ULL, &v);
		if (rc == 0)
			grp->cfg.ub_ufs2zram_ratio = (u32)v;
		break;
	}
	case DIJUN_MCGF_SWAP_FULL_RATIO: {
		u64 v = 0ULL;

		rc = dijun_nmq_parse_u64_exact(kbuf, 0ULL, 100ULL, &v);
		if (rc == 0)
			grp->cfg.swap_full_ratio = (u32)v;
		break;
	}
	case DIJUN_MCGF_PRE_DECOMPRESS_ENABLE: {
		u64 v = 0ULL;

		rc = dijun_nmq_parse_u64_exact(kbuf, 0ULL, 1ULL, &v);
		if (rc == 0)
			grp->cfg.pre_decompress_enable = (u32)v;
		break;
	}
	case DIJUN_MCGF_FORCE_SHRINK_PURGEABLE: {
		char tmp[DIJUN_MEMCG_PARAM_BUF_MAX];

		rc = dijun_memcg_parse_text_param(tmp, sizeof(tmp), kbuf);
		if (rc == 0)
			grp->cfg.force_shrink_purgeable_ops++;
		break;
	}
	case DIJUN_MCGF_FORCE_SOFT_LIMIT_RECLAIM: {
		char tmp[DIJUN_MEMCG_PARAM_BUF_MAX];

		rc = dijun_memcg_parse_text_param(tmp, sizeof(tmp), kbuf);
		if (rc == 0)
			grp->cfg.force_soft_limit_ops++;
		break;
	}
	case DIJUN_MCGF_FORCE_SWAPIN: {
		char tmp[DIJUN_MEMCG_PARAM_BUF_MAX];

		rc = dijun_memcg_parse_text_param(tmp, sizeof(tmp), kbuf);
		if (rc == 0)
			grp->cfg.force_swapin_ops++;
		break;
	}
	default:
		rc = -EACCES;
		break;
	}
	spin_unlock(&grp->lock);

	if (rc == 0 && ppos)
		*ppos = next_pos;
	return (rc == 0) ? (ssize_t)count : (ssize_t)rc;
}

static const struct file_operations g_dijun_memcg_file_fops = {
	.owner   = THIS_MODULE,
	.open    = dijun_memcg_file_open,
	.release = dijun_memcg_file_release,
	.read    = dijun_memcg_file_read,
	.write   = dijun_memcg_file_write,
	.llseek  = generic_file_llseek,
};

static const struct inode_operations g_dijun_memcg_dir_iops;

static struct inode *dijun_memcg_make_inode(struct super_block *sb, umode_t mode,
					    kuid_t uid, kgid_t gid,
					    struct dijun_memcg_group *grp, int file_id)
{
	struct dijun_memcg_sb_state *st = sb->s_fs_info;
	struct dijun_memcg_inode_priv *priv;
	struct inode *inode;

	priv = kmalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return NULL;
	inode = new_inode(sb);
	if (!inode) {
		kfree(priv);
		return NULL;
	}
	kref_get(&grp->ref);
	priv->grp = grp;
	priv->file_id = file_id;

	inode->i_ino = (unsigned long)atomic64_inc_return(&st->next_ino);
	inode->i_mode = mode;
	inode->i_uid = uid;
	inode->i_gid = gid;
	simple_inode_init_ts(inode);
	inode->i_private = priv;
	if (S_ISDIR(mode)) {
		set_nlink(inode, 2U);
		inode->i_op = &g_dijun_memcg_dir_iops;
		inode->i_fop = &simple_dir_operations;
	} else {
		inode->i_fop = &g_dijun_memcg_file_fops;
	}
	return inode;
}

static int dijun_memcg_populate_dir(struct super_block *sb, struct dentry *dir_dentry,
				    kuid_t uid, kgid_t gid,
				    struct dijun_memcg_group *grp)
{
	int i;

	for (i = 0; i < DIJUN_MCGF_COUNT; i++) {
		struct dentry *d;
		struct inode *inode;

		d = d_alloc_name(dir_dentry, g_dijun_memcg_ctl_names[i]);
		if (!d)
			goto err_rollback;
		inode = dijun_memcg_make_inode(sb, S_IFREG | 0664, uid, gid, grp, i);
		if (!inode) {
			dput(d);
			goto err_rollback;
		}
		d_add(d, inode);
		grp->ctl_dentries[i] = d;
	}
	return 0;

err_rollback:
	while (--i >= 0) {
		if (grp->ctl_dentries[i]) {
			if (d_inode(grp->ctl_dentries[i]))
				clear_nlink(d_inode(grp->ctl_dentries[i]));
			d_drop(grp->ctl_dentries[i]);
			dput(grp->ctl_dentries[i]);
			grp->ctl_dentries[i] = NULL;
		}
	}
	return -ENOMEM;
}

static struct dentry *dijun_memcg_mkdir(struct mnt_idmap *idmap, struct inode *dir,
					struct dentry *dentry, umode_t mode)
{
	struct dijun_memcg_inode_priv *ppriv = dir->i_private;
	struct dijun_memcg_group *parent;
	struct dijun_memcg_sb_state *st;
	struct dijun_memcg_group *grp;
	struct inode *inode;
	kuid_t owner_uid;
	kgid_t owner_gid;
	int rc;

	(void)idmap;
	if (!ppriv || !ppriv->grp)
		return ERR_PTR(-ENOENT);
	if (!dijun_memcg_current_write_allowed())
		return ERR_PTR(-EACCES);

	parent = ppriv->grp;
	st = parent->sb_state;
	if (parent->depth >= DIJUN_MEMCG_MAX_DEPTH)
		return ERR_PTR(-ENOSPC);
	if (dentry->d_name.len == 0U || dentry->d_name.len >= DIJUN_MEMCG_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	grp = kzalloc(sizeof(*grp), GFP_KERNEL);
	if (!grp)
		return ERR_PTR(-ENOMEM);
	kref_init(&grp->ref);
	spin_lock_init(&grp->lock);
	INIT_LIST_HEAD(&grp->sb_node);
	grp->sb_state = st;
	kref_get(&parent->ref);
	grp->parent = parent;
	grp->depth = parent->depth + 1U;
	dijun_memcg_cfg_init(&grp->cfg, dentry->d_name.name);

	spin_lock(&st->lock);
	if (parent->unlinked) {
		spin_unlock(&st->lock);
		kref_put(&grp->ref, dijun_memcg_group_release);
		return ERR_PTR(-ENOENT);
	}
	if (st->group_count >= DIJUN_MEMCG_MAX_GROUPS) {
		spin_unlock(&st->lock);
		kref_put(&grp->ref, dijun_memcg_group_release);
		return ERR_PTR(-ENOSPC);
	}
	st->group_count++;
	parent->child_dir_count++;
	list_add_tail(&grp->sb_node, &st->groups);
	spin_unlock(&st->lock);

	owner_uid = current_fsuid();
	owner_gid = (from_kuid_munged(&init_user_ns, owner_uid) == DIJUN_UID_ROOT) ?
		    make_kgid(&init_user_ns, DIJUN_UID_SYSTEM) : current_fsgid();

	inode = dijun_memcg_make_inode(dir->i_sb, S_IFDIR | (mode & 0777) | 0755,
				       owner_uid, owner_gid, grp, -1);
	if (!inode) {
		rc = -ENOMEM;
		goto err_unlist;
	}
	/* Hold child i_rwsem across d_instantiate + populate_dir:
	 * 1) d_instantiate MUST precede d_add() so d_parent->d_inode is non-NULL
	 *    when fsnotify_update_flags(child) reads parent i_fsnotify_mask;
	 * 2) holding inode_lock_nested(I_MUTEX_CHILD) blocks concurrent lookup_slow
	 *    and readdir until all 42 control dentries are hashed, avoiding ENOENT
	 *    or duplicate negative-dentry races. */
	inode_lock_nested(inode, I_MUTEX_CHILD);
	d_instantiate(dentry, inode);
	rc = dijun_memcg_populate_dir(dir->i_sb, dentry, owner_uid, owner_gid, grp);
	if (rc != 0) {
		inode->i_flags |= S_DEAD;
		clear_nlink(inode);
		d_drop(dentry);
		inode_unlock(inode);
		goto err_unlist;
	}
	dget(dentry); /* Pin directory dentry in core (matches ramfs / kill_litter_super) */
	inc_nlink(dir);
	inode_unlock(inode);
	/* Tree-owned inodes now hold refs on grp; drop creator temp ref */
	kref_put(&grp->ref, dijun_memcg_group_release);
	return NULL;

err_unlist:
	spin_lock(&st->lock);
	list_del_init(&grp->sb_node);
	if (parent->child_dir_count > 0U)
		parent->child_dir_count--;
	if (st->group_count > 0U)
		st->group_count--;
	spin_lock(&grp->lock);
	grp->unlinked = true;
	spin_unlock(&grp->lock);
	spin_unlock(&st->lock);
	kref_put(&grp->ref, dijun_memcg_group_release);
	return ERR_PTR(rc);
}

static int dijun_memcg_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct inode *target_inode = d_inode(dentry);
	struct dijun_memcg_inode_priv *tpriv = target_inode ? target_inode->i_private : NULL;
	struct dijun_memcg_group *grp;
	struct dijun_memcg_sb_state *st;
	struct eventfd_ctx *stale_efds[DIJUN_MEMCG_PRESSURE_SLOTS * 2U];
	unsigned int n_stale = 0U;
	int i;

	if (!tpriv || !tpriv->grp || !tpriv->grp->parent)
		return -EBUSY;
	if (!dijun_memcg_current_write_allowed())
		return -EACCES;

	grp = tpriv->grp;
	st = grp->sb_state;

	spin_lock(&st->lock);
	if (grp->unlinked) {
		spin_unlock(&st->lock);
		return -ENOENT;
	}
	if (grp->child_dir_count > 0U) {
		spin_unlock(&st->lock);
		return -ENOTEMPTY;
	}
	spin_lock(&grp->lock);
	grp->unlinked = true;
	for (i = 0; i < (int)DIJUN_MEMCG_PRESSURE_SLOTS; i++) {
		if (grp->zswapd_efds[i]) {
			stale_efds[n_stale++] = grp->zswapd_efds[i];
			grp->zswapd_efds[i] = NULL;
		}
		if (grp->ledger_efds[i]) {
			stale_efds[n_stale++] = grp->ledger_efds[i];
			grp->ledger_efds[i] = NULL;
		}
	}
	spin_unlock(&grp->lock);
	list_del_init(&grp->sb_node);
	if (grp->parent->child_dir_count > 0U)
		grp->parent->child_dir_count--;
	if (st->group_count > 0U)
		st->group_count--;
	spin_unlock(&st->lock);

	for (i = 0; i < (int)n_stale; i++)
		eventfd_ctx_put(stale_efds[i]);

	for (i = 0; i < DIJUN_MCGF_COUNT; i++) {
		if (grp->ctl_dentries[i]) {
			struct dentry *cd = grp->ctl_dentries[i];

			grp->ctl_dentries[i] = NULL;
			if (d_inode(cd))
				clear_nlink(d_inode(cd));
			d_drop(cd);
			dput(cd);
		}
	}
	clear_nlink(target_inode);
	drop_nlink(dir);
	dput(dentry); /* Drop extra pin taken in dijun_memcg_mkdir; vfs_rmdir unhashes */
	return 0;
}

static const struct inode_operations g_dijun_memcg_dir_iops = {
	.lookup = simple_lookup,
	.mkdir  = dijun_memcg_mkdir,
	.rmdir  = dijun_memcg_rmdir,
};

static void dijun_memcg_evict_inode(struct inode *inode)
{
	struct dijun_memcg_inode_priv *priv = inode->i_private;

	clear_inode(inode);
	if (priv) {
		inode->i_private = NULL;
		if (priv->grp)
			kref_put(&priv->grp->ref, dijun_memcg_group_release);
		kfree(priv);
	}
}

static const struct super_operations g_dijun_memcg_sops = {
	.statfs      = simple_statfs,
	.evict_inode = dijun_memcg_evict_inode,
};

static int dijun_memcg_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct dijun_memcg_sb_state *st;
	struct dijun_memcg_group *root_grp;
	struct inode *root_inode;
	struct dentry *root_dentry;
	int rc;

	(void)fc;
	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st)
		return -ENOMEM;
	spin_lock_init(&st->lock);
	INIT_LIST_HEAD(&st->groups);
	atomic64_set(&st->next_ino, 1);

	root_grp = kzalloc(sizeof(*root_grp), GFP_KERNEL);
	if (!root_grp) {
		kfree(st);
		return -ENOMEM;
	}
	kref_init(&root_grp->ref);
	spin_lock_init(&root_grp->lock);
	INIT_LIST_HEAD(&root_grp->sb_node);
	root_grp->sb_state = st;
	root_grp->parent = NULL;
	root_grp->depth = 0U;
	dijun_memcg_cfg_init(&root_grp->cfg, "Root");

	sb->s_fs_info = st;
	sb->s_op = &g_dijun_memcg_sops;
	sb->s_d_flags = DCACHE_DONTCACHE;
	sb->s_magic = DIJUN_MEMCG_SUPER_MAGIC;
	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_time_gran = 1;

	spin_lock(&st->lock);
	st->group_count = 1U;
	list_add_tail(&root_grp->sb_node, &st->groups);
	spin_unlock(&st->lock);

	root_inode = dijun_memcg_make_inode(sb, S_IFDIR | 0755,
					    make_kuid(&init_user_ns, DIJUN_UID_ROOT),
					    make_kgid(&init_user_ns, DIJUN_UID_SYSTEM),
					    root_grp, -1);
	if (!root_inode) {
		rc = -ENOMEM;
		goto err_root;
	}
	root_dentry = d_make_root(root_inode);
	if (!root_dentry) {
		rc = -ENOMEM;
		goto err_root;
	}
	rc = dijun_memcg_populate_dir(sb, root_dentry,
				      make_kuid(&init_user_ns, DIJUN_UID_ROOT),
				      make_kgid(&init_user_ns, DIJUN_UID_SYSTEM),
				      root_grp);
	if (rc != 0) {
		dput(root_dentry);
		goto err_root;
	}
	sb->s_root = root_dentry;
	kref_put(&root_grp->ref, dijun_memcg_group_release);
	atomic_inc(&g_memcg_mounts);
	return 0;

err_root:
	spin_lock(&st->lock);
	list_del_init(&root_grp->sb_node);
	st->group_count = 0U;
	spin_unlock(&st->lock);
	kref_put(&root_grp->ref, dijun_memcg_group_release);
	sb->s_fs_info = NULL;
	kfree(st);
	return rc;
}

static int dijun_memcg_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	(void)fc;
	(void)param;
	return 0;
}

static int dijun_memcg_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, dijun_memcg_fill_super);
}

static const struct fs_context_operations g_dijun_memcg_fc_ops = {
	.parse_param = dijun_memcg_parse_param,
	.get_tree    = dijun_memcg_get_tree,
};

static int dijun_memcg_init_fs_context(struct fs_context *fc)
{
	fc->ops = &g_dijun_memcg_fc_ops;
	return 0;
}

static void dijun_memcg_kill_sb(struct super_block *sb)
{
	struct dijun_memcg_sb_state *st = sb->s_fs_info;

	kill_litter_super(sb);
	if (st) {
		sb->s_fs_info = NULL;
		kfree(st);
		atomic_dec(&g_memcg_mounts);
	}
}

static struct file_system_type g_dijun_memcg_fs_type = {
	.owner           = THIS_MODULE,
	.name            = "dijun_memcg",
	.init_fs_context = dijun_memcg_init_fs_context,
	.kill_sb         = dijun_memcg_kill_sb,
};

/* -------------------------------------------------------------------------
 * Module Init & Exit (100% Reversible Teardown + rcu_barrier)
 * ------------------------------------------------------------------------- */
static void dijun_nmq_cleanup_proc_net(void)
{
	if (g_proc_aware_dir) {
		proc_remove(g_proc_aware_dir);
		g_proc_aware_dir = NULL;
	}
	if (g_proc_dpa_uid) {
		proc_remove(g_proc_dpa_uid);
		g_proc_dpa_uid = NULL;
	}
	if (g_proc_fg_uid) {
		proc_remove(g_proc_fg_uid);
		g_proc_fg_uid = NULL;
	}
}

static void dijun_nmq_cleanup_sysctls(void)
{
	if (g_sysctl_vm_ext_hdr) {
		unregister_sysctl_table(g_sysctl_vm_ext_hdr);
		g_sysctl_vm_ext_hdr = NULL;
	}
	if (g_sysctl_memledger_hdr) {
		unregister_sysctl_table(g_sysctl_memledger_hdr);
		g_sysctl_memledger_hdr = NULL;
	}
	if (g_sysctl_memctrl_hdr) {
		unregister_sysctl_table(g_sysctl_memctrl_hdr);
		g_sysctl_memctrl_hdr = NULL;
	}
	if (g_sysctl_protectlru_hdr) {
		unregister_sysctl_table(g_sysctl_protectlru_hdr);
		g_sysctl_protectlru_hdr = NULL;
	}
}

static int __init dijun_hmos_net_mem_qos_init(void)
{
	struct dijun_net_qos_rcu_snap *init_snap;
	int rc;

	dijun_net_uid_set_init(&g_net_mutable);
	dijun_protect_lru_init(&g_protect_lru);
	dijun_memctrl_cfg_init(&g_memctrl_cfg);
	dijun_workingset_init(&g_workingset);
	dijun_reclaim_mm_init(&g_reclaim_mm);
	dijun_dma_reclaim_init(&g_dma_reclaim);

	init_snap = kzalloc(sizeof(*init_snap), GFP_KERNEL);
	if (!init_snap)
		return -ENOMEM;
	init_snap->set = g_net_mutable;
	RCU_INIT_POINTER(g_net_snap, init_snap);

	g_proc_fg_uid = proc_create("foreground_uid", 0664, init_net.proc_net, &g_proc_fg_uid_ops);
	if (!g_proc_fg_uid) {
		rc = -ENOMEM;
		goto err_free_snap;
	}

	g_proc_dpa_uid = proc_create("dpa_uid", 0664, init_net.proc_net, &g_proc_dpa_uid_ops);
	if (!g_proc_dpa_uid) {
		rc = -ENOMEM;
		goto err_clean_proc_net;
	}

	g_proc_aware_dir = proc_mkdir("aware", init_net.proc_net);
	if (!g_proc_aware_dir) {
		rc = -ENOMEM;
		goto err_clean_proc_net;
	}

	if (!proc_create("fg_uids", 0664, g_proc_aware_dir, &g_proc_aware_fg_ops) ||
	    !proc_create("fg_uid", 0664, g_proc_aware_dir, &g_proc_aware_fg_ops) ||
	    !proc_create("bg_uids", 0664, g_proc_aware_dir, &g_proc_aware_bg_ops) ||
	    !proc_create("bg_uid", 0664, g_proc_aware_dir, &g_proc_aware_bg_ops) ||
	    !proc_create("bg_pids", 0664, g_proc_aware_dir, &g_proc_aware_bg_pids_ops) ||
	    !proc_create("aware_ctrl", 0664, g_proc_aware_dir, &g_proc_aware_ctrl_ops)) {
		rc = -ENOMEM;
		goto err_clean_proc_net;
	}

	g_proc_protect_lru = proc_create("protect_lru", 0664, NULL, &g_proc_protect_lru_ops);
	if (!g_proc_protect_lru) {
		rc = -ENOMEM;
		goto err_clean_proc_net;
	}

	g_sysctl_memctrl_hdr = register_sysctl("vm/memctrl", g_memctrl_sysctl_table);
	g_sysctl_memledger_hdr = register_sysctl("vm/memctrl/mem_ledger", g_memledger_sysctl_table);
	g_sysctl_protectlru_hdr = register_sysctl("vm/protect_lru", g_protectlru_sysctl_table);
	g_sysctl_vm_ext_hdr = register_sysctl("vm", g_vm_ext_sysctl_table);
	if (!g_sysctl_memctrl_hdr || !g_sysctl_memledger_hdr ||
	    !g_sysctl_protectlru_hdr || !g_sysctl_vm_ext_hdr) {
		rc = -ENOMEM;
		goto err_clean_sysctls;
	}

	g_dma_reclaim_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_dma_reclaim_misc);
	if (rc == 0)
		g_dma_reclaim_registered = true;
	else
		pr_warn("dijun_hmos_net_mem_qos: /dev/dma_reclaim skipped (%d)\n", rc);

	rc = nf_register_net_hooks(&init_net, g_nf_hooks, ARRAY_SIZE(g_nf_hooks));
	if (rc != 0) {
		pr_err("dijun_hmos_net_mem_qos: nf_register_net_hooks failed (%d)\n", rc);
		goto err_clean_sysctls;
	}
	g_nf_hooks_registered = true;

	if (enable_workingset_dev) {
		g_ws_misc.minor = MISC_DYNAMIC_MINOR;
		rc = misc_register(&g_ws_misc);
		if (rc == 0)
			g_ws_misc_registered = true;
		else
			pr_warn("dijun_hmos_net_mem_qos: optional /dev/dijun_workingset skipped (%d)\n", rc);
	}

	rc = register_filesystem(&g_dijun_memcg_fs_type);
	if (rc == 0)
		g_memcg_fs_registered = true;
	else
		pr_warn("dijun_hmos_net_mem_qos: register_filesystem(dijun_memcg) failed (%d)\n", rc);

	g_proc_diag = proc_create("dijun_hmos_net_mem_qos", 0444, NULL, &g_proc_diag_ops);
	pr_info("dijun_hmos_net_mem_qos: loaded (nf_hooks=%d workingset_minor=%d memcg_fs=%d)\n",
		g_nf_hooks_registered ? 1 : 0,
		g_ws_misc_registered ? g_ws_misc.minor : -1,
		g_memcg_fs_registered ? 1 : 0);
	return 0;

err_clean_sysctls:
	if (g_dma_reclaim_registered) {
		misc_deregister(&g_dma_reclaim_misc);
		g_dma_reclaim_registered = false;
	}
	dijun_nmq_cleanup_sysctls();
	if (g_proc_protect_lru) {
		proc_remove(g_proc_protect_lru);
		g_proc_protect_lru = NULL;
	}
err_clean_proc_net:
	dijun_nmq_cleanup_proc_net();
err_free_snap:
	spin_lock_bh(&g_net_lock);
	init_snap = rcu_dereference_protected(g_net_snap, lockdep_is_held(&g_net_lock));
	RCU_INIT_POINTER(g_net_snap, NULL);
	spin_unlock_bh(&g_net_lock);
	if (init_snap)
		call_rcu(&init_snap->rcu, dijun_free_net_snap_rcu);
	rcu_barrier();
	return rc;
}

static void __exit dijun_hmos_net_mem_qos_exit(void)
{
	struct dijun_net_qos_rcu_snap *last_snap;

	if (g_proc_diag) {
		proc_remove(g_proc_diag);
		g_proc_diag = NULL;
	}
	if (g_memcg_fs_registered) {
		unregister_filesystem(&g_dijun_memcg_fs_type);
		g_memcg_fs_registered = false;
	}
	if (g_dma_reclaim_registered) {
		misc_deregister(&g_dma_reclaim_misc);
		g_dma_reclaim_registered = false;
	}
	if (g_ws_misc_registered) {
		misc_deregister(&g_ws_misc);
		g_ws_misc_registered = false;
	}
	if (g_nf_hooks_registered) {
		nf_unregister_net_hooks(&init_net, g_nf_hooks, ARRAY_SIZE(g_nf_hooks));
		synchronize_net();
		g_nf_hooks_registered = false;
	}
	dijun_nmq_cleanup_sysctls();
	if (g_proc_protect_lru) {
		proc_remove(g_proc_protect_lru);
		g_proc_protect_lru = NULL;
	}
	dijun_nmq_cleanup_proc_net();

	spin_lock_bh(&g_net_lock);
	last_snap = rcu_dereference_protected(g_net_snap, lockdep_is_held(&g_net_lock));
	RCU_INIT_POINTER(g_net_snap, NULL);
	spin_unlock_bh(&g_net_lock);
	if (last_snap)
		call_rcu(&last_snap->rcu, dijun_free_net_snap_rcu);
	rcu_barrier();

	pr_info("dijun_hmos_net_mem_qos: unloaded cleanly (fg_pkts=%lld bg_pkts=%lld)\n",
		(long long)atomic64_read(&g_nf_fg_prio_pkts),
		(long long)atomic64_read(&g_nf_bg_prio_pkts));
}

module_init(dijun_hmos_net_mem_qos_init);
module_exit(dijun_hmos_net_mem_qos_exit);

MODULE_IMPORT_NS("MINIDUMP");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("HarmonyOS NEXT 7.0 foreground network low-latency QoS and MGLRU memory ledger");
MODULE_VERSION("1.1-opt4");
