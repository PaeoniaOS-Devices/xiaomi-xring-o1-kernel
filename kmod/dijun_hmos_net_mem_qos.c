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
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/overflow.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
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

static struct proc_dir_entry *g_proc_fg_uid;
static struct proc_dir_entry *g_proc_dpa_uid;
static struct proc_dir_entry *g_proc_aware_dir;
static struct proc_dir_entry *g_proc_protect_lru;
static struct proc_dir_entry *g_proc_diag;

static struct ctl_table_header *g_sysctl_memctrl_hdr;
static struct ctl_table_header *g_sysctl_memledger_hdr;
static struct ctl_table_header *g_sysctl_protectlru_hdr;

static bool g_nf_hooks_registered;
static bool g_ws_misc_registered;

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

		rc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (rc != 0)
			return rc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		if (memchr(wbuf, '\0', wlen) != NULL)
			return -EINVAL;
		wbuf[wlen] = '\0';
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

		prc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		if (memchr(wbuf, '\0', wlen) != NULL)
			return -EINVAL;
		wbuf[wlen] = '\0';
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

		prc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		if (memchr(wbuf, '\0', wlen) != NULL)
			return -EINVAL;
		wbuf[wlen] = '\0';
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

		prc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		if (memchr(wbuf, '\0', wlen) != NULL)
			return -EINVAL;
		wbuf[wlen] = '\0';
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

		rc = dijun_nmq_check_ppos(ppos, wlen, &next_pos);
		if (rc != 0)
			return rc;
		if (wlen == 0U || wlen >= sizeof(wbuf))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		if (memchr(wbuf, '\0', wlen) != NULL)
			return -EINVAL;
		wbuf[wlen] = '\0';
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

static const struct ctl_table g_memctrl_sysctl_table[] = {
	{
		.procname     = "mem_slice",
		.maxlen       = 2048,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_mem_slice,
	},
	{
		.procname     = "slab_leakage_threshold",
		.maxlen       = 32,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_slab_threshold,
	},
	{
		.procname     = "memmgr_ctrl",
		.maxlen       = 384,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_memmgr_ctrl,
	},
	{
		.procname     = "seczone_kill_min_adj",
		.maxlen       = 32,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_seczone_adj,
	},
};

static const struct ctl_table g_memledger_sysctl_table[] = {
	{
		.procname     = "mem_ledger_event",
		.maxlen       = 512,
		.mode         = 0644,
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
		   "workingset_dev=%d\n",
		   READ_ONCE(enable_net_qos) ? 1 : 0,
		   g_nf_hooks_registered ? 1 : 0,
		   p_fg,
		   fg_cnt,
		   bg_cnt,
		   dpa_cnt,
		   (long long)atomic64_read(&g_nf_fg_prio_pkts),
		   (long long)atomic64_read(&g_nf_bg_prio_pkts),
		   (long long)atomic64_read(&g_nf_neutral_pkts),
		   g_ws_misc_registered ? 1 : 0);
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
	if (!g_sysctl_memctrl_hdr || !g_sysctl_memledger_hdr || !g_sysctl_protectlru_hdr) {
		rc = -ENOMEM;
		goto err_clean_sysctls;
	}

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

	g_proc_diag = proc_create("dijun_hmos_net_mem_qos", 0444, NULL, &g_proc_diag_ops);
	pr_info("dijun_hmos_net_mem_qos: loaded (nf_hooks=%d workingset_minor=%d)\n",
		g_nf_hooks_registered ? 1 : 0,
		g_ws_misc_registered ? g_ws_misc.minor : -1);
	return 0;

err_clean_sysctls:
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
MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("HarmonyOS NEXT 7.0 foreground network low-latency QoS and MGLRU memory ledger");
MODULE_VERSION("1.1-opt4");
