// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_sec_dlp.c - HarmonyOS Native .dlp / Sandbox Path Mandatory Access
 * Control (/dev/dec + /proc/sys/kernel/dec/dec_mode + /proc/checkpoint/ nodes) and
 * Pure-Local Container Escape Detection (ced + /proc/kernel_sg + /proc/sys/hguard/ nodes)
 * Kernel Module for Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Security & Architecture Invariants:
 *   1. Zero faking of /dev/hmv or /dev/code_decrypt hardware trust nodes.
 *   2. /dev/dec uses MISC_DYNAMIC_MINOR (0666 under SELinux dev_dec) and
 *      supports the exact 736-byte (0x2e0) struct dec_rule_s ABI (0x01..0x0d)
 *      plus 32-bit compat commands, with spinlock-serialized COW updates and
 *      lockless RCU path-prefix evaluation.
 *   3. /proc/checkpoint/{revoke_switch,checkpoint,whitelist,monitor} implements
 *      atomic rule revocation and open file-handle verification/revocation via
 *      exported VFS fget + d_path + file_close_fd.
 *   4. Local container escape detection (ced) tracks (tgid, start_time) cred
 *      and nsproxy baselines, writing structured JSON events into a fixed-size
 *      overwrite-oldest kernel ring buffer exposed via /proc/kernel_sg.
 *      Strictly 100% local: zero network headers, zero sockets, zero cloud I/O.
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/nsproxy.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sysctl.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <trace/hooks/sched.h>

#include "dijun_hmos_sec_dlp.h"

static int dec_mode_val = 1;
module_param_named(dec_mode, dec_mode_val, int, 0644);
MODULE_PARM_DESC(dec_mode, "HarmonyOS DEC enforcement mode (1=enforcing, 0=permissive)");

static int ced_enable_val = 1;
module_param_named(ced_enable, ced_enable_val, int, 0644);
MODULE_PARM_DESC(ced_enable, "Enable local container escape detection (1=on, 0=off)");

static uint ced_scan_ms = 2000U;
module_param(ced_scan_ms, uint, 0644);
MODULE_PARM_DESC(ced_scan_ms, "Periodic local CED baseline scan interval in ms (0=manual only)");

/* -------------------------------------------------------------------------
 * RCU + Spinlock Data Structures for /dev/dec & /proc/checkpoint/ nodes
 * ------------------------------------------------------------------------- */
struct dijun_dec_kconstraint {
	struct list_head node;
	struct rcu_head  rcu;
	u32              flags;
	u32              path_len;
	char             path[];
};

struct dijun_dec_kdeny {
	struct list_head node;
	struct rcu_head  rcu;
	u32              mode;
	u32              path_len;
	char             path[];
};

struct dijun_dec_krule {
	struct hlist_node node;
	struct rcu_head   rcu;
	u64               tokenid;
	u64               timestamp;
	u32               mode;
	s32               user_id;
	u8                persist_flag;
	bool              revoked;
	u32               path_len;
	char              path[];
};

struct dijun_cp_whitelist_node {
	struct list_head node;
	struct rcu_head  rcu;
	u64              tokenid;
};

static DEFINE_SPINLOCK(g_dec_lock);
static LIST_HEAD(g_dec_constraints);
static LIST_HEAD(g_dec_denies);
static struct hlist_head g_dec_buckets[DIJUN_DEC_HASH_BUCKETS];
static LIST_HEAD(g_cp_whitelist);

static u32 g_dec_constraint_cnt;
static u32 g_dec_deny_cnt;
static u32 g_dec_rule_cnt;
static u32 g_cp_whitelist_cnt;

static atomic_t   g_cp_revoke_switch = ATOMIC_INIT(1);
static atomic64_t g_cp_revoke_epoch  = ATOMIC64_INIT(1);
static atomic64_t g_cp_revoked_rules = ATOMIC64_INIT(0);
static atomic64_t g_cp_revoked_fds   = ATOMIC64_INIT(0);
static atomic64_t g_dec_eval_allow   = ATOMIC64_INIT(0);
static atomic64_t g_dec_eval_deny    = ATOMIC64_INIT(0);

/* -------------------------------------------------------------------------
 * Local CED + /proc/kernel_sg + /proc/sys/hguard/ nodes State
 * ------------------------------------------------------------------------- */
struct dijun_ced_bucket {
	spinlock_t        lock;
	struct hlist_head head;
};

struct dijun_ced_kentry {
	struct hlist_node     node;
	struct rcu_head       rcu;
	struct pid           *pid_ref;
	pid_t                 tgid;
	pid_t                 ppid;
	u64                   start_time;
	u32                   reported_mask;
	char                  comm[DIJUN_CED_COMM_LEN];
	struct dijun_ced_snap base;
};

struct dijun_sg_reader_ctx {
	struct mutex lock;
	char        *buf;
	size_t       cap;
	size_t       len;
	bool         populated;
	bool         consumed;
};

static struct dijun_ced_bucket g_ced_buckets[DIJUN_CED_HASH_BUCKETS];
static atomic_t g_ced_tracked_cnt = ATOMIC_INIT(0);
static atomic64_t g_ced_scans_run = ATOMIC64_INIT(0);

static DEFINE_SPINLOCK(g_sg_lock);
static struct dijun_sg_ring g_sg_ring;
static DECLARE_WAIT_QUEUE_HEAD(g_sg_waitq);
static char g_ced_whitelist_comms[DIJUN_CED_MAX_WHITELIST][DIJUN_CED_COMM_LEN];
static u32 g_ced_whitelist_cnt;

static DEFINE_SPINLOCK(g_hguard_lock);
static int g_hguard_enable = 1;
static int g_hguard_timeout = 60;
static char g_hguard_user_list[DIJUN_HGUARD_USER_LIST_MAX];

static struct delayed_work g_ced_dwork;
static bool g_ced_hook_registered;
static bool g_dec_misc_registered;
static struct ctl_table_header *g_dec_sysctl_hdr;
static struct ctl_table_header *g_hguard_sysctl_hdr;
static struct kobject *g_hungtask_kobj;
static bool g_hungtask_userlist_created;
static struct proc_dir_entry *g_cp_dir;
static struct proc_dir_entry *g_sg_proc_ent;

/* -------------------------------------------------------------------------
 * Safe Page-Boundary User String Copy (No Unexported strncpy_from_user)
 * ------------------------------------------------------------------------- */
static int dijun_secdlp_copy_ustr(char *dst,
				  const char __user *src,
				  size_t hint_len,
				  size_t max_buf)
{
	size_t pos = 0U;
	size_t limit = max_buf;

	if (!dst || max_buf < 2U)
		return -EINVAL;
	if (!src || !access_ok(src, 1U))
		return -EFAULT;

	if (hint_len > 0U && hint_len < limit)
		limit = hint_len;

	while (pos < limit) {
		uintptr_t uaddr;
		size_t page_rem;
		size_t chunk = limit - pos;
		void *nul;

		if (pos > (size_t)(~(uintptr_t)0) - (uintptr_t)src)
			return -EFAULT;
		uaddr = (uintptr_t)src + pos;
		page_rem = PAGE_SIZE - (uaddr & (PAGE_SIZE - 1U));

		if (chunk > page_rem)
			chunk = page_rem;

		if (copy_from_user(dst + pos, src + pos, chunk) == 0UL) {
			nul = memchr(dst + pos, '\0', chunk);
			if (nul)
				return 0;
			pos += chunk;
			continue;
		}

		while (chunk > 0U && pos < limit) {
			char ch = 0;

			if (get_user(ch, src + pos) != 0)
				return -EFAULT;
			dst[pos] = ch;
			if (ch == '\0')
				return 0;
			pos++;
			chunk--;
		}
	}

	if (hint_len > 0U && hint_len < max_buf && pos == hint_len) {
		/* Caller provided exact non-NUL-included length */
		dst[hint_len] = '\0';
		return 0;
	}

	dst[max_buf - 1U] = '\0';
	return -ENAMETOOLONG;
}

static void dijun_secdlp_push_sg_event(const struct dijun_sg_event *ev)
{
	unsigned long flags;

	spin_lock_irqsave(&g_sg_lock, flags);
	dijun_sg_ring_push(&g_sg_ring, ev);
	spin_unlock_irqrestore(&g_sg_lock, flags);
	wake_up_interruptible(&g_sg_waitq);
}

/* -------------------------------------------------------------------------
 * RCU Callbacks & Helpers for /dev/dec
 * ------------------------------------------------------------------------- */
static void dijun_dec_free_constraint_rcu(struct rcu_head *rcu)
{
	struct dijun_dec_kconstraint *c =
		container_of(rcu, struct dijun_dec_kconstraint, rcu);
	kfree(c);
}

static void dijun_dec_free_deny_rcu(struct rcu_head *rcu)
{
	struct dijun_dec_kdeny *d =
		container_of(rcu, struct dijun_dec_kdeny, rcu);
	kfree(d);
}

static void dijun_dec_free_rule_rcu(struct rcu_head *rcu)
{
	struct dijun_dec_krule *r =
		container_of(rcu, struct dijun_dec_krule, rcu);
	kfree(r);
}

static void dijun_cp_free_wl_rcu(struct rcu_head *rcu)
{
	struct dijun_cp_whitelist_node *w =
		container_of(rcu, struct dijun_cp_whitelist_node, rcu);
	kfree(w);
}

static bool dijun_cp_token_whitelisted_rcu(u64 tokenid)
{
	const struct dijun_cp_whitelist_node *w;
	u64 masked = tokenid & DEC_TOKENID_MASK;

	if (masked == 0ULL)
		return false;
	list_for_each_entry_rcu(w, &g_cp_whitelist, node) {
		if (w->tokenid == masked)
			return true;
	}
	return false;
}

static int dijun_dec_eval_path_rcu(u64 tokenid,
				   const char *norm_path,
				   u32 path_len,
				   u32 req_mode,
				   bool only_persist)
{
	struct dijun_dec_eval_ctx ctx;
	const struct dijun_dec_kconstraint *c;
	const struct dijun_dec_kdeny *d;
	const struct dijun_dec_krule *r;
	u64 masked = tokenid & DEC_TOKENID_MASK;
	u32 bucket = dijun_dec_hash_u32((u32)masked, DIJUN_DEC_HASH_BUCKETS);
	int rc;

	dijun_dec_eval_begin(&ctx, masked, norm_path, path_len,
			     req_mode, READ_ONCE(dec_mode_val), only_persist);

	rcu_read_lock();
	if (!only_persist && dijun_cp_token_whitelisted_rcu(masked)) {
		rcu_read_unlock();
		atomic64_inc(&g_dec_eval_allow);
		return 0;
	}

	list_for_each_entry_rcu(c, &g_dec_constraints, node) {
		dijun_dec_eval_feed_constraint(&ctx, c->path, c->path_len, c->flags);
	}

	if (!only_persist) {
		list_for_each_entry_rcu(d, &g_dec_denies, node) {
			dijun_dec_eval_feed_deny(&ctx, d->path, d->path_len, d->mode);
		}
	}

	if (masked != 0ULL) {
		hlist_for_each_entry_rcu(r, &g_dec_buckets[bucket], node) {
			dijun_dec_eval_feed_allow(&ctx, r->tokenid, r->path,
						  r->path_len, r->mode,
						  r->persist_flag, r->revoked);
		}
	}
	rcu_read_unlock();

	rc = dijun_dec_eval_finish(&ctx);
	if (rc == 0)
		atomic64_inc(&g_dec_eval_allow);
	else
		atomic64_inc(&g_dec_eval_deny);
	return rc;
}

static int dijun_dec_upsert_constraint(const char *norm_path,
				       u32 path_len,
				       u32 add_flags,
				       u32 clear_flags)
{
	struct dijun_dec_kconstraint *pos;
	struct dijun_dec_kconstraint *old = NULL;
	struct dijun_dec_kconstraint *neu;
	u32 next_flags = add_flags & ~clear_flags;

	neu = kzalloc(sizeof(*neu) + path_len + 1U, GFP_KERNEL);
	if (!neu)
		return -ENOMEM;

	neu->path_len = path_len;
	memcpy(neu->path, norm_path, path_len + 1U);

	spin_lock(&g_dec_lock);
	list_for_each_entry(pos, &g_dec_constraints, node) {
		if (pos->path_len == path_len &&
		    memcmp(pos->path, norm_path, path_len) == 0) {
			old = pos;
			break;
		}
	}

	if (old) {
		neu->flags = (old->flags | add_flags) & ~clear_flags;
		list_replace_rcu(&old->node, &neu->node);
		spin_unlock(&g_dec_lock);
		call_rcu(&old->rcu, dijun_dec_free_constraint_rcu);
		return 0;
	}

	if (g_dec_constraint_cnt >= DIJUN_DEC_MAX_CONSTRAINTS) {
		spin_unlock(&g_dec_lock);
		kfree(neu);
		return -ENOSPC;
	}

	neu->flags = next_flags;
	list_add_tail_rcu(&neu->node, &g_dec_constraints);
	g_dec_constraint_cnt++;
	spin_unlock(&g_dec_lock);
	return 0;
}

static int dijun_dec_upsert_deny(const char *norm_path, u32 path_len, u32 mode)
{
	struct dijun_dec_kdeny *pos;
	struct dijun_dec_kdeny *old = NULL;
	struct dijun_dec_kdeny *neu;

	neu = kzalloc(sizeof(*neu) + path_len + 1U, GFP_KERNEL);
	if (!neu)
		return -ENOMEM;

	neu->path_len = path_len;
	memcpy(neu->path, norm_path, path_len + 1U);

	spin_lock(&g_dec_lock);
	list_for_each_entry(pos, &g_dec_denies, node) {
		if (pos->path_len == path_len &&
		    memcmp(pos->path, norm_path, path_len) == 0) {
			old = pos;
			break;
		}
	}

	if (old) {
		u32 eff_mode = mode ? mode : SANDBOX_MODE_RW_MASK;

		neu->mode = old->mode | eff_mode;
		list_replace_rcu(&old->node, &neu->node);
		spin_unlock(&g_dec_lock);
		call_rcu(&old->rcu, dijun_dec_free_deny_rcu);
		return 0;
	}

	if (g_dec_deny_cnt >= DIJUN_DEC_MAX_DENIES) {
		spin_unlock(&g_dec_lock);
		kfree(neu);
		return -ENOSPC;
	}

	neu->mode = mode ? mode : SANDBOX_MODE_RW_MASK;
	list_add_tail_rcu(&neu->node, &g_dec_denies);
	g_dec_deny_cnt++;
	spin_unlock(&g_dec_lock);
	return 0;
}

static bool dijun_dec_delete_deny(const char *norm_path, u32 path_len)
{
	struct dijun_dec_kdeny *pos;
	struct dijun_dec_kdeny *tmp;
	bool found = false;

	spin_lock(&g_dec_lock);
	list_for_each_entry_safe(pos, tmp, &g_dec_denies, node) {
		if (pos->path_len == path_len &&
		    memcmp(pos->path, norm_path, path_len) == 0) {
			list_del_rcu(&pos->node);
			if (g_dec_deny_cnt > 0U)
				g_dec_deny_cnt--;
			call_rcu(&pos->rcu, dijun_dec_free_deny_rcu);
			found = true;
			break;
		}
	}
	spin_unlock(&g_dec_lock);
	return found;
}

static int dijun_dec_upsert_allow(u64 tokenid,
				  u64 timestamp,
				  s32 user_id,
				  u8 persist_flag,
				  const char *norm_path,
				  u32 path_len,
				  u32 mode)
{
	u64 masked = tokenid & DEC_TOKENID_MASK;
	u32 bucket;
	struct dijun_dec_krule *pos;
	struct dijun_dec_krule *old = NULL;
	struct dijun_dec_krule *neu;
	u32 clean_mode = (mode & SANDBOX_MODE_RW_MASK);

	if (masked == 0ULL)
		return -EINVAL;
	if (clean_mode == 0U)
		clean_mode = SANDBOX_MODE_READ;

	neu = kzalloc(sizeof(*neu) + path_len + 1U, GFP_KERNEL);
	if (!neu)
		return -ENOMEM;

	neu->tokenid = masked;
	neu->timestamp = timestamp;
	neu->user_id = user_id;
	neu->path_len = path_len;
	neu->revoked = false;
	memcpy(neu->path, norm_path, path_len + 1U);

	bucket = dijun_dec_hash_u32((u32)masked, DIJUN_DEC_HASH_BUCKETS);

	spin_lock(&g_dec_lock);
	hlist_for_each_entry(pos, &g_dec_buckets[bucket], node) {
		if (pos->tokenid == masked &&
		    pos->path_len == path_len &&
		    memcmp(pos->path, norm_path, path_len) == 0) {
			old = pos;
			break;
		}
	}

	if (old) {
		neu->mode = (old->revoked ? 0U : old->mode) | clean_mode;
		neu->persist_flag = (u8)((old->revoked ? 0U : old->persist_flag) |
					 (persist_flag ? 1U : 0U));
		if (timestamp == 0ULL)
			neu->timestamp = old->timestamp;
		hlist_replace_rcu(&old->node, &neu->node);
		spin_unlock(&g_dec_lock);
		call_rcu(&old->rcu, dijun_dec_free_rule_rcu);
		return 0;
	}

	if (g_dec_rule_cnt >= DIJUN_DEC_MAX_RULES) {
		spin_unlock(&g_dec_lock);
		kfree(neu);
		return -ENOSPC;
	}

	neu->mode = clean_mode;
	neu->persist_flag = persist_flag ? 1U : 0U;
	hlist_add_head_rcu(&neu->node, &g_dec_buckets[bucket]);
	g_dec_rule_cnt++;
	spin_unlock(&g_dec_lock);
	return 0;
}

static bool dijun_dec_delete_allow(u64 tokenid,
				   u8 persist_flag,
				   const char *norm_path,
				   u32 path_len)
{
	u64 masked = tokenid & DEC_TOKENID_MASK;
	u32 b_start = 0U;
	u32 b_end = DIJUN_DEC_HASH_BUCKETS;
	u32 b;
	bool deleted = false;

	if (tokenid != 0ULL && masked == 0ULL)
		return false;
	if (masked != 0ULL) {
		b_start = dijun_dec_hash_u32((u32)masked, DIJUN_DEC_HASH_BUCKETS);
		b_end = b_start + 1U;
	}

	spin_lock(&g_dec_lock);
	for (b = b_start; b < b_end; b++) {
		struct dijun_dec_krule *pos;
		struct hlist_node *tmp;

		hlist_for_each_entry_safe(pos, tmp, &g_dec_buckets[b], node) {
			if (masked != 0ULL && pos->tokenid != masked)
				continue;
			if (!dijun_dec_path_is_prefix(norm_path, path_len,
						      pos->path, pos->path_len,
						      false))
				continue;
			if (persist_flag == 0U && pos->persist_flag != 0U) {
				/* Keep persisted policy if caller only drops temp */
				continue;
			}
			hlist_del_rcu(&pos->node);
			if (g_dec_rule_cnt > 0U)
				g_dec_rule_cnt--;
			call_rcu(&pos->rcu, dijun_dec_free_rule_rcu);
			deleted = true;
		}
	}
	spin_unlock(&g_dec_lock);
	return deleted;
}

static u32 dijun_dec_destroy_by_token(u64 tokenid, u64 timestamp, u8 persist_flag)
{
	u64 masked = tokenid & DEC_TOKENID_MASK;
	u32 bucket;
	struct dijun_dec_krule *pos;
	struct hlist_node *tmp;
	u32 removed = 0U;

	if (masked == 0ULL)
		return 0U;

	bucket = dijun_dec_hash_u32((u32)masked, DIJUN_DEC_HASH_BUCKETS);
	spin_lock(&g_dec_lock);
	hlist_for_each_entry_safe(pos, tmp, &g_dec_buckets[bucket], node) {
		if (pos->tokenid != masked)
			continue;
		if (timestamp != 0ULL && pos->timestamp != timestamp)
			continue;
		if (persist_flag == 0U && timestamp != 0ULL && pos->persist_flag != 0U)
			continue;
		hlist_del_rcu(&pos->node);
		if (g_dec_rule_cnt > 0U)
			g_dec_rule_cnt--;
		call_rcu(&pos->rcu, dijun_dec_free_rule_rcu);
		removed++;
	}
	spin_unlock(&g_dec_lock);
	return removed;
}

static u32 dijun_dec_delete_by_user(s32 user_id,
				    const char *opt_prefix,
				    u32 prefix_len)
{
	u32 b;
	u32 removed = 0U;

	spin_lock(&g_dec_lock);
	for (b = 0U; b < DIJUN_DEC_HASH_BUCKETS; b++) {
		struct dijun_dec_krule *pos;
		struct hlist_node *tmp;

		hlist_for_each_entry_safe(pos, tmp, &g_dec_buckets[b], node) {
			if (pos->user_id != user_id)
				continue;
			if (opt_prefix && prefix_len > 0U &&
			    !dijun_dec_path_is_prefix(opt_prefix, prefix_len,
						      pos->path, pos->path_len,
						      false))
				continue;
			hlist_del_rcu(&pos->node);
			if (g_dec_rule_cnt > 0U)
				g_dec_rule_cnt--;
			call_rcu(&pos->rcu, dijun_dec_free_rule_rcu);
			removed++;
		}
	}
	spin_unlock(&g_dec_lock);
	return removed;
}

static int dijun_dec_get_max_token(struct dec_max_token_info *out)
{
	struct token_tally {
		u64 tokenid;
		u32 count;
	};
	struct token_tally *tallies;
	u32 used = 0U;
	u32 b;
	u32 i;

	memset(out, 0, sizeof(*out));
	tallies = kcalloc(256U, sizeof(*tallies), GFP_KERNEL);
	if (!tallies)
		return -ENOMEM;

	rcu_read_lock();
	for (b = 0U; b < DIJUN_DEC_HASH_BUCKETS; b++) {
		const struct dijun_dec_krule *r;

		hlist_for_each_entry_rcu(r, &g_dec_buckets[b], node) {
			bool matched = false;

			if (r->revoked)
				continue;
			for (i = 0U; i < used; i++) {
				if (tallies[i].tokenid == r->tokenid) {
					tallies[i].count++;
					if (tallies[i].count > out->count) {
						out->count = tallies[i].count;
						out->tokenid = tallies[i].tokenid;
					}
					matched = true;
					break;
				}
			}
			if (!matched && used < 256U) {
				tallies[used].tokenid = r->tokenid;
				tallies[used].count = 1U;
				if (1U > out->count) {
					out->count = 1U;
					out->tokenid = r->tokenid;
				}
				used++;
			}
		}
	}
	rcu_read_unlock();
	kfree(tallies);
	return 0;
}

static long dijun_dec_exec_rule_cmd(unsigned int base_nr,
				    struct dec_rule_s *krule,
				    bool *need_copy_back)
{
	char *raw_buf = NULL;
	char *norm_buf = NULL;
	u32 i;
	int rc = 0;

	*need_copy_back = false;
	if (krule->path_num > MAX_POLICY_NUM)
		return -EINVAL;

	if (base_nr == 5U) {
		/* DESTROY_DEC_RULE_CMD */
		if ((krule->tokenid & DEC_TOKENID_MASK) == 0ULL)
			return -EINVAL;
		(void)dijun_dec_destroy_by_token(krule->tokenid,
						 krule->timestamp,
						 krule->persist_flag);
		return 0;
	}

	if (base_nr == 7U && krule->path_num == 0U) {
		/* DEL_DEC_RULE_BY_USER_CMD across all paths for user_id */
		(void)dijun_dec_delete_by_user(krule->user_id, NULL, 0U);
		return 0;
	}

	if (krule->path_num == 0U)
		return -EINVAL;

	raw_buf = kmalloc(DIJUN_DEC_USER_COPY_MAX, GFP_KERNEL);
	norm_buf = kmalloc(DIJUN_DEC_MAX_PATH_LEN, GFP_KERNEL);
	if (!raw_buf || !norm_buf) {
		kfree(norm_buf);
		kfree(raw_buf);
		return -ENOMEM;
	}

	for (i = 0U; i < krule->path_num; i++) {
		const char __user *upath =
			(const char __user *)(uintptr_t)krule->path[i].path;
		u32 norm_len = 0U;

		krule->path[i].ret_flag = 0U;
		if (!upath || krule->path[i].path_len == 0U ||
		    krule->path[i].path_len >= DIJUN_DEC_USER_COPY_MAX) {
			rc = -EINVAL;
			if (!upath)
				rc = -EFAULT;
			break;
		}

		rc = dijun_secdlp_copy_ustr(raw_buf, upath,
					    krule->path[i].path_len,
					    DIJUN_DEC_USER_COPY_MAX);
		if (rc != 0)
			break;

		rc = dijun_dec_normalize_path(raw_buf, DIJUN_DEC_USER_COPY_MAX,
					      norm_buf, DIJUN_DEC_MAX_PATH_LEN,
					      &norm_len);
		if (rc != 0)
			break;

		switch (base_nr) {
		case 1U: /* SET_DEC_RULE_CMD */
			rc = dijun_dec_upsert_allow(krule->tokenid,
						    krule->timestamp,
						    krule->user_id,
						    krule->persist_flag,
						    norm_buf, norm_len,
						    krule->path[i].mode);
			if (rc == 0) {
				krule->path[i].ret_flag = 1U;
				*need_copy_back = true;
			}
			break;
		case 2U: /* DEL_DEC_RULE_CMD */
			if (krule->tokenid != 0ULL &&
			    (krule->tokenid & DEC_TOKENID_MASK) == 0ULL) {
				rc = -EINVAL;
				break;
			}
			krule->path[i].ret_flag =
				dijun_dec_delete_allow(krule->tokenid,
						       krule->persist_flag,
						       norm_buf, norm_len)
					? 1U : 0U;
			*need_copy_back = true;
			rc = 0;
			break;
		case 3U: /* QUERY_DEC_RULE_CMD (persisted policy) */
			krule->path[i].ret_flag =
				(dijun_dec_eval_path_rcu(krule->tokenid,
							 norm_buf, norm_len,
							 krule->path[i].mode,
							 true) == 0)
					? 1U : 0U;
			*need_copy_back = true;
			rc = 0;
			break;
		case 4U: /* CHECK_DEC_RULE_CMD (effective access check) */
			krule->path[i].ret_flag =
				(dijun_dec_eval_path_rcu(krule->tokenid,
							 norm_buf, norm_len,
							 krule->path[i].mode,
							 false) == 0)
					? 1U : 0U;
			*need_copy_back = true;
			rc = 0;
			break;
		case 6U: /* CONSTRAINT_DEC_RULE_CMD */
			rc = dijun_dec_upsert_constraint(norm_buf, norm_len,
							 0U, 0U);
			if (rc == 0) {
				krule->path[i].ret_flag = 1U;
				*need_copy_back = true;
			}
			break;
		case 7U: /* DEL_DEC_RULE_BY_USER_CMD */
			(void)dijun_dec_delete_by_user(krule->user_id,
						       norm_buf, norm_len);
			krule->path[i].ret_flag = 1U;
			*need_copy_back = true;
			rc = 0;
			break;
		case 8U: /* SET_DEC_PREFIX_CMD */
			rc = dijun_dec_upsert_constraint(norm_buf, norm_len,
							 DEC_PREFIX_FLAG, 0U);
			if (rc == 0) {
				krule->path[i].ret_flag = 1U;
				*need_copy_back = true;
			}
			break;
		case 9U: /* DENY_DEC_RULE_CMD */
			rc = dijun_dec_upsert_deny(norm_buf, norm_len,
						   krule->path[i].mode);
			if (rc == 0) {
				krule->path[i].ret_flag = 1U;
				*need_copy_back = true;
			}
			break;
		case 10U: /* DEL_DENY_DEC_RULE_CMD */
			krule->path[i].ret_flag =
				dijun_dec_delete_deny(norm_buf, norm_len)
					? 1U : 0U;
			*need_copy_back = true;
			rc = 0;
			break;
		case 11U: /* DEL_DEC_IGNORE_CASE_CMD */
			rc = dijun_dec_upsert_constraint(norm_buf, norm_len,
							 0U, DEC_IGNORE_CASE_FLAG);
			if (rc == 0) {
				krule->path[i].ret_flag = 1U;
				*need_copy_back = true;
			}
			break;
		case 12U: /* SET_DEC_IGNORE_CASE_CMD */
			rc = dijun_dec_upsert_constraint(norm_buf, norm_len,
							 DEC_IGNORE_CASE_FLAG, 0U);
			if (rc == 0) {
				krule->path[i].ret_flag = 1U;
				*need_copy_back = true;
			}
			break;
		default:
			rc = -ENOTTY;
			break;
		}

		if (rc != 0)
			break;
	}

	kfree(norm_buf);
	kfree(raw_buf);
	return rc;
}

static int dijun_dec_open(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static long dijun_dec_ioctl_64(unsigned int cmd, void __user *uarg)
{
	unsigned int nr = _IOC_NR(cmd);
	struct dec_rule_s *krule;
	bool copy_back = false;
	long rc;

	if (!uarg)
		return -EFAULT;

	if (cmd == GET_MAX_AUTH_TOKEN_CMD) {
		struct dec_max_token_info info;

		rc = dijun_dec_get_max_token(&info);
		if (rc != 0)
			return rc;
		if (copy_to_user(uarg, &info, sizeof(info)) != 0UL)
			return -EFAULT;
		return 0;
	}

	krule = kzalloc(sizeof(*krule), GFP_KERNEL);
	if (!krule)
		return -ENOMEM;

	if (copy_from_user(krule, uarg, sizeof(*krule)) != 0UL) {
		kfree(krule);
		return -EFAULT;
	}

	rc = dijun_dec_exec_rule_cmd(nr, krule, &copy_back);
	if (rc == 0 && copy_back && (_IOC_DIR(cmd) & _IOC_READ) != 0U) {
		if (copy_to_user(uarg, krule, sizeof(*krule)) != 0UL)
			rc = -EFAULT;
	}

	kfree(krule);
	return rc;
}

static long dijun_dec_ioctl_32(unsigned int cmd, void __user *uarg)
{
	unsigned int nr = _IOC_NR(cmd);
	struct dec_rule_s_32 *k32;
	struct dec_rule_s *k64;
	bool copy_back = false;
	u32 i;
	long rc;

	if (!uarg)
		return -EFAULT;

	k32 = kzalloc(sizeof(*k32), GFP_KERNEL);
	k64 = kzalloc(sizeof(*k64), GFP_KERNEL);
	if (!k32 || !k64) {
		kfree(k64);
		kfree(k32);
		return -ENOMEM;
	}

	if (copy_from_user(k32, uarg, sizeof(*k32)) != 0UL) {
		kfree(k64);
		kfree(k32);
		return -EFAULT;
	}

	k64->tokenid = k32->tokenid;
	k64->timestamp = k32->timestamp;
	k64->path_num = k32->path_num;
	k64->user_id = k32->user_id;
	k64->persist_flag = k32->persist_flag;
	for (i = 0U; i < MAX_POLICY_NUM; i++) {
#ifdef CONFIG_COMPAT
		k64->path[i].path = (u64)(uintptr_t)compat_ptr(k32->path[i].path);
#else
		k64->path[i].path = (u64)k32->path[i].path;
#endif
		k64->path[i].path_len = k32->path[i].path_len;
		k64->path[i].mode = k32->path[i].mode;
		k64->path[i].ret_flag = k32->path[i].ret_flag;
	}

	rc = dijun_dec_exec_rule_cmd(nr, k64, &copy_back);
	if (rc == 0 && copy_back && (_IOC_DIR(cmd) & _IOC_READ) != 0U) {
		for (i = 0U; i < MAX_POLICY_NUM; i++)
			k32->path[i].ret_flag = k64->path[i].ret_flag;
		if (copy_to_user(uarg, k32, sizeof(*k32)) != 0UL)
			rc = -EFAULT;
	}

	kfree(k64);
	kfree(k32);
	return rc;
}

static long dijun_dec_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)(uintptr_t)arg;

	(void)file;
	switch (cmd) {
	case SET_DEC_RULE_CMD:
	case DEL_DEC_RULE_CMD:
	case QUERY_DEC_RULE_CMD:
	case CHECK_DEC_RULE_CMD:
	case DESTROY_DEC_RULE_CMD:
	case CONSTRAINT_DEC_RULE_CMD:
	case CONSTRAINT_DEC_RULE_IOWR_CMD:
	case DEL_DEC_RULE_BY_USER_CMD:
	case SET_DEC_PREFIX_CMD:
	case DENY_DEC_RULE_CMD:
	case DEL_DENY_DEC_RULE_CMD:
	case DEL_DEC_IGNORE_CASE_CMD:
	case SET_DEC_IGNORE_CASE_CMD:
	case GET_MAX_AUTH_TOKEN_CMD:
		return dijun_dec_ioctl_64(cmd, uarg);
	case SET_DEC_RULE_32_CMD:
	case DEL_DEC_RULE_32_CMD:
	case QUERY_DEC_RULE_32_CMD:
	case CHECK_DEC_RULE_32_CMD:
	case DESTROY_DEC_RULE_32_CMD:
	case CONSTRAINT_DEC_RULE_32_CMD:
	case CONSTRAINT_DEC_RULE_32_IOWR_CMD:
	case DEL_DEC_RULE_BY_USER_32_CMD:
	case SET_DEC_PREFIX_32_CMD:
	case DENY_DEC_RULE_32_CMD:
	case DEL_DENY_DEC_RULE_32_CMD:
	case DEL_DEC_IGNORE_CASE_32_CMD:
	case SET_DEC_IGNORE_CASE_32_CMD:
		return dijun_dec_ioctl_32(cmd, uarg);
	default:
		return -ENOTTY;
	}
}

#ifdef CONFIG_COMPAT
static long dijun_dec_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_dec_ioctl(file, cmd, (unsigned long)compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_dec_compat_ioctl dijun_dec_ioctl
#endif

static const struct file_operations g_dec_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_dec_open,
	.unlocked_ioctl = dijun_dec_ioctl,
	.compat_ioctl   = dijun_dec_compat_ioctl,
	.llseek         = noop_llseek,
};

static int dijun_secdlp_check_ppos(const loff_t *ppos, size_t n, loff_t *next_pos)
{
	if (!ppos)
		return 0;
	if (*ppos < 0)
		return -EINVAL;
	if (check_add_overflow(*ppos, (loff_t)n, next_pos))
		return -EOVERFLOW;
	return 0;
}

static struct miscdevice g_dec_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "dec",
	.fops  = &g_dec_fops,
	.mode  = 0666,
};

/* -------------------------------------------------------------------------
 * /proc/checkpoint/ nodes Revocation & Open File-Handle Verification
 * ------------------------------------------------------------------------- */
static u64 dijun_cp_revoke_rules(u64 target_tokenid, bool nonpersist_only)
{
	u64 masked = target_tokenid & DEC_TOKENID_MASK;
	u32 b_start = 0U;
	u32 b_end = DIJUN_DEC_HASH_BUCKETS;
	u32 b;
	u64 count = 0ULL;

	if (masked != 0ULL) {
		b_start = dijun_dec_hash_u32((u32)masked, DIJUN_DEC_HASH_BUCKETS);
		b_end = b_start + 1U;
	}

	spin_lock(&g_dec_lock);
	for (b = b_start; b < b_end; b++) {
		struct dijun_dec_krule *pos;
		struct hlist_node *tmp;

		hlist_for_each_entry_safe(pos, tmp, &g_dec_buckets[b], node) {
			if (masked != 0ULL && pos->tokenid != masked)
				continue;
			if (nonpersist_only && pos->persist_flag != 0U)
				continue;
			rcu_read_lock();
			if (dijun_cp_token_whitelisted_rcu(pos->tokenid)) {
				rcu_read_unlock();
				continue;
			}
			rcu_read_unlock();

			hlist_del_rcu(&pos->node);
			if (g_dec_rule_cnt > 0U)
				g_dec_rule_cnt--;
			call_rcu(&pos->rcu, dijun_dec_free_rule_rcu);
			count++;
		}
	}
	spin_unlock(&g_dec_lock);

	if (count > 0ULL) {
		atomic64_add((s64)count, &g_cp_revoked_rules);
		atomic64_inc(&g_cp_revoke_epoch);
	}
	return count;
}

static int dijun_cp_verify_and_revoke_fd(u64 tokenid, s32 fd, bool close_on_deny)
{
	struct file *filp;
	char *path_buf;
	char *norm_buf;
	char *resolved;
	u32 norm_len = 0U;
	u32 req_mode = 0U;
	int rc;

	if (fd < 0)
		return -EBADF;
	if (atomic_read(&g_cp_revoke_switch) == 0)
		return 0;

	filp = fget((unsigned int)fd);
	if (!filp)
		return -EBADF;
	if (filp->f_mode & FMODE_PATH) {
		fput(filp);
		return -EBADF;
	}

	if (filp->f_mode & FMODE_READ)
		req_mode |= SANDBOX_MODE_READ;
	if (filp->f_mode & FMODE_WRITE)
		req_mode |= SANDBOX_MODE_WRITE;
	if (req_mode == 0U)
		req_mode = SANDBOX_MODE_READ;

	path_buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	norm_buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!path_buf || !norm_buf) {
		kfree(norm_buf);
		kfree(path_buf);
		fput(filp);
		return -ENOMEM;
	}

	resolved = d_path(&filp->f_path, path_buf, PAGE_SIZE);
	if (IS_ERR(resolved)) {
		rc = PTR_ERR(resolved);
		fput(filp);
		kfree(norm_buf);
		kfree(path_buf);
		return rc;
	}

	{
		bool was_unlinked = (d_unlinked(filp->f_path.dentry) != 0);
		size_t rem = (size_t)((path_buf + PAGE_SIZE) - resolved);

		if (rem == 0U || resolved[0] != '/') {
			/* Non-filesystem anon_inode / pipe / socket is unregulated */
			fput(filp);
			kfree(norm_buf);
			kfree(path_buf);
			return 0;
		}
		rc = dijun_dec_normalize_path(resolved, rem,
					      norm_buf, PAGE_SIZE, &norm_len);
		if (rc != 0) {
			/* Absolute filesystem path failed normalization: fail closed */
			fput(filp);
			kfree(norm_buf);
			kfree(path_buf);
			return rc;
		}

		rc = dijun_dec_eval_path_rcu(tokenid, norm_buf, norm_len, req_mode, false);
		if (rc == 0 && was_unlinked && norm_len > 10U &&
		    memcmp(norm_buf + norm_len - 10U, " (deleted)", 10U) == 0) {
			u32 orig_len = norm_len - 10U;

			while (orig_len > 1U && norm_buf[orig_len - 1U] == '/')
				orig_len--;
			norm_buf[orig_len] = '\0';
			rc = dijun_dec_eval_path_rcu(tokenid, norm_buf, orig_len, req_mode, false);
		}
	}
	kfree(norm_buf);
	kfree(path_buf);

	if (rc != 0) {
		struct dijun_sg_event ev;
		const struct cred *cred = current_cred();
		struct task_struct *parent;

		memset(&ev, 0, sizeof(ev));
		ev.event_id = DIJUN_SG_EVENT_ID_FD_REVOKED;
		ev.timestamp_sec = (u64)ktime_get_real_seconds();
		ev.type = DIJUN_CED_EV_FD_REVOKED;
		ev.pid = task_pid_nr(current);
		ev.tgid = task_tgid_nr(current);
		rcu_read_lock();
		parent = rcu_dereference(current->real_parent);
		ev.ppid = parent ? task_tgid_nr(parent) : 0;
		rcu_read_unlock();
		ev.base_uid = from_kuid_munged(&init_user_ns, cred->uid);
		ev.cur_uid = ev.base_uid;
		ev.cur_euid = from_kuid_munged(&init_user_ns, cred->euid);
		ev.cur_fsuid = from_kuid_munged(&init_user_ns, cred->fsuid);
		ev.cur_egid = from_kgid(&init_user_ns, cred->egid);
		ev.cap_eff = cred->cap_effective.val;
		memcpy(ev.comm, current->comm, sizeof(ev.comm) - 1U);
		dijun_secdlp_push_sg_event(&ev);

		if (close_on_deny) {
			bool same_file = false;
			struct files_struct *files = current->files;

			if (files) {
				struct fdtable *fdt;

				rcu_read_lock();
				fdt = files_fdtable(files);
				if ((unsigned int)fd < fdt->max_fds &&
				    rcu_access_pointer(fdt->fd[(unsigned int)fd]) == filp)
					same_file = true;
				rcu_read_unlock();
			}
			if (same_file) {
				struct file *closed = file_close_fd((unsigned int)fd);

				if (closed) {
					filp_close(closed, current->files);
					atomic64_inc(&g_cp_revoked_fds);
				}
			}
		}
	}
	fput(filp);
	return rc;
}

static int dijun_cp_whitelist_add(u64 tokenid)
{
	struct dijun_cp_whitelist_node *pos;
	struct dijun_cp_whitelist_node *neu;
	u64 masked = tokenid & DEC_TOKENID_MASK;

	if (masked == 0ULL)
		return -EINVAL;

	neu = kzalloc(sizeof(*neu), GFP_KERNEL);
	if (!neu)
		return -ENOMEM;
	neu->tokenid = masked;

	spin_lock(&g_dec_lock);
	list_for_each_entry(pos, &g_cp_whitelist, node) {
		if (pos->tokenid == masked) {
			spin_unlock(&g_dec_lock);
			kfree(neu);
			return 0;
		}
	}
	if (g_cp_whitelist_cnt >= DIJUN_CP_MAX_WHITELIST) {
		spin_unlock(&g_dec_lock);
		kfree(neu);
		return -ENOSPC;
	}
	list_add_tail_rcu(&neu->node, &g_cp_whitelist);
	g_cp_whitelist_cnt++;
	spin_unlock(&g_dec_lock);
	return 0;
}

static void dijun_cp_whitelist_clear(void)
{
	struct dijun_cp_whitelist_node *pos;
	struct dijun_cp_whitelist_node *tmp;

	spin_lock(&g_dec_lock);
	list_for_each_entry_safe(pos, tmp, &g_cp_whitelist, node) {
		list_del_rcu(&pos->node);
		call_rcu(&pos->rcu, dijun_cp_free_wl_rcu);
	}
	g_cp_whitelist_cnt = 0U;
	spin_unlock(&g_dec_lock);
}

static int dijun_cp_revoke_show(struct seq_file *m, void *v)
{
	(void)v;
	seq_printf(m, "%d\n", atomic_read(&g_cp_revoke_switch));
	return 0;
}

static int dijun_cp_revoke_open(struct inode *inode, struct file *file)
{
	(void)inode;
	return single_open(file, dijun_cp_revoke_show, NULL);
}

static ssize_t dijun_cp_revoke_write(struct file *file,
				     const char __user *ubuf,
				     size_t count,
				     loff_t *ppos)
{
	char kbuf[128];
	char *p;
	u64 tok = 0ULL;
	loff_t next_pos = 0;
	int prc;

	(void)file;
	prc = dijun_secdlp_check_ppos(ppos, count, &next_pos);
	if (prc != 0)
		return prc;
	if (!ubuf)
		return -EFAULT;
	if (count == 0U || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, ubuf, count) != 0UL)
		return -EFAULT;
	if (memchr(kbuf, '\0', count) != NULL)
		return -EINVAL;
	kbuf[count] = '\0';
	p = strim(kbuf);

	if (strcmp(p, "0") == 0 || strcmp(p, "disable") == 0) {
		atomic_set(&g_cp_revoke_switch, 0);
	} else if (strcmp(p, "1") == 0 || strcmp(p, "enable") == 0) {
		atomic_set(&g_cp_revoke_switch, 1);
		atomic64_inc(&g_cp_revoke_epoch);
	} else if (strcmp(p, "sweep") == 0) {
		(void)dijun_cp_revoke_rules(0ULL, true);
	} else if (strncmp(p, "revoke ", 7U) == 0) {
		if (kstrtou64(strim(p + 7U), 0, &tok) != 0 ||
		    (tok & DEC_TOKENID_MASK) == 0ULL)
			return -EINVAL;
		(void)dijun_cp_revoke_rules(tok, false);
	} else {
		return -EINVAL;
	}

	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static long dijun_cp_common_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)(uintptr_t)arg;

	switch (cmd) {
	case DIJUN_CP_IOCTL_GET_STATUS: {
		struct dijun_checkpoint_status st = {
			.revoke_switch = (u32)atomic_read(&g_cp_revoke_switch),
			.dec_mode      = (u32)READ_ONCE(dec_mode_val),
			.revoke_epoch  = (u64)atomic64_read(&g_cp_revoke_epoch),
			.revoked_rules = (u64)atomic64_read(&g_cp_revoked_rules),
			.revoked_fds   = (u64)atomic64_read(&g_cp_revoked_fds),
		};
		if (!uarg || copy_to_user(uarg, &st, sizeof(st)) != 0UL)
			return -EFAULT;
		return 0;
	}
	case DIJUN_CP_IOCTL_REVOKE_TOKEN: {
		u64 tok = 0ULL;

		if (!(file->f_mode & FMODE_WRITE))
			return -EPERM;
		if (!uarg || copy_from_user(&tok, uarg, sizeof(tok)) != 0UL)
			return -EFAULT;
		if ((tok & DEC_TOKENID_MASK) == 0ULL)
			return -EINVAL;
		return (long)dijun_cp_revoke_rules(tok, false);
	}
	case DIJUN_CP_IOCTL_VERIFY_FD: {
		struct dijun_checkpoint_fd_req req;
		int vrc;

		if (!(file->f_mode & FMODE_WRITE))
			return -EPERM;
		if (!uarg || copy_from_user(&req, uarg, sizeof(req)) != 0UL)
			return -EFAULT;
		vrc = dijun_cp_verify_and_revoke_fd(req.tokenid,
						    req.fd,
						    req.close_on_deny != 0U);
		req.result = vrc;
		if (copy_to_user(uarg, &req, sizeof(req)) != 0UL)
			return -EFAULT;
		return vrc;
	}
	case DIJUN_CP_IOCTL_SWEEP_NONPERSIST:
		if (!(file->f_mode & FMODE_WRITE))
			return -EPERM;
		return (long)dijun_cp_revoke_rules(0ULL, true);
	default:
		return -ENOTTY;
	}
}

static long dijun_cp_monitor_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case DIJUN_CP_IOCTL_GET_STATUS:
		return dijun_cp_common_ioctl(file, cmd, arg);
	case DIJUN_CP_IOCTL_REVOKE_TOKEN:
	case DIJUN_CP_IOCTL_VERIFY_FD:
	case DIJUN_CP_IOCTL_SWEEP_NONPERSIST:
		return -EPERM;
	default:
		return -ENOTTY;
	}
}

#ifdef CONFIG_COMPAT
static long dijun_cp_common_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_cp_common_ioctl(file, cmd, (unsigned long)compat_ptr((compat_uptr_t)arg));
}

static long dijun_cp_monitor_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_cp_monitor_ioctl(file, cmd, (unsigned long)compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_cp_common_compat_ioctl  dijun_cp_common_ioctl
#define dijun_cp_monitor_compat_ioctl dijun_cp_monitor_ioctl
#endif

static int dijun_cp_monitor_show(struct seq_file *m, void *v)
{
	u32 rules_now;
	u32 cons_now;
	u32 deny_now;
	u32 wl_now;

	(void)v;
	spin_lock(&g_dec_lock);
	rules_now = g_dec_rule_cnt;
	cons_now = g_dec_constraint_cnt;
	deny_now = g_dec_deny_cnt;
	wl_now = g_cp_whitelist_cnt;
	spin_unlock(&g_dec_lock);

	seq_printf(m,
		   "dec_mode=%d\n"
		   "revoke_switch=%d\n"
		   "revoke_epoch=%llu\n"
		   "active_constraints=%u\n"
		   "active_denies=%u\n"
		   "active_rules=%u\n"
		   "whitelist_tokens=%u\n"
		   "revoked_rules=%llu\n"
		   "revoked_fds=%llu\n"
		   "eval_allow=%llu\n"
		   "eval_deny=%llu\n",
		   READ_ONCE(dec_mode_val),
		   atomic_read(&g_cp_revoke_switch),
		   (unsigned long long)atomic64_read(&g_cp_revoke_epoch),
		   cons_now,
		   deny_now,
		   rules_now,
		   wl_now,
		   (unsigned long long)atomic64_read(&g_cp_revoked_rules),
		   (unsigned long long)atomic64_read(&g_cp_revoked_fds),
		   (unsigned long long)atomic64_read(&g_dec_eval_allow),
		   (unsigned long long)atomic64_read(&g_dec_eval_deny));
	return 0;
}

static int dijun_cp_monitor_open(struct inode *inode, struct file *file)
{
	(void)inode;
	return single_open(file, dijun_cp_monitor_show, NULL);
}

static int dijun_cp_whitelist_show(struct seq_file *m, void *v)
{
	const struct dijun_cp_whitelist_node *w;

	(void)v;
	rcu_read_lock();
	list_for_each_entry_rcu(w, &g_cp_whitelist, node) {
		seq_printf(m, "%llu\n", (unsigned long long)w->tokenid);
	}
	rcu_read_unlock();
	return 0;
}

static int dijun_cp_whitelist_open(struct inode *inode, struct file *file)
{
	(void)inode;
	return single_open(file, dijun_cp_whitelist_show, NULL);
}

static ssize_t dijun_cp_whitelist_write(struct file *file,
					const char __user *ubuf,
					size_t count,
					loff_t *ppos)
{
	char kbuf[64];
	char *p;
	u64 tok = 0ULL;
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_secdlp_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	if (!ubuf)
		return -EFAULT;
	if (count == 0U || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, ubuf, count) != 0UL)
		return -EFAULT;
	if (memchr(kbuf, '\0', count) != NULL)
		return -EINVAL;
	kbuf[count] = '\0';
	p = strim(kbuf);

	if (strcmp(p, "clear") == 0 || strcmp(p, "0") == 0) {
		dijun_cp_whitelist_clear();
		if (ppos)
			*ppos = next_pos;
		return (ssize_t)count;
	}
	if (strncmp(p, "add ", 4U) == 0)
		p = strim(p + 4U);
	if (kstrtou64(p, 0, &tok) != 0 || (tok & DEC_TOKENID_MASK) == 0ULL)
		return -EINVAL;

	rc = dijun_cp_whitelist_add(tok);
	if (rc != 0)
		return rc;
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static const struct proc_ops g_cp_revoke_pops = {
	.proc_open         = dijun_cp_revoke_open,
	.proc_read         = seq_read,
	.proc_write        = dijun_cp_revoke_write,
	.proc_lseek        = seq_lseek,
	.proc_release      = single_release,
	.proc_ioctl        = dijun_cp_common_ioctl,
	.proc_compat_ioctl = dijun_cp_common_compat_ioctl,
};

static const struct proc_ops g_cp_monitor_pops = {
	.proc_open         = dijun_cp_monitor_open,
	.proc_read         = seq_read,
	.proc_lseek        = seq_lseek,
	.proc_release      = single_release,
	.proc_ioctl        = dijun_cp_monitor_ioctl,
	.proc_compat_ioctl = dijun_cp_monitor_compat_ioctl,
};

static const struct proc_ops g_cp_whitelist_pops = {
	.proc_open         = dijun_cp_whitelist_open,
	.proc_read         = seq_read,
	.proc_write        = dijun_cp_whitelist_write,
	.proc_lseek        = seq_lseek,
	.proc_release      = single_release,
	.proc_ioctl        = dijun_cp_common_ioctl,
	.proc_compat_ioctl = dijun_cp_common_compat_ioctl,
};

/* -------------------------------------------------------------------------
 * Local Container Escape Detection (ced) Baseline Engine
 * ------------------------------------------------------------------------- */
static void dijun_ced_free_entry_rcu(struct rcu_head *rcu)
{
	struct dijun_ced_kentry *ent =
		container_of(rcu, struct dijun_ced_kentry, rcu);

	if (ent->pid_ref)
		put_pid(ent->pid_ref);
	kfree(ent);
}

static bool dijun_ced_comm_whitelisted(const char *comm)
{
	unsigned long flags;
	u32 i;
	bool hit = false;

	spin_lock_irqsave(&g_sg_lock, flags);
	for (i = 0U; i < g_ced_whitelist_cnt; i++) {
		if (strncmp(g_ced_whitelist_comms[i], comm,
			    DIJUN_CED_COMM_LEN - 1U) == 0) {
			hit = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_sg_lock, flags);
	return hit;
}

static void dijun_ced_capture_host_ns(u64 *host_nsproxy_id,
				      u64 *host_mnt_ns_id,
				      u64 *host_pid_ns_id)
{
	struct nsproxy *hns = READ_ONCE(init_task.nsproxy);

	*host_nsproxy_id = (u64)(uintptr_t)hns;
	*host_mnt_ns_id = hns ? (u64)(uintptr_t)READ_ONCE(hns->mnt_ns) : 0ULL;
	*host_pid_ns_id = hns ? (u64)(uintptr_t)READ_ONCE(hns->pid_ns_for_children) : 0ULL;
}

static bool dijun_ced_capture_task_snap(struct task_struct *p,
					u64 host_nsproxy_id,
					u64 host_mnt_ns_id,
					u64 host_pid_ns_id,
					struct dijun_ced_snap *out)
{
	const struct cred *cred;
	struct nsproxy *nsp;

	memset(out, 0, sizeof(*out));
	if (!p || (p->flags & PF_KTHREAD))
		return false;

	rcu_read_lock();
	cred = __task_cred(p);
	if (cred) {
		out->uid     = from_kuid_munged(&init_user_ns, cred->uid);
		out->euid    = from_kuid_munged(&init_user_ns, cred->euid);
		out->fsuid   = from_kuid_munged(&init_user_ns, cred->fsuid);
		out->egid    = from_kgid(&init_user_ns, cred->egid);
		out->cap_eff = cred->cap_effective.val;
	}
	rcu_read_unlock();

	if (p == current) {
		nsp = p->nsproxy;
		if (nsp) {
			out->nsproxy_id = (u64)(uintptr_t)nsp;
			out->mnt_ns_id  = (u64)(uintptr_t)nsp->mnt_ns;
			out->pid_ns_id  = (u64)(uintptr_t)nsp->pid_ns_for_children;
			out->uts_ns_id  = (u64)(uintptr_t)nsp->uts_ns;
			out->net_ns_id  = (u64)(uintptr_t)nsp->net_ns;
		}
	} else if (spin_trylock(&p->alloc_lock)) {
		nsp = p->nsproxy;
		if (nsp) {
			out->nsproxy_id = (u64)(uintptr_t)nsp;
			out->mnt_ns_id  = (u64)(uintptr_t)nsp->mnt_ns;
			out->pid_ns_id  = (u64)(uintptr_t)nsp->pid_ns_for_children;
			out->uts_ns_id  = (u64)(uintptr_t)nsp->uts_ns;
			out->net_ns_id  = (u64)(uintptr_t)nsp->net_ns;
		}
		spin_unlock(&p->alloc_lock);
	} else {
		return false;
	}

	if (out->nsproxy_id != 0ULL && host_nsproxy_id != 0ULL &&
	    (out->nsproxy_id != host_nsproxy_id ||
	     out->mnt_ns_id != host_mnt_ns_id ||
	     out->pid_ns_id != host_pid_ns_id))
		out->is_container = 1U;

	return true;
}

static void dijun_ced_emit_alert(pid_t pid,
				 pid_t tgid,
				 pid_t ppid,
				 const char *comm,
				 const struct dijun_ced_snap *base,
				 const struct dijun_ced_snap *cur,
				 u32 alert_bit)
{
	struct dijun_sg_event ev;

	memset(&ev, 0, sizeof(ev));
	ev.timestamp_sec = (u64)ktime_get_real_seconds();
	ev.pid = pid;
	ev.tgid = tgid;
	ev.ppid = ppid;
	ev.base_uid = base->uid;
	ev.cur_uid = cur->uid;
	ev.cur_euid = cur->euid;
	ev.cur_fsuid = cur->fsuid;
	ev.cur_egid = cur->egid;
	ev.cap_eff = cur->cap_eff;
	memcpy(ev.comm, comm, DIJUN_CED_COMM_LEN - 1U);

	if (alert_bit == DIJUN_CED_ALERT_NS) {
		ev.type = DIJUN_CED_EV_NS_ESCAPE;
		ev.event_id = DIJUN_SG_EVENT_ID_NS_ESCAPE;
		ev.ns_changed = 1U;
	} else {
		ev.type = DIJUN_CED_EV_CRED_ESCAPE;
		ev.event_id = DIJUN_SG_EVENT_ID_CRED_ESCAPE;
		ev.ns_changed = (cur->nsproxy_id != base->nsproxy_id) ? 1U : 0U;
	}

	dijun_secdlp_push_sg_event(&ev);
	pr_warn_ratelimited("dijun_hmos_sec_dlp: local CED alert type=%u tgid=%d comm=%s base_uid=%u euid=%u\n",
			    ev.type, tgid, ev.comm, base->uid, cur->euid);
}

static void dijun_ced_inspect_task(struct task_struct *leader,
				   u64 host_nsp,
				   u64 host_mnt,
				   u64 host_pid,
				   bool allow_alloc)
{
	struct dijun_ced_snap cur;
	struct dijun_ced_bucket *b;
	struct dijun_ced_kentry *pos;
	struct hlist_node *tmp;
	struct dijun_ced_kentry *found = NULL;
	pid_t tgid;
	pid_t ppid;
	u64 start_time;
	u32 alerts = 0U;
	u32 new_alerts = 0U;
	char comm[DIJUN_CED_COMM_LEN];
	struct dijun_ced_snap base_copy;

	if (!leader || (leader->flags & PF_KTHREAD))
		return;

	tgid = task_tgid_nr(leader);
	if (tgid <= 1)
		return;
	struct task_struct *parent;
	unsigned long flags;
	bool dup = false;

	start_time = leader->start_time;
	parent = rcu_dereference(leader->real_parent);
	ppid = parent ? task_tgid_nr(parent) : 0;
	memset(comm, 0, sizeof(comm));
	memcpy(comm, leader->comm, DIJUN_CED_COMM_LEN - 1U);

	if (dijun_ced_comm_whitelisted(comm))
		return;
	if (!dijun_ced_capture_task_snap(leader, host_nsp, host_mnt, host_pid, &cur))
		return;

	b = &g_ced_buckets[dijun_dec_hash_u32((u32)tgid, DIJUN_CED_HASH_BUCKETS)];
	spin_lock_irqsave(&b->lock, flags);
	hlist_for_each_entry_safe(pos, tmp, &b->head, node) {
		struct task_struct *live = pos->pid_ref
			? pid_task(pos->pid_ref, PIDTYPE_TGID) : NULL;

		if (!live || !live->group_leader ||
		    live->group_leader->start_time != pos->start_time) {
			hlist_del_rcu(&pos->node);
			atomic_dec(&g_ced_tracked_cnt);
			call_rcu(&pos->rcu, dijun_ced_free_entry_rcu);
			continue;
		}
		if (pos->tgid == tgid && pos->start_time == start_time)
			found = pos;
	}

	if (found) {
		alerts = dijun_ced_eval_transition(&found->base, &cur,
						   host_nsp, host_mnt, host_pid);
		new_alerts = alerts & ~found->reported_mask;
		if (new_alerts != 0U) {
			found->reported_mask |= new_alerts;
			base_copy = found->base;
		}
		spin_unlock_irqrestore(&b->lock, flags);

		if (new_alerts & DIJUN_CED_ALERT_CRED)
			dijun_ced_emit_alert(tgid, tgid, ppid, comm,
					     &base_copy, &cur, DIJUN_CED_ALERT_CRED);
		if (new_alerts & DIJUN_CED_ALERT_NS)
			dijun_ced_emit_alert(tgid, tgid, ppid, comm,
					     &base_copy, &cur, DIJUN_CED_ALERT_NS);
		return;
	}
	spin_unlock_irqrestore(&b->lock, flags);

	if (!allow_alloc || atomic_read(&g_ced_tracked_cnt) >= (int)DIJUN_CED_MAX_TRACKED)
		return;

	found = kzalloc(sizeof(*found), GFP_ATOMIC);
	if (!found)
		return;

	found->pid_ref = get_pid(task_tgid(leader));
	if (!found->pid_ref) {
		kfree(found);
		return;
	}
	found->tgid = tgid;
	found->ppid = ppid;
	found->start_time = start_time;
	found->base = cur;
	memcpy(found->comm, comm, DIJUN_CED_COMM_LEN);

	spin_lock_irqsave(&b->lock, flags);
	hlist_for_each_entry(pos, &b->head, node) {
		if (pos->tgid == tgid && pos->start_time == start_time) {
			dup = true;
			break;
		}
	}
	if (!dup && atomic_add_unless(&g_ced_tracked_cnt, 1, (int)DIJUN_CED_MAX_TRACKED)) {
		hlist_add_head_rcu(&found->node, &b->head);
		found = NULL;
	}
	spin_unlock_irqrestore(&b->lock, flags);

	if (found) {
		if (found->pid_ref)
			put_pid(found->pid_ref);
		kfree(found);
	}
}

static void dijun_ced_scan_all_processes(bool reset_baselines)
{
	struct task_struct *p;
	u64 host_nsp = 0ULL;
	u64 host_mnt = 0ULL;
	u64 host_pid = 0ULL;
	u32 b;

	if (reset_baselines) {
		for (b = 0U; b < DIJUN_CED_HASH_BUCKETS; b++) {
			struct dijun_ced_kentry *pos;
			struct hlist_node *tmp;
			unsigned long flags;

			spin_lock_irqsave(&g_ced_buckets[b].lock, flags);
			hlist_for_each_entry_safe(pos, tmp, &g_ced_buckets[b].head, node) {
				hlist_del_rcu(&pos->node);
				atomic_dec(&g_ced_tracked_cnt);
				call_rcu(&pos->rcu, dijun_ced_free_entry_rcu);
			}
			spin_unlock_irqrestore(&g_ced_buckets[b].lock, flags);
		}
	}

	if (READ_ONCE(ced_enable_val) == 0)
		return;

	dijun_ced_capture_host_ns(&host_nsp, &host_mnt, &host_pid);
	rcu_read_lock();
	for_each_process(p) {
		dijun_ced_inspect_task(p, host_nsp, host_mnt, host_pid, true);
	}
	rcu_read_unlock();
	atomic64_inc(&g_ced_scans_run);
}

static void dijun_ced_vh_free_task(void *unused, struct task_struct *p)
{
	struct dijun_ced_bucket *b;
	struct dijun_ced_kentry *pos;
	struct hlist_node *tmp;
	unsigned long flags;
	pid_t tgid;

	(void)unused;
	if (!p || (p->flags & PF_KTHREAD) || p != p->group_leader)
		return;

	tgid = p->tgid;
	if (tgid <= 1)
		return;

	b = &g_ced_buckets[dijun_dec_hash_u32((u32)tgid, DIJUN_CED_HASH_BUCKETS)];
	if (!spin_trylock_irqsave(&b->lock, flags))
		return;

	hlist_for_each_entry_safe(pos, tmp, &b->head, node) {
		if (pos->tgid == tgid && pos->start_time == p->start_time) {
			hlist_del_rcu(&pos->node);
			atomic_dec(&g_ced_tracked_cnt);
			call_rcu(&pos->rcu, dijun_ced_free_entry_rcu);
			break;
		}
	}
	spin_unlock_irqrestore(&b->lock, flags);
}

static void dijun_ced_work_fn(struct work_struct *work)
{
	unsigned int ms = READ_ONCE(ced_scan_ms);

	(void)work;
	dijun_ced_scan_all_processes(false);
	if (ms > 3600000U)
		ms = 3600000U;
	if (ms >= 200U && READ_ONCE(ced_enable_val) != 0)
		queue_delayed_work(system_wq, &g_ced_dwork, msecs_to_jiffies(ms));
}

/* -------------------------------------------------------------------------
 * /proc/kernel_sg Operations (Supports std::ifstream SEEK_END + POSIX poll)
 * ------------------------------------------------------------------------- */
static int dijun_sg_populate_reader_locked(struct dijun_sg_reader_ctx *ctx)
{
	struct dijun_sg_event *ev;
	char *line;
	size_t total = 0U;
	unsigned long flags;

	if (ctx->populated && !ctx->consumed)
		return 0;

	ev = kmalloc(sizeof(*ev), GFP_KERNEL);
	line = kmalloc(512U, GFP_KERNEL);
	if (!ev || !line) {
		kfree(line);
		kfree(ev);
		return -ENOMEM;
	}

	if (!ctx->buf) {
		ctx->buf = kmalloc(16384U, GFP_KERNEL);
		if (!ctx->buf) {
			kfree(line);
			kfree(ev);
			return -ENOMEM;
		}
		ctx->cap = 16384U;
	}

	ctx->len = 0U;
	ctx->populated = true;
	ctx->consumed = false;

	for (;;) {
		bool got;
		size_t n;

		spin_lock_irqsave(&g_sg_lock, flags);
		got = (g_sg_ring.count > 0U);
		if (got && total + 512U <= ctx->cap)
			got = dijun_sg_ring_pop(&g_sg_ring, ev);
		else
			got = false;
		spin_unlock_irqrestore(&g_sg_lock, flags);

		if (!got)
			break;

		n = dijun_sg_format_event_json(ev, line, 512U);
		if (n > 0U && total + n <= ctx->cap) {
			memcpy(ctx->buf + total, line, n);
			total += n;
		}
	}

	ctx->len = total;
	kfree(line);
	kfree(ev);
	return 0;
}

static int dijun_sg_open(struct inode *inode, struct file *file)
{
	struct dijun_sg_reader_ctx *ctx;

	(void)inode;
	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	mutex_init(&ctx->lock);
	file->private_data = ctx;
	return 0;
}

static int dijun_sg_release(struct inode *inode, struct file *file)
{
	struct dijun_sg_reader_ctx *ctx = file->private_data;

	(void)inode;
	if (ctx) {
		kfree(ctx->buf);
		kfree(ctx);
		file->private_data = NULL;
	}
	return 0;
}

static loff_t dijun_sg_llseek(struct file *file, loff_t offset, int whence)
{
	struct dijun_sg_reader_ctx *ctx = file->private_data;
	loff_t newpos = 0;
	int rc;

	if (!ctx)
		return -EINVAL;

	mutex_lock(&ctx->lock);
	if (whence == SEEK_END) {
		rc = dijun_sg_populate_reader_locked(ctx);
		if (rc != 0) {
			mutex_unlock(&ctx->lock);
			return rc;
		}
		if (check_add_overflow((loff_t)ctx->len, offset, &newpos)) {
			mutex_unlock(&ctx->lock);
			return -EOVERFLOW;
		}
	} else if (whence == SEEK_SET) {
		if (offset == 0 && ctx->consumed) {
			ctx->populated = false;
			ctx->consumed = false;
			ctx->len = 0U;
		}
		newpos = offset;
	} else if (whence == SEEK_CUR) {
		if (check_add_overflow(file->f_pos, offset, &newpos)) {
			mutex_unlock(&ctx->lock);
			return -EOVERFLOW;
		}
	} else {
		mutex_unlock(&ctx->lock);
		return -EINVAL;
	}

	if (newpos < 0) {
		mutex_unlock(&ctx->lock);
		return -EINVAL;
	}
	file->f_pos = newpos;
	mutex_unlock(&ctx->lock);
	return newpos;
}

static ssize_t dijun_sg_read(struct file *file,
			     char __user *ubuf,
			     size_t count,
			     loff_t *ppos)
{
	struct dijun_sg_reader_ctx *ctx = file->private_data;
	size_t avail;
	int rc;

	if (!ctx || !ppos || *ppos < 0)
		return -EINVAL;
	if (!ubuf)
		return -EFAULT;
	if (count == 0U)
		return 0;

	mutex_lock(&ctx->lock);
	if (*ppos == 0 && (!ctx->populated || ctx->consumed)) {
		rc = dijun_sg_populate_reader_locked(ctx);
		if (rc != 0) {
			mutex_unlock(&ctx->lock);
			return rc;
		}
	}

	if ((size_t)*ppos >= ctx->len) {
		ctx->consumed = true;
		mutex_unlock(&ctx->lock);
		return 0;
	}

	avail = ctx->len - (size_t)*ppos;
	if (avail > count)
		avail = count;
	if (copy_to_user(ubuf, ctx->buf + (size_t)*ppos, avail) != 0UL) {
		mutex_unlock(&ctx->lock);
		return -EFAULT;
	}

	*ppos += (loff_t)avail;
	if ((size_t)*ppos >= ctx->len)
		ctx->consumed = true;
	mutex_unlock(&ctx->lock);
	return (ssize_t)avail;
}

static int dijun_ced_whitelist_add_comm(const char *comm)
{
	unsigned long flags;
	u32 i;

	if (!comm || comm[0] == '\0')
		return -EINVAL;
	spin_lock_irqsave(&g_sg_lock, flags);
	for (i = 0U; i < g_ced_whitelist_cnt; i++) {
		if (strncmp(g_ced_whitelist_comms[i], comm,
			    DIJUN_CED_COMM_LEN - 1U) == 0) {
			spin_unlock_irqrestore(&g_sg_lock, flags);
			return 0;
		}
	}
	if (g_ced_whitelist_cnt >= DIJUN_CED_MAX_WHITELIST) {
		spin_unlock_irqrestore(&g_sg_lock, flags);
		return -ENOSPC;
	}
	memset(g_ced_whitelist_comms[g_ced_whitelist_cnt], 0,
	       DIJUN_CED_COMM_LEN);
	strscpy(g_ced_whitelist_comms[g_ced_whitelist_cnt], comm,
		DIJUN_CED_COMM_LEN);
	g_ced_whitelist_cnt++;
	spin_unlock_irqrestore(&g_sg_lock, flags);
	return 0;
}

static ssize_t dijun_sg_write(struct file *file,
			      const char __user *ubuf,
			      size_t count,
			      loff_t *ppos)
{
	char *kbuf;
	char *p;
	unsigned long flags;
	loff_t next_pos = 0;
	int rc;

	(void)file;
	rc = dijun_secdlp_check_ppos(ppos, count, &next_pos);
	if (rc != 0)
		return rc;
	if (!ubuf)
		return -EFAULT;
	if (count == 0U || count > 4096U)
		return -EINVAL;

	kbuf = kmalloc(count + 1U, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	if (copy_from_user(kbuf, ubuf, count) != 0UL) {
		kfree(kbuf);
		return -EFAULT;
	}
	if (memchr(kbuf, '\0', count) != NULL) {
		kfree(kbuf);
		return -EINVAL;
	}
	kbuf[count] = '\0';
	p = strim(kbuf);

	if (strcmp(p, "HkidsCmdInit") == 0 || strcmp(p, "init") == 0) {
		WRITE_ONCE(ced_enable_val, 1);
		dijun_ced_scan_all_processes(true);
	} else if (strcmp(p, "HkidsCmdReset") == 0 ||
		   strcmp(p, "reset") == 0 ||
		   strcmp(p, "clear") == 0) {
		spin_lock_irqsave(&g_sg_lock, flags);
		dijun_sg_ring_reset(&g_sg_ring);
		spin_unlock_irqrestore(&g_sg_lock, flags);
	} else if (strcmp(p, "HkidsCmdScan") == 0 || strcmp(p, "scan") == 0) {
		dijun_ced_scan_all_processes(false);
	} else if (strcmp(p, "whitelist clear") == 0) {
		spin_lock_irqsave(&g_sg_lock, flags);
		g_ced_whitelist_cnt = 0U;
		spin_unlock_irqrestore(&g_sg_lock, flags);
	} else if (strncmp(p, "whitelist add ", 14U) == 0) {
		rc = dijun_ced_whitelist_add_comm(strim(p + 14U));
		if (rc != 0) {
			kfree(kbuf);
			return rc;
		}
	} else if (p[0] == '{') {
		/* Accept local security_guard JSON policy updates without cloud sync */
		if (strstr(p, "HkidsCmdInit"))
			dijun_ced_scan_all_processes(true);
		else if (strstr(p, "HkidsCmdReset")) {
			spin_lock_irqsave(&g_sg_lock, flags);
			dijun_sg_ring_reset(&g_sg_ring);
			spin_unlock_irqrestore(&g_sg_lock, flags);
		} else if (strstr(p, "HkidsCmdScan"))
			dijun_ced_scan_all_processes(false);
	} else {
		kfree(kbuf);
		return -EINVAL;
	}

	kfree(kbuf);
	if (ppos)
		*ppos = next_pos;
	return (ssize_t)count;
}

static __poll_t dijun_sg_poll(struct file *file, poll_table *wait)
{
	struct dijun_sg_reader_ctx *ctx = file->private_data;
	unsigned long flags;
	__poll_t mask = 0;

	poll_wait(file, &g_sg_waitq, wait);
	spin_lock_irqsave(&g_sg_lock, flags);
	if (g_sg_ring.count > 0U)
		mask |= EPOLLIN | EPOLLRDNORM;
	spin_unlock_irqrestore(&g_sg_lock, flags);

	if (ctx) {
		mutex_lock(&ctx->lock);
		if (ctx->populated && !ctx->consumed && ctx->len > 0U)
			mask |= EPOLLIN | EPOLLRDNORM;
		mutex_unlock(&ctx->lock);
	}
	return mask;
}

static long dijun_sg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	unsigned long flags;

	(void)arg;
	switch (cmd) {
	case HKIDS_IOC_INIT:
		if (!(file->f_mode & FMODE_WRITE))
			return -EPERM;
		WRITE_ONCE(ced_enable_val, 1);
		dijun_ced_scan_all_processes(true);
		return 0;
	case HKIDS_IOC_RESET:
		if (!(file->f_mode & FMODE_WRITE))
			return -EPERM;
		spin_lock_irqsave(&g_sg_lock, flags);
		dijun_sg_ring_reset(&g_sg_ring);
		spin_unlock_irqrestore(&g_sg_lock, flags);
		return 0;
	case HKIDS_IOC_SCAN:
		if (!(file->f_mode & FMODE_WRITE))
			return -EPERM;
		dijun_ced_scan_all_processes(false);
		return 0;
	default:
		return -ENOTTY;
	}
}

static const struct proc_ops g_sg_pops = {
	.proc_open         = dijun_sg_open,
	.proc_read         = dijun_sg_read,
	.proc_write        = dijun_sg_write,
	.proc_lseek        = dijun_sg_llseek,
	.proc_poll         = dijun_sg_poll,
	.proc_release      = dijun_sg_release,
	.proc_ioctl        = dijun_sg_ioctl,
	.proc_compat_ioctl = dijun_sg_ioctl,
};

/* -------------------------------------------------------------------------
 * Sysctl Handlers: /proc/sys/kernel/dec/dec_mode & /proc/sys/hguard/ nodes
 * ------------------------------------------------------------------------- */
static int dijun_secdlp_emit_kbuf(const char *src, size_t src_len,
				  void *buffer, size_t *lenp, loff_t *ppos)
{
	size_t avail;

	if (*ppos < 0)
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

static int dijun_sysctl_int_bounded(int *target, int min_v, int max_v,
				    int write, void *buffer,
				    size_t *lenp, loff_t *ppos)
{
	char tmp[32];
	int val;
	int len;

	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		int prc;

		prc = dijun_secdlp_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		if (wlen == 0U || wlen >= sizeof(tmp))
			return -EINVAL;
		memcpy(tmp, buffer, wlen);
		if (memchr(tmp, '\0', wlen) != NULL)
			return -EINVAL;
		tmp[wlen] = '\0';
		if (kstrtoint(strim(tmp), 10, &val) != 0)
			return -EINVAL;
		if (val < min_v || val > max_v)
			return -EINVAL;
		WRITE_ONCE(*target, val);
		*ppos = next_pos;
		return 0;
	}

	len = scnprintf(tmp, sizeof(tmp), "%d\n", READ_ONCE(*target));
	return dijun_secdlp_emit_kbuf(tmp, (size_t)len, buffer, lenp, ppos);
}

static int dijun_sysctl_dec_mode(const struct ctl_table *ctl, int write,
				 void *buffer, size_t *lenp, loff_t *ppos)
{
	(void)ctl;
	return dijun_sysctl_int_bounded(&dec_mode_val, 0, 1,
					write, buffer, lenp, ppos);
}

static int dijun_sysctl_hguard_enable(const struct ctl_table *ctl, int write,
				      void *buffer, size_t *lenp, loff_t *ppos)
{
	(void)ctl;
	return dijun_sysctl_int_bounded(&g_hguard_enable, 0, 1,
					write, buffer, lenp, ppos);
}

static int dijun_sysctl_hguard_timeout(const struct ctl_table *ctl, int write,
				       void *buffer, size_t *lenp, loff_t *ppos)
{
	(void)ctl;
	return dijun_sysctl_int_bounded(&g_hguard_timeout, 0, 3600,
					write, buffer, lenp, ppos);
}

static int dijun_sysctl_hguard_user_list(const struct ctl_table *ctl, int write,
					 void *buffer, size_t *lenp, loff_t *ppos)
{
	char *snap;
	size_t slen;
	int rc;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char clean[DIJUN_HGUARD_USER_LIST_MAX];
		size_t wlen = *lenp;
		loff_t next_pos = 0;
		int prc;

		prc = dijun_secdlp_check_ppos(ppos, wlen, &next_pos);
		if (prc != 0)
			return prc;
		prc = dijun_hguard_validate_userlist(buffer, wlen, clean, sizeof(clean));
		if (prc != 0)
			return prc;
		spin_lock(&g_hguard_lock);
		memcpy(g_hguard_user_list, clean, strlen(clean) + 1U);
		spin_unlock(&g_hguard_lock);
		*ppos = next_pos;
		return 0;
	}

	snap = kmalloc(DIJUN_HGUARD_USER_LIST_MAX + 2U, GFP_KERNEL);
	if (!snap)
		return -ENOMEM;

	spin_lock(&g_hguard_lock);
	slen = strlen(g_hguard_user_list);
	memcpy(snap, g_hguard_user_list, slen);
	spin_unlock(&g_hguard_lock);
	snap[slen++] = '\n';
	snap[slen] = '\0';

	rc = dijun_secdlp_emit_kbuf(snap, slen, buffer, lenp, ppos);
	kfree(snap);
	return rc;
}

static const struct ctl_table g_dec_sysctl_table[] = {
	{
		.procname     = "dec_mode",
		.maxlen       = sizeof(int),
		.mode         = 0644,
		.proc_handler = dijun_sysctl_dec_mode,
	},
};

static ssize_t dijun_hungtask_userlist_show(struct kobject *kobj,
					    struct kobj_attribute *attr,
					    char *buf)
{
	char snap[DIJUN_HGUARD_USER_LIST_MAX];

	(void)kobj;
	(void)attr;
	spin_lock(&g_hguard_lock);
	strscpy(snap, g_hguard_user_list, sizeof(snap));
	spin_unlock(&g_hguard_lock);
	return sysfs_emit(buf, "%s\n", snap);
}

static ssize_t dijun_hungtask_userlist_store(struct kobject *kobj,
					     struct kobj_attribute *attr,
					     const char *buf,
					     size_t count)
{
	char clean[DIJUN_HGUARD_USER_LIST_MAX];
	int rc;

	(void)kobj;
	(void)attr;
	rc = dijun_hguard_validate_userlist(buf, count, clean, sizeof(clean));
	if (rc != 0)
		return rc;
	spin_lock(&g_hguard_lock);
	memcpy(g_hguard_user_list, clean, strlen(clean) + 1U);
	spin_unlock(&g_hguard_lock);
	return (ssize_t)count;
}

static struct kobj_attribute g_hungtask_userlist_attr =
	__ATTR(userlist, 0660, dijun_hungtask_userlist_show,
	       dijun_hungtask_userlist_store);

static void dijun_hungtask_sysfs_cleanup(void)
{
	if (g_hungtask_kobj) {
		if (g_hungtask_userlist_created) {
			sysfs_remove_file_ns(g_hungtask_kobj,
					     &g_hungtask_userlist_attr.attr, NULL);
			g_hungtask_userlist_created = false;
		}
		kobject_put(g_hungtask_kobj);
		g_hungtask_kobj = NULL;
	}
}

static const struct ctl_table g_hguard_sysctl_table[] = {
	{
		.procname     = "enable",
		.maxlen       = sizeof(int),
		.mode         = 0644,
		.proc_handler = dijun_sysctl_hguard_enable,
	},
	{
		.procname     = "user_list",
		.maxlen       = DIJUN_HGUARD_USER_LIST_MAX,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_hguard_user_list,
	},
	{
		.procname     = "timeout",
		.maxlen       = sizeof(int),
		.mode         = 0644,
		.proc_handler = dijun_sysctl_hguard_timeout,
	},
};

/* -------------------------------------------------------------------------
 * Module Init & Reversible RCU Drain Cleanup
 * ------------------------------------------------------------------------- */
static void dijun_secdlp_drain_all_rcu(void)
{
	struct dijun_dec_kconstraint *cpos, *ctmp;
	struct dijun_dec_kdeny *dpos, *dtmp;
	struct dijun_cp_whitelist_node *wpos, *wtmp;
	u32 b;

	spin_lock(&g_dec_lock);
	list_for_each_entry_safe(cpos, ctmp, &g_dec_constraints, node) {
		list_del_rcu(&cpos->node);
		call_rcu(&cpos->rcu, dijun_dec_free_constraint_rcu);
	}
	g_dec_constraint_cnt = 0U;

	list_for_each_entry_safe(dpos, dtmp, &g_dec_denies, node) {
		list_del_rcu(&dpos->node);
		call_rcu(&dpos->rcu, dijun_dec_free_deny_rcu);
	}
	g_dec_deny_cnt = 0U;

	list_for_each_entry_safe(wpos, wtmp, &g_cp_whitelist, node) {
		list_del_rcu(&wpos->node);
		call_rcu(&wpos->rcu, dijun_cp_free_wl_rcu);
	}
	g_cp_whitelist_cnt = 0U;

	for (b = 0U; b < DIJUN_DEC_HASH_BUCKETS; b++) {
		struct dijun_dec_krule *rpos;
		struct hlist_node *rtmp;

		hlist_for_each_entry_safe(rpos, rtmp, &g_dec_buckets[b], node) {
			hlist_del_rcu(&rpos->node);
			call_rcu(&rpos->rcu, dijun_dec_free_rule_rcu);
		}
	}
	g_dec_rule_cnt = 0U;
	spin_unlock(&g_dec_lock);

	for (b = 0U; b < DIJUN_CED_HASH_BUCKETS; b++) {
		struct dijun_ced_kentry *epos;
		struct hlist_node *etmp;
		unsigned long flags;

		spin_lock_irqsave(&g_ced_buckets[b].lock, flags);
		hlist_for_each_entry_safe(epos, etmp, &g_ced_buckets[b].head, node) {
			hlist_del_rcu(&epos->node);
			atomic_dec(&g_ced_tracked_cnt);
			call_rcu(&epos->rcu, dijun_ced_free_entry_rcu);
		}
		spin_unlock_irqrestore(&g_ced_buckets[b].lock, flags);
	}

	rcu_barrier();
}

static int __init dijun_hmos_sec_dlp_init(void)
{
	u32 i;
	int rc;

	for (i = 0U; i < DIJUN_DEC_HASH_BUCKETS; i++)
		INIT_HLIST_HEAD(&g_dec_buckets[i]);
	for (i = 0U; i < DIJUN_CED_HASH_BUCKETS; i++) {
		spin_lock_init(&g_ced_buckets[i].lock);
		INIT_HLIST_HEAD(&g_ced_buckets[i].head);
	}
	dijun_sg_ring_init(&g_sg_ring);
	INIT_DELAYED_WORK(&g_ced_dwork, dijun_ced_work_fn);

	g_cp_dir = proc_mkdir("checkpoint", NULL);
	if (!g_cp_dir)
		return -ENOMEM;

	if (!proc_create("revoke_switch", 0660, g_cp_dir, &g_cp_revoke_pops) ||
	    !proc_create("checkpoint", 0660, g_cp_dir, &g_cp_revoke_pops) ||
	    !proc_create("whitelist", 0660, g_cp_dir, &g_cp_whitelist_pops) ||
	    !proc_create("monitor", 0444, g_cp_dir, &g_cp_monitor_pops)) {
		rc = -ENOMEM;
		goto err_rm_cp;
	}

	g_sg_proc_ent = proc_create("kernel_sg", 0660, NULL, &g_sg_pops);
	if (!g_sg_proc_ent) {
		rc = -ENOMEM;
		goto err_rm_cp;
	}

	g_dec_sysctl_hdr = register_sysctl("kernel/dec", g_dec_sysctl_table);
	if (!g_dec_sysctl_hdr) {
		rc = -ENOMEM;
		goto err_rm_sg;
	}

	g_hguard_sysctl_hdr = register_sysctl("hguard", g_hguard_sysctl_table);
	if (!g_hguard_sysctl_hdr) {
		rc = -ENOMEM;
		goto err_unreg_dec_sysctl;
	}

	g_hungtask_kobj = kobject_create_and_add("hungtask", kernel_kobj);
	if (!g_hungtask_kobj) {
		rc = -ENOMEM;
		goto err_unreg_hguard_sysctl;
	}
	rc = sysfs_create_file_ns(g_hungtask_kobj, &g_hungtask_userlist_attr.attr, NULL);
	if (rc != 0)
		goto err_unreg_hguard_sysctl;
	g_hungtask_userlist_created = true;

	g_dec_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_dec_misc);
	if (rc != 0)
		goto err_unreg_hguard_sysctl;
	g_dec_misc_registered = true;

	if (register_trace_android_vh_free_task(dijun_ced_vh_free_task, NULL) == 0)
		g_ced_hook_registered = true;

	dijun_ced_scan_all_processes(true);
	{
		unsigned int ms = READ_ONCE(ced_scan_ms);

		if (ms > 3600000U)
			ms = 3600000U;
		if (ms >= 200U && READ_ONCE(ced_enable_val) != 0)
			queue_delayed_work(system_wq, &g_ced_dwork,
					   msecs_to_jiffies(ms));
	}

	pr_info("dijun_hmos_sec_dlp: loaded (/dev/dec minor=%d, dec_mode=%d, ced=%d, local_only=1)\n",
		g_dec_misc.minor,
		READ_ONCE(dec_mode_val),
		READ_ONCE(ced_enable_val));
	return 0;

err_unreg_hguard_sysctl:
	dijun_hungtask_sysfs_cleanup();
	unregister_sysctl_table(g_hguard_sysctl_hdr);
	g_hguard_sysctl_hdr = NULL;
err_unreg_dec_sysctl:
	unregister_sysctl_table(g_dec_sysctl_hdr);
	g_dec_sysctl_hdr = NULL;
err_rm_sg:
	proc_remove(g_sg_proc_ent);
	g_sg_proc_ent = NULL;
err_rm_cp:
	proc_remove(g_cp_dir);
	g_cp_dir = NULL;
	dijun_secdlp_drain_all_rcu();
	return rc;
}

static void __exit dijun_hmos_sec_dlp_exit(void)
{
	if (g_dec_misc_registered) {
		misc_deregister(&g_dec_misc);
		g_dec_misc_registered = false;
	}
	if (g_hguard_sysctl_hdr) {
		unregister_sysctl_table(g_hguard_sysctl_hdr);
		g_hguard_sysctl_hdr = NULL;
	}
	dijun_hungtask_sysfs_cleanup();
	if (g_dec_sysctl_hdr) {
		unregister_sysctl_table(g_dec_sysctl_hdr);
		g_dec_sysctl_hdr = NULL;
	}
	if (g_sg_proc_ent) {
		proc_remove(g_sg_proc_ent);
		g_sg_proc_ent = NULL;
	}
	if (g_cp_dir) {
		proc_remove(g_cp_dir);
		g_cp_dir = NULL;
	}
	if (g_ced_hook_registered) {
		unregister_trace_android_vh_free_task(dijun_ced_vh_free_task, NULL);
		tracepoint_synchronize_unregister();
		g_ced_hook_registered = false;
	}
	WRITE_ONCE(ced_enable_val, 0);
	cancel_delayed_work_sync(&g_ced_dwork);

	dijun_secdlp_drain_all_rcu();
	pr_info("dijun_hmos_sec_dlp: unloaded cleanly\n");
}

module_init(dijun_hmos_sec_dlp_init);
module_exit(dijun_hmos_sec_dlp_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("HarmonyOS native .dlp /dev/dec sandbox MAC and local-only CED/kernel_sg security module");
MODULE_VERSION("1.1-opt4");
