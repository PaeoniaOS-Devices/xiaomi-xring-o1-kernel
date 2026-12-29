// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_syscompat.c - HarmonyOS NEXT 7.0 Early-Boot System State,
 * OHOS Process Encapsulation (/dev/encaps), and Native Container Handshake
 * Companion Kernel Module for Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Capabilities implemented with zero KMI drift and zero task_struct mutation:
 *   1. /proc/dsmm/developer (0444) & /proc/dsmm/dsl (0444):
 *      - Exact 39-byte line "const.security.developermode.state=true\n" (or
 *        "false\n") satisfying both libload_policy.z.so (cmp x9, #0x27) and
 *        /system/bin/init LoadDefaultParams;
 *      - "const.security.device_security_level=<0..5>\n" satisfying init and
 *        libdslm_service_ext.z.so.
 *   2. /dev/encaps (miscdevice minor 0x20, mode 0666 under SELinux dev_encaps):
 *      - Implements SGT-AL10 6.1.0 magic 'E' commands 0x15..0x1C (GET_PSL_CMD,
 *        SET_PSL_CMD, ASSIGN_PROC_ENCAPS_CMD 64/32-bit, SET_PROC_TYPE_CMD,
 *        SYNC_ENCAPS_CMD, ASSIGN_ENCAPS_CMD, CHECK_ENCAPS_TEST_CMD,
 *        GET_ENCAPS_TEST_CMD), .115 appspawn 0x1E (ASSIGN_ENCAPS_STRUCT_CMD),
 *        and 0x1F (SET_ULV_PROC_TYPE_CMD);
 *      - Backed by a 64-bucket RCU + spinlock_t copy-on-write hash table keyed
 *        by (tgid, group_leader->start_time, struct pid *ref) to eliminate PID
 *        wraparound false-positive inheritance and free all memory on rmmod.
 *   3. Native container (aoco) handshake 3 nodes:
 *      - /proc/hongmeng_version (0444, seq_file read + ioctl 0x4400)
 *      - /proc/sys/kernel/container_info (0644, sysctl under "kernel")
 *      - /proc/sys/kernel/hw_futex_pi_enabled (0644, reflects CONFIG_FUTEX_PI)
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/overflow.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/pid.h>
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

#include "dijun_hmos_syscompat.h"

static int developer_mode = 1;
module_param(developer_mode, int, 0644);
MODULE_PARM_DESC(developer_mode,
		 "HarmonyOS /proc/dsmm/developer state (non-zero=true, 0=false)");

static int dsl_level = DIJUN_DSMM_DSL_DEFAULT_LEVEL;
module_param(dsl_level, int, 0644);
MODULE_PARM_DESC(dsl_level,
		 "HarmonyOS /proc/dsmm/dsl device_security_level (0..5, default 4=SL4)");

/*
 * /proc/hongmeng_version remains "1.9.3" by default to preserve existing aoco
 * contract tests; pass hm_version=1.13.0 at insmod time when needed.
 */
static char *hm_version = DIJUN_HM_VERSION_DEFAULT_VER;
module_param(hm_version, charp, 0444);
MODULE_PARM_DESC(hm_version,
		 "HarmonyOS /proc/hongmeng_version token (default 1.9.3, read-only)");

struct dijun_encaps_bucket {
	spinlock_t lock;
	struct hlist_head head;
};

/*
 * Immutable once published via hlist_add_head_rcu / hlist_replace_rcu so
 * lockless RCU readers never race with concurrent ioctl writers.
 */
struct dijun_encaps_kentry {
	struct hlist_node node;
	struct rcu_head rcu;
	struct pid *pid_ref;
	pid_t tgid;
	u64 start_time;
	u32 proc_type;
	u32 psl_level;
	u32 ulv_proc_flags;
	u32 version;
	struct dijun_encaps_parsed perms;
};

static struct dijun_encaps_bucket g_encaps_buckets[DIJUN_ENCAPS_HASH_BUCKETS];
static atomic_t g_encaps_entry_count = ATOMIC_INIT(0);

static DEFINE_SPINLOCK(g_container_lock);
static struct dijun_container_table g_container_tbl;

static struct proc_dir_entry *g_dsmm_dir;
static struct proc_dir_entry *g_dsmm_dev_ent;
static struct proc_dir_entry *g_dsmm_dsl_ent;
static struct proc_dir_entry *g_hm_version_ent;
static struct ctl_table_header *g_syscompat_sysctl_hdr;
static bool g_encaps_misc_registered;

/* -------------------------------------------------------------------------
 * Safe NUL-terminated user string copy without unexported strncpy_from_user.
 * Copies within page boundaries first so valid short strings immediately
 * preceding an unmapped PROT_NONE guard page never trigger spurious -EFAULT.
 * ------------------------------------------------------------------------- */
static int dijun_copy_ustr(char *dst, const char __user *src, size_t max_buf)
{
	size_t pos = 0U;

	if (!dst || max_buf == 0U)
		return -EINVAL;
	if (!src || !access_ok(src, 1U))
		return -EFAULT;

	while (pos < max_buf) {
		uintptr_t uaddr;
		size_t page_rem;
		size_t chunk = max_buf - pos;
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

		/* Sub-page fault (e.g. MTE tag mismatch or unmapped page): probe byte-wise */
		while (chunk > 0U && pos < max_buf) {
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

	dst[max_buf - 1U] = '\0';
	return -EINVAL;
}

/* -------------------------------------------------------------------------
 * RCU + spinlock_t PID + start_time process encaps table management
 * ------------------------------------------------------------------------- */
static void dijun_encaps_free_rcu(struct rcu_head *rcu)
{
	struct dijun_encaps_kentry *ent =
		container_of(rcu, struct dijun_encaps_kentry, rcu);

	if (ent->pid_ref)
		put_pid(ent->pid_ref);
	kfree(ent);
}

static void dijun_current_proc_identity(pid_t *out_tgid,
					u64 *out_start_time,
					struct pid **out_pid_obj)
{
	struct task_struct *leader = current->group_leader;

	*out_tgid = task_tgid_nr(current);
	*out_start_time = leader->start_time;
	if (out_pid_obj)
		*out_pid_obj = task_tgid(current);
}

static bool dijun_entry_is_stale_rcu(const struct dijun_encaps_kentry *ent)
{
	struct task_struct *t;

	if (!ent->pid_ref)
		return true;
	t = pid_task(ent->pid_ref, PIDTYPE_TGID);
	if (!t || !t->group_leader)
		return true;
	if (t->group_leader->start_time != ent->start_time)
		return true;
	return false;
}

static bool dijun_entry_matches_caller(const struct dijun_encaps_kentry *ent,
				       pid_t tgid,
				       u64 start_time,
				       const struct pid *caller_pid)
{
	return ent->tgid == tgid &&
	       ent->start_time == start_time &&
	       ent->pid_ref == caller_pid;
}

static void dijun_reap_stale_in_bucket_locked(struct dijun_encaps_bucket *b)
{
	struct dijun_encaps_kentry *pos;
	struct hlist_node *tmp;

	rcu_read_lock();
	hlist_for_each_entry_safe(pos, tmp, &b->head, node) {
		if (dijun_entry_is_stale_rcu(pos)) {
			hlist_del_rcu(&pos->node);
			atomic_dec(&g_encaps_entry_count);
			call_rcu(&pos->rcu, dijun_encaps_free_rcu);
		}
	}
	rcu_read_unlock();
}

static void dijun_reap_stale_all_buckets(void)
{
	unsigned int i;

	for (i = 0U; i < DIJUN_ENCAPS_HASH_BUCKETS; i++) {
		spin_lock(&g_encaps_buckets[i].lock);
		dijun_reap_stale_in_bucket_locked(&g_encaps_buckets[i]);
		spin_unlock(&g_encaps_buckets[i].lock);
	}
}

enum dijun_encaps_update_op {
	DIJUN_ENCAPS_UPD_PROC_TYPE = 1,
	DIJUN_ENCAPS_UPD_SYNC      = 2,
	DIJUN_ENCAPS_UPD_REPLACE   = 3,
	DIJUN_ENCAPS_UPD_MERGE     = 4,
	DIJUN_ENCAPS_UPD_SET_PSL   = 5,
	DIJUN_ENCAPS_UPD_ULV_FLAGS = 6,
};

/*
 * Resolve target PID (0 == current process, >0 == active PID in caller's PID
 * namespace) to its thread-group leader (tgid, start_time, +1 ref struct pid *).
 * Enforces liveness (!PF_EXITING) and cross-process UID / CAP_SYS_ADMIN check.
 */
static int dijun_resolve_target_proc(pid_t req_pid,
				     bool require_modify_perm,
				     pid_t *out_tgid,
				     u64 *out_start_time,
				     struct pid **out_pid_ref)
{
	struct pid *vp;
	struct pid *tgid_pid;
	struct task_struct *task;
	struct task_struct *leader;
	pid_t resolved_tgid;
	u64 resolved_start;

	if (req_pid < 0)
		return -EINVAL;

	if (req_pid == 0) {
		dijun_current_proc_identity(&resolved_tgid, &resolved_start, &tgid_pid);
		if (resolved_tgid <= 0 || !tgid_pid)
			return -ESRCH;
		*out_tgid = resolved_tgid;
		*out_start_time = resolved_start;
		*out_pid_ref = get_pid(tgid_pid);
		return 0;
	}

	rcu_read_lock();
	vp = find_vpid(req_pid);
	task = vp ? pid_task(vp, PIDTYPE_PID) : NULL;
	if (!task || (task->flags & PF_EXITING)) {
		rcu_read_unlock();
		return -ESRCH;
	}
	leader = task->group_leader;
	if (!leader || (leader->flags & PF_EXITING)) {
		rcu_read_unlock();
		return -ESRCH;
	}

	if (require_modify_perm && leader != current->group_leader) {
		const struct cred *tcred = __task_cred(leader);
		kuid_t ceuid = current_euid();
		kgid_t cegid = current_egid();
		bool same_cred =
			uid_eq(ceuid, tcred->uid) &&
			uid_eq(ceuid, tcred->euid) &&
			uid_eq(ceuid, tcred->suid) &&
			gid_eq(cegid, tcred->gid) &&
			gid_eq(cegid, tcred->egid) &&
			gid_eq(cegid, tcred->sgid);

		if (!same_cred && !capable(CAP_SYS_ADMIN)) {
			rcu_read_unlock();
			return -EPERM;
		}
	}

	resolved_tgid = task_tgid_nr(leader);
	resolved_start = leader->start_time;
	tgid_pid = get_pid(task_tgid(leader));
	rcu_read_unlock();

	if (resolved_tgid <= 0 || !tgid_pid) {
		if (tgid_pid)
			put_pid(tgid_pid);
		return -ESRCH;
	}

	*out_tgid = resolved_tgid;
	*out_start_time = resolved_start;
	*out_pid_ref = tgid_pid;
	return 0;
}

static int dijun_encaps_apply_target_update(
	pid_t tgid,
	u64 start_time,
	struct pid *target_pid,
	enum dijun_encaps_update_op op,
	u32 aux_u32,
	const struct dijun_encaps_parsed *parsed)
{
	struct dijun_encaps_bucket *b;
	struct dijun_encaps_kentry *new_ent;
	struct dijun_encaps_kentry *old_ent = NULL;
	struct dijun_encaps_kentry *pos;
	struct hlist_node *tmp;

	if (tgid <= 0 || !target_pid)
		return -ESRCH;

	b = &g_encaps_buckets[dijun_encaps_hash_tgid(tgid)];

	if (op == DIJUN_ENCAPS_UPD_SYNC) {
		spin_lock(&b->lock);
		dijun_reap_stale_in_bucket_locked(b);
		spin_unlock(&b->lock);
	}

	if (atomic_read(&g_encaps_entry_count) >= (int)DIJUN_ENCAPS_MAX_PROCS)
		dijun_reap_stale_all_buckets();

	new_ent = kzalloc(sizeof(*new_ent), GFP_KERNEL);
	if (!new_ent)
		return -ENOMEM;

	spin_lock(&b->lock);
	rcu_read_lock();
	hlist_for_each_entry_safe(pos, tmp, &b->head, node) {
		if (dijun_entry_matches_caller(pos, tgid, start_time, target_pid)) {
			old_ent = pos;
		} else if (dijun_entry_is_stale_rcu(pos)) {
			/* Evict stale exited entry without cross-namespace collision */
			hlist_del_rcu(&pos->node);
			atomic_dec(&g_encaps_entry_count);
			call_rcu(&pos->rcu, dijun_encaps_free_rcu);
		}
	}
	rcu_read_unlock();

	if (!old_ent) {
		if (op == DIJUN_ENCAPS_UPD_SYNC) {
			spin_unlock(&b->lock);
			kfree(new_ent);
			return 0;
		}
		if (!atomic_add_unless(&g_encaps_entry_count, 1,
				       (int)DIJUN_ENCAPS_MAX_PROCS)) {
			spin_unlock(&b->lock);
			kfree(new_ent);
			return -ENOSPC;
		}
	}

	new_ent->pid_ref = get_pid(target_pid);
	new_ent->tgid = tgid;
	new_ent->start_time = start_time;

	if (old_ent) {
		new_ent->proc_type = old_ent->proc_type;
		new_ent->psl_level = old_ent->psl_level;
		new_ent->ulv_proc_flags = old_ent->ulv_proc_flags;
		new_ent->version = old_ent->version + 1U;
		new_ent->perms = old_ent->perms;
	} else {
		new_ent->proc_type = DIJUN_ENCAPS_NO_SET_PROC;
		new_ent->psl_level = 0U;
		new_ent->ulv_proc_flags = 0U;
		new_ent->version = 1U;
	}

	switch (op) {
	case DIJUN_ENCAPS_UPD_PROC_TYPE:
		new_ent->proc_type = aux_u32;
		break;
	case DIJUN_ENCAPS_UPD_SYNC:
		break;
	case DIJUN_ENCAPS_UPD_REPLACE:
		if (parsed)
			new_ent->perms = *parsed;
		break;
	case DIJUN_ENCAPS_UPD_MERGE:
		if (parsed)
			dijun_encaps_merge_into(&new_ent->perms, parsed);
		break;
	case DIJUN_ENCAPS_UPD_SET_PSL:
		new_ent->psl_level = aux_u32;
		break;
	case DIJUN_ENCAPS_UPD_ULV_FLAGS:
		new_ent->ulv_proc_flags = aux_u32;
		break;
	}

	if (old_ent) {
		hlist_replace_rcu(&old_ent->node, &new_ent->node);
		call_rcu(&old_ent->rcu, dijun_encaps_free_rcu);
	} else {
		hlist_add_head_rcu(&new_ent->node, &b->head);
	}
	spin_unlock(&b->lock);
	return 0;
}

static int dijun_encaps_apply_update(enum dijun_encaps_update_op op,
				     u32 aux_u32,
				     const struct dijun_encaps_parsed *parsed)
{
	pid_t tgid = 0;
	u64 start_time = 0ULL;
	struct pid *caller_pid = NULL;

	dijun_current_proc_identity(&tgid, &start_time, &caller_pid);
	return dijun_encaps_apply_target_update(tgid, start_time, caller_pid,
						op, aux_u32, parsed);
}

/* -------------------------------------------------------------------------
 * 1. /proc/dsmm/developer & /proc/dsmm/dsl proc_ops
 * ------------------------------------------------------------------------- */
static int dijun_dsmm_dev_show(struct seq_file *m, void *v)
{
	int mode = READ_ONCE(developer_mode);

	(void)v;
	seq_puts(m, dijun_dsmm_developer_line(mode));
	return 0;
}

static int dijun_dsmm_dev_open(struct inode *inode, struct file *file)
{
	(void)inode;
	return single_open(file, dijun_dsmm_dev_show, NULL);
}

static const struct proc_ops g_dsmm_dev_pops = {
	.proc_open    = dijun_dsmm_dev_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int dijun_dsmm_dsl_show(struct seq_file *m, void *v)
{
	char line[64];
	int lvl = READ_ONCE(dsl_level);

	(void)v;
	if (dijun_dsmm_dsl_format(lvl, line, sizeof(line)) > 0U)
		seq_puts(m, line);
	return 0;
}

static int dijun_dsmm_dsl_open(struct inode *inode, struct file *file)
{
	(void)inode;
	return single_open(file, dijun_dsmm_dsl_show, NULL);
}

static const struct proc_ops g_dsmm_dsl_pops = {
	.proc_open    = dijun_dsmm_dsl_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* -------------------------------------------------------------------------
 * 2. /dev/encaps file_operations & miscdevice
 * ------------------------------------------------------------------------- */
static int dijun_encaps_open(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static long dijun_encaps_ioctl_assign_json(const char __user *ustr)
{
	char *kjson;
	struct dijun_encaps_parsed *parsed;
	int rc;

	kjson = kmalloc(DIJUN_ENCAPS_JSON_MAX_LEN, GFP_KERNEL);
	if (!kjson)
		return -ENOMEM;

	parsed = kzalloc(sizeof(*parsed), GFP_KERNEL);
	if (!parsed) {
		kfree(kjson);
		return -ENOMEM;
	}

	rc = dijun_copy_ustr(kjson, ustr, DIJUN_ENCAPS_JSON_MAX_LEN);
	if (rc == 0)
		rc = dijun_encaps_parse_json(kjson, parsed);
	if (rc == 0)
		rc = dijun_encaps_apply_update(DIJUN_ENCAPS_UPD_MERGE, 0U, parsed);

	kfree(parsed);
	kfree(kjson);
	return rc;
}

static long dijun_encaps_ioctl_assign_struct(const void __user *uarg)
{
	struct dijun_user_lv_encaps hdr;
	struct dijun_user_lv_encap *karr = NULL;
	struct dijun_encaps_parsed *parsed;
	size_t bytes;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&hdr, uarg, sizeof(hdr)) != 0UL)
		return -EFAULT;
	if (hdr.ulv_encaps_count > DIJUN_MAX_ENCAPS_COUNT)
		return -EINVAL;
	if (hdr.ulv_encaps_count > 0U && hdr.ulv_encaps_ptr == 0ULL)
		return -EFAULT;

	if (hdr.ulv_encaps_count > 0U) {
		bytes = (size_t)hdr.ulv_encaps_count * sizeof(*karr);
		karr = kmalloc(bytes, GFP_KERNEL);
		if (!karr)
			return -ENOMEM;
		if (copy_from_user(karr,
				   (const void __user *)(uintptr_t)hdr.ulv_encaps_ptr,
				   bytes) != 0UL) {
			kfree(karr);
			return -EFAULT;
		}
	}

	parsed = kzalloc(sizeof(*parsed), GFP_KERNEL);
	if (!parsed) {
		kfree(karr);
		return -ENOMEM;
	}

	rc = dijun_encaps_parse_ulv_array(karr, hdr.ulv_encaps_count, parsed);
	if (rc == 0)
		rc = dijun_encaps_apply_update(DIJUN_ENCAPS_UPD_REPLACE, 0U, parsed);

	kfree(parsed);
	kfree(karr);
	return rc;
}

static long dijun_encaps_ioctl_check(const char __user *uquery)
{
	char qbuf[DIJUN_ENCAPS_QUERY_MAX_LEN];
	pid_t tgid = 0;
	u64 start_time = 0ULL;
	struct pid *caller_pid = NULL;
	struct dijun_encaps_bucket *b;
	const struct dijun_encaps_kentry *pos;
	bool stale_seen = false;
	int rc;

	rc = dijun_copy_ustr(qbuf, uquery, sizeof(qbuf));
	if (rc != 0)
		return rc;

	/* Validate query syntax and key before RCU lookup */
	rc = dijun_encaps_eval_check_query(NULL, qbuf);
	if (rc < 0)
		return rc;

	dijun_current_proc_identity(&tgid, &start_time, &caller_pid);
	b = &g_encaps_buckets[dijun_encaps_hash_tgid(tgid)];

	rc = 0;
	rcu_read_lock();
	hlist_for_each_entry_rcu(pos, &b->head, node) {
		if (dijun_entry_matches_caller(pos, tgid, start_time, caller_pid)) {
			rc = dijun_encaps_eval_check_query(&pos->perms, qbuf);
			break;
		}
		if (dijun_entry_is_stale_rcu(pos))
			stale_seen = true;
	}
	rcu_read_unlock();

	if (stale_seen) {
		spin_lock(&b->lock);
		dijun_reap_stale_in_bucket_locked(b);
		spin_unlock(&b->lock);
	}
	return rc;
}

static long dijun_encaps_ioctl_get(char __user *ubuf)
{
	char kkey[DIJUN_ENCAPS_IOBUF_LEN];
	char kout[DIJUN_ENCAPS_IOBUF_LEN];
	pid_t tgid = 0;
	u64 start_time = 0ULL;
	struct pid *caller_pid = NULL;
	struct dijun_encaps_bucket *b;
	const struct dijun_encaps_kentry *pos;
	bool stale_seen = false;
	int rc;

	memset(kout, 0, sizeof(kout));
	rc = dijun_copy_ustr(kkey, ubuf, sizeof(kkey));
	if (rc != 0)
		return rc;
	if (dijun_encaps_lookup_key(kkey) == 0U)
		return -EINVAL;

	dijun_current_proc_identity(&tgid, &start_time, &caller_pid);
	b = &g_encaps_buckets[dijun_encaps_hash_tgid(tgid)];

	rc = -ENOENT;
	rcu_read_lock();
	hlist_for_each_entry_rcu(pos, &b->head, node) {
		if (dijun_entry_matches_caller(pos, tgid, start_time, caller_pid)) {
			rc = dijun_encaps_eval_get_query(&pos->perms, kkey,
							 kout, sizeof(kout));
			break;
		}
		if (dijun_entry_is_stale_rcu(pos))
			stale_seen = true;
	}
	rcu_read_unlock();

	if (stale_seen) {
		spin_lock(&b->lock);
		dijun_reap_stale_in_bucket_locked(b);
		spin_unlock(&b->lock);
	}

	if (rc == 0) {
		size_t out_len = strlen(kout) + 1U;

		if (copy_to_user(ubuf, kout, out_len) != 0UL)
			return -EFAULT;
	}
	return rc;
}

static long dijun_encaps_ioctl_get_psl(const void __user *uarg)
{
	pid_t req_pid = 0;
	pid_t tgid = 0;
	u64 start_time = 0ULL;
	struct pid *pid_ref = NULL;
	struct dijun_encaps_bucket *b;
	const struct dijun_encaps_kentry *pos;
	bool stale_seen = false;
	long psl = 0L;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&req_pid, uarg, sizeof(req_pid)) != 0UL)
		return -EFAULT;

	rc = dijun_resolve_target_proc(req_pid, false, &tgid, &start_time, &pid_ref);
	if (rc != 0)
		return rc;

	b = &g_encaps_buckets[dijun_encaps_hash_tgid(tgid)];
	rcu_read_lock();
	hlist_for_each_entry_rcu(pos, &b->head, node) {
		if (dijun_entry_matches_caller(pos, tgid, start_time, pid_ref)) {
			psl = (long)pos->psl_level;
			break;
		}
		if (dijun_entry_is_stale_rcu(pos))
			stale_seen = true;
	}
	rcu_read_unlock();

	if (stale_seen) {
		spin_lock(&b->lock);
		dijun_reap_stale_in_bucket_locked(b);
		spin_unlock(&b->lock);
	}

	put_pid(pid_ref);
	return psl;
}

static long dijun_encaps_ioctl_set_psl(const void __user *uarg)
{
	pid_t req_pid = 0;
	pid_t tgid = 0;
	u64 start_time = 0ULL;
	struct pid *pid_ref = NULL;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&req_pid, uarg, sizeof(req_pid)) != 0UL)
		return -EFAULT;

	rc = dijun_resolve_target_proc(req_pid, true, &tgid, &start_time, &pid_ref);
	if (rc != 0)
		return rc;

	rc = dijun_encaps_apply_target_update(tgid, start_time, pid_ref,
					      DIJUN_ENCAPS_UPD_SET_PSL,
					      DIJUN_ENCAPS_PSL_ASSIGNED_LEVEL, NULL);
	put_pid(pid_ref);
	return rc;
}

static long dijun_encaps_ioctl_assign_proc_common(const char __user *ustr,
						  u32 str_len,
						  pid_t req_pid)
{
	pid_t tgid = 0;
	u64 start_time = 0ULL;
	struct pid *pid_ref = NULL;
	char *kjson;
	struct dijun_encaps_parsed *parsed;
	int rc;

	if (!ustr)
		return -EFAULT;
	if (str_len == 0U || str_len >= DIJUN_ENCAPS_JSON_MAX_LEN)
		return -EINVAL;
	if (req_pid < 0)
		return -EINVAL;

	rc = dijun_resolve_target_proc(req_pid, true, &tgid, &start_time, &pid_ref);
	if (rc != 0)
		return rc;

	kjson = kmalloc((size_t)str_len + 1U, GFP_KERNEL);
	if (!kjson) {
		put_pid(pid_ref);
		return -ENOMEM;
	}

	parsed = kzalloc(sizeof(*parsed), GFP_KERNEL);
	if (!parsed) {
		kfree(kjson);
		put_pid(pid_ref);
		return -ENOMEM;
	}

	if (copy_from_user(kjson, ustr, str_len) != 0UL) {
		rc = -EFAULT;
		goto out;
	}
	if (memchr(kjson, '\0', str_len) != NULL) {
		rc = -EINVAL;
		goto out;
	}
	kjson[str_len] = '\0';

	rc = dijun_encaps_parse_json(kjson, parsed);
	if (rc == 0) {
		rc = dijun_encaps_apply_target_update(tgid, start_time, pid_ref,
						      DIJUN_ENCAPS_UPD_MERGE,
						      0U, parsed);
	}

out:
	kfree(parsed);
	kfree(kjson);
	put_pid(pid_ref);
	return rc;
}

static long dijun_encaps_ioctl_assign_proc_64(const void __user *uarg)
{
	struct encaps_info info;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&info, uarg, sizeof(info)) != 0UL)
		return -EFAULT;
	return dijun_encaps_ioctl_assign_proc_common(info.encaps_str,
						     info.str_len,
						     info.pid);
}

static long dijun_encaps_ioctl_assign_proc_compat(const void __user *uarg)
{
	struct dijun_compat_encaps_info cinfo;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&cinfo, uarg, sizeof(cinfo)) != 0UL)
		return -EFAULT;
	if (cinfo.encaps_str == 0U)
		return -EFAULT;
	return dijun_encaps_ioctl_assign_proc_common(
		(const char __user *)compat_ptr(cinfo.encaps_str),
		cinfo.str_len,
		(pid_t)cinfo.pid);
}

static long dijun_encaps_ioctl_set_ulv_proc_type(const void __user *uarg)
{
	u32 ulv_flags = 0U;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&ulv_flags, uarg, sizeof(ulv_flags)) != 0UL)
		return -EFAULT;
	rc = dijun_encaps_validate_ulv_proc_flags(ulv_flags);
	if (rc != 0)
		return rc;
	return dijun_encaps_apply_update(DIJUN_ENCAPS_UPD_ULV_FLAGS, ulv_flags, NULL);
}

static long dijun_encaps_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)(uintptr_t)arg;

	(void)file;
	switch (cmd) {
	case GET_PSL_CMD:
		return dijun_encaps_ioctl_get_psl(uarg);
	case SET_PSL_CMD:
		return dijun_encaps_ioctl_set_psl(uarg);
	case ASSIGN_PROC_ENCAPS_CMD:
		return dijun_encaps_ioctl_assign_proc_64(uarg);
	case ASSIGN_PROC_ENCAPS_COMPAT_CMD:
		return dijun_encaps_ioctl_assign_proc_compat(uarg);
	case SET_PROC_TYPE_CMD: {
		u32 proc_type = 0U;

		if (!uarg)
			return -EFAULT;
		if (copy_from_user(&proc_type, uarg, sizeof(proc_type)) != 0UL)
			return -EFAULT;
		if (proc_type == DIJUN_ENCAPS_UNKNOWN_PROC ||
		    proc_type > DIJUN_ENCAPS_MAX_PROC_TYPE)
			return -EINVAL;
		return dijun_encaps_apply_update(DIJUN_ENCAPS_UPD_PROC_TYPE,
						 proc_type, NULL);
	}
	case SYNC_ENCAPS_CMD:
		return dijun_encaps_apply_update(DIJUN_ENCAPS_UPD_SYNC, 0U, NULL);
	case ASSIGN_ENCAPS_CMD:
		return dijun_encaps_ioctl_assign_json((const char __user *)uarg);
	case CHECK_ENCAPS_TEST_CMD:
		return dijun_encaps_ioctl_check((const char __user *)uarg);
	case GET_ENCAPS_TEST_CMD:
		return dijun_encaps_ioctl_get((char __user *)uarg);
	case ASSIGN_ENCAPS_STRUCT_CMD:
		return dijun_encaps_ioctl_assign_struct(uarg);
	case SET_ULV_PROC_TYPE_CMD:
		return dijun_encaps_ioctl_set_ulv_proc_type(uarg);
	default:
		return -ENOTTY;
	}
}

static long dijun_encaps_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_encaps_ioctl(file, cmd, (unsigned long)compat_ptr((compat_uptr_t)arg));
}

static const struct file_operations g_encaps_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_encaps_open,
	.unlocked_ioctl = dijun_encaps_ioctl,
	.compat_ioctl   = dijun_encaps_compat_ioctl,
};

static struct miscdevice g_encaps_misc = {
	.minor = DEV_ENCAPS_PROC_TYPE_MINOR,
	.name  = "encaps",
	.fops  = &g_encaps_fops,
	.mode  = 0666,
};

/* -------------------------------------------------------------------------
 * 3. Native container (aoco) handshake 3 nodes:
 *    - /proc/hongmeng_version (seq_file + ioctl 0x4400)
 *    - /proc/sys/kernel/container_info (sysctl)
 *    - /proc/sys/kernel/hw_futex_pi_enabled (sysctl)
 * ------------------------------------------------------------------------- */
static int dijun_hm_version_show(struct seq_file *m, void *v)
{
	char buf[128];

	(void)v;
	if (dijun_hm_version_format(hm_version, UTS_RELEASE, buf, sizeof(buf)) > 0U)
		seq_puts(m, buf);
	else
		seq_puts(m, DIJUN_HM_VERSION_DEFAULT_STR);
	return 0;
}

static int dijun_hm_version_open(struct inode *inode, struct file *file)
{
	(void)inode;
	return single_open(file, dijun_hm_version_show, NULL);
}

static long dijun_hm_version_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	(void)file;
	(void)arg;
	if (cmd == DIJUN_HM_VERSION_IOCTL_CHECK)
		return 0;
	return -ENOTTY;
}

static const struct proc_ops g_hm_version_pops = {
	.proc_open         = dijun_hm_version_open,
	.proc_read         = seq_read,
	.proc_lseek        = seq_lseek,
	.proc_release      = single_release,
	.proc_ioctl        = dijun_hm_version_ioctl,
	.proc_compat_ioctl = dijun_hm_version_ioctl,
};

static int dijun_sysctl_emit_kbuf(const char *src, size_t src_len,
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

static int dijun_sysctl_container_info(const struct ctl_table *ctl, int write,
				       void *buffer, size_t *lenp, loff_t *ppos)
{
	char *fmt_buf;
	size_t flen;
	int rc = 0;

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char kline[160];
		size_t wlen = *lenp;
		loff_t next_pos;

		if (wlen == 0U || wlen >= sizeof(kline) ||
		    *ppos < 0 || check_add_overflow(*ppos, (loff_t)wlen, &next_pos))
			return -EINVAL;
		memcpy(kline, buffer, wlen);
		if (memchr(kline, '\0', wlen) != NULL)
			return -EINVAL;
		kline[wlen] = '\0';

		spin_lock(&g_container_lock);
		rc = dijun_container_info_write(&g_container_tbl, kline);
		spin_unlock(&g_container_lock);
		if (rc == 0)
			*ppos = next_pos;
		return rc;
	}

	fmt_buf = kmalloc(1536U, GFP_KERNEL);
	if (!fmt_buf)
		return -ENOMEM;

	spin_lock(&g_container_lock);
	flen = dijun_container_info_format(&g_container_tbl, fmt_buf, 1536U);
	spin_unlock(&g_container_lock);

	rc = dijun_sysctl_emit_kbuf(fmt_buf, flen, buffer, lenp, ppos);
	kfree(fmt_buf);
	return rc;
}

static int dijun_sysctl_hw_futex_pi(const struct ctl_table *ctl, int write,
				    void *buffer, size_t *lenp, loff_t *ppos)
{
	const int supported = IS_ENABLED(CONFIG_FUTEX_PI) ? 1 : 0;
	char out[4];

	(void)ctl;
	if (!buffer || !lenp || !ppos)
		return -EINVAL;

	if (write) {
		char wbuf[16];
		size_t wlen = *lenp;
		size_t idx = 0U;
		uint32_t req = 0U;
		size_t start;
		loff_t next_pos;

		if (wlen == 0U || wlen >= sizeof(wbuf) ||
		    *ppos < 0 || check_add_overflow(*ppos, (loff_t)wlen, &next_pos))
			return -EINVAL;
		memcpy(wbuf, buffer, wlen);
		if (memchr(wbuf, '\0', wlen) != NULL)
			return -EINVAL;
		wbuf[wlen] = '\0';

		dijun_syscompat_skip_ws(wbuf, &idx);
		start = idx;
		while (wbuf[idx] >= '0' && wbuf[idx] <= '9')
			idx++;
		if (dijun_encaps_parse_u32_token(wbuf + start, idx - start, &req) != 0)
			return -EINVAL;
		dijun_syscompat_skip_ws(wbuf, &idx);
		if (wbuf[idx] != '\0')
			return -EINVAL;

		/* Strictly reflect true kernel CONFIG_FUTEX_PI capability */
		if (req != (uint32_t)supported)
			return -EINVAL;
		*ppos = next_pos;
		return 0;
	}

	out[0] = (char)('0' + supported);
	out[1] = '\n';
	out[2] = '\0';
	return dijun_sysctl_emit_kbuf(out, 2U, buffer, lenp, ppos);
}

static const struct ctl_table g_syscompat_kern_table[] = {
	{
		.procname     = "container_info",
		.maxlen       = 1536,
		.mode         = 0644,
		.proc_handler = dijun_sysctl_container_info,
	},
	{
		.procname     = "hw_futex_pi_enabled",
		.maxlen       = sizeof(int),
		.mode         = 0644,
		.proc_handler = dijun_sysctl_hw_futex_pi,
	},
};

/* -------------------------------------------------------------------------
 * Module init & exit (100% reversible cleanup + rcu_barrier drain)
 * ------------------------------------------------------------------------- */
static void dijun_syscompat_drain_all_entries(void)
{
	unsigned int i;
	struct dijun_encaps_kentry *pos;
	struct hlist_node *tmp;

	for (i = 0U; i < DIJUN_ENCAPS_HASH_BUCKETS; i++) {
		spin_lock(&g_encaps_buckets[i].lock);
		hlist_for_each_entry_safe(pos, tmp, &g_encaps_buckets[i].head, node) {
			hlist_del_rcu(&pos->node);
			atomic_dec(&g_encaps_entry_count);
			call_rcu(&pos->rcu, dijun_encaps_free_rcu);
		}
		spin_unlock(&g_encaps_buckets[i].lock);
	}
	rcu_barrier();
}

static int __init dijun_hmos_syscompat_init(void)
{
	unsigned int i;
	int rc;

	for (i = 0U; i < DIJUN_ENCAPS_HASH_BUCKETS; i++) {
		spin_lock_init(&g_encaps_buckets[i].lock);
		INIT_HLIST_HEAD(&g_encaps_buckets[i].head);
	}
	memset(&g_container_tbl, 0, sizeof(g_container_tbl));

	g_dsmm_dir = proc_mkdir("dsmm", NULL);
	if (!g_dsmm_dir)
		return -ENOMEM;

	g_dsmm_dev_ent = proc_create("developer", 0444, g_dsmm_dir, &g_dsmm_dev_pops);
	if (!g_dsmm_dev_ent) {
		rc = -ENOMEM;
		goto err_rm_dsmm;
	}

	g_dsmm_dsl_ent = proc_create("dsl", 0444, g_dsmm_dir, &g_dsmm_dsl_pops);
	if (!g_dsmm_dsl_ent) {
		rc = -ENOMEM;
		goto err_rm_dsmm;
	}

	g_hm_version_ent = proc_create("hongmeng_version", 0444, NULL, &g_hm_version_pops);
	if (!g_hm_version_ent) {
		rc = -ENOMEM;
		goto err_rm_dsmm;
	}

	g_syscompat_sysctl_hdr = register_sysctl("kernel", g_syscompat_kern_table);
	if (!g_syscompat_sysctl_hdr) {
		rc = -ENOMEM;
		goto err_rm_hm_ver;
	}

	g_encaps_misc.minor = DEV_ENCAPS_PROC_TYPE_MINOR;
	rc = misc_register(&g_encaps_misc);
	if (rc == -EBUSY) {
		g_encaps_misc.minor = MISC_DYNAMIC_MINOR;
		rc = misc_register(&g_encaps_misc);
	}
	if (rc != 0)
		goto err_unreg_sysctl;

	g_encaps_misc_registered = true;
	pr_info("dijun_hmos_syscompat: loaded (dev_mode=%d, dsl=%d, encaps_minor=%d, futex_pi=%d)\n",
		READ_ONCE(developer_mode), READ_ONCE(dsl_level),
		g_encaps_misc.minor, IS_ENABLED(CONFIG_FUTEX_PI) ? 1 : 0);
	return 0;

err_unreg_sysctl:
	unregister_sysctl_table(g_syscompat_sysctl_hdr);
	g_syscompat_sysctl_hdr = NULL;
err_rm_hm_ver:
	proc_remove(g_hm_version_ent);
	g_hm_version_ent = NULL;
err_rm_dsmm:
	proc_remove(g_dsmm_dir);
	g_dsmm_dsl_ent = NULL;
	g_dsmm_dev_ent = NULL;
	g_dsmm_dir = NULL;
	return rc;
}

static void __exit dijun_hmos_syscompat_exit(void)
{
	if (g_encaps_misc_registered) {
		misc_deregister(&g_encaps_misc);
		g_encaps_misc_registered = false;
	}
	if (g_syscompat_sysctl_hdr) {
		unregister_sysctl_table(g_syscompat_sysctl_hdr);
		g_syscompat_sysctl_hdr = NULL;
	}
	if (g_hm_version_ent) {
		proc_remove(g_hm_version_ent);
		g_hm_version_ent = NULL;
	}
	if (g_dsmm_dir) {
		proc_remove(g_dsmm_dir);
		g_dsmm_dsl_ent = NULL;
		g_dsmm_dev_ent = NULL;
		g_dsmm_dir = NULL;
	}
	dijun_syscompat_drain_all_entries();
	pr_info("dijun_hmos_syscompat: unloaded cleanly\n");
}

module_init(dijun_hmos_syscompat_init);
module_exit(dijun_hmos_syscompat_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("HarmonyOS NEXT 7.0 early-boot dsmm, /dev/encaps, and aoco handshake module");
MODULE_VERSION("1.1-opt4");
