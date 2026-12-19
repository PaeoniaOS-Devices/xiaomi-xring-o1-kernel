// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_xpm_codesign.c - HarmonyOS NEXT 7.0 Executable Permission Manager
 * (/dev/xpm, xpm_mode, jitfort_mode) and Code Signature Certificate Chain /
 * Verity Keyring Manager (/dev/code_sign) Companion Kernel Module for
 * Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Design & KMI Isolation Guarantees:
 *   1. Uses MISC_DYNAMIC_MINOR for both "/dev/xpm" and "/dev/code_sign" so
 *      devtmpfs creates nodes matching donor .115 file_contexts (dev_xpm,
 *      dev_code_sign) with zero minor-0x20 collision against /dev/encaps.
 *   2. Registers /proc/sys/kernel/xpm/xpm_mode (0..5, key_enable.cfg writes 5)
 *      and /proc/sys/kernel/jitfort/jitfort_mode (0..1, key_enable.cfg writes 1).
 *   3. Tracks per-process XPM regions, ownerid, api_version, and jitfort state
 *      in a 64-bucket RCU + spinlock_t copy-on-write hash table keyed by
 *      (tgid, group_leader->start_time, struct pid *ref) with zero task_struct
 *      modification and automatic stale-entry reaping.
 *   4. Validates all X.509 DER inputs via strict canonical ASN.1 DER parsing
 *      (SEQUENCE 0x30 bounds, non-empty Issuer & Subject RDNs, <=16 KiB cap),
 *      computes SHA-256 fingerprints via vmlinux sha256(), bridges valid X.509
 *      certificates into a dedicated ".hmos_code_sign" kernel keyring via
 *      keyring_alloc() + x509_load_certificate_list(), and maintains an RCU
 *      certificate/AFU/quota table with 100% clean drain on rmmod.
 */
#include <crypto/sha2.h>
#include <keys/asymmetric-type.h>
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/key.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sysctl.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "dijun_hmos_xpm_codesign.h"

static int xpm_mode_default = DIJUN_XPM_MODE_PERMISSIVE;
module_param(xpm_mode_default, int, 0644);
MODULE_PARM_DESC(xpm_mode_default,
		 "Initial /proc/sys/kernel/xpm/xpm_mode (0..5, key_enable.cfg sets 5)");

static int jitfort_mode_default = DIJUN_JITFORT_MODE_OFF;
module_param(jitfort_mode_default, int, 0644);
MODULE_PARM_DESC(jitfort_mode_default,
		 "Initial /proc/sys/kernel/jitfort/jitfort_mode (0..1, key_enable.cfg sets 1)");

static int enp_device_default = 1;
module_param(enp_device_default, int, 0644);
MODULE_PARM_DESC(enp_device_default,
		 "Initial enterprise resign device flag (0=disabled, 1=enabled)");

/* -------------------------------------------------------------------------
 * 1. Global sysctl & policy state
 * ------------------------------------------------------------------------- */
static atomic_t g_xpm_mode = ATOMIC_INIT(DIJUN_XPM_MODE_PERMISSIVE);
static atomic_t g_jitfort_mode = ATOMIC_INIT(DIJUN_JITFORT_MODE_OFF);
static atomic_t g_enp_device_flag = ATOMIC_INIT(1);
static DEFINE_MUTEX(g_sysctl_mutex);

static int g_sysctl_zero;
static int g_sysctl_one = DIJUN_JITFORT_MODE_MAX;
static int g_sysctl_five = DIJUN_XPM_MODE_MAX;

struct dijun_jitfort_wl_rcu {
	struct rcu_head rcu;
	u32 count;
	u64 ownerids[MAX_JITFORT_WHITELIST_SIZE];
};

static DEFINE_SPINLOCK(g_xpm_policy_lock);
static struct dijun_jitfort_wl_rcu __rcu *g_jitfort_wl;
static struct ro_seal_cmd_info g_ro_seal_cfg;
static bool g_ro_seal_configured;

static void dijun_wl_free_rcu(struct rcu_head *rcu)
{
	struct dijun_jitfort_wl_rcu *wl =
		container_of(rcu, struct dijun_jitfort_wl_rcu, rcu);

	kfree(wl);
}

/* -------------------------------------------------------------------------
 * 2. Per-process XPM RCU + spinlock_t COW hash table
 * ------------------------------------------------------------------------- */
struct dijun_xpm_bucket {
	spinlock_t lock;
	struct hlist_head head;
};

struct dijun_xpm_kentry {
	struct hlist_node node;
	struct rcu_head rcu;
	struct pid *pid_ref;
	pid_t tgid;
	u64 start_time;
	struct dijun_xpm_proc_state state;
};

static struct dijun_xpm_bucket g_xpm_buckets[DIJUN_XPM_HASH_BUCKETS];
static atomic_t g_xpm_proc_count = ATOMIC_INIT(0);

static void dijun_xpm_free_rcu(struct rcu_head *rcu)
{
	struct dijun_xpm_kentry *ent =
		container_of(rcu, struct dijun_xpm_kentry, rcu);

	if (ent->pid_ref)
		put_pid(ent->pid_ref);
	kfree(ent);
}

static bool dijun_xpm_entry_stale_rcu(const struct dijun_xpm_kentry *ent)
{
	struct task_struct *t;

	if (!ent->pid_ref)
		return true;
	t = pid_task(ent->pid_ref, PIDTYPE_TGID);
	if (!t || !t->group_leader || (t->flags & PF_EXITING))
		return true;
	if (t->group_leader->start_time != ent->start_time)
		return true;
	return false;
}

static bool dijun_xpm_entry_matches(const struct dijun_xpm_kentry *ent,
				    pid_t tgid,
				    u64 start_time,
				    const struct pid *pid_obj)
{
	return ent->tgid == tgid &&
	       ent->start_time == start_time &&
	       ent->pid_ref == pid_obj;
}

static void dijun_xpm_reap_bucket_locked(struct dijun_xpm_bucket *b)
{
	struct dijun_xpm_kentry *pos;
	struct hlist_node *tmp;

	rcu_read_lock();
	hlist_for_each_entry_safe(pos, tmp, &b->head, node) {
		if (dijun_xpm_entry_stale_rcu(pos)) {
			hlist_del_rcu(&pos->node);
			atomic_dec(&g_xpm_proc_count);
			call_rcu(&pos->rcu, dijun_xpm_free_rcu);
		}
	}
	rcu_read_unlock();
}

static void dijun_xpm_reap_all_buckets(void)
{
	unsigned int i;

	for (i = 0U; i < DIJUN_XPM_HASH_BUCKETS; i++) {
		spin_lock(&g_xpm_buckets[i].lock);
		dijun_xpm_reap_bucket_locked(&g_xpm_buckets[i]);
		spin_unlock(&g_xpm_buckets[i].lock);
	}
}

enum dijun_xpm_upd_op {
	DIJUN_XPM_OP_SET_REGION = 1,
	DIJUN_XPM_OP_SET_OWNERID = 2,
	DIJUN_XPM_OP_JITFORT_ENABLE = 3,
	DIJUN_XPM_OP_JITFORT_DISABLE = 4,
	DIJUN_XPM_OP_SET_APP_DIST = 5,
};

struct dijun_xpm_upd_args {
	enum dijun_xpm_upd_op op;
	u64 addr_base;
	u64 length;
	u64 user_va_limit;
	u32 id_type;
	u32 api_version;
	u64 jitfort_param;
	const char *ownerid;
	const struct xpm_app_dist_info_s *app_dist;
};

static int dijun_xpm_update_identity(pid_t tgid,
				     u64 start_time,
				     struct pid *target_pid,
				     const struct dijun_xpm_upd_args *args)
{
	struct dijun_xpm_bucket *b;
	struct dijun_xpm_kentry *new_ent;
	struct dijun_xpm_kentry *old_ent = NULL;
	struct dijun_xpm_kentry *pos;
	int rc = 0;

	if (!target_pid || tgid <= 0)
		return -ESRCH;

	new_ent = kzalloc(sizeof(*new_ent), GFP_KERNEL);
	if (!new_ent)
		return -ENOMEM;

	b = &g_xpm_buckets[dijun_hash_u64_bucket((u64)(u32)tgid, DIJUN_XPM_HASH_BITS)];

	if (atomic_read(&g_xpm_proc_count) >= (int)DIJUN_XPM_MAX_TRACKED_PROCS)
		dijun_xpm_reap_all_buckets();

	spin_lock(&b->lock);
	dijun_xpm_reap_bucket_locked(b);

	hlist_for_each_entry(pos, &b->head, node) {
		if (dijun_xpm_entry_matches(pos, tgid, start_time, target_pid)) {
			old_ent = pos;
			break;
		}
	}

	if (!old_ent &&
	    atomic_read(&g_xpm_proc_count) >= (int)DIJUN_XPM_MAX_TRACKED_PROCS) {
		spin_unlock(&b->lock);
		kfree(new_ent);
		return -ENOSPC;
	}

	if (old_ent)
		new_ent->state = old_ent->state;

	switch (args->op) {
	case DIJUN_XPM_OP_SET_REGION:
		rc = dijun_xpm_apply_region(&new_ent->state,
					    args->addr_base,
					    args->length,
					    args->api_version,
					    args->user_va_limit);
		break;
	case DIJUN_XPM_OP_SET_OWNERID:
		rc = dijun_xpm_apply_ownerid(&new_ent->state,
					     args->id_type,
					     args->ownerid,
					     args->api_version);
		break;
	case DIJUN_XPM_OP_JITFORT_ENABLE:
		new_ent->state.jitfort_enabled = true;
		new_ent->state.jitfort_param = args->jitfort_param;
		break;
	case DIJUN_XPM_OP_JITFORT_DISABLE:
		new_ent->state.jitfort_enabled = false;
		new_ent->state.jitfort_param = args->jitfort_param;
		break;
	case DIJUN_XPM_OP_SET_APP_DIST:
		rc = dijun_xpm_apply_app_dist(&new_ent->state, args->app_dist);
		break;
	default:
		rc = -EINVAL;
		break;
	}

	if (rc != 0) {
		spin_unlock(&b->lock);
		kfree(new_ent);
		return rc;
	}

	if (!old_ent &&
	    !atomic_add_unless(&g_xpm_proc_count, 1,
			       (int)DIJUN_XPM_MAX_TRACKED_PROCS)) {
		spin_unlock(&b->lock);
		kfree(new_ent);
		return -ENOSPC;
	}

	new_ent->tgid = tgid;
	new_ent->start_time = start_time;
	new_ent->pid_ref = get_pid(target_pid);

	if (old_ent) {
		hlist_replace_rcu(&old_ent->node, &new_ent->node);
		call_rcu(&old_ent->rcu, dijun_xpm_free_rcu);
	} else {
		hlist_add_head_rcu(&new_ent->node, &b->head);
	}
	spin_unlock(&b->lock);
	return 0;
}

static int dijun_xpm_update_current(const struct dijun_xpm_upd_args *args)
{
	struct task_struct *leader = current->group_leader;
	pid_t tgid = task_tgid_nr(current);
	u64 start_time = leader->start_time;
	struct pid *pid_obj = task_tgid(current);

	if (!current->mm)
		return -EINVAL;
	return dijun_xpm_update_identity(tgid, start_time, pid_obj, args);
}

/* -------------------------------------------------------------------------
 * 3. /dev/xpm ioctl implementation (commands 1..8)
 * ------------------------------------------------------------------------- */
static long dijun_xpm_ioctl_region_or_owner(unsigned int cmd,
					    const void __user *uarg)
{
	struct xpm_region_info_s info;
	struct dijun_xpm_upd_args upd;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&info, uarg, sizeof(info)) != 0UL)
		return -EFAULT;

	memset(&upd, 0, sizeof(upd));
	upd.user_va_limit = (u64)TASK_SIZE;
	upd.api_version = info.api_version;

	if (cmd == SET_XPM_REGION_CMD) {
		rc = dijun_xpm_validate_region((u64)info.addr_base,
					       (u64)info.length,
					       upd.user_va_limit, NULL);
		if (rc != 0)
			return rc;
		upd.op = DIJUN_XPM_OP_SET_REGION;
		upd.addr_base = (u64)info.addr_base;
		upd.length = (u64)info.length;
	} else {
		rc = dijun_xpm_validate_ownerid_fields(info.id_type,
						       info.ownerid);
		if (rc != 0)
			return rc;
		upd.op = DIJUN_XPM_OP_SET_OWNERID;
		upd.id_type = info.id_type;
		upd.ownerid = info.ownerid;
	}
	return dijun_xpm_update_current(&upd);
}

static long dijun_xpm_ioctl_jitfort_toggle(bool enable, unsigned long arg)
{
	enum dijun_xpm_jitfort_arg_kind kind = DIJUN_XPM_JITFORT_ARG_SCALAR;
	unsigned long jparam = 0UL;
	struct dijun_xpm_upd_args upd;
	int rc;

	BUILD_BUG_ON(PAGE_SIZE != DIJUN_XPM_PAGE_SIZE);

	rc = dijun_xpm_classify_jitfort_arg((u64)arg, &kind);
	if (rc != 0)
		return rc;

	if (kind == DIJUN_XPM_JITFORT_ARG_SCALAR) {
		jparam = arg;
	} else {
		const void __user *uarg = (const void __user *)(uintptr_t)arg;

		if (copy_from_user(&jparam, uarg, sizeof(jparam)) != 0UL)
			return -EFAULT;
		rc = dijun_xpm_validate_jitfort_val((u64)jparam);
		if (rc != 0)
			return rc;
	}

	memset(&upd, 0, sizeof(upd));
	upd.op = enable ? DIJUN_XPM_OP_JITFORT_ENABLE : DIJUN_XPM_OP_JITFORT_DISABLE;
	upd.jitfort_param = (u64)jparam;
	return dijun_xpm_update_current(&upd);
}

static long dijun_xpm_ioctl_app_dist(const void __user *uarg)
{
	struct xpm_app_dist_info_s dinfo;
	struct dijun_xpm_upd_args upd;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&dinfo, uarg, sizeof(dinfo)) != 0UL)
		return -EFAULT;

	rc = dijun_xpm_validate_app_dist(&dinfo);
	if (rc != 0)
		return rc;

	memset(&upd, 0, sizeof(upd));
	upd.op = DIJUN_XPM_OP_SET_APP_DIST;
	upd.app_dist = &dinfo;
	return dijun_xpm_update_current(&upd);
}

static long dijun_xpm_ioctl_proc_ownerid(const void __user *uarg)
{
	struct xpm_ownerid_info_s oinfo;
	struct dijun_xpm_upd_args upd;
	struct pid *vpid;
	struct pid *tgid_ref = NULL;
	struct task_struct *target;
	pid_t tgid = 0;
	u64 start_time = 0ULL;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&oinfo, uarg, sizeof(oinfo)) != 0UL)
		return -EFAULT;
	if (oinfo.pid == 0U || oinfo.pid > (u32)INT_MAX)
		return -EINVAL;

	rc = dijun_xpm_validate_ownerid_fields(oinfo.id_type, oinfo.ownerid);
	if (rc != 0)
		return rc;

	rcu_read_lock();
	vpid = find_vpid((pid_t)oinfo.pid);
	target = vpid ? pid_task(vpid, PIDTYPE_PID) : NULL;
	if (target && !(target->flags & PF_EXITING) && READ_ONCE(target->mm)) {
		struct task_struct *leader = target->group_leader;

		if (leader && !(leader->flags & PF_EXITING)) {
			if (leader != current->group_leader) {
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
			tgid = task_tgid_nr(leader);
			start_time = leader->start_time;
			if (tgid > 0)
				tgid_ref = get_pid(task_tgid(leader));
		}
	}
	rcu_read_unlock();

	if (!tgid_ref)
		return -ESRCH;

	memset(&upd, 0, sizeof(upd));
	upd.op = DIJUN_XPM_OP_SET_OWNERID;
	upd.id_type = oinfo.id_type;
	upd.ownerid = oinfo.ownerid;

	rc = dijun_xpm_update_identity(tgid, start_time, tgid_ref, &upd);
	put_pid(tgid_ref);
	return rc;
}

static long dijun_xpm_ioctl_whitelist(const void __user *uarg)
{
	size_t wl_len = 0U;
	struct dijun_jitfort_wl_rcu *new_wl;
	struct dijun_jitfort_wl_rcu *old_wl;
	const u8 __user *uownerids;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&wl_len, uarg, sizeof(wl_len)) != 0UL)
		return -EFAULT;
	if (wl_len > MAX_JITFORT_WHITELIST_SIZE)
		return -EINVAL;

	new_wl = kzalloc(sizeof(*new_wl), GFP_KERNEL);
	if (!new_wl)
		return -ENOMEM;

	new_wl->count = (u32)wl_len;
	if (wl_len > 0U) {
		uownerids = (const u8 __user *)uarg +
			    offsetof(struct jitfort_whitelist_s, ownerids);
		if (copy_from_user(new_wl->ownerids, uownerids,
				   wl_len * sizeof(u64)) != 0UL) {
			kfree(new_wl);
			return -EFAULT;
		}
	}

	spin_lock(&g_xpm_policy_lock);
	old_wl = rcu_dereference_protected(g_jitfort_wl,
					   lockdep_is_held(&g_xpm_policy_lock));
	rcu_assign_pointer(g_jitfort_wl, new_wl);
	spin_unlock(&g_xpm_policy_lock);

	if (old_wl)
		call_rcu(&old_wl->rcu, dijun_wl_free_rcu);
	return 0;
}

static long dijun_xpm_ioctl_cloud_cfg(const void __user *uarg)
{
	struct xpm_cloud_cfg_info_s cfg;
	struct ro_seal_cmd_info *ro_buf;
	int rc;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&cfg, uarg, sizeof(cfg)) != 0UL)
		return -EFAULT;

	if (cfg.module_id >= XPM_MODULE_ID_MAX)
		return -EINVAL;
	if (!cfg.cmd_args)
		return -EFAULT;
	if (cfg.cmd_args_size != sizeof(struct ro_seal_cmd_info))
		return -EINVAL;

	ro_buf = memdup_user((const void __user *)cfg.cmd_args, sizeof(*ro_buf));
	if (IS_ERR(ro_buf))
		return PTR_ERR(ro_buf);

	rc = dijun_xpm_validate_ro_seal(&cfg, ro_buf);
	if (rc == 0) {
		spin_lock(&g_xpm_policy_lock);
		g_ro_seal_cfg = *ro_buf;
		g_ro_seal_configured = true;
		spin_unlock(&g_xpm_policy_lock);
	}
	kfree(ro_buf);
	return rc;
}

static long dijun_xpm_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	const void __user *uarg = (const void __user *)(uintptr_t)arg;

	(void)file;
	switch (cmd) {
	case SET_XPM_REGION_CMD:
	case SET_XPM_OWNERID_CMD:
		return dijun_xpm_ioctl_region_or_owner(cmd, uarg);
	case SET_XPM_JITFORT_ENABLE_CMD:
		return dijun_xpm_ioctl_jitfort_toggle(true, arg);
	case SET_XPM_JITFORT_DISABLE_CMD:
		return dijun_xpm_ioctl_jitfort_toggle(false, arg);
	case SET_XPM_PROCESS_OWNERID_CMD:
		return dijun_xpm_ioctl_proc_ownerid(uarg);
	case SET_XPM_JITFORT_WHITELIST_CMD:
		return dijun_xpm_ioctl_whitelist(uarg);
	case SET_XPM_SECURITY_POLICY_FROM_CLOUD_CFG:
		return dijun_xpm_ioctl_cloud_cfg(uarg);
	case SET_XPM_APP_DIST_TYPE_CMD:
		return dijun_xpm_ioctl_app_dist(uarg);
	default:
		return -ENOTTY;
	}
}

static int dijun_xpm_open(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static int dijun_xpm_release(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

#ifdef CONFIG_COMPAT
static long dijun_xpm_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return dijun_xpm_ioctl(file, cmd, (unsigned long)compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_xpm_compat_ioctl dijun_xpm_ioctl
#endif

static const struct file_operations g_xpm_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_xpm_open,
	.release        = dijun_xpm_release,
	.unlocked_ioctl = dijun_xpm_ioctl,
	.compat_ioctl   = dijun_xpm_compat_ioctl,
};

static struct miscdevice g_xpm_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "xpm",
	.fops  = &g_xpm_fops,
	.mode  = 0666,
};

/* -------------------------------------------------------------------------
 * 4. /dev/code_sign RCU certificate, keyring & quota state
 * ------------------------------------------------------------------------- */
enum dijun_cert_entry_kind {
	DIJUN_CERT_KIND_CHAIN      = 1,
	DIJUN_CERT_KIND_ENP_RESIGN = 2,
	DIJUN_CERT_KIND_KEYRING    = 3,
};

struct dijun_codesign_kentry {
	struct hlist_node node;
	struct rcu_head rcu;
	enum dijun_cert_entry_kind kind;
	bool is_debug;
	bool active;
	bool bridged;
	u8 afu_status;
	u8 key_type;
	u32 cert_type;
	u32 path_len;
	u32 refcnt;
	u32 tracked_bytes;
	u8 sha256_fp[DIJUN_CODESIGN_SHA256_LEN];
	char *subject;
	char *issuer;
	char *appid;
};

static DEFINE_MUTEX(g_codesign_lock);
static struct hlist_head g_codesign_buckets[DIJUN_CODESIGN_HASH_BUCKETS];
static struct dijun_verity_quota_config g_quota_cfg = {
	.max_bytes = DIJUN_VERITY_QUOTA_DEFAULT_BYTES,
	.max_files = DIJUN_VERITY_QUOTA_DEFAULT_FILES,
	.reserved  = 0U,
};
static u64 g_quota_used_bytes;
static u32 g_quota_used_files;
static u32 g_active_keyring_certs;
static u32 g_afu_on_certs;
static struct key *g_codesign_keyring;

static void dijun_codesign_free_entry(struct dijun_codesign_kentry *ent)
{
	if (!ent)
		return;
	kfree(ent->subject);
	kfree(ent->issuer);
	kfree(ent->appid);
	kfree(ent);
}

static void dijun_codesign_free_rcu(struct rcu_head *rcu)
{
	struct dijun_codesign_kentry *ent =
		container_of(rcu, struct dijun_codesign_kentry, rcu);

	dijun_codesign_free_entry(ent);
}

static struct dijun_codesign_kentry *
dijun_codesign_clone_entry(const struct dijun_codesign_kentry *src)
{
	struct dijun_codesign_kentry *dst;

	dst = kzalloc(sizeof(*dst), GFP_KERNEL);
	if (!dst)
		return NULL;
	*dst = *src;
	INIT_HLIST_NODE(&dst->node);
	dst->subject = NULL;
	dst->issuer = NULL;
	dst->appid = NULL;

	if (src->subject) {
		dst->subject = kstrdup(src->subject, GFP_KERNEL);
		if (!dst->subject)
			goto err_free;
	}
	if (src->issuer) {
		dst->issuer = kstrdup(src->issuer, GFP_KERNEL);
		if (!dst->issuer)
			goto err_free;
	}
	if (src->appid) {
		dst->appid = kstrdup(src->appid, GFP_KERNEL);
		if (!dst->appid)
			goto err_free;
	}
	return dst;

err_free:
	dijun_codesign_free_entry(dst);
	return NULL;
}

static u32 dijun_codesign_bucket_fp(const u8 fp[DIJUN_CODESIGN_SHA256_LEN])
{
	u64 seed = 0ULL;

	memcpy(&seed, fp, sizeof(seed));
	return dijun_hash_u64_bucket(seed, DIJUN_CODESIGN_HASH_BITS);
}

static int dijun_codesign_chain_fp(enum dijun_cert_entry_kind kind,
				   bool is_debug,
				   const char *subject,
				   const char *issuer,
				   const char *appid,
				   u8 out_fp[DIJUN_CODESIGN_SHA256_LEN])
{
	size_t slen = strlen(subject);
	size_t ilen = strlen(issuer);
	size_t alen = appid ? strlen(appid) : 0U;
	size_t tot;
	u8 *buf;
	u8 *p;
	__le32 l32;

	if (slen > U32_MAX || ilen > U32_MAX || alen > U32_MAX)
		return -EINVAL;
	tot = 2U + 3U * sizeof(__le32) + slen + ilen + alen;
	buf = kzalloc(tot, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	p = buf;
	*p++ = (u8)kind;
	*p++ = is_debug ? 1U : 0U;
	l32 = cpu_to_le32((u32)slen);
	memcpy(p, &l32, sizeof(l32));
	p += sizeof(l32);
	if (slen > 0U) {
		memcpy(p, subject, slen);
		p += slen;
	}
	l32 = cpu_to_le32((u32)ilen);
	memcpy(p, &l32, sizeof(l32));
	p += sizeof(l32);
	if (ilen > 0U) {
		memcpy(p, issuer, ilen);
		p += ilen;
	}
	l32 = cpu_to_le32((u32)alen);
	memcpy(p, &l32, sizeof(l32));
	p += sizeof(l32);
	if (alen > 0U)
		memcpy(p, appid, alen);
	sha256(buf, tot, out_fp);
	kfree(buf);
	return 0;
}

static int dijun_codesign_verify_x509_kernel(const u8 *der, size_t der_len)
{
	struct key *probe;
	size_t framed_len;
	bool loaded;

	if (!der || der_len < 260U || der[0] != 0x30U || der[1] != 0x82U)
		return -EKEYREJECTED;

	framed_len = (((size_t)der[2] << 8U) | (size_t)der[3]) + 4U;
	if (framed_len != der_len)
		return -EBADMSG;

	/*
	 * Validate the DER certificate through the kernel's real X.509/ECDSA/RSA
	 * parser against an ephemeral unpublished probe keyring before committing
	 * to RCU state or ".hmos_code_sign". KEY_ALLOC_BUILT_IN ensures kernel
	 * credential labeling under SELinux Enforcing=1 without publishing the
	 * probe keyring name. x509_load_certificate_list() returns 0 even on
	 * parse errors, so inspect nr_leaves_on_tree == 1 strictly.
	 */
	probe = keyring_alloc(".hmos_cs_probe",
			      GLOBAL_ROOT_UID,
			      GLOBAL_ROOT_GID,
			      current_cred(),
			      KEY_POS_ALL,
			      KEY_ALLOC_NOT_IN_QUOTA | KEY_ALLOC_BUILT_IN,
			      NULL,
			      NULL);
	if (IS_ERR(probe))
		return PTR_ERR(probe);

	(void)x509_load_certificate_list(der, (unsigned long)der_len, probe);
	loaded = READ_ONCE(probe->keys.nr_leaves_on_tree) == 1UL;
	key_put(probe);
	return loaded ? 0 : -EKEYREJECTED;
}

static bool dijun_codesign_der_is_bridgeable(const u8 *der, size_t der_len,
					     bool strict_x509)
{
	if (!der)
		return false;
	return strict_x509 ||
	       (der_len >= 260U && der[0] == 0x30U && der[1] == 0x82U);
}

static int dijun_codesign_bridge_keyring(const u8 *der, size_t der_len,
					 bool strict_x509)
{
	if (!der)
		return strict_x509 ? -EINVAL : 0;

	if (dijun_codesign_der_is_bridgeable(der, der_len, strict_x509)) {
		if (!g_codesign_keyring)
			return -ENOKEY;
		(void)x509_load_certificate_list(der, (unsigned long)der_len,
						 g_codesign_keyring);
	}
	return 0;
}

struct dijun_parsed_chain_req {
	enum dijun_cert_entry_kind kind;
	bool is_debug;
	u32 cert_type;
	u32 path_len;
	u32 tracked_bytes;
	char *subject;
	char *issuer;
	char *appid;
	u8 *der_buf;
	size_t der_len;
	u8 key_fp[DIJUN_CODESIGN_SHA256_LEN];
};

static void dijun_free_chain_req(struct dijun_parsed_chain_req *req)
{
	if (!req)
		return;
	kfree(req->subject);
	kfree(req->issuer);
	kfree(req->appid);
	kfree(req->der_buf);
}

static int dijun_parse_chain_req(const void __user *uarg,
				 enum dijun_cert_entry_kind kind,
				 bool require_der,
				 struct dijun_parsed_chain_req *out)
{
	struct cert_chain_info_s info;
	struct dijun_x509_parsed *x509 = NULL;
	int rc;

	memset(out, 0, sizeof(*out));
	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&info, uarg, sizeof(info)) != 0UL)
		return -EFAULT;

	rc = dijun_codesign_validate_chain_meta(&info, require_der, &out->is_debug);
	if (rc != 0)
		return rc;

	out->kind = kind;
	out->cert_type = info.cert_type;
	out->path_len = info.path_len;

	out->subject = kzalloc((size_t)info.signing_length + 1U, GFP_KERNEL);
	out->issuer = kzalloc((size_t)info.issuer_length + 1U, GFP_KERNEL);
	out->appid = kzalloc((size_t)info.appid_len + 1U, GFP_KERNEL);
	if (!out->subject || !out->issuer || !out->appid) {
		rc = -ENOMEM;
		goto err_out;
	}

	if (copy_from_user(out->subject,
			   u64_to_user_ptr(info.signing_ptr),
			   info.signing_length) != 0UL) {
		rc = -EFAULT;
		goto err_out;
	}
	rc = dijun_codesign_normalize_dn_buf(out->subject, info.signing_length);
	if (rc != 0)
		goto err_out;

	if (copy_from_user(out->issuer,
			   u64_to_user_ptr(info.issuer_ptr),
			   info.issuer_length) != 0UL) {
		rc = -EFAULT;
		goto err_out;
	}
	rc = dijun_codesign_normalize_dn_buf(out->issuer, info.issuer_length);
	if (rc != 0)
		goto err_out;

	if (info.appid_len > 0U) {
		if (copy_from_user(out->appid,
				   u64_to_user_ptr(info.appid_ptr),
				   info.appid_len) != 0UL) {
			rc = -EFAULT;
			goto err_out;
		}
		if (memchr(out->appid, '\0', info.appid_len) != NULL) {
			rc = -EINVAL;
			goto err_out;
		}
		out->appid[info.appid_len] = '\0';
	}

	if (info.cert_size > 0U) {
		out->der_buf = memdup_user(u64_to_user_ptr(info.cert_ptr),
					   info.cert_size);
		if (IS_ERR(out->der_buf)) {
			rc = PTR_ERR(out->der_buf);
			out->der_buf = NULL;
			goto err_out;
		}
		out->der_len = info.cert_size;

		x509 = kzalloc(sizeof(*x509), GFP_KERNEL);
		if (!x509) {
			rc = -ENOMEM;
			goto err_out;
		}
		rc = dijun_x509_parse_der(out->der_buf, out->der_len, x509);
		kfree(x509);
		if (rc != 0)
			goto err_out;
		out->tracked_bytes = info.cert_size;
	} else {
		out->tracked_bytes = (u32)(strlen(out->subject) + strlen(out->issuer) +
					   strlen(out->appid));
	}

	rc = dijun_codesign_chain_fp(kind, out->is_debug, out->subject,
				     out->issuer, out->appid, out->key_fp);
	if (rc != 0)
		goto err_out;
	return 0;

err_out:
	dijun_free_chain_req(out);
	memset(out, 0, sizeof(*out));
	return rc;
}

static bool dijun_chain_entry_matches(const struct dijun_codesign_kentry *ent,
				      const struct dijun_parsed_chain_req *req)
{
	if (ent->kind != req->kind || ent->is_debug != req->is_debug)
		return false;
	if (!ent->subject || !ent->issuer || !ent->appid)
		return false;
	return strcmp(ent->subject, req->subject) == 0 &&
	       strcmp(ent->issuer, req->issuer) == 0 &&
	       strcmp(ent->appid, req->appid) == 0;
}

static long dijun_codesign_ioctl_add_chain(const void __user *uarg,
					   enum dijun_cert_entry_kind kind)
{
	struct dijun_parsed_chain_req req;
	struct dijun_codesign_kentry *pos;
	struct dijun_codesign_kentry *found = NULL;
	struct dijun_codesign_kentry *new_ent;
	u32 bidx;
	bool is_block;
	bool should_bridge;
	int rc;

	if (kind == DIJUN_CERT_KIND_ENP_RESIGN &&
	    atomic_read(&g_enp_device_flag) == 0)
		return -EPERM;

	rc = dijun_parse_chain_req(uarg, kind,
				   kind == DIJUN_CERT_KIND_ENP_RESIGN, &req);
	if (rc != 0)
		return rc;

	is_block = (req.cert_type == RELEASE_BLOCK_CODE ||
		    req.cert_type == DEBUG_BLOCK_CODE);
	if (kind == DIJUN_CERT_KIND_ENP_RESIGN && is_block) {
		dijun_free_chain_req(&req);
		return -EINVAL;
	}
	should_bridge = req.der_buf != NULL && !is_block;

	if (req.der_buf) {
		rc = dijun_codesign_verify_x509_kernel(req.der_buf, req.der_len);
		if (rc != 0 &&
		    (kind == DIJUN_CERT_KIND_ENP_RESIGN ||
		     (req.der_len >= 260U && req.der_buf[0] == 0x30U &&
		      req.der_buf[1] == 0x82U))) {
			dijun_free_chain_req(&req);
			return rc;
		}
	}

	new_ent = kzalloc(sizeof(*new_ent), GFP_KERNEL);
	if (!new_ent) {
		dijun_free_chain_req(&req);
		return -ENOMEM;
	}

	bidx = dijun_codesign_bucket_fp(req.key_fp);

	mutex_lock(&g_codesign_lock);
	hlist_for_each_entry(pos, &g_codesign_buckets[bidx], node) {
		if (dijun_chain_entry_matches(pos, &req)) {
			found = pos;
			break;
		}
	}

	if (found) {
		struct dijun_codesign_kentry *repl;
		bool strict_enp = (kind == DIJUN_CERT_KIND_ENP_RESIGN);
		bool upgrade_bridge = should_bridge && !found->bridged &&
				      dijun_codesign_der_is_bridgeable(req.der_buf,
								       req.der_len,
								       strict_enp);
		u64 delta_bytes = 0ULL;

		kfree(new_ent);
		if ((found->cert_type == RELEASE_BLOCK_CODE ||
		     found->cert_type == DEBUG_BLOCK_CODE) &&
		    req.cert_type != found->cert_type) {
			mutex_unlock(&g_codesign_lock);
			dijun_free_chain_req(&req);
			return -EKEYREJECTED;
		}
		if (req.cert_type != found->cert_type) {
			mutex_unlock(&g_codesign_lock);
			dijun_free_chain_req(&req);
			return -EEXIST;
		}
		if (found->refcnt == UINT_MAX) {
			mutex_unlock(&g_codesign_lock);
			dijun_free_chain_req(&req);
			return -EOVERFLOW;
		}
		if (upgrade_bridge) {
			if (req.tracked_bytes > found->tracked_bytes)
				delta_bytes = (u64)(req.tracked_bytes - found->tracked_bytes);
			if (g_quota_used_bytes > g_quota_cfg.max_bytes ||
			    delta_bytes > g_quota_cfg.max_bytes - g_quota_used_bytes) {
				mutex_unlock(&g_codesign_lock);
				dijun_free_chain_req(&req);
				return -ENOSPC;
			}
		}
		repl = dijun_codesign_clone_entry(found);
		if (!repl) {
			mutex_unlock(&g_codesign_lock);
			dijun_free_chain_req(&req);
			return -ENOMEM;
		}
		if (upgrade_bridge) {
			rc = dijun_codesign_bridge_keyring(req.der_buf, req.der_len,
							   strict_enp);
			if (rc != 0) {
				dijun_codesign_free_entry(repl);
				mutex_unlock(&g_codesign_lock);
				dijun_free_chain_req(&req);
				return rc;
			}
			if (g_quota_used_bytes >= (u64)found->tracked_bytes)
				g_quota_used_bytes -= (u64)found->tracked_bytes;
			else
				g_quota_used_bytes = 0ULL;
			g_quota_used_bytes += (u64)req.tracked_bytes;
			repl->tracked_bytes = req.tracked_bytes;
			sha256(req.der_buf, req.der_len, repl->sha256_fp);
			repl->bridged = true;
		}
		repl->refcnt = found->refcnt + 1U;
		repl->path_len = req.path_len;
		repl->cert_type = req.cert_type;
		hlist_replace_rcu(&found->node, &repl->node);
		call_rcu(&found->rcu, dijun_codesign_free_rcu);
		mutex_unlock(&g_codesign_lock);
		dijun_free_chain_req(&req);
		return 0;
	}

	if (g_quota_used_files >= g_quota_cfg.max_files ||
	    g_quota_used_bytes > g_quota_cfg.max_bytes ||
	    (u64)req.tracked_bytes > g_quota_cfg.max_bytes - g_quota_used_bytes) {
		mutex_unlock(&g_codesign_lock);
		kfree(new_ent);
		dijun_free_chain_req(&req);
		return -ENOSPC;
	}

	if (should_bridge) {
		rc = dijun_codesign_bridge_keyring(req.der_buf, req.der_len,
						   kind == DIJUN_CERT_KIND_ENP_RESIGN);
		if (rc != 0) {
			mutex_unlock(&g_codesign_lock);
			kfree(new_ent);
			dijun_free_chain_req(&req);
			return rc;
		}
	}

	new_ent->kind = kind;
	new_ent->is_debug = req.is_debug;
	new_ent->active = true;
	new_ent->bridged = should_bridge &&
			   dijun_codesign_der_is_bridgeable(req.der_buf,
							    req.der_len,
							    kind == DIJUN_CERT_KIND_ENP_RESIGN);
	new_ent->cert_type = req.cert_type;
	new_ent->path_len = req.path_len;
	new_ent->refcnt = 1U;
	new_ent->tracked_bytes = req.tracked_bytes;
	if (req.der_buf)
		sha256(req.der_buf, req.der_len, new_ent->sha256_fp);
	else
		memcpy(new_ent->sha256_fp, req.key_fp, DIJUN_CODESIGN_SHA256_LEN);

	new_ent->subject = req.subject;
	new_ent->issuer = req.issuer;
	new_ent->appid = req.appid;
	req.subject = NULL;
	req.issuer = NULL;
	req.appid = NULL;

	g_quota_used_files++;
	g_quota_used_bytes += (u64)new_ent->tracked_bytes;
	hlist_add_head_rcu(&new_ent->node, &g_codesign_buckets[bidx]);
	mutex_unlock(&g_codesign_lock);

	dijun_free_chain_req(&req);
	return 0;
}

static long dijun_codesign_ioctl_rm_chain(const void __user *uarg,
					  enum dijun_cert_entry_kind kind)
{
	struct dijun_parsed_chain_req req;
	struct dijun_codesign_kentry *pos;
	struct dijun_codesign_kentry *found = NULL;
	u32 bidx;
	int rc;

	rc = dijun_parse_chain_req(uarg, kind, false, &req);
	if (rc != 0)
		return rc;

	bidx = dijun_codesign_bucket_fp(req.key_fp);

	mutex_lock(&g_codesign_lock);
	hlist_for_each_entry(pos, &g_codesign_buckets[bidx], node) {
		if (dijun_chain_entry_matches(pos, &req)) {
			found = pos;
			break;
		}
	}

	if (!found) {
		mutex_unlock(&g_codesign_lock);
		dijun_free_chain_req(&req);
		return -ENOENT;
	}

	if (found->cert_type == RELEASE_BLOCK_CODE ||
	    found->cert_type == DEBUG_BLOCK_CODE) {
		mutex_unlock(&g_codesign_lock);
		dijun_free_chain_req(&req);
		return -EKEYREJECTED;
	}

	if (found->refcnt > 1U) {
		struct dijun_codesign_kentry *repl =
			dijun_codesign_clone_entry(found);

		if (!repl) {
			mutex_unlock(&g_codesign_lock);
			dijun_free_chain_req(&req);
			return -ENOMEM;
		}
		repl->refcnt = found->refcnt - 1U;
		hlist_replace_rcu(&found->node, &repl->node);
		call_rcu(&found->rcu, dijun_codesign_free_rcu);
		mutex_unlock(&g_codesign_lock);
		dijun_free_chain_req(&req);
		return 0;
	}

	hlist_del_rcu(&found->node);
	if (g_quota_used_files > 0U)
		g_quota_used_files--;
	if (g_quota_used_bytes >= (u64)found->tracked_bytes)
		g_quota_used_bytes -= (u64)found->tracked_bytes;
	else
		g_quota_used_bytes = 0ULL;
	call_rcu(&found->rcu, dijun_codesign_free_rcu);
	mutex_unlock(&g_codesign_lock);

	dijun_free_chain_req(&req);
	return 0;
}

static long dijun_codesign_ioctl_toggle_keyring(const void __user *uarg,
						bool activate)
{
	struct cert_toggle_info_s tog;
	struct dijun_x509_parsed *x509;
	u8 *der_buf;
	u8 fp[DIJUN_CODESIGN_SHA256_LEN];
	struct dijun_codesign_kentry *pos;
	struct dijun_codesign_kentry *found = NULL;
	u32 bidx;
	int rc;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&tog, uarg, sizeof(tog)) != 0UL)
		return -EFAULT;

	rc = dijun_codesign_validate_toggle_meta(&tog);
	if (rc != 0)
		return rc;

	der_buf = memdup_user(u64_to_user_ptr(tog.cert_ptr), tog.cert_length);
	if (IS_ERR(der_buf))
		return PTR_ERR(der_buf);

	x509 = kzalloc(sizeof(*x509), GFP_KERNEL);
	if (!x509) {
		kfree(der_buf);
		return -ENOMEM;
	}

	rc = dijun_x509_parse_der(der_buf, tog.cert_length, x509);
	if (rc != 0) {
		kfree(x509);
		kfree(der_buf);
		return rc;
	}

	if (activate) {
		rc = dijun_codesign_verify_x509_kernel(der_buf, tog.cert_length);
		if (rc != 0) {
			kfree(x509);
			kfree(der_buf);
			return rc;
		}
	}

	sha256(der_buf, tog.cert_length, fp);
	bidx = dijun_codesign_bucket_fp(fp);

	mutex_lock(&g_codesign_lock);
	hlist_for_each_entry(pos, &g_codesign_buckets[bidx], node) {
		if (pos->kind == DIJUN_CERT_KIND_KEYRING &&
		    memcmp(pos->sha256_fp, fp, DIJUN_CODESIGN_SHA256_LEN) == 0) {
			found = pos;
			break;
		}
	}

	if (activate) {
		if (found) {
			struct dijun_codesign_kentry *repl =
				dijun_codesign_clone_entry(found);

			if (!repl) {
				rc = -ENOMEM;
				goto out_unlock;
			}
			if (!found->bridged) {
				rc = dijun_codesign_bridge_keyring(der_buf,
								   tog.cert_length,
								   true);
				if (rc != 0) {
					dijun_codesign_free_entry(repl);
					goto out_unlock;
				}
				repl->bridged = true;
			}
			if (!found->active)
				g_active_keyring_certs++;
			if (found->active && found->afu_status == CODESIGN_AFU_ON &&
			    tog.status == CODESIGN_AFU_OFF && g_afu_on_certs > 0U)
				g_afu_on_certs--;
			else if ((!found->active || found->afu_status == CODESIGN_AFU_OFF) &&
				 tog.status == CODESIGN_AFU_ON)
				g_afu_on_certs++;

			repl->active = true;
			repl->afu_status = tog.status;
			repl->key_type = tog.type;
			hlist_replace_rcu(&found->node, &repl->node);
			call_rcu(&found->rcu, dijun_codesign_free_rcu);
		} else {
			struct dijun_codesign_kentry *new_ent;

			if (g_quota_used_files >= g_quota_cfg.max_files ||
			    g_quota_used_bytes > g_quota_cfg.max_bytes ||
			    (u64)tog.cert_length > g_quota_cfg.max_bytes - g_quota_used_bytes) {
				rc = -ENOSPC;
				goto out_unlock;
			}
			new_ent = kzalloc(sizeof(*new_ent), GFP_KERNEL);
			if (!new_ent) {
				rc = -ENOMEM;
				goto out_unlock;
			}
			new_ent->subject = kstrdup(x509->subject_dn, GFP_KERNEL);
			new_ent->issuer = kstrdup(x509->issuer_dn, GFP_KERNEL);
			new_ent->appid = kstrdup("", GFP_KERNEL);
			if (!new_ent->subject || !new_ent->issuer || !new_ent->appid) {
				dijun_codesign_free_entry(new_ent);
				rc = -ENOMEM;
				goto out_unlock;
			}
			new_ent->kind = DIJUN_CERT_KIND_KEYRING;
			new_ent->active = true;
			new_ent->bridged = true;
			new_ent->afu_status = tog.status;
			new_ent->key_type = tog.type;
			new_ent->cert_type = MAY_LOCAL_CODE;
			new_ent->path_len = 1U;
			new_ent->refcnt = 1U;
			new_ent->tracked_bytes = tog.cert_length;
			memcpy(new_ent->sha256_fp, fp, DIJUN_CODESIGN_SHA256_LEN);

			rc = dijun_codesign_bridge_keyring(der_buf,
							   tog.cert_length,
							   true);
			if (rc != 0) {
				dijun_codesign_free_entry(new_ent);
				goto out_unlock;
			}
			g_quota_used_files++;
			g_quota_used_bytes += (u64)tog.cert_length;
			g_active_keyring_certs++;
			if (tog.status == CODESIGN_AFU_ON)
				g_afu_on_certs++;
			hlist_add_head_rcu(&new_ent->node, &g_codesign_buckets[bidx]);
		}
	} else {
		struct dijun_codesign_kentry *repl;

		if (!found || !found->active) {
			rc = -ENOENT;
			goto out_unlock;
		}
		repl = dijun_codesign_clone_entry(found);
		if (!repl) {
			rc = -ENOMEM;
			goto out_unlock;
		}
		if (g_active_keyring_certs > 0U)
			g_active_keyring_certs--;
		if (found->afu_status == CODESIGN_AFU_ON && g_afu_on_certs > 0U)
			g_afu_on_certs--;
		repl->active = false;
		repl->afu_status = tog.status;
		repl->key_type = tog.type;
		hlist_replace_rcu(&found->node, &repl->node);
		call_rcu(&found->rcu, dijun_codesign_free_rcu);
	}

out_unlock:
	mutex_unlock(&g_codesign_lock);
	kfree(x509);
	kfree(der_buf);
	return rc;
}

static long dijun_codesign_ioctl_manage_verity(const void __user *uarg)
{
	struct manage_verity_arg_s marg;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&marg, uarg, sizeof(marg)) != 0UL)
		return -EFAULT;
	if (marg.buf_ptr == 0ULL)
		return -EFAULT;

	switch (marg.op) {
	case FS_VERITY_OP_GET_QUOTA_STAT: {
		struct dijun_verity_quota_stat st;

		memset(&st, 0, sizeof(st));
		mutex_lock(&g_codesign_lock);
		st.used_bytes = g_quota_used_bytes;
		st.max_bytes = g_quota_cfg.max_bytes;
		st.used_files = g_quota_used_files;
		st.max_files = g_quota_cfg.max_files;
		st.active_certs = g_active_keyring_certs;
		st.afu_active = (g_afu_on_certs > 0U) ? 1U : 0U;
		mutex_unlock(&g_codesign_lock);

		if (copy_to_user(u64_to_user_ptr(marg.buf_ptr),
				 &st, sizeof(st)) != 0UL)
			return -EFAULT;
		return 0;
	}
	case FS_VERITY_OP_GET_QUOTA_CONFIG: {
		struct dijun_verity_quota_config cfg;

		mutex_lock(&g_codesign_lock);
		cfg = g_quota_cfg;
		mutex_unlock(&g_codesign_lock);

		if (copy_to_user(u64_to_user_ptr(marg.buf_ptr),
				 &cfg, sizeof(cfg)) != 0UL)
			return -EFAULT;
		return 0;
	}
	case FS_VERITY_OP_SET_QUOTA_CONFIG: {
		struct dijun_verity_quota_config cfg;
		int rc;

		if (copy_from_user(&cfg, u64_to_user_ptr(marg.buf_ptr),
				   sizeof(cfg)) != 0UL)
			return -EFAULT;
		rc = dijun_codesign_validate_quota_cfg(&cfg);
		if (rc != 0)
			return rc;

		mutex_lock(&g_codesign_lock);
		g_quota_cfg = cfg;
		mutex_unlock(&g_codesign_lock);
		return 0;
	}
	default:
		return -EINVAL;
	}
}

static long dijun_codesign_ioctl_set_enp_flag(const void __user *uarg)
{
	u8 flag = 0U;

	if (!uarg)
		return -EFAULT;
	if (copy_from_user(&flag, uarg, sizeof(flag)) != 0UL)
		return -EFAULT;
	if (flag > 1U)
		return -EINVAL;
	atomic_set(&g_enp_device_flag, (int)flag);
	return 0;
}

static bool dijun_codesign_caller_authorized(void)
{
	/*
	 * Matches .130 SP10 real callers: key_enable (uid=0, no SELinux sys_admin),
	 * init (uid=0), and installs (uid=installs with CAP_SYS_ADMIN).
	 * Short-circuit GLOBAL_ROOT_UID first so key_enable never triggers a
	 * spurious SELinux capability(sys_admin) check under Enforcing=1.
	 */
	if (uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return true;
	return capable(CAP_SYS_ADMIN);
}

static long dijun_codesign_ioctl(struct file *file,
				 unsigned int cmd,
				 unsigned long arg)
{
	const void __user *uarg = (const void __user *)(uintptr_t)arg;

	(void)file;
	if (!dijun_codesign_caller_authorized())
		return -EACCES;
	switch (cmd) {
	case CODESIGN_ADD_CERT_CHAIN_CMD:
		return dijun_codesign_ioctl_add_chain(uarg, DIJUN_CERT_KIND_CHAIN);
	case CODESIGN_REMOVE_CERT_CHAIN_CMD:
		return dijun_codesign_ioctl_rm_chain(uarg, DIJUN_CERT_KIND_CHAIN);
	case CODESIGN_MANAGE_VERITY_CMD:
		return dijun_codesign_ioctl_manage_verity(uarg);
	case CODESIGN_ADD_ENP_RESIGN_CERT:
		return dijun_codesign_ioctl_add_chain(uarg, DIJUN_CERT_KIND_ENP_RESIGN);
	case CODESIGN_RM_ENP_RESIGN_CERT:
		return dijun_codesign_ioctl_rm_chain(uarg, DIJUN_CERT_KIND_ENP_RESIGN);
	case CODESIGN_ACTIVATE_KEYRING_CERT_CMD:
		return dijun_codesign_ioctl_toggle_keyring(uarg, true);
	case CODESIGN_DEACTIVATE_KEYRING_CERT_CMD:
		return dijun_codesign_ioctl_toggle_keyring(uarg, false);
	case CODESIGN_SET_ENP_DEVICE_FLAG:
		return dijun_codesign_ioctl_set_enp_flag(uarg);
	default:
		return -ENOTTY;
	}
}

static int dijun_codesign_open(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static int dijun_codesign_release(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	return 0;
}

#ifdef CONFIG_COMPAT
static long dijun_codesign_compat_ioctl(struct file *file,
					unsigned int cmd,
					unsigned long arg)
{
	return dijun_codesign_ioctl(file, cmd,
				    (unsigned long)compat_ptr((compat_uptr_t)arg));
}
#else
#define dijun_codesign_compat_ioctl dijun_codesign_ioctl
#endif

static const struct file_operations g_codesign_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_codesign_open,
	.release        = dijun_codesign_release,
	.unlocked_ioctl = dijun_codesign_ioctl,
	.compat_ioctl   = dijun_codesign_compat_ioctl,
};

static struct miscdevice g_codesign_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "code_sign",
	.fops  = &g_codesign_fops,
	.mode  = 0660,
};

/* -------------------------------------------------------------------------
 * 5. Sysctl handlers: /proc/sys/kernel/xpm/xpm_mode & jitfort/jitfort_mode
 * ------------------------------------------------------------------------- */
static int dijun_sysctl_xpm_mode(const struct ctl_table *table,
				 int write,
				 void *buffer,
				 size_t *lenp,
				 loff_t *ppos)
{
	int val;
	int rc;
	struct ctl_table tmp = *table;

	mutex_lock(&g_sysctl_mutex);
	val = atomic_read(&g_xpm_mode);
	tmp.data = &val;
	tmp.maxlen = sizeof(val);
	tmp.extra1 = &g_sysctl_zero;
	tmp.extra2 = &g_sysctl_five;
	rc = proc_dointvec_minmax(&tmp, write, buffer, lenp, ppos);
	if (rc == 0 && write)
		atomic_set(&g_xpm_mode, val);
	mutex_unlock(&g_sysctl_mutex);
	return rc;
}

static int dijun_sysctl_jitfort_mode(const struct ctl_table *table,
				     int write,
				     void *buffer,
				     size_t *lenp,
				     loff_t *ppos)
{
	int val;
	int rc;
	struct ctl_table tmp = *table;

	mutex_lock(&g_sysctl_mutex);
	val = atomic_read(&g_jitfort_mode);
	tmp.data = &val;
	tmp.maxlen = sizeof(val);
	tmp.extra1 = &g_sysctl_zero;
	tmp.extra2 = &g_sysctl_one;
	rc = proc_dointvec_minmax(&tmp, write, buffer, lenp, ppos);
	if (rc == 0 && write)
		atomic_set(&g_jitfort_mode, val);
	mutex_unlock(&g_sysctl_mutex);
	return rc;
}

static const struct ctl_table g_xpm_sysctl_table[] = {
	{
		.procname     = "xpm_mode",
		.maxlen       = sizeof(int),
		.mode         = 0644,
		.proc_handler = dijun_sysctl_xpm_mode,
	},
};

static const struct ctl_table g_jitfort_sysctl_table[] = {
	{
		.procname     = "jitfort_mode",
		.maxlen       = sizeof(int),
		.mode         = 0644,
		.proc_handler = dijun_sysctl_jitfort_mode,
	},
};

static struct ctl_table_header *g_xpm_sysctl_hdr;
static struct ctl_table_header *g_jitfort_sysctl_hdr;
static bool g_xpm_misc_registered;
static bool g_codesign_misc_registered;

/* -------------------------------------------------------------------------
 * 6. Module init & clean teardown (RCU barrier + keyring release)
 * ------------------------------------------------------------------------- */
static void dijun_xpm_codesign_drain_all(void)
{
	unsigned int i;
	struct dijun_xpm_kentry *xpos;
	struct dijun_codesign_kentry *cpos;
	struct hlist_node *tmp;
	struct dijun_jitfort_wl_rcu *wl;

	for (i = 0U; i < DIJUN_XPM_HASH_BUCKETS; i++) {
		spin_lock(&g_xpm_buckets[i].lock);
		hlist_for_each_entry_safe(xpos, tmp, &g_xpm_buckets[i].head, node) {
			hlist_del_rcu(&xpos->node);
			atomic_dec(&g_xpm_proc_count);
			call_rcu(&xpos->rcu, dijun_xpm_free_rcu);
		}
		spin_unlock(&g_xpm_buckets[i].lock);
	}

	spin_lock(&g_xpm_policy_lock);
	wl = rcu_dereference_protected(g_jitfort_wl,
				       lockdep_is_held(&g_xpm_policy_lock));
	RCU_INIT_POINTER(g_jitfort_wl, NULL);
	g_ro_seal_configured = false;
	memset(&g_ro_seal_cfg, 0, sizeof(g_ro_seal_cfg));
	spin_unlock(&g_xpm_policy_lock);
	if (wl)
		call_rcu(&wl->rcu, dijun_wl_free_rcu);

	mutex_lock(&g_codesign_lock);
	for (i = 0U; i < DIJUN_CODESIGN_HASH_BUCKETS; i++) {
		hlist_for_each_entry_safe(cpos, tmp, &g_codesign_buckets[i], node) {
			hlist_del_rcu(&cpos->node);
			call_rcu(&cpos->rcu, dijun_codesign_free_rcu);
		}
	}
	g_quota_used_bytes = 0ULL;
	g_quota_used_files = 0U;
	g_active_keyring_certs = 0U;
	g_afu_on_certs = 0U;
	mutex_unlock(&g_codesign_lock);

	rcu_barrier();
}

static int __init dijun_hmos_xpm_codesign_init(void)
{
	unsigned int i;
	int init_xpm = clamp_val(READ_ONCE(xpm_mode_default),
				 DIJUN_XPM_MODE_PERMISSIVE, DIJUN_XPM_MODE_MAX);
	int init_jf = clamp_val(READ_ONCE(jitfort_mode_default),
				DIJUN_JITFORT_MODE_OFF, DIJUN_JITFORT_MODE_MAX);
	int init_enp = READ_ONCE(enp_device_default) ? 1 : 0;
	struct key *kr;
	int rc;

	for (i = 0U; i < DIJUN_XPM_HASH_BUCKETS; i++) {
		spin_lock_init(&g_xpm_buckets[i].lock);
		INIT_HLIST_HEAD(&g_xpm_buckets[i].head);
	}
	for (i = 0U; i < DIJUN_CODESIGN_HASH_BUCKETS; i++)
		INIT_HLIST_HEAD(&g_codesign_buckets[i]);

	atomic_set(&g_xpm_mode, init_xpm);
	atomic_set(&g_jitfort_mode, init_jf);
	atomic_set(&g_enp_device_flag, init_enp);

	kr = keyring_alloc(".hmos_code_sign",
			   GLOBAL_ROOT_UID,
			   GLOBAL_ROOT_GID,
			   current_cred(),
			   KEY_POS_SEARCH | KEY_POS_WRITE |
			   KEY_USR_VIEW | KEY_USR_READ |
			   KEY_USR_WRITE | KEY_USR_SEARCH,
			   KEY_ALLOC_NOT_IN_QUOTA | KEY_ALLOC_BUILT_IN,
			   NULL,
			   NULL);
	if (IS_ERR(kr)) {
		if (IS_ENABLED(CONFIG_DIJUN_XPM))
			return PTR_ERR(kr);
	} else {
		g_codesign_keyring = kr;
	}

	/*
	 * Built-in XPM owns enrollment and enforcement. Legacy mode knobs
	 * would report module-local values unrelated to mm protection.
	 */
	if (IS_ENABLED(CONFIG_DIJUN_XPM))
		goto register_codesign;

	g_xpm_sysctl_hdr = register_sysctl("kernel/xpm", g_xpm_sysctl_table);
	if (!g_xpm_sysctl_hdr) {
		rc = -ENOMEM;
		goto err_put_kr;
	}

	g_jitfort_sysctl_hdr = register_sysctl("kernel/jitfort", g_jitfort_sysctl_table);
	if (!g_jitfort_sysctl_hdr) {
		rc = -ENOMEM;
		goto err_unreg_xpm_sysctl;
	}

	g_xpm_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_xpm_misc);
	if (rc != 0)
		goto err_unreg_jf_sysctl;
	g_xpm_misc_registered = true;

register_codesign:
	g_codesign_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_codesign_misc);
	if (rc != 0)
		goto err_dereg_xpm;
	g_codesign_misc_registered = true;

	if (IS_ENABLED(CONFIG_DIJUN_XPM)) {
		pr_info("dijun_hmos_xpm_codesign: code_sign only, built-in XPM\n");
		return 0;
	}

	pr_info("dijun_hmos_xpm_codesign: loaded (xpm_minor=%d, codesign_minor=%d, xpm_mode=%d, jitfort_mode=%d, keyring=%d)\n",
		g_xpm_misc.minor, g_codesign_misc.minor,
		init_xpm, init_jf, g_codesign_keyring ? 1 : 0);
	return 0;

err_dereg_xpm:
	if (!g_xpm_misc_registered)
		goto drain;
	misc_deregister(&g_xpm_misc);
	g_xpm_misc_registered = false;
err_unreg_jf_sysctl:
	unregister_sysctl_table(g_jitfort_sysctl_hdr);
	g_jitfort_sysctl_hdr = NULL;
err_unreg_xpm_sysctl:
	unregister_sysctl_table(g_xpm_sysctl_hdr);
	g_xpm_sysctl_hdr = NULL;
drain:
	dijun_xpm_codesign_drain_all();
err_put_kr:
	if (g_codesign_keyring) {
		key_put(g_codesign_keyring);
		g_codesign_keyring = NULL;
	}
	return rc;
}

static void __exit dijun_hmos_xpm_codesign_exit(void)
{
	if (g_codesign_misc_registered) {
		misc_deregister(&g_codesign_misc);
		g_codesign_misc_registered = false;
	}
	if (g_xpm_misc_registered) {
		misc_deregister(&g_xpm_misc);
		g_xpm_misc_registered = false;
	}
	if (g_jitfort_sysctl_hdr) {
		unregister_sysctl_table(g_jitfort_sysctl_hdr);
		g_jitfort_sysctl_hdr = NULL;
	}
	if (g_xpm_sysctl_hdr) {
		unregister_sysctl_table(g_xpm_sysctl_hdr);
		g_xpm_sysctl_hdr = NULL;
	}
	dijun_xpm_codesign_drain_all();
	if (g_codesign_keyring) {
		key_put(g_codesign_keyring);
		g_codesign_keyring = NULL;
	}
	pr_info("dijun_hmos_xpm_codesign: unloaded cleanly\n");
}

module_init(dijun_hmos_xpm_codesign_init);
module_exit(dijun_hmos_xpm_codesign_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("HarmonyOS NEXT 7.0 /dev/xpm, jitfort/xpm_mode sysctl, and /dev/code_sign keyring module");
MODULE_VERSION("1.3-opt4");
