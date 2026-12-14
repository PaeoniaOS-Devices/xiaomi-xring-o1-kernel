// SPDX-License-Identifier: GPL-2.0
/*
 * access_tokenid.c
 *
 * Copyright (C) 2022-2023 Huawei Technologies Co., Ltd. All rights reserved.
 *
 */

#define pr_fmt(fmt) "access_token_id: " fmt

#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/ratelimit.h>
#include <linux/rbtree.h>
#include <linux/rwlock.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/termios.h>
#include <linux/uaccess.h>
#include "access_tokenid.h"
#include "ace5_tokens.h"

#ifndef __HOST_ACCESS_TOKENID_TEST__
static_assert(sizeof(ioctl_add_perm_data) == 260, "ioctl_add_perm_data must be 260 bytes");
static_assert(ACCESS_TOKENID_GET_PERMISSIONS == 0x4104410bU, "GET_PERMISSIONS ioctl mismatch");
static_assert(ACCESS_TOKENID_GET_PARENT_HAP == 0x80104109U, "GET_PARENT_HAP ioctl mismatch");
static_assert(ACCESS_TOKENID_SPM_GET_VERSION == 0x80044119U, "SPM_GET_VERSION ioctl mismatch");
static_assert(TIOCGWINSZ == 21523U, "TIOCGWINSZ must equal 21523 (0x5413)");
#endif
#define NWEBSPAWN_UID KUIDT_INIT(3081)

DEFINE_RWLOCK(token_rwlock);
#define ACCESS_TOKEN_UID KUIDT_INIT(3020)
/* OHOS 7.0 ships >590 HAP tokens at boot (500 triggered 201x -EDQUOT and cascading -ENODATA).
 * With an rbtree, 4096 nodes cost <=12 comparisons/lookup and <=1.2 MiB worst-case slab. */
#define MAX_NODE_NUM 4096
#define UINT32_T_BITS 32

static struct kmem_cache *g_cache = NULL;
static struct rb_root g_token_perm_tree = RB_ROOT;
static size_t g_total_node_num = 0;

int access_tokenid_get_tokenid(struct file *file, void __user *uarg)
{
	u64 token = ace5_task_token(current, false);

	(void)file;
	return copy_to_user(uarg, &token, sizeof(token)) ? -EFAULT : 0;
}

static bool check_permission_for_set_tokenid(struct file *file, unsigned long long tokenid)
{
	kuid_t uid = current_uid();
	struct inode *inode = file->f_inode;
	access_tokenid_inner *tokenid_inner = (access_tokenid_inner *)&tokenid;

	if (inode == NULL) {
		pr_err("%s: file inode is null\n", __func__);
		return false;
	}

	if (uid_eq(uid, GLOBAL_ROOT_UID) ||
	    uid_eq(uid, inode->i_uid)) {
		return true;
	} else if (uid_eq(uid, NWEBSPAWN_UID) && (tokenid_inner->render_flag == 1)) {
		return true;
	}

	return false;
}

int access_tokenid_set_tokenid(struct file *file, void __user *uarg)
{
	unsigned long long tmp = 0;

	if (copy_from_user(&tmp, uarg, sizeof(tmp)))
		return -EFAULT;

	if (!check_permission_for_set_tokenid(file, tmp))
		return -EPERM;

	return ace5_set_task_token(current, tmp, false);
}

static inline void access_tokenid_put_group_info(struct group_info *gi)
{
#ifdef __HOST_ACCESS_TOKENID_TEST__
	put_group_info(gi);
#else
	/* Mirror kernel/groups.c::groups_free() via kvfree (exported in v337
	 * Module.symvers, matching running dijun_hmos_ipc.ko) because groups_free
	 * is omitted under CONFIG_TRIM_UNUSED_KSYMS=y. */
	if (gi != NULL && refcount_dec_and_test(&gi->usage))
		kvfree(gi);
#endif
}

static bool check_permission_for_ftokenid(struct file *file)
{
	int i;
	struct group_info *group_info;
	kuid_t uid = current_uid();
	struct inode *inode = file->f_inode;

	if (inode == NULL) {
		pr_err("%s: file inode is null\n", __func__);
		return false;
	}

	if (uid_eq(uid, GLOBAL_ROOT_UID))
		return true;

	group_info = get_current_groups();
	if (group_info == NULL)
		return false;
	for (i = 0; i < group_info->ngroups; i++) {
		kgid_t gid = group_info->gid[i];

		if (gid_eq(gid, inode->i_gid)) {
			access_tokenid_put_group_info(group_info);
			return true;
		}
	}

	access_tokenid_put_group_info(group_info);
	return false;
}

int access_tokenid_get_ftokenid(struct file *file, void __user *uarg)
{
	if (!check_permission_for_ftokenid(file))
		return -EPERM;

	u64 token = ace5_task_token(current, true);
	return copy_to_user(uarg, &token, sizeof(token)) ? -EFAULT : 0;
}

int access_tokenid_set_ftokenid(struct file *file, void __user *uarg)
{
	unsigned long long tmp = 0;

	if (!check_permission_for_ftokenid(file))
		return -EPERM;

	if (copy_from_user(&tmp, uarg, sizeof(tmp)))
		return -EFAULT;

	return ace5_set_task_token(current, tmp, true);
}

static bool check_permission_for_set_token_permission(void)
{
	kuid_t uid = current_uid();
	return uid_eq(uid, ACCESS_TOKEN_UID) || uid_eq(uid, GLOBAL_ROOT_UID);
}

static struct token_perm_node *find_node_by_token(uint32_t token)
{
	struct rb_node *cur = g_token_perm_tree.rb_node;

	while (cur != NULL) {
		struct token_perm_node *entry =
			rb_entry(cur, struct token_perm_node, rb_node);
		if (token < entry->perm_data.token) {
			cur = cur->rb_left;
		} else if (token > entry->perm_data.token) {
			cur = cur->rb_right;
		} else {
			return entry;
		}
	}
	return NULL;
}

static int add_node_to_tree(struct token_perm_node *node)
{
	struct rb_node **link = &g_token_perm_tree.rb_node;
	struct rb_node *parent = NULL;

	while (*link != NULL) {
		struct token_perm_node *entry =
			rb_entry(*link, struct token_perm_node, rb_node);
		parent = *link;
		if (node->perm_data.token < entry->perm_data.token) {
			link = &(*link)->rb_left;
		} else if (node->perm_data.token > entry->perm_data.token) {
			link = &(*link)->rb_right;
		} else {
			entry->perm_data = node->perm_data;
			return 0;
		}
	}
	if (g_total_node_num >= MAX_NODE_NUM) {
		pr_err_ratelimited("%s: the number of token nodes is exceeded (max=%u).\n",
				   __func__, (unsigned int)MAX_NODE_NUM);
		return -EDQUOT;
	}
	rb_link_node(&node->rb_node, parent, link);
	rb_insert_color(&node->rb_node, &g_token_perm_tree);
	g_total_node_num++;
	return 1;
}

static struct token_perm_node *remove_node_by_token(uint32_t token)
{
	struct token_perm_node *target_node = find_node_by_token(token);

	if (target_node == NULL) {
		pr_err_ratelimited("%s: target token to be removed not found.\n", __func__);
		return NULL;
	}
	rb_erase(&target_node->rb_node, &g_token_perm_tree);
	g_total_node_num--;
	return target_node;
}

int access_tokenid_add_permission(struct file *file, void __user *uarg)
{
	(void)file;
	if (!check_permission_for_set_token_permission())
		return -EPERM;

	struct token_perm_node *node = kmem_cache_zalloc(g_cache, GFP_KERNEL);
	if (node == NULL)
		return -ENOMEM;
	if (copy_from_user(&(node->perm_data), uarg, sizeof(ioctl_add_perm_data))) {
		kmem_cache_free(g_cache, node);
		return -EFAULT;
	}

	write_lock(&token_rwlock);
	int ret = add_node_to_tree(node);
	write_unlock(&token_rwlock);
	if (ret <= 0) {
		kmem_cache_free(g_cache, node);
		return ret;
	}
	return 0;
}

int access_tokenid_remove_permission(struct file *file, void __user *uarg)
{
	(void)file;
	if (!check_permission_for_set_token_permission())
		return -EPERM;

	uint32_t token = 0;
	if (copy_from_user(&token, uarg, sizeof(token)))
		return -EFAULT;

	write_lock(&token_rwlock);
	struct token_perm_node *target_node = remove_node_by_token(token);
	write_unlock(&token_rwlock);
	if (target_node != NULL)
		kmem_cache_free(g_cache, target_node);

	return 0;
}

int access_tokenid_set_permission(struct file *file, void __user *uarg)
{
	(void)file;
	if (!check_permission_for_set_token_permission())
		return -EPERM;

	ioctl_set_get_perm_data set_perm_data;
	if (copy_from_user(&set_perm_data, uarg, sizeof(set_perm_data)))
		return -EFAULT;

	uint32_t idx = set_perm_data.op_code / UINT32_T_BITS;
	if (idx >= MAX_PERM_GROUP_NUM) {
		pr_err_ratelimited("%s: invalid op_code.\n", __func__);
		return -EINVAL;
	}

	write_lock(&token_rwlock);
	struct token_perm_node *target_node = find_node_by_token(set_perm_data.token);
	if (target_node == NULL) {
		write_unlock(&token_rwlock);
		pr_err_ratelimited("%s: token not found.\n", __func__);
		return -ENODATA;
	}
	uint32_t bit_idx = set_perm_data.op_code % UINT32_T_BITS;
	if (set_perm_data.is_granted) {
		target_node->perm_data.perm[idx] |= (uint32_t)0x01 << bit_idx;
	} else {
		target_node->perm_data.perm[idx] &= ~((uint32_t)0x01 << bit_idx);
	}
	write_unlock(&token_rwlock);
	return 0;
}

int access_tokenid_get_permission(struct file *file, void __user *uarg)
{
	ioctl_set_get_perm_data get_perm_data;

	(void)file;
	if (copy_from_user(&get_perm_data, uarg, sizeof(get_perm_data)))
		return -EFAULT;

	uint32_t idx = get_perm_data.op_code / UINT32_T_BITS;
	if (idx >= MAX_PERM_GROUP_NUM) {
		pr_err_ratelimited("%s: invalid op_code.\n", __func__);
		return -EINVAL;
	}

	read_lock(&token_rwlock);
	struct token_perm_node *target_node = find_node_by_token(get_perm_data.token);
	if (target_node == NULL) {
		read_unlock(&token_rwlock);
		return -ENODATA;
	}

	uint32_t bit_idx = get_perm_data.op_code % UINT32_T_BITS;
	int ret = (target_node->perm_data.perm[idx] & ((uint32_t)0x01 << bit_idx)) >> bit_idx;
	read_unlock(&token_rwlock);
	return ret;
}

int access_tokenid_get_permissions(struct file *file, void __user *uarg)
{
	ioctl_add_perm_data out_data;

	(void)file;
	memset(&out_data, 0, sizeof(out_data));
	if (copy_from_user(&out_data.token, uarg, sizeof(out_data.token)))
		return -EFAULT;

	read_lock(&token_rwlock);
	struct token_perm_node *target_node = find_node_by_token(out_data.token);
	if (target_node == NULL) {
		read_unlock(&token_rwlock);
		return -ENODATA;
	}
	memcpy(out_data.perm, target_node->perm_data.perm, sizeof(out_data.perm));
	read_unlock(&token_rwlock);

	return copy_to_user(uarg, &out_data, sizeof(out_data)) ? -EFAULT : 0;
}

static bool is_benign_tty_query_ioctl(unsigned int cmd)
{
	switch (cmd) {
	case TIOCGWINSZ: /* 0x5413 (21523): musl isatty/fdopen/tcgetwinsize probe */
	case TCGETS:     /* 0x5401 */
	case TCGETA:     /* 0x5405 */
	case TIOCGPGRP:  /* 0x540f */
	case TIOCGSID:   /* 0x5429 */
	case FIONREAD:   /* 0x541b */
#ifdef TCGETS2
	case TCGETS2:
#endif
		return true;
	default:
		return false;
	}
}

static long access_tokenid_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	if (is_benign_tty_query_ioctl(cmd))
		return -ENOTTY;

	if (uarg == NULL) {
		pr_err_ratelimited("%s: invalid user uarg\n", __func__);
		return -EINVAL;
	}
	long ret;
	switch (cmd) {
		case ACCESS_TOKENID_GET_TOKENID:
			ret = access_tokenid_get_tokenid(file, uarg);
			break;
		case ACCESS_TOKENID_SET_TOKENID:
			ret = access_tokenid_set_tokenid(file, uarg);
			break;
		case ACCESS_TOKENID_GET_FTOKENID:
			ret = access_tokenid_get_ftokenid(file, uarg);
			break;
		case ACCESS_TOKENID_SET_FTOKENID:
			ret = access_tokenid_set_ftokenid(file, uarg);
			break;
		case ACCESS_TOKENID_ADD_PERMISSIONS:
			ret = access_tokenid_add_permission(file, uarg);
			break;
		case ACCESS_TOKENID_REMOVE_PERMISSIONS:
			ret = access_tokenid_remove_permission(file, uarg);
			break;
		case ACCESS_TOKENID_GET_PERMISSION:
			ret = access_tokenid_get_permission(file, uarg);
			break;
		case ACCESS_TOKENID_SET_PERMISSION:
			ret = access_tokenid_set_permission(file, uarg);
			break;
		case ACCESS_TOKENID_GET_PERMISSIONS:
			ret = access_tokenid_get_permissions(file, uarg);
			break;
		case ACCESS_TOKENID_GET_PARENT_HAP:
		case ACCESS_TOKENID_SPM_GET_VERSION:
			/* Known OHOS 7.0 API 26 feature probes; return -EOPNOTSUPP silently. */
			ret = -EOPNOTSUPP;
			break;
		default:
			pr_err_ratelimited("%s: access tokenid cmd error, cmd:%u\n", __func__, cmd);
			ret = -EOPNOTSUPP;
	}

	return ret;
}

static const struct file_operations access_tokenid_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= access_tokenid_ioctl,
	.compat_ioctl	= access_tokenid_ioctl,
};

static struct miscdevice access_tokenid_device = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "access_token_id",
	.fops	= &access_tokenid_fops,
	.mode = 0666,
};

int ace5_token_device_init(void)
{
	int err;

	g_cache = kmem_cache_create("access_token_node", sizeof(struct token_perm_node), 0, SLAB_HWCACHE_ALIGN, NULL);
	if (g_cache == NULL) {
		pr_err("access_tokenid kmem_cache create failed\n");
		return -ENOMEM;
	}

	err = misc_register(&access_tokenid_device);
	if (err < 0) {
		pr_err("access_tokenid register failed\n");
		kmem_cache_destroy(g_cache);
		g_cache = NULL;
		return err;
	}

	pr_info("access_tokenid init success\n");
	return 0;
}

void ace5_token_device_exit(void)
{
	struct rb_node *cur;

	if (g_cache == NULL)
		return;
	misc_deregister(&access_tokenid_device);
	write_lock(&token_rwlock);
	while ((cur = rb_first(&g_token_perm_tree)) != NULL) {
		struct token_perm_node *node =
			rb_entry(cur, struct token_perm_node, rb_node);
		rb_erase(cur, &g_token_perm_tree);
		g_total_node_num--;
		write_unlock(&token_rwlock);
		kmem_cache_free(g_cache, node);
		write_lock(&token_rwlock);
	}
	g_token_perm_tree = RB_ROOT;
	g_total_node_num = 0;
	write_unlock(&token_rwlock);
	kmem_cache_destroy(g_cache);
	g_cache = NULL;
}

/* module entry points */

