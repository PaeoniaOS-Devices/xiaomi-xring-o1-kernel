// SPDX-License-Identifier: GPL-2.0-only
/*
 * fs/sharefs/main.c
 *
 * Copyright (c) 1998-2022 Erez Zadok
 * Copyright (c) 2009	   Shrikar Archak
 * Copyright (c) 2003-2022 Stony Brook University
 * Copyright (c) 2003-2022 The Research Foundation of SUNY
 * Copyright (c) 2023 Huawei Device Co., Ltd.
 */

#include <linux/fs_context.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/xattr.h>
#include "sharefs.h"
#include "authentication.h"

static int sharefs_xattr_get(const struct xattr_handler *handler,
			     struct dentry *dentry, struct inode *inode,
			     const char *name, void *value, size_t size)
{
	struct path lower_path;
	ssize_t res = 0;

	sharefs_get_lower_path(dentry, &lower_path);
	res = vfs_getxattr(&nop_mnt_idmap, lower_path.dentry, name, value, size);
	sharefs_put_lower_path(dentry, &lower_path);
	return res;
}

static const struct xattr_handler sharefs_xattr_handler = {
	.prefix = "",
	.get = sharefs_xattr_get,
};

static const struct xattr_handler * const sharefs_xattr_handlers[] = {
	&sharefs_xattr_handler,
	NULL,
};

/*
 * There is no need to lock the sharefs_super_info's rwsem as there is no
 * way anyone can have a reference to the superblock at this point in time.
 */
static int sharefs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	const char *dev_name = fc->source;
	struct sharefs_sb_info *ctx_sbi = fc->fs_private;
	int err = 0;
	struct super_block *lower_sb;
	struct path lower_path;
	struct inode *inode;

	if (!dev_name || !*dev_name)
		return -EINVAL;

	/* parse lower path */
	err = kern_path(dev_name, LOOKUP_FOLLOW | LOOKUP_DIRECTORY,
			&lower_path);
	if (err) {
		printk(KERN_ERR	"sharefs: error accessing "
		       "lower directory '%s'\n", dev_name);
		goto out;
	}

	lower_sb = lower_path.dentry->d_sb;
	sb->s_stack_depth = lower_sb->s_stack_depth + 1;
	if (sb->s_stack_depth > FILESYSTEM_MAX_STACK_DEPTH) {
		pr_err("sharefs: maximum fs stacking depth exceeded\n");
		err = -EINVAL;
		goto out_pput;
	}

	/* allocate superblock private data */
	sb->s_fs_info = kmemdup(ctx_sbi, sizeof(struct sharefs_sb_info),
				GFP_KERNEL);
	if (!SHAREFS_SB(sb)) {
		printk(KERN_CRIT "sharefs: fill_super: out of memory\n");
		err = -ENOMEM;
		goto out_pput;
	}
	SHAREFS_SB(sb)->share_perm_mask = SHAREFS_PERM_MASK_DEFAULT;

	/* set the lower superblock field of upper superblock */
	atomic_inc(&lower_sb->s_active);
	sharefs_set_lower_super(sb, lower_sb);

	/*
	 * probe the lower fs once at mount time.  Case-sensitive
	 * lowers (f2fs, tmpfs) get the sharefs CI fallback; CI-native
	 * ones (vfat, exfat, casefold ext4) handle it themselves.
	 */
	SHAREFS_SB(sb)->lower_sensitive =
		sharefs_lower_is_case_sensitive(lower_sb);
	pr_info("sharefs: lower %s case_sensitive=%d, sharefs ci=%d\n",
		lower_sb->s_type->name, SHAREFS_SB(sb)->lower_sensitive,
		!SHAREFS_SB(sb)->case_sensitive &&
		SHAREFS_SB(sb)->lower_sensitive);

	/* inherit maxbytes from lower file system */
	sb->s_maxbytes = lower_sb->s_maxbytes;

	/*
	 * Our c/m/atime granularity is 1 ns because we may stack on file
	 * systems whose granularity is as good.
	 */
	sb->s_time_gran = 1;

	sb->s_xattr = sharefs_xattr_handlers;

	sb->s_op = &sharefs_sops;
	sb->s_magic = SHAREFS_SUPER_MAGIC;
	set_default_d_op(sb, sharefs_pick_dops(sb));

	/* get a new inode and allocate our root dentry */
	inode = sharefs_iget(sb, d_inode(lower_path.dentry));
	if (IS_ERR(inode)) {
		err = PTR_ERR(inode);
		goto out_sput;
	}
	sharefs_root_inode_perm_init(inode);
	sb->s_root = d_make_root(inode);
	if (!sb->s_root) {
		err = -ENOMEM;
		goto out_sput;
	}

	/* link the upper and lower dentries */
	sb->s_root->d_fsdata = NULL;
	err = new_dentry_private_data(sb->s_root);
	if (err)
		goto out_freeroot;

	/* set the lower dentries for s_root */
	sharefs_set_lower_path(sb->s_root, &lower_path);

	if (!(fc->sb_flags & SB_SILENT))
		printk(KERN_INFO
		       "sharefs: mounted on top of %s type %s\n",
		       dev_name, lower_sb->s_type->name);
	goto out; /* all is well */

out_freeroot:
	dput(sb->s_root);
	sb->s_root = NULL;
out_sput:
	sharefs_set_lower_super(sb, NULL);
	atomic_dec(&lower_sb->s_active);
	kfree(sb->s_fs_info);
	sb->s_fs_info = NULL;
out_pput:
	path_put(&lower_path);
out:
	return err;
}

static int sharefs_get_tree(struct fs_context *fc)
{
	if (!fc->source || !*fc->source)
		return -EINVAL;
	return get_tree_nodev(fc, sharefs_fill_super);
}

static void sharefs_free_fc(struct fs_context *fc)
{
	kfree(fc->fs_private);
}

static const struct fs_context_operations sharefs_context_ops = {
	.free		= sharefs_free_fc,
	.parse_param	= sharefs_parse_param,
	.get_tree	= sharefs_get_tree,
};

static int sharefs_init_fs_context(struct fs_context *fc)
{
	struct sharefs_sb_info *ctx_sbi;

	ctx_sbi = kzalloc(sizeof(*ctx_sbi), GFP_KERNEL);
	if (!ctx_sbi)
		return -ENOMEM;
	ctx_sbi->share_perm_mask = SHAREFS_PERM_MASK_DEFAULT;
	fc->fs_private = ctx_sbi;
	fc->ops = &sharefs_context_ops;
	return 0;
}

static struct file_system_type sharefs_fs_type = {
	.owner		= THIS_MODULE,
	.name		= SHAREFS_NAME,
	.init_fs_context = sharefs_init_fs_context,
	.kill_sb	= kill_anon_super,
	.fs_flags	= 0,
};

static int __init init_sharefs_fs(void)
{
	int err;

	pr_info("Registering sharefs");

	err = sharefs_init_inode_cache();
	if (err)
		goto err_out;
	err = sharefs_init_dentry_cache();
	if (err)
		goto err_inode;
	err = register_filesystem(&sharefs_fs_type);
	if (err) {
		sharefs_err("share register failed!");
		goto err_dentry;
	}

	err = sharefs_init_configfs();
	if (err)
		goto err_unreg;
	return 0;

err_unreg:
	unregister_filesystem(&sharefs_fs_type);
err_dentry:
	sharefs_destroy_dentry_cache();
err_inode:
	sharefs_destroy_inode_cache();
err_out:
	sharefs_err("sharefs init failed!");
	return err;
}

static void __exit exit_sharefs_fs(void)
{
	sharefs_exit_configfs();
	unregister_filesystem(&sharefs_fs_type);
	rcu_barrier();
	sharefs_destroy_dentry_cache();
	sharefs_destroy_inode_cache();
	pr_info("Completed sharefs module unload\n");
}

module_init(init_sharefs_fs);
module_exit(exit_sharefs_fs);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Share File System");
MODULE_ALIAS_FS("sharefs");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_EXPORT_ONLY");