/* SPDX-License-Identifier: GPL-2.0 */
#include <crypto/skcipher.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/highmem.h>
#include <linux/hmos_code_decrypt.h>
#include <linux/init.h>
#include <linux/jhash.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/pagemap.h>
#include <linux/rcupdate.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/xattr.h>

#include "hmos_code_decrypt_core.h"

#define HMOS_CD_META_CACHE_MAX 256U
#define HMOS_CD_UID_BIND_MAX 64U

static char *hmos_cd_dev_name = "code_decrypt";
module_param_named(dev_name, hmos_cd_dev_name, charp, 0444);

struct hmos_cd_key_entry {
	struct hlist_node hnode;
	struct rcu_head rcu;
	char app_id[HMOS_CD_APP_ID_MAX];
	u32 app_id_len;
	u32 version_code;
	u8 key64[HMOS_CD_KEY_SIZE];
};

struct hmos_cd_meta {
	struct kref ref;
	char app_id[HMOS_CD_APP_ID_MAX];
	u32 app_id_len;
	u32 version_code;
	u32 range_count;
	struct hmos_cd_range ranges[];
};

struct hmos_cd_inode_entry {
	struct hlist_node hnode;
	struct list_head lru;
	struct inode *inode;
	struct super_block *sb;
	unsigned long ino;
	u32 generation;
	struct timespec64 ctime;
	bool pinned_ioctl;
	struct hmos_cd_meta *meta;
};

struct hmos_cd_file_entry {
	struct hlist_node hnode;
	struct file *file;
	const struct vm_operations_struct *orig_vm_ops;
	struct hmos_cd_meta *meta;
	unsigned long vma_refcnt;
};

struct hmos_cd_vma_entry {
	struct hlist_node hnode;
	struct vm_area_struct *vma;
	struct file *file;
	const struct vm_operations_struct *orig_vm_ops;
	struct hmos_cd_meta *meta;
};

struct hmos_cd_uid_binding {
	u32 caller_uid;
	u32 target_uid;
	bool active;
};

struct hmos_cd_fault_ctx {
	struct file *file;
	struct crypto_sync_skcipher *tfm;
};

static DEFINE_SPINLOCK(hmos_cd_key_lock);
static DEFINE_HASHTABLE(hmos_cd_key_ht, 6);

static DEFINE_SPINLOCK(hmos_cd_meta_lock);
static DEFINE_HASHTABLE(hmos_cd_meta_ht, 7);
static LIST_HEAD(hmos_cd_meta_lru);
static u32 hmos_cd_meta_count;

static DEFINE_SPINLOCK(hmos_cd_vma_lock);
static DEFINE_HASHTABLE(hmos_cd_vma_ht, 7);
static DEFINE_HASHTABLE(hmos_cd_file_ht, 7);

static DEFINE_SPINLOCK(hmos_cd_uid_lock);
static struct hmos_cd_uid_binding hmos_cd_uid_bindings[HMOS_CD_UID_BIND_MAX];

static u32 hmos_cd_hash_key(const char *app_id, u32 app_id_len, u32 version_code)
{
	return jhash(app_id, app_id_len, version_code);
}

static void hmos_cd_meta_release(struct kref *ref)
{
	struct hmos_cd_meta *meta = container_of(ref, struct hmos_cd_meta, ref);

	kvfree(meta);
}

static void hmos_cd_meta_put(struct hmos_cd_meta *meta)
{
	if (meta)
		kref_put(&meta->ref, hmos_cd_meta_release);
}

static struct hmos_cd_meta *hmos_cd_meta_alloc(const char *app_id, u32 app_id_len,
					       u32 version_code,
					       const struct hmos_cd_range *ranges,
					       u32 range_count)
{
	struct hmos_cd_meta *meta;
	size_t alloc_sz;

	if (app_id_len == 0 || app_id_len > HMOS_CD_APP_ID_MAX || range_count == 0)
		return NULL;
	alloc_sz = struct_size(meta, ranges, range_count);
	meta = kvzalloc(alloc_sz, GFP_KERNEL);
	if (!meta)
		return NULL;
	kref_init(&meta->ref);
	memcpy(meta->app_id, app_id, app_id_len);
	meta->app_id_len = app_id_len;
	meta->version_code = version_code;
	meta->range_count = range_count;
	memcpy(meta->ranges, ranges, (size_t)range_count * sizeof(*ranges));
	return meta;
}

static void hmos_cd_key_rcu_free(struct rcu_head *head)
{
	struct hmos_cd_key_entry *entry = container_of(head, struct hmos_cd_key_entry, rcu);

	memzero_explicit(entry->key64, sizeof(entry->key64));
	kfree(entry);
}

static bool hmos_cd_key_match(const struct hmos_cd_key_entry *entry,
			      const char *app_id, u32 app_id_len, u32 version_code)
{
	return entry->version_code == version_code &&
	       entry->app_id_len == app_id_len &&
	       memcmp(entry->app_id, app_id, app_id_len) == 0;
}

static int hmos_cd_lookup_key_copy(const char *app_id, u32 app_id_len,
				   u32 version_code, u8 out_key[HMOS_CD_KEY_SIZE])
{
	struct hmos_cd_key_entry *entry;
	u32 hash = hmos_cd_hash_key(app_id, app_id_len, version_code);
	int ret = -ENOKEY;

	rcu_read_lock();
	hash_for_each_possible_rcu(hmos_cd_key_ht, entry, hnode, hash) {
		if (hmos_cd_key_match(entry, app_id, app_id_len, version_code)) {
			memcpy(out_key, entry->key64, HMOS_CD_KEY_SIZE);
			ret = 0;
			break;
		}
	}
	rcu_read_unlock();
	return ret;
}

static bool hmos_cd_key_exists(const char *app_id, u32 app_id_len, u32 version_code)
{
	struct hmos_cd_key_entry *entry;
	u32 hash = hmos_cd_hash_key(app_id, app_id_len, version_code);
	bool found = false;

	rcu_read_lock();
	hash_for_each_possible_rcu(hmos_cd_key_ht, entry, hnode, hash) {
		if (hmos_cd_key_match(entry, app_id, app_id_len, version_code)) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static int hmos_cd_upsert_key(const char *app_id, u32 app_id_len,
			      u32 version_code, const u8 key64[HMOS_CD_KEY_SIZE])
{
	struct hmos_cd_key_entry *new_entry;
	struct hmos_cd_key_entry *cur;
	struct hmos_cd_key_entry *old_entry = NULL;
	u32 hash;

	if (app_id_len == 0 || app_id_len > HMOS_CD_APP_ID_MAX)
		return -EINVAL;

	new_entry = kzalloc(sizeof(*new_entry), GFP_KERNEL);
	if (!new_entry)
		return -ENOMEM;

	memcpy(new_entry->app_id, app_id, app_id_len);
	new_entry->app_id_len = app_id_len;
	new_entry->version_code = version_code;
	memcpy(new_entry->key64, key64, HMOS_CD_KEY_SIZE);
	hash = hmos_cd_hash_key(app_id, app_id_len, version_code);

	spin_lock(&hmos_cd_key_lock);
	hash_for_each_possible(hmos_cd_key_ht, cur, hnode, hash) {
		if (hmos_cd_key_match(cur, app_id, app_id_len, version_code)) {
			old_entry = cur;
			hash_del_rcu(&cur->hnode);
			break;
		}
	}
	hash_add_rcu(hmos_cd_key_ht, &new_entry->hnode, hash);
	spin_unlock(&hmos_cd_key_lock);

	if (old_entry)
		call_rcu(&old_entry->rcu, hmos_cd_key_rcu_free);
	return 0;
}

static int hmos_cd_remove_key(const char *app_id, u32 app_id_len, u32 version_code)
{
	struct hmos_cd_key_entry *cur;
	struct hmos_cd_key_entry *victim = NULL;
	u32 hash;

	if (app_id_len == 0 || app_id_len > HMOS_CD_APP_ID_MAX)
		return -EINVAL;
	hash = hmos_cd_hash_key(app_id, app_id_len, version_code);

	spin_lock(&hmos_cd_key_lock);
	hash_for_each_possible(hmos_cd_key_ht, cur, hnode, hash) {
		if (hmos_cd_key_match(cur, app_id, app_id_len, version_code)) {
			victim = cur;
			hash_del_rcu(&cur->hnode);
			break;
		}
	}
	spin_unlock(&hmos_cd_key_lock);

	if (!victim)
		return -ENOKEY;

	synchronize_rcu();
	memzero_explicit(victim->key64, sizeof(victim->key64));
	kfree(victim);
	return 0;
}

static void hmos_cd_clear_all_keys(void)
{
	HLIST_HEAD(dead);
	struct hmos_cd_key_entry *cur;
	struct hlist_node *tmp;
	int bkt;

	spin_lock(&hmos_cd_key_lock);
	hash_for_each_safe(hmos_cd_key_ht, bkt, tmp, cur, hnode) {
		hash_del_rcu(&cur->hnode);
		hlist_add_head(&cur->hnode, &dead);
	}
	spin_unlock(&hmos_cd_key_lock);

	synchronize_rcu();
	hlist_for_each_entry_safe(cur, tmp, &dead, hnode) {
		hlist_del(&cur->hnode);
		memzero_explicit(cur->key64, sizeof(cur->key64));
		kfree(cur);
	}
}

static bool hmos_cd_inode_matches(const struct hmos_cd_inode_entry *entry,
				  struct inode *inode)
{
	struct timespec64 ctime;

	if (entry->inode != inode || entry->sb != inode->i_sb ||
	    entry->ino != inode->i_ino || entry->generation != inode->i_generation)
		return false;
	if (entry->pinned_ioctl)
		return true;
	ctime = inode_get_ctime(inode);
	return entry->ctime.tv_sec == ctime.tv_sec &&
	       entry->ctime.tv_nsec == ctime.tv_nsec;
}

static struct hmos_cd_meta *hmos_cd_meta_cache_get(struct inode *inode)
{
	struct hmos_cd_inode_entry *entry;
	struct hmos_cd_meta *meta = NULL;
	unsigned long key = (unsigned long)inode;

	spin_lock(&hmos_cd_meta_lock);
	hash_for_each_possible(hmos_cd_meta_ht, entry, hnode, key) {
		if (hmos_cd_inode_matches(entry, inode)) {
			kref_get(&entry->meta->ref);
			meta = entry->meta;
			list_move(&entry->lru, &hmos_cd_meta_lru);
			break;
		}
	}
	spin_unlock(&hmos_cd_meta_lock);
	return meta;
}

static void hmos_cd_meta_cache_put(struct inode *inode, struct hmos_cd_meta *meta,
				   bool pinned_ioctl)
{
	struct hmos_cd_inode_entry *new_entry;
	struct hmos_cd_inode_entry *entry;
	struct hmos_cd_inode_entry *evict = NULL;
	struct hmos_cd_meta *old_meta = NULL;
	unsigned long key = (unsigned long)inode;
	struct timespec64 ctime = inode_get_ctime(inode);

	new_entry = kzalloc(sizeof(*new_entry), GFP_KERNEL);
	if (!new_entry)
		return;

	kref_get(&meta->ref);
	new_entry->inode = inode;
	new_entry->sb = inode->i_sb;
	new_entry->ino = inode->i_ino;
	new_entry->generation = inode->i_generation;
	new_entry->ctime = ctime;
	new_entry->pinned_ioctl = pinned_ioctl;
	new_entry->meta = meta;

	spin_lock(&hmos_cd_meta_lock);
	hash_for_each_possible(hmos_cd_meta_ht, entry, hnode, key) {
		if (entry->inode == inode) {
			old_meta = entry->meta;
			entry->sb = inode->i_sb;
			entry->ino = inode->i_ino;
			entry->generation = inode->i_generation;
			entry->ctime = ctime;
			entry->pinned_ioctl = pinned_ioctl;
			entry->meta = meta;
			list_move(&entry->lru, &hmos_cd_meta_lru);
			spin_unlock(&hmos_cd_meta_lock);
			kfree(new_entry);
			hmos_cd_meta_put(old_meta);
			return;
		}
	}

	hash_add(hmos_cd_meta_ht, &new_entry->hnode, key);
	list_add(&new_entry->lru, &hmos_cd_meta_lru);
	hmos_cd_meta_count++;

	if (hmos_cd_meta_count > HMOS_CD_META_CACHE_MAX) {
		struct hmos_cd_inode_entry *cand;

		list_for_each_entry_reverse(cand, &hmos_cd_meta_lru, lru) {
			if (!cand->pinned_ioctl) {
				evict = cand;
				break;
			}
		}
		if (!evict && !list_empty(&hmos_cd_meta_lru))
			evict = list_last_entry(&hmos_cd_meta_lru,
						struct hmos_cd_inode_entry, lru);
		if (evict) {
			hash_del(&evict->hnode);
			list_del(&evict->lru);
			hmos_cd_meta_count--;
		}
	}
	spin_unlock(&hmos_cd_meta_lock);

	if (evict) {
		hmos_cd_meta_put(evict->meta);
		kfree(evict);
	}
}

#ifdef HMOS_CODE_DECRYPT_HOST_TEST
static void hmos_cd_meta_cache_clear(void)
{
	LIST_HEAD(dead);
	struct hmos_cd_inode_entry *entry;
	struct hmos_cd_inode_entry *tmp;

	spin_lock(&hmos_cd_meta_lock);
	list_for_each_entry_safe(entry, tmp, &hmos_cd_meta_lru, lru) {
		hash_del(&entry->hnode);
		list_move(&entry->lru, &dead);
	}
	hmos_cd_meta_count = 0;
	spin_unlock(&hmos_cd_meta_lock);

	list_for_each_entry_safe(entry, tmp, &dead, lru) {
		list_del(&entry->lru);
		hmos_cd_meta_put(entry->meta);
		kfree(entry);
	}
}
#endif

static struct hmos_cd_meta *hmos_cd_load_xattr_meta(struct file *file)
{
	struct dentry *dentry = file->f_path.dentry;
	struct inode *inode = file_inode(file);
	struct hmos_cd_parsed_meta parsed;
	struct hmos_cd_meta *meta = NULL;
	u8 *blob = NULL;
	ssize_t sz;
	u32 ranges_off = 0;
	int rc;

	sz = __vfs_getxattr(dentry, inode, HMOS_CD_XATTR_NAME, NULL, 0);
	if (sz <= 0 || sz > HMOS_CD_XATTR_MAX_SIZE)
		return NULL;

	blob = kvmalloc((size_t)sz, GFP_KERNEL);
	if (!blob)
		return NULL;

	sz = __vfs_getxattr(dentry, inode, HMOS_CD_XATTR_NAME, blob, (size_t)sz);
	if (sz <= 0 || sz > HMOS_CD_XATTR_MAX_SIZE)
		goto out_free_blob;

	rc = hmos_cd_parse_xattr_v2_header(blob, (size_t)sz, &parsed, &ranges_off);
	if (rc != 0)
		goto out_free_blob;

	meta = kvzalloc(struct_size(meta, ranges, parsed.range_count), GFP_KERNEL);
	if (!meta)
		goto out_free_blob;

	kref_init(&meta->ref);
	memcpy(meta->app_id, parsed.app_id, parsed.app_id_len);
	meta->app_id_len = parsed.app_id_len;
	meta->version_code = parsed.version_code;
	meta->range_count = parsed.range_count;

	rc = hmos_cd_parse_xattr_v2_ranges(blob, (size_t)sz, ranges_off,
					   parsed.range_count, meta->ranges);
	if (rc != 0) {
		kvfree(meta);
		meta = NULL;
	}

out_free_blob:
	kvfree(blob);
	return meta;
}

static int hmos_cd_kernel_read_all(void *ctx_ptr, u64 file_off, u8 *buf, size_t len)
{
	struct hmos_cd_fault_ctx *ctx = ctx_ptr;
	loff_t pos = (loff_t)file_off;
	size_t done = 0;

	if (file_off > (u64)LLONG_MAX)
		return -EINVAL;

	while (done < len) {
		ssize_t n = kernel_read(ctx->file, buf + done, len - done, &pos);

		if (n < 0)
			return (int)n;
		if (n == 0)
			return -EIO;
		done += (size_t)n;
	}
	return 0;
}

static int hmos_cd_xts_decrypt_cb(void *ctx_ptr, const u8 tweak[HMOS_CD_IV_SIZE],
				  const u8 *src, u8 *dst, size_t len)
{
	struct hmos_cd_fault_ctx *ctx = ctx_ptr;
	SYNC_SKCIPHER_REQUEST_ON_STACK(req, ctx->tfm);
	struct scatterlist sg_src;
	struct scatterlist sg_dst;
	u8 iv[HMOS_CD_IV_SIZE];
	int rc;

	memcpy(iv, tweak, HMOS_CD_IV_SIZE);
	sg_init_one(&sg_src, src, len);
	sg_init_one(&sg_dst, dst, len);
	skcipher_request_set_sync_tfm(req, ctx->tfm);
	skcipher_request_set_callback(req, 0, NULL, NULL);
	skcipher_request_set_crypt(req, &sg_src, &sg_dst, len, iv);
	rc = crypto_skcipher_decrypt(req);
	skcipher_request_zero(req);
	memzero_explicit(iv, sizeof(iv));
	return rc;
}

static bool hmos_cd_lookup_vma_locked(struct vm_area_struct *vma,
				      const struct vm_operations_struct **out_ops,
				      struct hmos_cd_meta **out_meta)
{
	struct hmos_cd_vma_entry *ve;
	struct hmos_cd_file_entry *fe;

	hash_for_each_possible(hmos_cd_vma_ht, ve, hnode, (unsigned long)vma) {
		if (ve->vma == vma) {
			*out_ops = ve->orig_vm_ops;
			kref_get(&ve->meta->ref);
			*out_meta = ve->meta;
			return true;
		}
	}

	if (!vma->vm_file)
		return false;

	hash_for_each_possible(hmos_cd_file_ht, fe, hnode, (unsigned long)vma->vm_file) {
		if (fe->file == vma->vm_file) {
			*out_ops = fe->orig_vm_ops;
			kref_get(&fe->meta->ref);
			*out_meta = fe->meta;
			return true;
		}
	}

	return false;
}

static vm_fault_t hmos_cd_vma_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct file *file = vma->vm_file;
	const struct vm_operations_struct *orig_ops = NULL;
	struct hmos_cd_meta *meta = NULL;
	struct folio *folio = NULL;
	struct crypto_sync_skcipher *tfm = NULL;
	struct hmos_cd_fault_ctx fctx;
	u8 *scratch = NULL;
	u8 *page_buf;
	u8 *unit_ct;
	u8 *unit_pt;
	u8 key64[HMOS_CD_KEY_SIZE];
	u64 page_off;
	loff_t isize;
	size_t page_len;
	int rc;
	void *kaddr;

	if (!file)
		return VM_FAULT_SIGBUS;
	if (vmf->pgoff > ((u64)LLONG_MAX >> PAGE_SHIFT))
		return VM_FAULT_SIGBUS;

	spin_lock(&hmos_cd_vma_lock);
	if (!hmos_cd_lookup_vma_locked(vma, &orig_ops, &meta)) {
		spin_unlock(&hmos_cd_vma_lock);
		return VM_FAULT_SIGBUS;
	}
	spin_unlock(&hmos_cd_vma_lock);

	isize = i_size_read(file_inode(file));
	if (hmos_cd_calc_fault_window((u64)vmf->pgoff, (s64)isize,
				      PAGE_SIZE, PAGE_SHIFT,
				      &page_off, &page_len) != 0) {
		hmos_cd_meta_put(meta);
		return VM_FAULT_SIGBUS;
	}

	rc = hmos_cd_page_overlaps_any(page_off, page_len, meta->ranges, meta->range_count);
	if (rc < 0) {
		hmos_cd_meta_put(meta);
		return VM_FAULT_SIGBUS;
	}
	if (rc == 0) {
		hmos_cd_meta_put(meta);
		if (!orig_ops || !orig_ops->fault)
			return VM_FAULT_SIGBUS;
		return orig_ops->fault(vmf);
	}

	rc = hmos_cd_lookup_key_copy(meta->app_id, meta->app_id_len,
				     meta->version_code, key64);
	if (rc != 0) {
		hmos_cd_meta_put(meta);
		return VM_FAULT_SIGBUS;
	}

	tfm = crypto_alloc_sync_skcipher("xts(aes)", 0, 0);
	if (IS_ERR(tfm)) {
		memzero_explicit(key64, sizeof(key64));
		hmos_cd_meta_put(meta);
		return VM_FAULT_SIGBUS;
	}

	rc = crypto_sync_skcipher_setkey(tfm, key64, HMOS_CD_KEY_SIZE);
	memzero_explicit(key64, sizeof(key64));
	if (rc != 0) {
		crypto_free_sync_skcipher(tfm);
		hmos_cd_meta_put(meta);
		return VM_FAULT_SIGBUS;
	}

	scratch = kmalloc(PAGE_SIZE + 2U * HMOS_CD_DATA_UNIT_SIZE, GFP_KERNEL);
	if (!scratch) {
		crypto_free_sync_skcipher(tfm);
		hmos_cd_meta_put(meta);
		return VM_FAULT_OOM;
	}

	page_buf = scratch;
	unit_ct = scratch + PAGE_SIZE;
	unit_pt = unit_ct + HMOS_CD_DATA_UNIT_SIZE;

	fctx.file = file;
	fctx.tfm = tfm;
	rc = hmos_cd_decrypt_page_slice(page_off, page_len, page_buf, unit_ct, unit_pt,
					meta->ranges, meta->range_count,
					hmos_cd_kernel_read_all, hmos_cd_xts_decrypt_cb,
					&fctx);
	crypto_free_sync_skcipher(tfm);
	if (rc < 0) {
		memzero_explicit(scratch, PAGE_SIZE + 2U * HMOS_CD_DATA_UNIT_SIZE);
		kfree(scratch);
		hmos_cd_meta_put(meta);
		return VM_FAULT_SIGBUS;
	}

	folio = folio_alloc(GFP_HIGHUSER_MOVABLE | __GFP_ZERO, 0);
	if (!folio) {
		memzero_explicit(scratch, PAGE_SIZE + 2U * HMOS_CD_DATA_UNIT_SIZE);
		kfree(scratch);
		hmos_cd_meta_put(meta);
		return VM_FAULT_OOM;
	}

	kaddr = kmap_local_page(&folio->page);
	memcpy(kaddr, page_buf, page_len);
	kunmap_local(kaddr);
	flush_dcache_page(&folio->page);
	folio_mark_uptodate(folio);

	memzero_explicit(scratch, PAGE_SIZE + 2U * HMOS_CD_DATA_UNIT_SIZE);
	kfree(scratch);
	hmos_cd_meta_put(meta);

	vmf->page = &folio->page;
	return 0;
}

static void hmos_cd_vma_open(struct vm_area_struct *vma)
{
	struct hmos_cd_file_entry *fe;
	struct hmos_cd_vma_entry *ve;
	const struct vm_operations_struct *orig_ops = NULL;
	struct hmos_cd_meta *meta = NULL;

	if (!vma->vm_file)
		return;

	ve = kzalloc(sizeof(*ve), GFP_KERNEL);

	spin_lock(&hmos_cd_vma_lock);
	hash_for_each_possible(hmos_cd_file_ht, fe, hnode, (unsigned long)vma->vm_file) {
		if (fe->file == vma->vm_file) {
			fe->vma_refcnt++;
			orig_ops = fe->orig_vm_ops;
			if (ve) {
				kref_get(&fe->meta->ref);
				meta = fe->meta;
				ve->vma = vma;
				ve->file = vma->vm_file;
				ve->orig_vm_ops = orig_ops;
				ve->meta = meta;
				hash_add(hmos_cd_vma_ht, &ve->hnode, (unsigned long)vma);
				ve = NULL;
			}
			break;
		}
	}
	spin_unlock(&hmos_cd_vma_lock);

	if (ve)
		kfree(ve);

	if (orig_ops && orig_ops->open)
		orig_ops->open(vma);
}

static void hmos_cd_vma_close(struct vm_area_struct *vma)
{
	struct hmos_cd_vma_entry *ve;
	struct hmos_cd_vma_entry *found_ve = NULL;
	struct hmos_cd_file_entry *fe;
	struct hmos_cd_file_entry *dead_fe = NULL;
	const struct vm_operations_struct *orig_ops = NULL;

	spin_lock(&hmos_cd_vma_lock);
	hash_for_each_possible(hmos_cd_vma_ht, ve, hnode, (unsigned long)vma) {
		if (ve->vma == vma) {
			hash_del(&ve->hnode);
			found_ve = ve;
			orig_ops = ve->orig_vm_ops;
			break;
		}
	}

	if (vma->vm_file) {
		hash_for_each_possible(hmos_cd_file_ht, fe, hnode, (unsigned long)vma->vm_file) {
			if (fe->file == vma->vm_file) {
				if (!orig_ops)
					orig_ops = fe->orig_vm_ops;
				if (fe->vma_refcnt > 0)
					fe->vma_refcnt--;
				if (fe->vma_refcnt == 0) {
					hash_del(&fe->hnode);
					dead_fe = fe;
				}
				break;
			}
		}
	}
	spin_unlock(&hmos_cd_vma_lock);

	if (orig_ops && orig_ops->close)
		orig_ops->close(vma);

	if (found_ve) {
		hmos_cd_meta_put(found_ve->meta);
		kfree(found_ve);
	}
	if (dead_fe) {
		hmos_cd_meta_put(dead_fe->meta);
		kfree(dead_fe);
	}
}

static int hmos_cd_vma_may_split(struct vm_area_struct *vma, unsigned long addr)
{
	const struct vm_operations_struct *orig_ops = NULL;
	struct hmos_cd_meta *meta = NULL;

	spin_lock(&hmos_cd_vma_lock);
	hmos_cd_lookup_vma_locked(vma, &orig_ops, &meta);
	spin_unlock(&hmos_cd_vma_lock);
	hmos_cd_meta_put(meta);

	if (orig_ops && orig_ops->may_split)
		return orig_ops->may_split(vma, addr);
	return 0;
}

static int hmos_cd_vma_mremap(struct vm_area_struct *vma)
{
	const struct vm_operations_struct *orig_ops = NULL;
	struct hmos_cd_meta *meta = NULL;

	spin_lock(&hmos_cd_vma_lock);
	hmos_cd_lookup_vma_locked(vma, &orig_ops, &meta);
	spin_unlock(&hmos_cd_vma_lock);
	hmos_cd_meta_put(meta);

	if (orig_ops && orig_ops->mremap)
		return orig_ops->mremap(vma);
	return 0;
}

static int hmos_cd_vma_mprotect(struct vm_area_struct *vma, unsigned long start,
				unsigned long end, unsigned long newflags)
{
	const struct vm_operations_struct *orig_ops = NULL;
	struct hmos_cd_meta *meta = NULL;

	if (newflags & VM_SHARED)
		return -EACCES;

	spin_lock(&hmos_cd_vma_lock);
	hmos_cd_lookup_vma_locked(vma, &orig_ops, &meta);
	spin_unlock(&hmos_cd_vma_lock);
	hmos_cd_meta_put(meta);

	if (orig_ops && orig_ops->mprotect)
		return orig_ops->mprotect(vma, start, end, newflags);
	return 0;
}

static const struct vm_operations_struct hmos_cd_vm_ops = {
	.open = hmos_cd_vma_open,
	.close = hmos_cd_vma_close,
	.may_split = hmos_cd_vma_may_split,
	.mremap = hmos_cd_vma_mremap,
	.mprotect = hmos_cd_vma_mprotect,
	.fault = hmos_cd_vma_fault,
};

static void hmos_cd_maybe_attach_vma(struct vm_area_struct *vma)
{
	struct file *file;
	struct inode *inode;
	struct hmos_cd_meta *meta;
	struct hmos_cd_vma_entry *ve;
	struct hmos_cd_file_entry *fe;
	struct hmos_cd_file_entry *new_fe = NULL;
	const struct vm_operations_struct *orig_ops;

	if (!vma || !vma->vm_file || !vma->vm_ops)
		return;
	if (vma->vm_ops == &hmos_cd_vm_ops)
		return;
	if (vma->vm_flags & (VM_SHARED | VM_WRITE | VM_IO | VM_PFNMAP | VM_MIXEDMAP))
		return;

	file = vma->vm_file;
	inode = file_inode(file);
	if (!inode || !S_ISREG(inode->i_mode))
		return;

	meta = hmos_cd_meta_cache_get(inode);
	if (!meta) {
		meta = hmos_cd_load_xattr_meta(file);
		if (!meta)
			return;
		hmos_cd_meta_cache_put(inode, meta, false);
	}

	orig_ops = vma->vm_ops;
	ve = kzalloc(sizeof(*ve), GFP_KERNEL);
	new_fe = kzalloc(sizeof(*new_fe), GFP_KERNEL);
	if (!ve || !new_fe) {
		kfree(ve);
		kfree(new_fe);
		hmos_cd_meta_put(meta);
		return;
	}

	spin_lock(&hmos_cd_vma_lock);
	fe = NULL;
	{
		struct hmos_cd_file_entry *cur;

		hash_for_each_possible(hmos_cd_file_ht, cur, hnode, (unsigned long)file) {
			if (cur->file == file) {
				fe = cur;
				break;
			}
		}
	}

	if (fe) {
		if (fe->orig_vm_ops != orig_ops) {
			spin_unlock(&hmos_cd_vma_lock);
			kfree(ve);
			kfree(new_fe);
			hmos_cd_meta_put(meta);
			return;
		}
		fe->vma_refcnt++;
		kfree(new_fe);
		new_fe = NULL;
	} else {
		new_fe->file = file;
		new_fe->orig_vm_ops = orig_ops;
		kref_get(&meta->ref);
		new_fe->meta = meta;
		new_fe->vma_refcnt = 1;
		hash_add(hmos_cd_file_ht, &new_fe->hnode, (unsigned long)file);
	}

	ve->vma = vma;
	ve->file = file;
	ve->orig_vm_ops = orig_ops;
	ve->meta = meta;
	hash_add(hmos_cd_vma_ht, &ve->hnode, (unsigned long)vma);
	vma->vm_ops = &hmos_cd_vm_ops;
	spin_unlock(&hmos_cd_vma_lock);
}

static const struct hmos_code_decrypt_ops hmos_cd_hook_ops = {
	.owner = THIS_MODULE,
	.maybe_attach_vma = hmos_cd_maybe_attach_vma,
};

static int hmos_cd_ioctl_inject_key(const struct code_decrypt_ioctl_arg *arg)
{
	struct hmos_cd_inject_key *req;
	int rc;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (arg->len1 != sizeof(*req) || arg->len2 != 0 || arg->ptr1 == 0)
		return -EINVAL;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, u64_to_user_ptr(arg->ptr1), sizeof(*req))) {
		rc = -EFAULT;
		goto out;
	}

	if (req->app_id_len == 0 || req->app_id_len > HMOS_CD_APP_ID_MAX) {
		rc = -EINVAL;
		goto out;
	}

	rc = hmos_cd_upsert_key(req->app_id, req->app_id_len,
				req->version_code, req->key64);
out:
	memzero_explicit(req, sizeof(*req));
	kfree(req);
	return rc;
}

static int hmos_cd_ioctl_set_key(const struct code_decrypt_ioctl_arg *arg)
{
	char app_id[HMOS_CD_APP_ID_MAX];
	u32 version_code = 0;

	if (arg->len1 == 4U && arg->len2 == 0U && arg->ptr1 != 0) {
		u32 target_uid = 0;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (copy_from_user(&target_uid, u64_to_user_ptr(arg->ptr1), sizeof(target_uid)))
			return -EFAULT;
		return 0;
	}

	if (arg->len1 == 0 || arg->len1 > HMOS_CD_APP_ID_MAX ||
	    arg->len2 != sizeof(version_code) || arg->ptr1 == 0 || arg->ptr2 == 0)
		return -EINVAL;

	if (copy_from_user(app_id, u64_to_user_ptr(arg->ptr1), arg->len1))
		return -EFAULT;
	if (copy_from_user(&version_code, u64_to_user_ptr(arg->ptr2), sizeof(version_code)))
		return -EFAULT;

	return hmos_cd_key_exists(app_id, arg->len1, version_code) ? 0 : -ENOKEY;
}

static int hmos_cd_ioctl_remove_key(const struct code_decrypt_ioctl_arg *arg)
{
	char app_id[HMOS_CD_APP_ID_MAX];
	u32 version_code = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (arg->len1 == 4U && arg->len2 == 0U && arg->ptr1 != 0) {
		u32 target_uid = 0;
		size_t i;

		if (copy_from_user(&target_uid, u64_to_user_ptr(arg->ptr1), sizeof(target_uid)))
			return -EFAULT;
		spin_lock(&hmos_cd_uid_lock);
		for (i = 0; i < HMOS_CD_UID_BIND_MAX; i++) {
			if (hmos_cd_uid_bindings[i].active &&
			    hmos_cd_uid_bindings[i].target_uid == target_uid)
				hmos_cd_uid_bindings[i].active = false;
		}
		spin_unlock(&hmos_cd_uid_lock);
		return 0;
	}

	if (arg->len1 == 0 || arg->len1 > HMOS_CD_APP_ID_MAX ||
	    arg->len2 != sizeof(version_code) || arg->ptr1 == 0 || arg->ptr2 == 0)
		return -EINVAL;

	if (copy_from_user(app_id, u64_to_user_ptr(arg->ptr1), arg->len1))
		return -EFAULT;
	if (copy_from_user(&version_code, u64_to_user_ptr(arg->ptr2), sizeof(version_code)))
		return -EFAULT;

	return hmos_cd_remove_key(app_id, arg->len1, version_code);
}

static int hmos_cd_ioctl_bind_install_uid(const struct code_decrypt_ioctl_arg *arg)
{
	u32 caller_uid = 0;
	u32 target_uid = 0;
	size_t i;
	size_t free_slot = HMOS_CD_UID_BIND_MAX;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (arg->len1 != sizeof(caller_uid) || arg->len2 != sizeof(target_uid) ||
	    arg->ptr1 == 0 || arg->ptr2 == 0)
		return -EINVAL;

	if (copy_from_user(&caller_uid, u64_to_user_ptr(arg->ptr1), sizeof(caller_uid)))
		return -EFAULT;
	if (copy_from_user(&target_uid, u64_to_user_ptr(arg->ptr2), sizeof(target_uid)))
		return -EFAULT;

	spin_lock(&hmos_cd_uid_lock);
	for (i = 0; i < HMOS_CD_UID_BIND_MAX; i++) {
		if (hmos_cd_uid_bindings[i].active &&
		    hmos_cd_uid_bindings[i].caller_uid == caller_uid) {
			hmos_cd_uid_bindings[i].target_uid = target_uid;
			spin_unlock(&hmos_cd_uid_lock);
			return 0;
		}
		if (!hmos_cd_uid_bindings[i].active && free_slot == HMOS_CD_UID_BIND_MAX)
			free_slot = i;
	}
	if (free_slot == HMOS_CD_UID_BIND_MAX) {
		spin_unlock(&hmos_cd_uid_lock);
		return -ENOSPC;
	}
	hmos_cd_uid_bindings[free_slot].caller_uid = caller_uid;
	hmos_cd_uid_bindings[free_slot].target_uid = target_uid;
	hmos_cd_uid_bindings[free_slot].active = true;
	spin_unlock(&hmos_cd_uid_lock);
	return 0;
}

static int hmos_cd_ioctl_set_protect_range(const struct code_decrypt_ioctl_arg *arg)
{
	struct hmos_cd_protect_range_hdr hdr;
	struct hmos_cd_range *ranges = NULL;
	struct hmos_cd_meta *meta = NULL;
	struct file *file = NULL;
	u8 *raw = NULL;
	u32 app_id_len;
	u32 range_count;
	u32 i;
	int rc;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (arg->len1 != sizeof(hdr) || arg->ptr1 == 0 || arg->ptr2 == 0)
		return -EINVAL;
	if (arg->len2 == 0 || arg->len2 > HMOS_CD_XATTR_MAX_SIZE ||
	    (arg->len2 % sizeof(struct hmos_cd_xattr_range)) != 0)
		return -EINVAL;

	if (copy_from_user(&hdr, u64_to_user_ptr(arg->ptr1), sizeof(hdr)))
		return -EFAULT;

	app_id_len = (u32)strnlen(hdr.app_id, HMOS_CD_APP_ID_MAX);
	if (app_id_len == 0 || app_id_len > HMOS_CD_APP_ID_MAX)
		return -EINVAL;

	range_count = arg->len2 / (u32)sizeof(struct hmos_cd_xattr_range);
	raw = kvmalloc(arg->len2, GFP_KERNEL);
	if (!raw)
		return -ENOMEM;

	if (copy_from_user(raw, u64_to_user_ptr(arg->ptr2), arg->len2)) {
		rc = -EFAULT;
		goto out_free_raw;
	}

	ranges = kvcalloc(range_count, sizeof(*ranges), GFP_KERNEL);
	if (!ranges) {
		rc = -ENOMEM;
		goto out_free_raw;
	}

	for (i = 0; i < range_count; i++) {
		const u8 *p = raw + (size_t)i * sizeof(struct hmos_cd_xattr_range);

		memcpy(ranges[i].iv, p, HMOS_CD_IV_SIZE);
		ranges[i].offset = hmos_cd_get_le64(p + 16);
		ranges[i].size = hmos_cd_get_le64(p + 24);
		rc = hmos_cd_validate_range(&ranges[i]);
		if (rc != 0)
			goto out_free_ranges;
	}

	file = fget(hdr.fd);
	if (!file) {
		rc = -EBADF;
		goto out_free_ranges;
	}
	if (!S_ISREG(file_inode(file)->i_mode)) {
		rc = -EINVAL;
		goto out_fput;
	}

	meta = hmos_cd_meta_alloc(hdr.app_id, app_id_len, hdr.version_code,
				  ranges, range_count);
	if (!meta) {
		rc = -ENOMEM;
		goto out_fput;
	}

	hmos_cd_meta_cache_put(file_inode(file), meta, true);
	hmos_cd_meta_put(meta);
	rc = 0;

out_fput:
	fput(file);
out_free_ranges:
	kvfree(ranges);
out_free_raw:
	kvfree(raw);
	return rc;
}

static long hmos_cd_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg_ptr)
{
	struct code_decrypt_ioctl_arg arg;

	(void)file;
	if (copy_from_user(&arg, (const void __user *)arg_ptr, sizeof(arg)))
		return -EFAULT;

	switch (cmd) {
	case HMOS_CD_IOC_SET_KEY:
		return hmos_cd_ioctl_set_key(&arg);
	case HMOS_CD_IOC_REMOVE_KEY:
		return hmos_cd_ioctl_remove_key(&arg);
	case HMOS_CD_IOC_BIND_INSTALL_UID:
		return hmos_cd_ioctl_bind_install_uid(&arg);
	case HMOS_CD_IOC_SET_PROTECT_RANGE:
		return hmos_cd_ioctl_set_protect_range(&arg);
	case HMOS_CD_IOC_INJECT_WORKING_KEY:
		return hmos_cd_ioctl_inject_key(&arg);
	case HMOS_CD_IOC_CLEAR_KEYS:
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		hmos_cd_clear_all_keys();
		return 0;
	default:
		return -ENOTTY;
	}
}

static const struct file_operations hmos_cd_dev_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = hmos_cd_dev_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice hmos_cd_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.fops = &hmos_cd_dev_fops,
	.mode = 0660,
};

static int __init hmos_cd_init(void)
{
	int rc;

	BUILD_BUG_ON(PAGE_SIZE != HMOS_CD_DATA_UNIT_SIZE);

	if (!hmos_cd_dev_name || !*hmos_cd_dev_name)
		return -EINVAL;

	hmos_cd_miscdev.name = hmos_cd_dev_name;
	rc = misc_register(&hmos_cd_miscdev);
	if (rc != 0)
		return rc;

	rc = hmos_code_decrypt_register_ops(&hmos_cd_hook_ops);
	if (rc != 0) {
		misc_deregister(&hmos_cd_miscdev);
		return rc;
	}
	return 0;
}

/*
 * Real kernel builds intentionally omit module_exit() so this module is
 * permanent (non-unloadable). Because struct vm_operations_struct has no
 * .owner field, executing module_put(THIS_MODULE) from hmos_cd_vma_close()
 * would race with concurrent rmmod on the function return epilogue. Making
 * the module non-unloadable eliminates that UAF race without touching patch
 * 0016 or vmlinux KMI.
 */
#ifdef HMOS_CODE_DECRYPT_HOST_TEST
static void hmos_cd_exit(void)
{
	hmos_code_decrypt_unregister_ops(&hmos_cd_hook_ops);
	misc_deregister(&hmos_cd_miscdev);
	hmos_cd_clear_all_keys();
	hmos_cd_meta_cache_clear();
}
#endif

module_init(hmos_cd_init);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("HiProvision / dijun");
MODULE_DESCRIPTION("HarmonyOS CodeProtect mmap transparent page-fault decryptor (Linux 6.18 LTS)");
