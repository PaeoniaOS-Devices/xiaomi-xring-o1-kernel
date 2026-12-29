#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Host Clang (-O2 and -fsanitize=address,undefined) real-function unit test for
kmod/sharefs/lookup.c::sharefs_override_lookup() (NEW-AA -13 / -EACCES fix).
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _extract_fn(src: str, header_re: str) -> str:
    m = re.search(header_re, src, re.M)
    if not m:
        raise AssertionError(f"Function not found: {header_re}")
    brace = src.find("{", m.end() - 1)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[m.start():i + 1]
    raise AssertionError(f"Unbalanced braces for {header_re}")


class SharefsOverrideLookupTest(unittest.TestCase):
    def setUp(self) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="ut-sharefs-aa-", dir=str(base)))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_override_lookup_dual_mode(self) -> None:
        lookup_src = (REPO / "kmod/sharefs/lookup.c").read_text(encoding="utf-8")
        fn = _extract_fn(lookup_src, r"^struct dentry \*sharefs_override_lookup\(")
        code = f'''#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint16_t __u16;
typedef uint32_t kuid_t;
typedef uint32_t kgid_t;
typedef uint32_t umode_t;
#define CAP_DAC_READ_SEARCH 2U
#define SHAREFS_PERM_PACKAGE_OVERRIDE 3U
#define IS_ERR(p) ((unsigned long)(p) >= (unsigned long)-4095)
#define ERR_PTR(e) ((void *)(long)(e))
#define PTR_ERR(p) ((long)(p))

struct cred {{ kuid_t fsuid; kgid_t fsgid; uint64_t cap_effective; int ref; }};
struct task_s {{ const struct cred *cred; }};
struct super_block {{ void *s_fs_info; }};
struct sharefs_sb_info {{ bool sniffer; }};
struct inode {{ kuid_t i_uid; kgid_t i_gid; umode_t i_mode; struct super_block *i_sb; __u16 perm; struct inode *lower; }};
struct dentry {{ struct inode *d_inode; struct dentry *parent; const char *name; }};
struct path {{ struct dentry *dentry; }};

static struct cred g_base_cred = {{ .fsuid = 20020166U, .fsgid = 20020166U, .cap_effective = 0ULL, .ref = 1 }};
static struct task_s g_cur = {{ .cred = &g_base_cred }};
static struct task_s *current = &g_cur;
static int init_user_ns = 0;

static int g_cred_allocs = 0;
static int g_cred_frees = 0;
static int g_path_refs = 0;
static int g_dentry_refs = 0;
static int g_fail_prepare = 0;
static int g_fail_priv = 0;
static int g_lookup_mode = 0; /* 0=ok NULL, 1=ok alias, 2=-EACCES */
static bool g_has_lower_dir = true;
static bool g_saw_cap_dac_read_search = false;
static kuid_t g_saw_fsuid = 0U;
static kgid_t g_saw_fsgid = 0U;
static char g_last_err[256];
static struct inode g_lower_dir_ino = {{ .i_uid = 20020221U, .i_gid = 20020221U, .i_mode = 0040700U }};
static struct dentry g_lower_dir_d = {{ .d_inode = &g_lower_dir_ino, .name = "pkg" }};
static struct dentry g_alias_d = {{ .name = "alias" }};
static struct inode g_alias_ino;

static inline struct sharefs_sb_info *SHAREFS_SB(struct super_block *sb) {{ return (struct sharefs_sb_info *)sb->s_fs_info; }}
static inline struct inode *SHAREFS_I(struct inode *i) {{ return i; }}
static inline struct inode *d_inode(struct dentry *d) {{ return d ? d->d_inode : NULL; }}
static inline struct inode *sharefs_lower_inode(struct inode *i) {{ return i ? i->lower : NULL; }}
static inline __u16 perm_get_next_level_override(__u16 p) {{ return (p + 1U <= 4U) ? (p + 1U) : 4U; }}
static inline kuid_t from_kuid(int *ns, kuid_t u) {{ (void)ns; return u; }}
#define cap_raise(c, b) ((c) |= (1ULL << (b)))
#define printk(...) ((void)0)
#define sharefs_err(fmt, ...) snprintf(g_last_err, sizeof(g_last_err), fmt, ##__VA_ARGS__)
static inline void fsstack_copy_attr_times(struct inode *d, struct inode *s) {{ (void)d; (void)s; }}
static inline void fsstack_copy_attr_atime(struct inode *d, struct inode *s) {{ (void)d; (void)s; }}

static struct dentry *dget_parent(struct dentry *d) {{ g_dentry_refs++; return d->parent; }}
static void dput(struct dentry *d) {{ (void)d; g_dentry_refs--; }}
static void sharefs_get_lower_path(struct dentry *d, struct path *p) {{
    (void)d;
    g_path_refs++;
    p->dentry = g_has_lower_dir ? &g_lower_dir_d : NULL;
}}
static void sharefs_put_lower_path(struct dentry *d, struct path *p) {{
    (void)d; (void)p;
    g_path_refs--;
}}
static struct cred *prepare_creds(void) {{
    if (g_fail_prepare) return NULL;
    struct cred *c = calloc(1, sizeof(*c));
    *c = *current->cred;
    c->ref = 1;
    g_cred_allocs++;
    return c;
}}
static const struct cred *override_creds(const struct cred *c) {{
    const struct cred *old = current->cred;
    current->cred = c;
    return old;
}}
static void revert_creds(const struct cred *old) {{
    current->cred = old;
}}
static void put_cred(const struct cred *c) {{
    if (!c || c == &g_base_cred) return;
    struct cred *mc = (struct cred *)c;
    if (--mc->ref == 0) {{
        free(mc);
        g_cred_frees++;
    }}
}}
static int new_dentry_private_data(struct dentry *d) {{ (void)d; return g_fail_priv ? -ENOMEM : 0; }}
static struct dentry *__sharefs_lookup(struct dentry *d, unsigned int flags, struct path *lp) {{
    (void)d; (void)flags; (void)lp;
    g_saw_fsuid = current->cred->fsuid;
    g_saw_fsgid = current->cred->fsgid;
    g_saw_cap_dac_read_search = (current->cred->cap_effective & (1ULL << CAP_DAC_READ_SEARCH)) != 0;
    if (g_lookup_mode == 1) return &g_alias_d;
    if (g_lookup_mode == 2) return ERR_PTR(-EACCES);
    return NULL;
}}

{fn}

int main(void) {{
    struct sharefs_sb_info sbi = {{ .sniffer = true }};
    struct super_block sb = {{ .s_fs_info = &sbi }};
    struct inode lower_parent = {{ .i_uid = 20020221U, .i_gid = 20020221U, .i_mode = 0040700U }};
    struct inode parent_ino = {{ .i_uid = 0U, .i_gid = 0U, .i_sb = &sb, .perm = 2U, .lower = &lower_parent }};
    struct inode child_lower = {{ .i_uid = 20020221U, .i_gid = 20020221U }};
    struct inode child_ino = {{ .i_uid = 20020221U, .i_gid = 20020221U, .i_sb = &sb, .perm = 0U, .lower = &child_lower }};
    struct dentry parent_d = {{ .d_inode = &parent_ino, .name = "el2" }};
    struct dentry child_d = {{ .d_inode = &child_ino, .parent = &parent_d, .name = "app.hap" }};
    g_alias_ino = child_ino;
    g_alias_d.d_inode = &g_alias_ino;

    /* 1. Positive: mismatched upper/lower owner aligns fsuid/fsgid + CAP_DAC_READ_SEARCH */
    struct dentry *r = sharefs_override_lookup(&parent_ino, &child_d, 0);
    assert(r == NULL && g_saw_fsuid == 20020221U && g_saw_fsgid == 20020221U && g_saw_cap_dac_read_search);
    assert(child_ino.perm == 3U);
    assert(current->cred == &g_base_cred && g_cred_allocs == g_cred_frees && g_path_refs == 0 && g_dentry_refs == 0);

    /* 2. Boundary: spliced alias returned updates alias inode perm */
    g_alias_ino.perm = 0U; g_lookup_mode = 1;
    r = sharefs_override_lookup(&parent_ino, &child_d, 0);
    assert(r == &g_alias_d && g_alias_ino.perm == 3U);
    assert(current->cred == &g_base_cred && g_cred_allocs == g_cred_frees && g_path_refs == 0 && g_dentry_refs == 0);

    /* 3. Negative: __sharefs_lookup returns -EACCES (-13) -> logged with PTR_ERR and reverted */
    g_last_err[0] = '\\0'; g_lookup_mode = 2;
    r = sharefs_override_lookup(&parent_ino, &child_d, 0);
    assert(IS_ERR(r) && PTR_ERR(r) == -EACCES);
    assert(strstr(g_last_err, "-13") != NULL && strstr(g_last_err, "perm=2") != NULL);
    assert(current->cred == &g_base_cred && g_cred_allocs == g_cred_frees && g_path_refs == 0 && g_dentry_refs == 0);

    /* 4. Negative: missing lower_dir -> -ENOENT without cred alloc/revert */
    g_has_lower_dir = false; g_lookup_mode = 0;
    int prev_allocs = g_cred_allocs;
    r = sharefs_override_lookup(&parent_ino, &child_d, 0);
    assert(IS_ERR(r) && PTR_ERR(r) == -ENOENT && g_cred_allocs == prev_allocs);
    assert(current->cred == &g_base_cred && g_path_refs == 0 && g_dentry_refs == 0);
    g_has_lower_dir = true;

    /* 5. Negative: prepare_creds OOM -> -ENOMEM */
    g_fail_prepare = 1;
    r = sharefs_override_lookup(&parent_ino, &child_d, 0);
    assert(IS_ERR(r) && PTR_ERR(r) == -ENOMEM);
    assert(current->cred == &g_base_cred && g_cred_allocs == g_cred_frees && g_path_refs == 0 && g_dentry_refs == 0);
    g_fail_prepare = 0;

    /* 6. Negative: new_dentry_private_data OOM -> -ENOMEM + cred reverted */
    g_fail_priv = 1;
    r = sharefs_override_lookup(&parent_ino, &child_d, 0);
    assert(IS_ERR(r) && PTR_ERR(r) == -ENOMEM);
    assert(current->cred == &g_base_cred && g_cred_allocs == g_cred_frees && g_path_refs == 0 && g_dentry_refs == 0);
    puts("SHAREFS_OVERRIDE_LOOKUP_AA_OK");
    return 0;
}}
'''
        c_file = self.tmp / "test_sharefs_aa.c"
        c_file.write_text(code, encoding="utf-8")
        for tag, flags in [
            ("O2", ["-O2"]),
            ("asan_ubsan", ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
        ]:
            exe = self.tmp / f"test_sharefs_aa_{tag}"
            subprocess.run(
                ["clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                 *flags, str(c_file), "-o", str(exe)],
                check=True,
            )
            res = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            self.assertIn("SHAREFS_OVERRIDE_LOOKUP_AA_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
