#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Host Clang (Normal + ASan/UBSan + TSan, -Wall -Wextra -Werror) real-function
regression suite for active 6.18.32 filesystem companion kmod P1 fixes:
  - P1-01: kmod/hmdfs/main.c (hmdfs_sync_fs) & hmdfs_client.c (hmdfs_recv_syncfs_cb)
           round error propagation to merged waiters + locked remote_ret
  - P1-02: kmod/hmdfs/super.c (hmdfs_parse_options) OOM & early error preservation
           & atomic BDI/user_id commit
  - P1-03: kmod/hmdfs/main.c (hmdfs_free_mount_options) shared teardown freeing
           no_delete_name on mount failure & unmount
  - P1-11: kmod/hmdfs/{Kconfig,Kbuild,comm/connection.c} CONFIG_HMDFS_FS_ENCRYPTION
           crypto.o build wiring and preprocessor/Kbuild fail-closed guards
  - P1-04 & P1-05: kmod/sharefs/{main.c,super.c} kill_anon_super + reverse-order
           sharefs_fill_super error unwind & NULL-safe sharefs_put_super
  - P1-06 & P1-07: kmod/sharefs/file.c sharefs_flush first-error retention +
           isolated synchronous lower kiocb in sharefs_read_iter/sharefs_write_iter
  - P1-08: kmod/epfs/file.c epfs_read POSIX short-read partial progress & *ppos
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parent


def _run(cmd: list[str], cwd: pathlib.Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={res.returncode}): {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def _extract_c_block(src: str, header_regex: str) -> str:
    m = re.search(header_regex, src, re.M)
    if not m:
        raise AssertionError(f"Could not find block matching: {header_regex}")
    start = m.start()
    brace_start = src.find("{", m.end() - 1)
    if brace_start < 0:
        raise AssertionError(f"No opening brace for: {header_regex}")
    depth = 0
    i = brace_start
    while i < len(src):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                if end < len(src) and src[end] == ";":
                    end += 1
                return src[start:end]
        i += 1
    raise AssertionError(f"Unbalanced braces for: {header_regex}")


class FsKmodsCoreP1RegressionTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/uniohos-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-fsp1-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-fsp1-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def _compile_and_run_3mode(self, name: str, c_code: str, marker: str, use_pthread: bool = False) -> None:
        c_file = self.work_dir / f"{name}.c"
        c_file.write_text(c_code, encoding="utf-8")
        modes = [
            ("normal", ["-O2"]),
            ("asan_ubsan", ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
            ("tsan", ["-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"]),
        ]
        for tag, flags in modes:
            exe = self.work_dir / f"{name}_{tag}"
            cmd = [
                "clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-sign-compare",
                *flags, str(c_file), "-o", str(exe),
            ]
            if use_pthread:
                cmd.append("-pthread")
            _run(cmd)
            out = _run([str(exe)]).stdout
            self.assertIn(marker, out, f"{name} ({tag}) missing marker {marker}")

    def test_01_p1_01_hmdfs_syncfs_merged_waiter_and_remote_ret(self) -> None:
        main_src = (KERNEL_REPO / "kmod/hmdfs/main.c").read_text(encoding="utf-8")
        client_src = (KERNEL_REPO / "kmod/hmdfs/hmdfs_client.c").read_text(encoding="utf-8")
        syncfs_item = _extract_c_block(main_src, r"^struct syncfs_item\s*\{")
        sync_fn = _extract_c_block(main_src, r"^static int hmdfs_sync_fs\(struct super_block \*sb, int wait\)")
        cb_fn = _extract_c_block(client_src, r"^void hmdfs_recv_syncfs_cb\(struct hmdfs_peer \*peer,")

        harness = f'''#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/types.h>
typedef uint64_t u64;
static inline u64 le64_to_cpu(__le64 x) {{ return (u64)x; }}
static inline __le64 cpu_to_le64(u64 x) {{ return (__le64)x; }}

struct list_head {{ struct list_head *next, *prev; }};
static inline void INIT_LIST_HEAD(struct list_head *l) {{ l->next = l; l->prev = l; }}
static inline bool list_empty(const struct list_head *h) {{ return h->next == h; }}
static inline void __list_add(struct list_head *n, struct list_head *p, struct list_head *nx) {{
    nx->prev = n; n->next = nx; n->prev = p; p->next = n;
}}
static inline void list_add_tail(struct list_head *n, struct list_head *h) {{ __list_add(n, h->prev, h); }}
static inline void list_del_init(struct list_head *e) {{
    e->next->prev = e->prev; e->prev->next = e->next; INIT_LIST_HEAD(e);
}}
static inline void list_splice_init(struct list_head *list, struct list_head *head) {{
    if (!list_empty(list)) {{
        struct list_head *first = list->next, *last = list->prev, *at = head->next;
        first->prev = head; head->next = first; last->next = at; at->prev = last;
        INIT_LIST_HEAD(list);
    }}
}}
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - __builtin_offsetof(type, member)))
#define list_entry(ptr, type, member) container_of(ptr, type, member)
#define list_last_entry(ptr, type, member) list_entry((ptr)->prev, type, member)
#define list_for_each_entry(pos, head, member) \\
    for (pos = list_entry((head)->next, typeof(*pos), member); &pos->member != (head); \\
         pos = list_entry(pos->member.next, typeof(*pos), member))
#define list_for_each_entry_safe(pos, n, head, member) \\
    for (pos = list_entry((head)->next, typeof(*pos), member), \\
         n = list_entry(pos->member.next, typeof(*pos), member); \\
         &pos->member != (head); \\
         pos = n, n = list_entry(n->member.next, typeof(*pos), member))

typedef pthread_mutex_t spinlock_t;
typedef pthread_mutex_t mutex_t;
#define spin_lock(l) pthread_mutex_lock(l)
#define spin_unlock(l) pthread_mutex_unlock(l)
#define mutex_lock(l) pthread_mutex_lock(l)
#define mutex_unlock(l) pthread_mutex_unlock(l)

typedef _Atomic int atomic_t;
typedef _Atomic int64_t atomic64_t;
#define atomic_set(a, v) atomic_store(a, (v))
#define atomic_read(a) atomic_load(a)
#define atomic_inc(a) atomic_fetch_add(a, 1)
#define atomic_dec(a) atomic_fetch_sub(a, 1)
#define atomic64_read(a) atomic_load(a)
static inline int64_t atomic64_cmpxchg(atomic64_t *a, int64_t oldv, int64_t newv) {{
    int64_t exp = oldv;
    atomic_compare_exchange_strong(a, &exp, newv);
    return exp;
}}

struct completion {{
    pthread_mutex_t m;
    pthread_cond_t cv;
    bool done;
}};
static inline void init_completion(struct completion *c) {{
    pthread_mutex_init(&c->m, NULL);
    pthread_cond_init(&c->cv, NULL);
    c->done = false;
}}
static inline void wait_for_completion(struct completion *c) {{
    pthread_mutex_lock(&c->m);
    while (!c->done) pthread_cond_wait(&c->cv, &c->m);
    pthread_mutex_unlock(&c->m);
    pthread_mutex_destroy(&c->m);
    pthread_cond_destroy(&c->cv);
}}
static inline void complete(struct completion *c) {{
    pthread_mutex_lock(&c->m);
    c->done = true;
    pthread_cond_signal(&c->cv);
    pthread_mutex_unlock(&c->m);
}}

struct wait_queue_head {{
    pthread_mutex_t m;
    pthread_cond_t cv;
}};
static inline void wake_up_interruptible(struct wait_queue_head *wq) {{
    pthread_mutex_lock(&wq->m);
    pthread_cond_broadcast(&wq->cv);
    pthread_mutex_unlock(&wq->m);
}}
#define wait_event_interruptible(wq, cond) ({{ \\
    pthread_mutex_lock(&(wq).m); \\
    while (!(cond)) pthread_cond_wait(&(wq).cv, &(wq).m); \\
    pthread_mutex_unlock(&(wq).m); \\
    0; \\
}})

#define NODE_STAT_ONLINE 1
#define F_SYNCFS 1
#define WARN_ON(c) (!!(c))
#define hmdfs_warning(...) ((void)0)
#define hmdfs_info(...) ((void)0)
#define hmdfs_err(...) ((void)0)
#define trace_hmdfs_syncfs_enter(...) ((void)0)
#define trace_hmdfs_syncfs_exit(...) ((void)0)
#define kfree(p) free(p)

struct syncfs_request {{ __le64 version; }};
struct hmdfs_req {{ void *data; }};
struct hmdfs_resp {{ int ret_code; }};

struct hmdfs_sb_info;
struct hmdfs_peer {{
    struct list_head list;
    struct hmdfs_sb_info *sbi;
    u64 device_id;
    int status;
    atomic64_t sb_dirty_count;
    int64_t old_sb_dirty_count;
    int mock_send_rc;
    int mock_cb_rc;
    bool delay_in_sync_inodes;
}};

struct hmdfs_syncfs_info {{
    spinlock_t list_lock;
    bool is_executing;
    struct list_head wait_list;
    struct list_head pending_list;
    spinlock_t v_lock;
    u64 version;
    int remote_ret;
    atomic_t wait_count;
    struct wait_queue_head wq;
}};

struct hmdfs_sb_info {{
    struct hmdfs_syncfs_info hsi;
    struct {{
        mutex_t node_lock;
        struct list_head node_list;
    }} connections;
}};

struct super_block {{ void *s_fs_info; }};
static inline struct hmdfs_sb_info *hmdfs_sb(struct super_block *sb) {{ return (struct hmdfs_sb_info *)sb->s_fs_info; }}
static inline int get_cmd_timeout(struct hmdfs_sb_info *sbi, int cmd) {{ (void)sbi; (void)cmd; return 10; }}
static inline void peer_get(struct hmdfs_peer *p) {{ (void)p; }}
static inline void peer_put(struct hmdfs_peer *p) {{ (void)p; }}

static pthread_mutex_t g_gate_m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gate_cv = PTHREAD_COND_INITIALIZER;
static int g_round1_entered = 0;
static int g_round1_release = 0;
static int g_sync_inodes_calls = 0;
static int g_test_mode = 0; /* 0: send_err on p1, 1: cb_err on p1, 2: ok */

void hmdfs_recv_syncfs_cb(struct hmdfs_peer *peer, const struct hmdfs_req *req, const struct hmdfs_resp *resp);

struct cb_arg {{
    struct hmdfs_peer *peer;
    u64 ver;
    int ret_code;
}};

static void *async_cb_thread(void *arg) {{
    struct cb_arg *ca = (struct cb_arg *)arg;
    struct syncfs_request *sreq = calloc(1, sizeof(*sreq));
    struct hmdfs_req req = {{ .data = sreq }};
    struct hmdfs_resp resp = {{ .ret_code = ca->ret_code }};
    sreq->version = cpu_to_le64(ca->ver);
    usleep(5000);
    hmdfs_recv_syncfs_cb(ca->peer, &req, &resp);
    free(ca);
    return NULL;
}}

static void sync_inodes_sb(struct super_block *sb) {{
    (void)sb;
    pthread_mutex_lock(&g_gate_m);
    g_sync_inodes_calls++;
    if (g_sync_inodes_calls == 1) {{
        g_round1_entered = 1;
        pthread_cond_broadcast(&g_gate_cv);
        while (!g_round1_release)
            pthread_cond_wait(&g_gate_cv, &g_gate_m);
    }}
    pthread_mutex_unlock(&g_gate_m);
}}

static int hmdfs_send_syncfs(struct hmdfs_peer *con, int timeout) {{
    (void)timeout;
    if (con->mock_send_rc != 0)
        return con->mock_send_rc;
    struct cb_arg *ca = calloc(1, sizeof(*ca));
    ca->peer = con;
    spin_lock(&con->sbi->hsi.v_lock);
    ca->ver = con->sbi->hsi.version;
    spin_unlock(&con->sbi->hsi.v_lock);
    ca->ret_code = con->mock_cb_rc;
    pthread_t th;
    pthread_create(&th, NULL, async_cb_thread, ca);
    pthread_detach(th);
    return 0;
}}

{syncfs_item}

{sync_fn}

{cb_fn}

struct call_arg {{ struct super_block *sb; int rc; }};
static void *sync_caller(void *arg) {{
    struct call_arg *a = (struct call_arg *)arg;
    a->rc = hmdfs_sync_fs(a->sb, 1);
    return NULL;
}}

static void run_merged_scenario(int p1_send_rc, int p1_cb_rc, int p2_send_rc, int p2_cb_rc, int expect_rc) {{
    struct hmdfs_sb_info sbi;
    struct super_block sb = {{ .s_fs_info = &sbi }};
    struct hmdfs_peer p1, p2;
    memset(&sbi, 0, sizeof(sbi));
    memset(&p1, 0, sizeof(p1));
    memset(&p2, 0, sizeof(p2));
    pthread_mutex_init(&sbi.hsi.list_lock, NULL);
    pthread_mutex_init(&sbi.hsi.v_lock, NULL);
    pthread_mutex_init(&sbi.hsi.wq.m, NULL);
    pthread_cond_init(&sbi.hsi.wq.cv, NULL);
    pthread_mutex_init(&sbi.connections.node_lock, NULL);
    INIT_LIST_HEAD(&sbi.hsi.wait_list);
    INIT_LIST_HEAD(&sbi.hsi.pending_list);
    INIT_LIST_HEAD(&sbi.connections.node_list);
    atomic_set(&sbi.hsi.wait_count, 0);

    p1.sbi = &sbi; p1.device_id = 1; p1.status = NODE_STAT_ONLINE;
    atomic_store(&p1.sb_dirty_count, 10);
    p1.mock_send_rc = p1_send_rc; p1.mock_cb_rc = p1_cb_rc;
    p2.sbi = &sbi; p2.device_id = 2; p2.status = NODE_STAT_ONLINE;
    atomic_store(&p2.sb_dirty_count, 10);
    p2.mock_send_rc = p2_send_rc; p2.mock_cb_rc = p2_cb_rc;
    list_add_tail(&p1.list, &sbi.connections.node_list);
    list_add_tail(&p2.list, &sbi.connections.node_list);

    pthread_mutex_lock(&g_gate_m);
    g_round1_entered = 0; g_round1_release = 0; g_sync_inodes_calls = 0;
    pthread_mutex_unlock(&g_gate_m);

    struct call_arg a1 = {{ .sb = &sb }}, a2 = {{ .sb = &sb }}, a3 = {{ .sb = &sb }};
    pthread_t t1, t2, t3;
    pthread_create(&t1, NULL, sync_caller, &a1);

    /* Wait until Round 1 holds is_executing */
    pthread_mutex_lock(&g_gate_m);
    while (!g_round1_entered) pthread_cond_wait(&g_gate_cv, &g_gate_m);
    pthread_mutex_unlock(&g_gate_m);

    /* Spawn 2 concurrent waiters while Round 1 is executing -> one runs Round 2, one merges into pending_list */
    pthread_create(&t2, NULL, sync_caller, &a2);
    pthread_create(&t3, NULL, sync_caller, &a3);

    /* Wait until both waiters are queued on wait_list */
    for (;;) {{
        int qcnt = 0;
        struct syncfs_item *it;
        spin_lock(&sbi.hsi.list_lock);
        list_for_each_entry(it, &sbi.hsi.wait_list, list) qcnt++;
        spin_unlock(&sbi.hsi.list_lock);
        if (qcnt == 2) break;
        usleep(1000);
    }}

    /* Release Round 1 */
    pthread_mutex_lock(&g_gate_m);
    g_round1_release = 1;
    pthread_cond_broadcast(&g_gate_cv);
    pthread_mutex_unlock(&g_gate_m);

    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);

    assert(a1.rc == expect_rc);
    assert(a2.rc == expect_rc);
    assert(a3.rc == expect_rc);
    (void)g_test_mode;
}}

int main(void) {{
    /* Peer 1 send failure -EIO, Peer 2 ok -> Round 1, Round 2 executor, AND merged waiter ALL get -EIO */
    run_merged_scenario(-EIO, 0, 0, 0, -EIO);
    /* Peer 1 async cb failure -ENOSPC, Peer 2 ok -> ALL get -ENOSPC */
    run_merged_scenario(0, -ENOSPC, 0, 0, -ENOSPC);
    /* Both peers ok -> ALL get 0 */
    run_merged_scenario(0, 0, 0, 0, 0);
    puts("P1_01_HMDFS_SYNCFS_OK");
    return 0;
}}
'''
        self._compile_and_run_3mode("test_p1_01_syncfs", harness, "P1_01_HMDFS_SYNCFS_OK", use_pthread=True)

    def test_02_p1_02_p1_03_hmdfs_parse_options_and_free(self) -> None:
        super_src = (KERNEL_REPO / "kmod/hmdfs/super.c").read_text(encoding="utf-8")
        main_src = (KERNEL_REPO / "kmod/hmdfs/main.c").read_text(encoding="utf-8")
        parse_fn = _extract_c_block(super_src, r"^int hmdfs_parse_options\(struct hmdfs_sb_info \*sbi, const char \*data\)")
        match_fn = _extract_c_block(super_src, r"^static int hmdfs_match_strdup\(")
        free_fn = _extract_c_block(main_src, r"^static void hmdfs_free_mount_options\(")

        harness = f'''#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GFP_KERNEL 0
#define HMDFS_PAGE_SIZE 4096U
#define DEAULT_RA_PAGES 128UL
#define MAX_OPT_ARGS 3
#define hmdfs_warning(...) ((void)0)

typedef struct {{ char *from; char *to; }} substring_t;
enum {{
    OPT_RA_PAGES, OPT_LOCAL_DST, OPT_CACHE_DIR, OPT_CLOUD_DIR, OPT_S_CASE,
    OPT_VIEW_TYPE, OPT_CLOUD_DISK_TYPE, OPT_NO_OFFLINE_STASH, OPT_NO_DENTRY_CACHE,
    OPT_USER_ID, OPT_NO_DELETE_NAME, OPT_ERR,
}};
static const int hmdfs_tokens = 0;

struct backing_dev_info {{ unsigned long ra_pages; }};
struct super_block {{ struct backing_dev_info *s_bdi; }};
struct hmdfs_sb_info {{
    struct super_block *sb;
    char *local_src;
    char *local_dst;
    char *real_dst;
    char *cache_dir;
    char *cloud_dir;
    char *no_delete_name;
    bool s_case_sensitive;
    bool s_merge_switch;
    bool s_cloud_disk_switch;
    bool s_offline_stash;
    bool s_dentry_cache;
    unsigned int user_id;
}};

static int g_fail_match_strdup_at = -1;
static int g_match_strdup_calls = 0;
static int g_fail_bdi = 0;

static char *kstrdup(const char *s, int gfp) {{ (void)gfp; return s ? strdup(s) : NULL; }}
static void kfree(const void *p) {{ free((void *)p); }}

static int super_setup_bdi(struct super_block *sb) {{
    (void)sb;
    return g_fail_bdi;
}}

static char *match_strdup(const substring_t *s) {{
    int seq = g_match_strdup_calls++;
    if (seq == g_fail_match_strdup_at)
        return NULL;
    size_t len = (size_t)(s->to - s->from);
    char *r = malloc(len + 1);
    if (!r) return NULL;
    memcpy(r, s->from, len);
    r[len] = '\\0';
    return r;
}}

static int match_token(char *p, int tbl, substring_t args[]) {{
    (void)tbl;
    struct {{ const char *pre; int tok; bool has_arg; }} map[] = {{
        {{ "ra_pages=", OPT_RA_PAGES, true }},
        {{ "local_dst=", OPT_LOCAL_DST, true }},
        {{ "cache_dir=", OPT_CACHE_DIR, true }},
        {{ "cloud_dir=", OPT_CLOUD_DIR, true }},
        {{ "no_delete_name=", OPT_NO_DELETE_NAME, true }},
        {{ "user_id=", OPT_USER_ID, true }},
        {{ "sensitive", OPT_S_CASE, false }},
        {{ "merge", OPT_VIEW_TYPE, false }},
        {{ "cloud_disk", OPT_CLOUD_DISK_TYPE, false }},
        {{ "no_offline_stash", OPT_NO_OFFLINE_STASH, false }},
        {{ "no_dentry_cache", OPT_NO_DENTRY_CACHE, false }},
    }};
    for (size_t i = 0; i < sizeof(map)/sizeof(map[0]); i++) {{
        size_t n = strlen(map[i].pre);
        if (map[i].has_arg) {{
            if (strncmp(p, map[i].pre, n) == 0) {{
                args[0].from = p + n;
                args[0].to = p + strlen(p);
                return map[i].tok;
            }}
        }} else if (strcmp(p, map[i].pre) == 0) {{
            return map[i].tok;
        }}
    }}
    return OPT_ERR;
}}

static int kstrtoul(const char *s, unsigned int base, unsigned long *res) {{
    char *end = NULL;
    if (!s || !*s || s[0] == '-') return -EINVAL;
    errno = 0;
    unsigned long v = strtoul(s, &end, (int)base);
    if (errno == ERANGE) return -ERANGE;
    if (!end || *end != '\\0') return -EINVAL;
    *res = v;
    return 0;
}}

static int kstrtouint(const char *s, unsigned int base, unsigned int *res) {{
    unsigned long v = 0;
    int rc = kstrtoul(s, base, &v);
    if (rc) return rc;
    if (v > UINT_MAX) return -ERANGE;
    *res = (unsigned int)v;
    return 0;
}}

{match_fn}

{parse_fn}

{free_fn}

int main(void) {{
    struct backing_dev_info bdi = {{ .ra_pages = 777UL }};
    struct super_block sb = {{ .s_bdi = &bdi }};
    struct hmdfs_sb_info sbi;

    /* Case 1: match_strdup OOM on ra_pages -> -ENOMEM, NOT -EINVAL, and BDI untouched */
    memset(&sbi, 0, sizeof(sbi)); sbi.sb = &sb;
    bdi.ra_pages = 777UL; g_fail_bdi = 0; g_match_strdup_calls = 0; g_fail_match_strdup_at = 0;
    assert(hmdfs_parse_options(&sbi, "ra_pages=64,local_dst=/dst") == -ENOMEM);
    assert(bdi.ra_pages == 777UL);
    hmdfs_free_mount_options(&sbi);

    /* Case 2: match_strdup OOM on user_id -> -ENOMEM, user_id & BDI untouched */
    memset(&sbi, 0, sizeof(sbi)); sbi.sb = &sb; sbi.user_id = 42U;
    bdi.ra_pages = 777UL; g_match_strdup_calls = 0; g_fail_match_strdup_at = 0;
    assert(hmdfs_parse_options(&sbi, "user_id=100,local_dst=/dst") == -ENOMEM);
    assert(bdi.ra_pages == 777UL && sbi.user_id == 42U);
    hmdfs_free_mount_options(&sbi);

    /* Case 3: early -ERANGE preserved even when local_dst is missing, BDI untouched */
    memset(&sbi, 0, sizeof(sbi)); sbi.sb = &sb;
    bdi.ra_pages = 777UL; g_match_strdup_calls = 0; g_fail_match_strdup_at = -1;
    assert(hmdfs_parse_options(&sbi, "ra_pages=9999999999999999999999999999") == -ERANGE);
    assert(bdi.ra_pages == 777UL);
    hmdfs_free_mount_options(&sbi);

    /* Case 4: super_setup_bdi failure -> does not deref NULL s_bdi! */
    memset(&sbi, 0, sizeof(sbi)); sb.s_bdi = NULL; sbi.sb = &sb;
    g_fail_bdi = -ENOMEM;
    assert(hmdfs_parse_options(&sbi, "local_dst=/dst") == -ENOMEM);
    sb.s_bdi = &bdi; g_fail_bdi = 0;

    /* Case 5: P1-03 no_delete_name + all mount strings freed cleanly (LSan verifies 0 leaks!) */
    memset(&sbi, 0, sizeof(sbi)); sbi.sb = &sb;
    assert(hmdfs_parse_options(&sbi, "ra_pages=256,user_id=100,no_delete_name=keep.txt,local_dst=/dst,cache_dir=/c,cloud_dir=/cl") == 0);
    assert(bdi.ra_pages == 256UL && sbi.user_id == 100U && strcmp(sbi.no_delete_name, "keep.txt") == 0);
    sbi.local_src = strdup("/src");
    sbi.real_dst = strdup("/rdst");
    hmdfs_free_mount_options(&sbi);
    assert(sbi.no_delete_name == NULL && sbi.local_dst == NULL && sbi.local_src == NULL);

    /* Case 6: mount failure after no_delete_name parsed (missing local_dst) still frees cleanly */
    memset(&sbi, 0, sizeof(sbi)); sbi.sb = &sb;
    assert(hmdfs_parse_options(&sbi, "no_delete_name=leakme.txt") == -EINVAL);
    hmdfs_free_mount_options(&sbi);
    assert(sbi.no_delete_name == NULL);

    puts("P1_02_03_HMDFS_OPTS_OK");
    return 0;
}}
'''
        self._compile_and_run_3mode("test_p1_02_03_hmdfs_opts", harness, "P1_02_03_HMDFS_OPTS_OK")

    def test_03_p1_11_hmdfs_encryption_wiring_and_guards(self) -> None:
        kconfig = (KERNEL_REPO / "kmod/hmdfs/Kconfig").read_text(encoding="utf-8")
        kbuild = (KERNEL_REPO / "kmod/hmdfs/Kbuild").read_text(encoding="utf-8")
        conn_c = KERNEL_REPO / "kmod/hmdfs/comm/connection.c"

        self.assertIn("depends on HMDFS_FS && TLS && CRYPTO_HMAC && CRYPTO_SHA256", kconfig)
        self.assertIn("ifeq ($(CONFIG_HMDFS_FS_ENCRYPTION),y)", kbuild)
        self.assertIn("hmdfs-y += comm/crypto.o", kbuild)
        self.assertIn("-DHMDFS_CRYPTO_OBJ_BUILT=1", kbuild)
        self.assertIn("$(error CONFIG_HMDFS_FS_ENCRYPTION requires CONFIG_TLS", kbuild)

        # Verify preprocessor guard rejects CONFIG_HMDFS_FS_ENCRYPTION without CONFIG_TLS or HMDFS_CRYPTO_OBJ_BUILT
        guard_test = self.work_dir / "p1_11_guard.c"
        conn_head = "\n".join(conn_c.read_text(encoding="utf-8").splitlines()[25:36])
        guard_test.write_text(
            "#define IS_ENABLED(x) (x)\n"
            "#ifndef CONFIG_TLS\n#define CONFIG_TLS 0\n#endif\n"
            + conn_head.replace('#include "crypto.h"', 'int hmdfs_crypto_ok = 1;')
            + "\nint main(void) { return 0; }\n",
            encoding="utf-8",
        )
        r_no_tls = _run(["clang", "-fsyntax-only", "-DCONFIG_HMDFS_FS_ENCRYPTION=1", str(guard_test)], check=False)
        self.assertNotEqual(r_no_tls.returncode, 0)
        self.assertIn("CONFIG_TLS", r_no_tls.stderr)

        r_no_obj = _run(
            ["clang", "-fsyntax-only", "-DCONFIG_HMDFS_FS_ENCRYPTION=1", "-DCONFIG_TLS=1", str(guard_test)],
            check=False,
        )
        self.assertNotEqual(r_no_obj.returncode, 0)
        self.assertIn("comm/crypto.o", r_no_obj.stderr)

        _run([
            "clang", "-fsyntax-only",
            "-DCONFIG_HMDFS_FS_ENCRYPTION=1", "-DCONFIG_TLS=1", "-DHMDFS_CRYPTO_OBJ_BUILT=1",
            str(guard_test),
        ])

    def test_04_p1_04_05_06_07_sharefs_lifecycle_flush_and_sync_iocb(self) -> None:
        main_src = (KERNEL_REPO / "kmod/sharefs/main.c").read_text(encoding="utf-8")
        super_src = (KERNEL_REPO / "kmod/sharefs/super.c").read_text(encoding="utf-8")
        file_src = (KERNEL_REPO / "kmod/sharefs/file.c").read_text(encoding="utf-8")

        # P1-04: verify kill_anon_super wired on file_system_type
        self.assertIn(".kill_sb\t= kill_anon_super,", main_src)
        self.assertNotIn(".kill_sb\t= generic_shutdown_super", main_src)

        fill_fn = _extract_c_block(main_src, r"^static int sharefs_fill_super\(")
        put_fn = _extract_c_block(super_src, r"^static void sharefs_put_super\(")
        flush_fn = _extract_c_block(file_src, r"^static int sharefs_flush\(")
        init_iocb_fn = _extract_c_block(file_src, r"^static void sharefs_init_sync_lower_iocb\(")
        read_fn = _extract_c_block(file_src, r"^static ssize_t sharefs_read_iter\(")
        write_fn = _extract_c_block(file_src, r"^static ssize_t sharefs_write_iter\(")

        harness = f'''#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;
typedef void *fl_owner_t;
typedef struct {{ int v; }} atomic_t;
static inline void atomic_inc(atomic_t *a) {{ a->v++; }}
static inline void atomic_dec(atomic_t *a) {{ a->v--; }}

#define GFP_KERNEL 0
#define LOOKUP_FOLLOW 1
#define LOOKUP_DIRECTORY 2
#define FILESYSTEM_MAX_STACK_DEPTH 2
#define SHAREFS_PERM_MASK_DEFAULT 0770
#define SHAREFS_SUPER_MAGIC 0x53484653U
#define SB_SILENT 1
#define KERN_ERR ""
#define KERN_CRIT ""
#define KERN_INFO ""
#define printk(...) ((void)0)
#define pr_err(...) ((void)0)
#define pr_info(...) ((void)0)
#define IS_ERR(p) ((unsigned long)(p) >= (unsigned long)-4095)
#define ERR_PTR(e) ((void *)(long)(e))
#define PTR_ERR(p) ((int)(long)(p))
#define WARN_ON_ONCE(c) (!!(c))

#define IOCB_HIPRI (1 << 0)
#define IOCB_DIRECT (1 << 17)
#define IOCB_WAITQ (1 << 19)
#define IOCB_ALLOC_CACHE (1 << 21)
#define IOCB_DIO_CALLER_COMP (1 << 22)
#define IOCB_AIO_RW (1 << 23)
#define EIOCBQUEUED 529

struct file_system_type {{ const char *name; }};
struct inode {{ int id; }};
struct dentry {{ struct super_block *d_sb; struct inode *d_inode; void *d_fsdata; int ref; }};
struct path {{ struct dentry *dentry; int held; }};
struct super_block {{
    void *s_fs_info;
    int s_stack_depth;
    atomic_t s_active;
    struct file_system_type *s_type;
    loff_t s_maxbytes;
    u32 s_time_gran;
    const void *s_xattr;
    const void *s_op;
    u32 s_magic;
    struct dentry *s_root;
}};
struct fs_context {{ const char *source; void *fs_private; unsigned int sb_flags; }};
struct sharefs_sb_info {{
    struct super_block *lower_sb;
    int share_perm_mask;
    bool lower_sensitive;
    bool case_sensitive;
}};

struct iov_iter {{ int dummy; }};
struct file;
struct kiocb {{
    struct file *ki_filp;
    loff_t ki_pos;
    void (*ki_complete)(struct kiocb *, long);
    void *private;
    int ki_flags;
    u16 ki_ioprio;
    u8 ki_write_stream;
}};
struct file_operations {{
    int (*flush)(struct file *, fl_owner_t);
    ssize_t (*read_iter)(struct kiocb *, struct iov_iter *);
    ssize_t (*write_iter)(struct kiocb *, struct iov_iter *);
}};
struct file {{
    const struct file_operations *f_op;
    struct path f_path;
    void *f_mapping;
    struct file *lower;
    int ref;
}};

static const void * const sharefs_xattr_handlers = NULL;
static const int sharefs_sops = 0;
static inline struct sharefs_sb_info *SHAREFS_SB(struct super_block *sb) {{ return (struct sharefs_sb_info *)sb->s_fs_info; }}
static inline struct super_block *sharefs_lower_super(struct super_block *sb) {{ return SHAREFS_SB(sb)->lower_sb; }}
static inline void sharefs_set_lower_super(struct super_block *sb, struct super_block *l) {{ SHAREFS_SB(sb)->lower_sb = l; }}
static inline struct inode *d_inode(struct dentry *d) {{ return d ? d->d_inode : NULL; }}
static inline struct inode *file_inode(struct file *f) {{ return d_inode(f->f_path.dentry); }}
static inline struct file *sharefs_lower_file(struct file *f) {{ return f->lower; }}
static inline void set_default_d_op(struct super_block *sb, int d) {{ (void)sb; (void)d; }}
static inline int sharefs_pick_dops(struct super_block *sb) {{ (void)sb; return 0; }}
static inline bool sharefs_lower_is_case_sensitive(struct super_block *sb) {{ (void)sb; return true; }}
static inline void sharefs_root_inode_perm_init(struct inode *i) {{ (void)i; }}
static inline void kfree(const void *p) {{ free((void *)p); }}

static void kiocb_clone(struct kiocb *dst, struct kiocb *src, struct file *filp) {{
    *dst = (struct kiocb) {{
        .ki_filp = filp,
        .ki_flags = src->ki_flags,
        .ki_ioprio = src->ki_ioprio,
        .ki_pos = src->ki_pos,
    }};
}}

/* Mock state for fill_super failure injection */
static struct file_system_type g_lower_fst = {{ .name = "f2fs" }};
static struct super_block g_lower_sb;
static struct inode g_lower_inode = {{ .id = 1 }};
static struct dentry g_lower_dentry;
static int g_path_refs = 0;
static int g_dput_calls = 0;
static int g_fail_stage = 0; /* 1=kern_path, 2=stack, 3=kmemdup, 4=iget, 5=d_make_root, 6=dentry_priv */

static int kern_path(const char *name, unsigned int flags, struct path *p) {{
    (void)name; (void)flags;
    if (g_fail_stage == 1) return -ENOENT;
    p->dentry = &g_lower_dentry;
    p->held = 1;
    g_path_refs++;
    return 0;
}}
static void path_put(struct path *p) {{
    if (p->held) {{
        p->held = 0;
        g_path_refs--;
    }}
}}
static void *kmemdup(const void *src, size_t len, int gfp) {{
    (void)gfp;
    if (g_fail_stage == 3) return NULL;
    void *r = malloc(len);
    if (r) memcpy(r, src, len);
    return r;
}}
static struct inode *sharefs_iget(struct super_block *sb, struct inode *li) {{
    (void)sb; (void)li;
    if (g_fail_stage == 4) return ERR_PTR(-ENOMEM);
    struct inode *in = calloc(1, sizeof(*in));
    in->id = 2;
    return in;
}}
static struct dentry *d_make_root(struct inode *in) {{
    if (g_fail_stage == 5) {{ free(in); return NULL; }}
    struct dentry *d = calloc(1, sizeof(*d));
    d->d_inode = in;
    d->ref = 1;
    return d;
}}
static void dput(struct dentry *d) {{
    if (!d) return;
    g_dput_calls++;
    free(d->d_inode);
    free(d->d_fsdata);
    free(d);
}}
static int new_dentry_private_data(struct dentry *d) {{
    if (g_fail_stage == 6) return -ENOMEM;
    d->d_fsdata = calloc(1, 16);
    return 0;
}}
static void sharefs_set_lower_path(struct dentry *d, struct path *p) {{ (void)d; (void)p; }}

/* Mock state for flush & read_iter/write_iter */
static int g_wb_err = 0;
static int g_lower_flush_err = 0;
static int g_lower_flush_called = 0;
static ssize_t g_lower_io_rc = 0;
static int g_lower_seen_flags = 0;
static void (*g_lower_seen_complete)(struct kiocb *, long) = NULL;
static struct file *g_lower_seen_filp = NULL;
static int g_atime_copies = 0;
static int g_size_copies = 0;
static int g_times_copies = 0;

static int filemap_write_and_wait_range(void *m, loff_t s, loff_t e) {{
    (void)m; (void)s; (void)e;
    return g_wb_err;
}}
static void get_file(struct file *f) {{ f->ref++; }}
static void fput(struct file *f) {{ assert(f->ref > 0); f->ref--; }}
static void fsstack_copy_attr_atime(struct inode *d, struct inode *s) {{
    (void)d; (void)s;
    g_atime_copies++;
}}
static void fsstack_copy_inode_size(struct inode *d, struct inode *s) {{
    (void)d; (void)s;
    g_size_copies++;
}}
static void fsstack_copy_attr_times(struct inode *d, struct inode *s) {{
    (void)d; (void)s;
    g_times_copies++;
}}

{fill_fn}

{put_fn}

{flush_fn}

{init_iocb_fn}

{read_fn}

{write_fn}

static int mock_lower_flush(struct file *f, fl_owner_t id) {{
    (void)f; (void)id;
    g_lower_flush_called++;
    return g_lower_flush_err;
}}
static ssize_t mock_lower_rw(struct kiocb *iocb, struct iov_iter *it) {{
    (void)it;
    g_lower_seen_filp = iocb->ki_filp;
    g_lower_seen_flags = iocb->ki_flags;
    g_lower_seen_complete = iocb->ki_complete;
    assert(iocb->ki_filp->ref >= 2);
    if (g_lower_io_rc > 0)
        iocb->ki_pos += g_lower_io_rc;
    return g_lower_io_rc;
}}
static void dummy_complete(struct kiocb *k, long r) {{ (void)k; (void)r; }}

int main(void) {{
    /* P1-05: test EVERY failure stage of sharefs_fill_super */
    for (int stage = 1; stage <= 6; stage++) {{
        struct super_block sb;
        struct sharefs_sb_info ctx_sbi;
        struct fs_context fc = {{ .source = "/lower", .fs_private = &ctx_sbi, .sb_flags = SB_SILENT }};
        memset(&sb, 0, sizeof(sb));
        memset(&ctx_sbi, 0, sizeof(ctx_sbi));
        memset(&g_lower_sb, 0, sizeof(g_lower_sb));
        g_lower_sb.s_active.v = 1;
        g_lower_sb.s_type = &g_lower_fst;
        g_lower_sb.s_stack_depth = (stage == 2) ? FILESYSTEM_MAX_STACK_DEPTH : 0;
        g_lower_dentry.d_sb = &g_lower_sb;
        g_lower_dentry.d_inode = &g_lower_inode;
        g_path_refs = 0; g_dput_calls = 0; g_fail_stage = stage;

        int rc = sharefs_fill_super(&sb, &fc);
        assert(rc < 0);
        assert(g_lower_sb.s_active.v == 1);
        assert(sb.s_fs_info == NULL);
        assert(sb.s_root == NULL);
        assert(g_path_refs == 0);
        if (stage == 6) assert(g_dput_calls == 1);
    }}

    /* P1-05: success mount + sharefs_put_super + NULL lower_sb safety */
    {{
        struct super_block sb;
        struct sharefs_sb_info ctx_sbi;
        struct fs_context fc = {{ .source = "/lower", .fs_private = &ctx_sbi, .sb_flags = SB_SILENT }};
        memset(&sb, 0, sizeof(sb));
        memset(&ctx_sbi, 0, sizeof(ctx_sbi));
        memset(&g_lower_sb, 0, sizeof(g_lower_sb));
        g_lower_sb.s_active.v = 1; g_lower_sb.s_type = &g_lower_fst;
        g_lower_dentry.d_sb = &g_lower_sb; g_lower_dentry.d_inode = &g_lower_inode;
        g_fail_stage = 0; g_path_refs = 0;
        assert(sharefs_fill_super(&sb, &fc) == 0);
        assert(g_lower_sb.s_active.v == 2 && sb.s_root != NULL && sb.s_fs_info != NULL);
        dput(sb.s_root); sb.s_root = NULL;
        sharefs_put_super(&sb);
        assert(g_lower_sb.s_active.v == 1 && sb.s_fs_info == NULL);
        sharefs_put_super(&sb); /* idempotent NULL safety */
    }}

    /* P1-06: sharefs_flush preserves filemap writeback error even when lower flush returns 0 */
    {{
        struct file_operations lops = {{ .flush = mock_lower_flush, .read_iter = mock_lower_rw, .write_iter = mock_lower_rw }};
        struct inode ui = {{ .id = 10 }}, li = {{ .id = 11 }};
        struct dentry ud = {{ .d_inode = &ui }}, ld = {{ .d_inode = &li }};
        struct file lf = {{ .f_op = &lops, .f_path = {{ .dentry = &ld }}, .ref = 1 }};
        struct file uf = {{ .f_path = {{ .dentry = &ud }}, .lower = &lf, .ref = 1 }};

        g_wb_err = -EIO; g_lower_flush_err = 0; g_lower_flush_called = 0;
        assert(sharefs_flush(&uf, NULL) == -EIO && g_lower_flush_called == 1);

        g_wb_err = 0; g_lower_flush_err = -ENOSPC; g_lower_flush_called = 0;
        assert(sharefs_flush(&uf, NULL) == -ENOSPC && g_lower_flush_called == 1);

        /* P1-07: HIPRI rejected, async caller iocb isolated & sync lower_iocb used */
        struct iov_iter iter = {{ 0 }};
        struct kiocb iocb = {{
            .ki_filp = &uf, .ki_pos = 16, .ki_complete = dummy_complete,
            .ki_flags = IOCB_HIPRI,
        }};
        assert(sharefs_read_iter(&iocb, &iter) == -EOPNOTSUPP);
        assert(sharefs_write_iter(&iocb, &iter) == -EOPNOTSUPP);
        assert(iocb.ki_filp == &uf);

        iocb.ki_flags = IOCB_DIRECT | IOCB_WAITQ | IOCB_DIO_CALLER_COMP | IOCB_AIO_RW;
        g_lower_io_rc = 128; g_atime_copies = 0;
        assert(sharefs_read_iter(&iocb, &iter) == 128);
        assert(iocb.ki_filp == &uf && iocb.ki_pos == 144);
        assert(g_lower_seen_filp == &lf && g_lower_seen_complete == NULL);
        assert((g_lower_seen_flags & (IOCB_WAITQ | IOCB_DIO_CALLER_COMP | IOCB_AIO_RW)) == 0);
        assert((g_lower_seen_flags & IOCB_DIRECT) != 0);
        assert(g_atime_copies == 1 && lf.ref == 1);

        /* Write iter updates size+times and preserves caller iocb */
        g_lower_io_rc = 64; g_size_copies = 0; g_times_copies = 0;
        assert(sharefs_write_iter(&iocb, &iter) == 64);
        assert(iocb.ki_filp == &uf && iocb.ki_pos == 208);
        assert(g_size_copies == 1 && g_times_copies == 1 && lf.ref == 1);

        /* Unexpected -EIOCBQUEUED from lower turns into -EIO and does NOT copy attrs */
        g_lower_io_rc = -EIOCBQUEUED; g_atime_copies = 0; g_size_copies = 0;
        assert(sharefs_read_iter(&iocb, &iter) == -EIO && g_atime_copies == 0 && lf.ref == 1);
        assert(sharefs_write_iter(&iocb, &iter) == -EIO && g_size_copies == 0 && lf.ref == 1);
    }}

    puts("P1_04_07_SHAREFS_OK");
    return 0;
}}
'''
        self._compile_and_run_3mode("test_p1_04_07_sharefs", harness, "P1_04_07_SHAREFS_OK")

    def test_05_p1_08_epfs_short_read_posix_semantics(self) -> None:
        epfs_src = (KERNEL_REPO / "kmod/epfs/file.c").read_text(encoding="utf-8")
        read_fn = _extract_c_block(epfs_src, r"^static ssize_t epfs_read\(")

        harness = f'''#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef uint64_t __u64;
#define __user
#define IS_ENABLED(x) 0
#define epfs_err(...) ((void)0)
#define epfs_debug(...) ((void)0)

struct epfs_seg {{ __u64 begin; __u64 end; }};
struct epfs_range {{ int num; struct epfs_seg range[4]; }};
struct file {{ loff_t size; }};
struct epfs_inode_info {{
    int lock;
    struct epfs_range *range;
    struct file *origin_file;
}};
struct inode {{ struct epfs_inode_info priv; }};

static inline void mutex_lock(int *l) {{ *l = 1; }}
static inline void mutex_unlock(int *l) {{ *l = 0; }}
static struct inode g_inode;
static inline struct inode *file_inode(struct file *f) {{ (void)f; return &g_inode; }}
static inline struct epfs_inode_info *epfs_inode_to_private(struct inode *i) {{ return &i->priv; }}
static inline loff_t i_size_read(struct inode *i) {{ return i->priv.origin_file->size; }}

static int g_clear_fail_after = -1; /* bytes cleared before fault; -1 = no fault */
static int g_read_fail_on_call = -1;
static int g_read_calls = 0;

static unsigned long clear_user(char *buf, unsigned long len) {{
    if (g_clear_fail_after >= 0 && (unsigned long)g_clear_fail_after < len) {{
        if (g_clear_fail_after > 0)
            memset(buf, 0, (size_t)g_clear_fail_after);
        return len - (unsigned long)g_clear_fail_after;
    }}
    memset(buf, 0, len);
    return 0;
}}

static ssize_t epfs_origin_read_user(struct file *origin_file, char *buf, size_t count, loff_t *pos) {{
    (void)origin_file;
    int c = g_read_calls++;
    if (c == g_read_fail_on_call)
        return -EIO;
    memset(buf, 'A', count);
    *pos += (loff_t)count;
    return (ssize_t)count;
}}

{read_fn}

int main(void) {{
    struct file orig = {{ .size = 256 }};
    struct epfs_range r = {{ .num = 1, .range = {{ {{ .begin = 64, .end = 96 }} }} }};
    char out[256];
    loff_t ppos;

    g_inode.priv.range = &r;
    g_inode.priv.origin_file = &orig;

    /* Case 1: Full multi-segment read [0..64) read + [64..96) clear + [96..160) read = 160B */
    memset(out, 0x55, sizeof(out));
    g_clear_fail_after = -1; g_read_fail_on_call = -1; g_read_calls = 0; ppos = 0;
    assert(epfs_read(&orig, out, 160, &ppos) == 160 && ppos == 160);
    assert(out[0] == 'A' && out[63] == 'A' && out[64] == 0 && out[95] == 0 && out[96] == 'A' && out[159] == 'A');

    /* Case 2: Read 64B, then clear_user faults immediately (0 cleared) -> short read 64B, ppos=64 */
    g_clear_fail_after = 0; g_read_fail_on_call = -1; g_read_calls = 0; ppos = 0;
    assert(epfs_read(&orig, out, 160, &ppos) == 64 && ppos == 64);

    /* Case 3: Read 64B, then clear_user partially clears 12B then faults -> short read 76B, ppos=76 */
    g_clear_fail_after = 12; g_read_fail_on_call = -1; g_read_calls = 0; ppos = 0;
    assert(epfs_read(&orig, out, 160, &ppos) == 76 && ppos == 76);

    /* Case 4: Start in clear range [64..96) clears 32B, then tail origin_read fails -EIO -> short read 32B, ppos=96 */
    g_clear_fail_after = -1; g_read_fail_on_call = 0; g_read_calls = 0; ppos = 64;
    assert(epfs_read(&orig, out, 64, &ppos) == 32 && ppos == 96);

    /* Case 5: Immediate failure at 0 progress -> returns -EIO / -EFAULT and leaves *ppos unchanged */
    g_clear_fail_after = -1; g_read_fail_on_call = 0; g_read_calls = 0; ppos = 0;
    assert(epfs_read(&orig, out, 64, &ppos) == -EIO && ppos == 0);

    g_clear_fail_after = 0; g_read_fail_on_call = -1; g_read_calls = 0; ppos = 64;
    assert(epfs_read(&orig, out, 32, &ppos) == -EFAULT && ppos == 64);

    puts("P1_08_EPFS_SHORT_READ_OK");
    return 0;
}}
'''
        self._compile_and_run_3mode("test_p1_08_epfs", harness, "P1_08_EPFS_SHORT_READ_OK")


if __name__ == "__main__":
    unittest.main(verbosity=2)
