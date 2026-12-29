#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host regression and concurrency suite for 0015 ashmem post-mmap ASHMEM_SET_NAME patch."""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parent
PATCH_FILE = (
    KERNEL_REPO
    / "patches/30-lts-61867/0015-staging-android-ashmem-allow-set-name-after-mmap-61867.patch"
)
HMOS_FRAG = KERNEL_REPO / "configs/6.18/fragments/hmos-opt4-v331.config"
HMOS_ENV_67 = KERNEL_REPO / "configs/6.18/baselines/6.18-lts-hmos.env"
LIB_BASELINE = KERNEL_REPO / "scripts/lib-baseline.sh"
BUILD_KERNEL = KERNEL_REPO / "scripts/build-kernel.sh"
BUILD_EXTMOD = KERNEL_REPO / "scripts/build-extmod.sh"


def _locate_kernel_src() -> pathlib.Path:
    for cand in (
        os.environ.get("KERNEL_AUDIT_SRC"),
        str(pathlib.Path.home() / "kernel-src/aosp-6.18-lts-61870"),
        str(pathlib.Path.home() / ".cache/paeonia-tmp/kernel-src/aosp-6.18-lts-61870"),
        str(pathlib.Path.home() / "kernel-src/aosp-6.18-lts-61867"),
    ):
        if cand and pathlib.Path(cand).is_dir():
            return pathlib.Path(cand)
    return pathlib.Path.home() / "kernel-src/aosp-6.18-lts-61870"


def _run(
    cmd: list[str],
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)


def _extract_rust_fn(src: str, signature: str) -> str:
    idx = src.find(signature)
    if idx < 0:
        raise RuntimeError(f"Could not find Rust function {signature!r}")
    brace = src.find("{", idx)
    if brace < 0:
        raise RuntimeError(f"Missing opening brace for {signature!r}")
    depth = 0
    for pos in range(brace, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[idx : pos + 1]
    raise RuntimeError(f"Unclosed brace for {signature!r}")


RUST_HARNESS_TEMPLATE = r"""
#![allow(non_camel_case_types, non_upper_case_globals, dead_code, unused_imports, unexpected_cfgs)]

use std::ffi::CStr as StdCStr;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

const ASHMEM_NAME_LEN: usize = 256;
const ASHMEM_NAME_PREFIX_LEN: usize = 11;
const ASHMEM_FULL_NAME_LEN: usize = ASHMEM_NAME_LEN + ASHMEM_NAME_PREFIX_LEN;
const ASHMEM_NAME_PREFIX: [u8; ASHMEM_NAME_PREFIX_LEN] = *b"dev/ashmem/";
const EINVAL: i32 = 22;
const EFAULT: i32 = 14;
const GFP_KERNEL: u32 = 0;

type Result<T> = std::result::Result<T, i32>;

struct CStr([u8]);
impl CStr {
    fn from_bytes_with_nul(bytes: &[u8]) -> Result<&Self> {
        let std_c = StdCStr::from_bytes_with_nul(bytes).map_err(|_| EINVAL)?;
        // SAFETY: same layout as [u8] with trailing NUL.
        Ok(unsafe { &*(std_c.to_bytes_with_nul() as *const [u8] as *const CStr) })
    }
    unsafe fn from_bytes_with_nul_unchecked(bytes: &[u8]) -> &Self {
        unsafe { &*(bytes as *const [u8] as *const CStr) }
    }
    fn as_bytes(&self) -> &[u8] {
        &self.0[..self.0.len() - 1]
    }
}

struct KVec<T>(Vec<T>);
impl<T: Copy> KVec<T> {
    fn with_capacity(cap: usize, _gfp: u32) -> Result<Self> {
        Ok(Self(Vec::with_capacity(cap)))
    }
    fn extend_from_slice(&mut self, s: &[T], _gfp: u32) -> Result<()> {
        self.0.extend_from_slice(s);
        Ok(())
    }
}
impl<T> std::ops::Deref for KVec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

// Mirrors rust/kernel/uaccess.rs UserSliceReader::strcpy_into_buf semantics exactly.
struct UserSliceReader<'a> {
    data: Option<&'a [u8]>,
    length: usize,
}
impl<'a> UserSliceReader<'a> {
    fn from_slice(data: &'a [u8], length: usize) -> Self {
        Self { data: Some(data), length }
    }
    fn faulting(length: usize) -> Self {
        Self { data: None, length }
    }
    fn strcpy_into_buf<'buf>(self, buf: &'buf mut [u8]) -> Result<&'buf CStr> {
        if buf.is_empty() {
            return Err(EINVAL);
        }
        let max_len = buf.len().min(self.length);
        let src = self.data.ok_or(EFAULT)?;
        let limit = max_len.min(src.len());
        let mut len = 0usize;
        while len < limit {
            let b = src[len];
            buf[len] = b;
            if b == 0 {
                break;
            }
            len += 1;
        }
        if len < limit {
            len += 1;
        } else if len == src.len() && len < max_len {
            // Reached end of mapped slice before finding NUL or filling window -> EFAULT.
            return Err(EFAULT);
        } else if len < buf.len() {
            // Hit self.length before NUL and before filling buf -> EFAULT (uaccess.rs:365).
            return Err(EFAULT);
        } else {
            // len == buf.len(): truncate and force trailing NUL (uaccess.rs:374).
            buf[buf.len() - 1] = 0;
        }
        Ok(unsafe { CStr::from_bytes_with_nul_unchecked(&buf[..len]) })
    }
}

struct UserSliceWriter {
    out: Vec<u8>,
}
impl UserSliceWriter {
    fn new() -> Self {
        Self { out: Vec::new() }
    }
    fn write_slice(&mut self, data: &[u8]) -> Result<()> {
        self.out.clear();
        self.out.extend_from_slice(data);
        Ok(())
    }
}

struct ShmemFile {
    d_name: Box<[u8]>,
}
impl ShmemFile {
    fn new(name: &CStr) -> Self {
        // Mirrors alloc_path_pseudo/d_alloc_pseudo: copies name bytes into backing dentry.
        Self { d_name: name.as_bytes().to_vec().into_boxed_slice() }
    }
}

struct AshmemInner {
    size: usize,
    name: Option<KVec<u8>>,
    file: Option<ShmemFile>,
}

struct Ashmem {
    inner: Mutex<AshmemInner>,
}

impl Ashmem {
    fn new(size: usize) -> Self {
        Self {
            inner: Mutex::new(AshmemInner {
                size,
                name: None,
                file: None,
            }),
        }
    }

    fn mmap(&self) -> Vec<u8> {
        let mut asma = self.inner.lock().unwrap();
        let file = match asma.file.as_ref() {
            Some(f) => f,
            None => {
                let mut name_buffer = [0u8; ASHMEM_FULL_NAME_LEN];
                let name = asma.full_name(&mut name_buffer);
                asma.file.insert(ShmemFile::new(name))
            }
        };
        file.d_name.to_vec()
    }

    fn get_name_bytes(&self) -> Result<Vec<u8>> {
        let mut w = UserSliceWriter::new();
        self.get_name(&mut w)?;
        Ok(w.out)
    }

    // Extracted verbatim from patched drivers/staging/android/ashmem.rs:
    __SET_NAME__

    // Extracted verbatim from patched drivers/staging/android/ashmem.rs (writer borrowed for inspection):
    __GET_NAME__
}

impl AshmemInner {
    __FULL_NAME__
}

#[test]
fn test_pre_mmap_default_and_set_get() {
    let a = Ashmem::new(4096);
    assert_eq!(a.get_name_bytes().unwrap(), b"dev/ashmem\0");
    assert_eq!(a.set_name(UserSliceReader::from_slice(b"PixelMap0\0", ASHMEM_NAME_LEN)), Ok(0));
    assert_eq!(a.get_name_bytes().unwrap(), b"PixelMap0\0");
    let mut full = [0u8; ASHMEM_FULL_NAME_LEN];
    let fn_s = a.inner.lock().unwrap().full_name(&mut full);
    assert_eq!(fn_s.as_bytes(), b"dev/ashmem/PixelMap0");
}

#[test]
fn test_post_mmap_behavior_matches_kconfig() {
    let a = Ashmem::new(4096);
    assert_eq!(a.set_name(UserSliceReader::from_slice(b"init_name\0", ASHMEM_NAME_LEN)), Ok(0));
    let dname_at_mmap = a.mmap();
    assert_eq!(dname_at_mmap, b"dev/ashmem/init_name");

    let rc = a.set_name(UserSliceReader::from_slice(b"post_mmap_pixel\0", ASHMEM_NAME_LEN));
    if cfg!(CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME) {
        assert_eq!(rc, Ok(0));
        assert_eq!(a.get_name_bytes().unwrap(), b"post_mmap_pixel\0");
        // Repeated shrink/grow replacements must keep backing d_name untouched.
        assert_eq!(a.set_name(UserSliceReader::from_slice(b"x\0", ASHMEM_NAME_LEN)), Ok(0));
        assert_eq!(a.get_name_bytes().unwrap(), b"x\0");
        assert_eq!(a.set_name(UserSliceReader::from_slice(b"longer_replacement_name\0", ASHMEM_NAME_LEN)), Ok(0));
        assert_eq!(a.get_name_bytes().unwrap(), b"longer_replacement_name\0");
    } else {
        assert_eq!(rc, Err(EINVAL));
        assert_eq!(a.get_name_bytes().unwrap(), b"init_name\0");
    }
    // Backing shmem d_name must remain immutable at mmap-time copy in both modes.
    assert_eq!(a.mmap(), b"dev/ashmem/init_name");
}

#[test]
fn test_boundary_empty_max_overlong_non_nul_fault_non_utf8() {
    let a = Ashmem::new(4096);
    let _ = a.mmap();

    let empty_rc = a.set_name(UserSliceReader::from_slice(b"\0", ASHMEM_NAME_LEN));
    if cfg!(CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME) {
        assert_eq!(empty_rc, Ok(0));
        assert_eq!(a.get_name_bytes().unwrap(), b"\0");
        let mut full = [0u8; ASHMEM_FULL_NAME_LEN];
        assert_eq!(a.inner.lock().unwrap().full_name(&mut full).as_bytes(), b"dev/ashmem/");

        // Exactly 255 bytes + NUL
        let mut exact = vec![b'A'; ASHMEM_NAME_LEN - 1];
        exact.push(0);
        assert_eq!(a.set_name(UserSliceReader::from_slice(&exact, ASHMEM_NAME_LEN)), Ok(0));
        assert_eq!(a.get_name_bytes().unwrap(), exact);
        assert_eq!(a.inner.lock().unwrap().full_name(&mut full).as_bytes().len(), ASHMEM_NAME_PREFIX_LEN + ASHMEM_NAME_LEN - 1);

        // Exactly 256 non-NUL bytes -> truncated to 255 bytes + NUL
        let no_nul_256 = vec![b'B'; ASHMEM_NAME_LEN];
        assert_eq!(a.set_name(UserSliceReader::from_slice(&no_nul_256, ASHMEM_NAME_LEN)), Ok(0));
        let got_256 = a.get_name_bytes().unwrap();
        assert_eq!(got_256.len(), ASHMEM_NAME_LEN);
        assert_eq!(got_256[ASHMEM_NAME_LEN - 1], 0);
        assert!(got_256[..ASHMEM_NAME_LEN - 1].iter().all(|&b| b == b'B'));

        // Overlong 300 non-NUL bytes -> truncated to 255 bytes + NUL
        let overlong_300 = vec![b'C'; 300];
        assert_eq!(a.set_name(UserSliceReader::from_slice(&overlong_300, ASHMEM_NAME_LEN)), Ok(0));
        let got_300 = a.get_name_bytes().unwrap();
        assert_eq!(got_300.len(), ASHMEM_NAME_LEN);
        assert_eq!(got_300[ASHMEM_NAME_LEN - 1], 0);
        assert!(got_300[..ASHMEM_NAME_LEN - 1].iter().all(|&b| b == b'C'));

        // Short slice (len < 256) with no NUL terminator -> EFAULT, old name preserved!
        assert_eq!(a.set_name(UserSliceReader::from_slice(b"keep_me\0", ASHMEM_NAME_LEN)), Ok(0));
        assert_eq!(a.set_name(UserSliceReader::from_slice(b"no_nul_here", 11)), Err(EFAULT));
        assert_eq!(a.get_name_bytes().unwrap(), b"keep_me\0");
        assert_eq!(a.set_name(UserSliceReader::from_slice(b"no_nul_here", ASHMEM_NAME_LEN)), Err(EFAULT));
        assert_eq!(a.get_name_bytes().unwrap(), b"keep_me\0");

        // Faulting user pointer -> EFAULT, old name preserved!
        assert_eq!(a.set_name(UserSliceReader::faulting(ASHMEM_NAME_LEN)), Err(EFAULT));
        assert_eq!(a.get_name_bytes().unwrap(), b"keep_me\0");

        // Non-UTF-8 bytes round-trip cleanly without panic
        let raw = [0xffu8, 0xfe, 0x41, 0x00];
        assert_eq!(a.set_name(UserSliceReader::from_slice(&raw, ASHMEM_NAME_LEN)), Ok(0));
        assert_eq!(a.get_name_bytes().unwrap(), raw);
    } else {
        assert_eq!(empty_rc, Err(EINVAL));
    }
}

#[test]
fn test_multithreaded_concurrent_set_get_mmap() {
    let a = Arc::new(Ashmem::new(4096));
    let candidates: Arc<Vec<Vec<u8>>> = Arc::new(vec![
        b"dev/ashmem\0".to_vec(),
        b"\0".to_vec(),
        b"alpha\0".to_vec(),
        b"PixelMap_frame_4K\0".to_vec(),
        {
            let mut v = vec![b'Z'; ASHMEM_NAME_LEN - 1];
            v.push(0);
            v
        },
        {
            let mut v = vec![b'X'; ASHMEM_NAME_LEN - 1];
            v.push(0);
            v
        },
    ]);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let a_c = Arc::clone(&a);
        let cands = Arc::clone(&candidates);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            let overlong = vec![b'X'; 300];
            for i in 0..2000usize {
                match (tid + i) % 5 {
                    0 => {
                        let dname = a_c.mmap();
                        assert!(dname.starts_with(b"dev/ashmem"));
                    }
                    1 => {
                        let got = a_c.get_name_bytes().unwrap();
                        assert_eq!(*got.last().unwrap(), 0);
                        assert!(cands.iter().any(|c| c == &got), "torn/unexpected name len={}", got.len());
                    }
                    2 => {
                        let pick = match (tid + i) % 3 {
                            0 => b"\0".as_slice(),
                            1 => b"alpha\0".as_slice(),
                            _ => b"PixelMap_frame_4K\0".as_slice(),
                        };
                        let rc = a_c.set_name(UserSliceReader::from_slice(pick, ASHMEM_NAME_LEN));
                        if cfg!(CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME) {
                            assert_eq!(rc, Ok(0));
                        } else {
                            assert!(rc == Ok(0) || rc == Err(EINVAL));
                        }
                    }
                    3 => {
                        let rc = a_c.set_name(UserSliceReader::from_slice(&overlong, ASHMEM_NAME_LEN));
                        if cfg!(CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME) {
                            assert_eq!(rc, Ok(0));
                        }
                    }
                    _ => {
                        let mut full = [0u8; ASHMEM_FULL_NAME_LEN];
                        let guard = a_c.inner.lock().unwrap();
                        let s = guard.full_name(&mut full);
                        assert!(s.as_bytes().starts_with(b"dev/ashmem"));
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}
"""

TSAN_C_HARNESS = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASHMEM_NAME_LEN 256U
#define ASHMEM_PREFIX "dev/ashmem/"
#define ASHMEM_PREFIX_LEN 11U
#define ASHMEM_FULL_NAME_LEN (ASHMEM_NAME_LEN + ASHMEM_PREFIX_LEN)

struct ashmem_state {
    pthread_mutex_t lock;
    size_t size;
    char *name;
    size_t name_len;
    bool mapped;
    char d_name[ASHMEM_FULL_NAME_LEN];
};

static int ashmem_set_name_model(struct ashmem_state *s, const char *user_buf, size_t user_len, bool post_mmap_allowed) {
    char local[ASHMEM_NAME_LEN];
    size_t copy_len = user_len < ASHMEM_NAME_LEN ? user_len : ASHMEM_NAME_LEN;
    if (!user_buf)
        return -EFAULT;
    size_t slen = 0;
    while (slen < copy_len && user_buf[slen] != '\0') {
        local[slen] = user_buf[slen];
        slen++;
    }
    if (slen == copy_len && copy_len < ASHMEM_NAME_LEN)
        return -EFAULT;
    if (slen == ASHMEM_NAME_LEN)
        slen = ASHMEM_NAME_LEN - 1;
    local[slen] = '\0';

    char *new_buf = (char *)malloc(slen + 1);
    if (!new_buf)
        return -ENOMEM;
    memcpy(new_buf, local, slen + 1);

    pthread_mutex_lock(&s->lock);
    if (!post_mmap_allowed && s->mapped) {
        pthread_mutex_unlock(&s->lock);
        free(new_buf);
        return -EINVAL;
    }
    char *old_buf = s->name;
    s->name = new_buf;
    s->name_len = slen;
    pthread_mutex_unlock(&s->lock);
    free(old_buf);
    return 0;
}

static int ashmem_get_name_model(struct ashmem_state *s, char out[ASHMEM_NAME_LEN]) {
    char local[ASHMEM_NAME_LEN];
    pthread_mutex_lock(&s->lock);
    const char *src = s->name ? s->name : "dev/ashmem";
    size_t len = s->name ? s->name_len : 10U;
    if (len + 1U > ASHMEM_NAME_LEN) {
        pthread_mutex_unlock(&s->lock);
        return -EINVAL;
    }
    memcpy(local, src, len);
    local[len] = '\0';
    pthread_mutex_unlock(&s->lock);
    memcpy(out, local, len + 1U);
    return 0;
}

static void ashmem_mmap_model(struct ashmem_state *s, char d_out[ASHMEM_FULL_NAME_LEN]) {
    pthread_mutex_lock(&s->lock);
    if (!s->mapped) {
        if (s->name) {
            memcpy(s->d_name, ASHMEM_PREFIX, ASHMEM_PREFIX_LEN);
            memcpy(s->d_name + ASHMEM_PREFIX_LEN, s->name, s->name_len);
            s->d_name[ASHMEM_PREFIX_LEN + s->name_len] = '\0';
        } else {
            memcpy(s->d_name, "dev/ashmem", 11U);
        }
        s->mapped = true;
    }
    memcpy(d_out, s->d_name, ASHMEM_FULL_NAME_LEN);
    pthread_mutex_unlock(&s->lock);
}

struct worker_arg {
    struct ashmem_state *st;
    size_t tid;
};

static const char *const kNames[] = { "", "alpha", "PixelMap_frame_4K" };

static void *worker(void *p) {
    struct worker_arg *a = (struct worker_arg *)p;
    char overlong[300];
    memset(overlong, 'X', sizeof(overlong));
    for (size_t i = 0; i < 4000; i++) {
        size_t op = (a->tid + i) % 4;
        if (op == 0) {
            char dn[ASHMEM_FULL_NAME_LEN];
            ashmem_mmap_model(a->st, dn);
            assert(strncmp(dn, "dev/ashmem", 10) == 0);
        } else if (op == 1) {
            char out[ASHMEM_NAME_LEN];
            assert(ashmem_get_name_model(a->st, out) == 0);
            size_t l = strnlen(out, ASHMEM_NAME_LEN);
            assert(l < ASHMEM_NAME_LEN);
            bool ok = strcmp(out, "dev/ashmem") == 0 || strcmp(out, "") == 0 ||
                      strcmp(out, "alpha") == 0 || strcmp(out, "PixelMap_frame_4K") == 0 ||
                      (l == ASHMEM_NAME_LEN - 1 && out[0] == 'X');
            assert(ok);
        } else if (op == 2) {
            const char *nm = kNames[(a->tid + i) % 3];
            assert(ashmem_set_name_model(a->st, nm, strlen(nm) + 1, true) == 0);
        } else {
            assert(ashmem_set_name_model(a->st, overlong, sizeof(overlong), true) == 0);
        }
    }
    return NULL;
}

int main(void) {
    struct ashmem_state st;
    memset(&st, 0, sizeof(st));
    assert(pthread_mutex_init(&st.lock, NULL) == 0);
    st.size = 4096;

    pthread_t th[8];
    struct worker_arg args[8];
    for (size_t i = 0; i < 8; i++) {
        args[i].st = &st;
        args[i].tid = i;
        assert(pthread_create(&th[i], NULL, worker, &args[i]) == 0);
    }
    for (size_t i = 0; i < 8; i++)
        assert(pthread_join(th[i], NULL) == 0);

    free(st.name);
    pthread_mutex_destroy(&st.lock);
    puts("ASHMEM_TSAN_CONCURRENCY_OK");
    return 0;
}
"""


class AshmemPostMmapSetNameTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-ashmem-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-ashmem-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def test_01_patch_hygiene_kconfig_gate_and_zero_abi_change(self) -> None:
        txt = PATCH_FILE.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", txt)
        self.assertNotIn("\u30fb", txt)
        self.assertIn("SPDX-License-Identifier: GPL-2.0-only", txt)
        self.assertIn("Signed-off-by: Hi-Jiajun <Hi-Jiajun@users.noreply.github.com>", txt)
        self.assertIn("--- a/drivers/staging/android/Kconfig", txt)
        self.assertIn("+++ b/drivers/staging/android/Kconfig", txt)
        self.assertIn("--- a/drivers/staging/android/ashmem.rs", txt)
        self.assertIn("+++ b/drivers/staging/android/ashmem.rs", txt)
        self.assertIn("config DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME", txt)
        self.assertIn("#[cfg(not(CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME))]", txt)

        diff_part = txt.split("diff --git", 1)[1]
        for ln in diff_part.splitlines():
            if ln.startswith("+") and not ln.startswith("+++"):
                self.assertNotIn("EXPORT_SYMBOL", ln)
                self.assertNotIn("pub extern", ln)
                self.assertNotIn("unsafe extern", ln)

        self.assertIn("CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME=y", HMOS_FRAG.read_text(encoding="utf-8"))
        res = _run([
            "bash", "-euo", "pipefail", "-c",
            f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV_67}"; '
            f'printf "REQ=%s\\nKREQ=%s\\n" "$BL_REQUIRED_KCONFIGS" "$BL_KERNEL_REQUIRED_KCONFIGS"',
        ])
        self.assertEqual(res.returncode, 0, res.stderr)
        kv = dict(ln.split("=", 1) for ln in res.stdout.strip().splitlines() if "=" in ln)
        self.assertNotIn("CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME", kv["REQ"].split())
        self.assertIn("CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME=y", kv["KREQ"].split())
        self.assertIn("BL_KERNEL_REQUIRED_KCONFIGS", BUILD_KERNEL.read_text(encoding="utf-8"))
        self.assertNotIn("BL_KERNEL_REQUIRED_KCONFIGS", BUILD_EXTMOD.read_text(encoding="utf-8"))

    def test_02_apply_reverse_and_rust_dual_mode_concurrency(self) -> None:
        ksrc = _locate_kernel_src()
        kcfg = ksrc / "drivers/staging/android/Kconfig"
        ash_rs = ksrc / "drivers/staging/android/ashmem.rs"
        if not (kcfg.is_file() and ash_rs.is_file()):
            self.skipTest(f"Kernel source {ksrc} not present")

        tree = self.work_dir / "tree"
        (tree / "drivers/staging/android").mkdir(parents=True)
        shutil.copy2(kcfg, tree / "drivers/staging/android/Kconfig")
        shutil.copy2(ash_rs, tree / "drivers/staging/android/ashmem.rs")

        r_chk = _run(["git", "apply", "--check", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_chk.returncode, 0, r_chk.stderr)
        r_app = _run(["git", "apply", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_app.returncode, 0, r_app.stderr)

        patched_rs = (tree / "drivers/staging/android/ashmem.rs").read_text(encoding="utf-8")
        # Confirm set_size and ashmem_memfd_ioctl keep EINVAL untouched
        set_size_fn = _extract_rust_fn(patched_rs, "fn set_size(&self, size: usize) -> Result<isize>")
        self.assertIn("if asma.file.is_some()", set_size_fn)
        self.assertIn("return Err(EINVAL);", set_size_fn)
        memfd_fn = _extract_rust_fn(patched_rs, "fn ashmem_memfd_ioctl_inner(file: &File, cmd: u32, arg: usize) -> Result<isize>")
        self.assertIn("bindings::ASHMEM_SET_NAME => Err(EINVAL)", memfd_fn)

        set_name_fn = _extract_rust_fn(patched_rs, "fn set_name(&self, reader: UserSliceReader) -> Result<isize>")
        set_name_fn = set_name_fn.replace("self.inner.lock()", "self.inner.lock().unwrap()")
        set_name_fn = set_name_fn.replace("fn set_name(&self, reader: UserSliceReader)", "fn set_name(&self, reader: UserSliceReader<'_>)")

        get_name_fn = _extract_rust_fn(patched_rs, "fn get_name(&self, mut writer: UserSliceWriter) -> Result<isize>")
        get_name_fn = get_name_fn.replace("mut writer: UserSliceWriter", "writer: &mut UserSliceWriter")
        get_name_fn = get_name_fn.replace("self.inner.lock()", "self.inner.lock().unwrap()")

        full_name_fn = _extract_rust_fn(patched_rs, "fn full_name<'name>(&self, name: &'name mut [u8; ASHMEM_FULL_NAME_LEN]) -> &'name CStr")

        r_rev_chk = _run(["git", "apply", "--reverse", "--check", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_rev_chk.returncode, 0, r_rev_chk.stderr)
        r_rev = _run(["git", "apply", "--reverse", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_rev.returncode, 0, r_rev.stderr)
        self.assertEqual((tree / "drivers/staging/android/ashmem.rs").read_bytes(), ash_rs.read_bytes())

        rs_file = self.work_dir / "ashmem_ut.rs"
        rs_file.write_text(
            RUST_HARNESS_TEMPLATE.replace("__SET_NAME__", set_name_fn)
            .replace("__GET_NAME__", get_name_fn)
            .replace("__FULL_NAME__", full_name_fn),
            encoding="utf-8",
        )

        rustc = shutil.which("rustc") or "rustc"
        for label, extra_flags in (
            ("enabled", ["--cfg", "CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME"]),
            ("disabled", []),
        ):
            exe = self.work_dir / f"ashmem_ut_{label}"
            rc = _run([rustc, "--edition=2021", "--test", "-D", "warnings", *extra_flags, str(rs_file), "-o", str(exe)])
            self.assertEqual(rc.returncode, 0, f"rustc {label} failed:\n{rc.stderr}")
            rr = _run([str(exe)])
            self.assertEqual(rr.returncode, 0, f"rust test {label} failed:\n{rr.stdout}\n{rr.stderr}")
            self.assertIn("4 passed; 0 failed", rr.stdout)

    def test_03_c_tsan_and_asan_concurrency_stress(self) -> None:
        clang = shutil.which("clang")
        if not clang:
            self.skipTest("clang not present on PATH")
        c_file = self.work_dir / "ashmem_tsan.c"
        c_file.write_text(TSAN_C_HARNESS, encoding="utf-8")
        for label, flags in (
            ("tsan", ["-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread", "-fsanitize=thread"]),
            ("asan_ubsan", ["-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pthread", "-fsanitize=address,undefined"]),
        ):
            exe = self.work_dir / f"ashmem_{label}"
            cc = _run([clang, "-std=c11", str(c_file), "-o", str(exe), *flags])
            self.assertEqual(cc.returncode, 0, f"{label} compile failed:\n{cc.stderr}")
            rr = _run([str(exe)])
            self.assertEqual(rr.returncode, 0, f"{label} run failed:\n{rr.stdout}\n{rr.stderr}")
            self.assertIn("ASHMEM_TSAN_CONCURRENCY_OK", rr.stdout)

    def test_04_extmod_61867_pure_c_required_kconfigs_not_blocked(self) -> None:
        # Simulate build-extmod.sh HAVE_RUST=0 and unpatched-tree behavior:
        # CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME is absent after olddefconfig,
        # yet shared BL_REQUIRED_KCONFIGS verification must pass while kernel-only
        # BL_KERNEL_REQUIRED_KCONFIGS verification must still fail closed.
        cfg = self.work_dir / "extmod_pure_c.config"
        cfg.write_text(
            "CONFIG_HZ=250\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n"
            "CONFIG_CGROUP_DEVICE=y\n"
            "CONFIG_POSIX_MQUEUE=y\n"
            "CONFIG_POSIX_MQUEUE_SYSCTL=y\n"
            "# CONFIG_RUST is not set\n"
            "# CONFIG_ASHMEM is not set\n",
            encoding="utf-8",
        )
        r_ext = _run([
            "bash", "-euo", "pipefail", "-c",
            f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV_67}"; '
            'dijun_verify_required_kconfigs "$1" "$BL_REQUIRED_KCONFIGS" "$BL_BASELINE_ID"',
            "--", str(cfg),
        ])
        self.assertEqual(r_ext.returncode, 0, f"Pure-C extmod verify failed: {r_ext.stderr}")

        cfg_kern_no_ashmem = self.work_dir / "kernel_without_ashmem.config"
        cfg_kern_no_ashmem.write_text(
            cfg.read_text(encoding="utf-8") + "CONFIG_NTSYNC=m\n",
            encoding="utf-8",
        )
        r_kern = _run([
            "bash", "-euo", "pipefail", "-c",
            f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV_67}"; '
            'dijun_verify_required_kconfigs "$1" "$BL_KERNEL_REQUIRED_KCONFIGS" "$BL_BASELINE_ID"',
            "--", str(cfg_kern_no_ashmem),
        ])
        self.assertNotEqual(r_kern.returncode, 0, "Kernel-only verify must reject missing ashmem flag")
        self.assertIn("CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME=y", r_kern.stderr)
        self.assertNotIn("CONFIG_NTSYNC=m", r_kern.stderr)

        cfg_kern_ok = self.work_dir / "kernel_with_ashmem.config"
        cfg_kern_ok.write_text(
            cfg.read_text(encoding="utf-8")
            + "CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME=y\n"
            + "CONFIG_NTSYNC=m\n",
            encoding="utf-8",
        )
        r_kern_ok = _run([
            "bash", "-euo", "pipefail", "-c",
            f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV_67}"; '
            'dijun_verify_required_kconfigs "$1" "$BL_KERNEL_REQUIRED_KCONFIGS" "$BL_BASELINE_ID"',
            "--", str(cfg_kern_ok),
        ])
        self.assertEqual(r_kern_ok.returncode, 0, f"Kernel verify failed when enabled: {r_kern_ok.stderr}")

        # Negative check: lib-baseline.sh must reject malformed KERNEL_REQUIRED_KCONFIGS (glob / traversal)
        bad_env = self.work_dir / "bad_kreq.env"
        bad_env.write_text('KERNEL_REQUIRED_KCONFIGS="../bad"\n', encoding="utf-8")
        r_bad = _run([
            "bash", "-euo", "pipefail", "-c",
            f'source "{LIB_BASELINE}"; dijun_load_baseline_env "$1"',
            "--", str(bad_env),
        ])
        self.assertNotEqual(r_bad.returncode, 0)
        self.assertIn("KERNEL_REQUIRED_KCONFIGS", r_bad.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
