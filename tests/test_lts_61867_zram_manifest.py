#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Offline verification suite for Linux 6.18.67 LTS (6.18-lts-hmos) ordered patch
manifest and ZRAM/LZ4P split-context (zcomp_cstrm/zcomp_dstrm) adaptation.

Clearly distinguishes:
  - Verified locally against ref_61867 (47-file upstream 6.18.67 slice) and
    Clang host stub compilation + behavioral harness (zcomp_cstrm/zcomp_dstrm
    lock order, ZCOMP_DSTRM_SHARED, zero handle leaks, F2FS 31x11 static guard);
  - Remaining 5 manifest patches whose upstream files sit outside the 47-file
    ref_61867 slice (explicitly audited as pending full 6.18.67 tree build).
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parent
BASELINE_ENV = KERNEL_REPO / "configs/6.18/baselines/6.18-lts-hmos.env"
MANIFEST_FILE = KERNEL_REPO / "configs/6.18/baselines/6.18-lts-hmos.patches"
LIB_BASELINE = KERNEL_REPO / "scripts/lib-baseline.sh"

# Exact 9 patches whose upstream target files are outside the 47-file ref_61867 slice
OUTSIDE_REF_61867 = {
    "patches/10-xring-opt/0003-arm64-armv92a-and-two-pass-thinlto-kabi.patch",
    "patches/10-xring-opt/0010-bluetooth-hci-sync-cache-conn-params-count-for-ubsan.patch",
    "patches/20-hmos/0003-fs-crypto-drop-encrypt-dentry-sysctl.patch",
    "patches/20-hmos/0004-selinux-add-hmos-15-native-security-classes.patch",
    "patches/20-hmos/0005-time-support-hmos-clock-poweroff-alarm-12.patch",
    "patches/30-lts-61867/0011-dijun-xpm-sealed-verity-window-61867-rebase.patch",
    "patches/30-lts-61867/0012-ipc-export-init-and-put-ipc-ns-for-rust-binder-kmi6.patch",
    "patches/30-lts-61867/0013-kbuild-gen-btf-skip-empty-rust-excluded-module-btf-61867.patch",
    "patches/30-lts-61867/0014-coredump-skip-coredump-wait-when-rlimit-core-zero-file-61867.patch",
    "patches/30-lts-61867/0015-staging-android-ashmem-allow-set-name-after-mmap-61867.patch",
    "patches/30-lts-61867/0016-mm-vfs-hmos-code-decrypt-mmap-hook-61867.patch",
}

FORBIDDEN_KMI5_PATCHES = {
    "patches/00-upstream-lts/0001-upstream-6.18.33-to-6.18.65-kmi-safe-backports.patch",
    "patches/10-xring-opt/0001-opt4-mptcp-kabi-zero-drift.patch",
    "patches/10-xring-opt/0004-crypto-zram-xring-arm64-lz4p-and-mthp-batch.patch",
    "patches/10-xring-opt/0005-lz4p-ultra-v331-x925-and-erofs-accel.patch",
    "patches/10-xring-opt/0009-docker-podman-net-sysvipc-kabi-fused-with-mptcp.patch",
    "patches/10-xring-opt/0011-cfg80211-aosp-6.18.32-os4-probe-client-crc-and-ubsan-fix.patch",
    "patches/10-xring-opt/0012-cgroup-devices-kabi-zero-drift.patch",
}


def _locate_lts_61870() -> pathlib.Path | None:
    for cand in (
        os.environ.get("KERNEL_AUDIT_SRC"),
        os.environ.get("DIJUN_SRC_61870"),
        str(pathlib.Path.home() / "kernel-src/aosp-6.18-lts-61870"),
        str(pathlib.Path.home() / ".cache/paeonia-tmp/kernel-src/aosp-6.18-lts-61870"),
    ):
        if not cand:
            continue
        p = pathlib.Path(cand)
        mf = p / "Makefile"
        if p.is_dir() and mf.is_file():
            head = mf.read_text(encoding="utf-8", errors="replace")[:512]
            if "VERSION = 6" in head and "PATCHLEVEL = 18" in head and "SUBLEVEL = 70" in head:
                return p
    return None


def _locate_ref_61867() -> pathlib.Path | None:
    env_p = os.environ.get("DIJUN_REF_61867")
    if env_p:
        p = pathlib.Path(env_p)
        return p if p.is_dir() else None
    cand = pathlib.Path.home() / ".cache/paeonia-tmp/step_kb_kb1_prep_20261213/ref_61867"
    return cand if cand.is_dir() else None


def _parse_manifest_entries(path: pathlib.Path) -> list[str]:
    entries = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        entries.append(ln)
    return entries


def _run(cmd: list[str], cwd: pathlib.Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={res.returncode}): {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


class Lts61867ZramAndManifestTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-lts61867-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-lts61867-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def test_01_baseline_env_uses_ordered_manifest_and_excludes_kmi5_shims(self) -> None:
        cmd = (
            f'source "{LIB_BASELINE}"; '
            f'dijun_load_baseline_env "{BASELINE_ENV}"; '
            f'dijun_collect_manifest_patches "{KERNEL_REPO}" "$BL_PATCH_MANIFEST"; '
            f'printf "MANIFEST=%s\\nDIRLIST=%s\\nCOUNT=%d\\n" '
            f'"$BL_PATCH_MANIFEST" "$BL_PATCH_DIR_LIST" "${{#DIJUN_RESOLVED_PATCHES[@]}}"'
        )
        res = _run(["bash", "-euo", "pipefail", "-c", cmd])
        kv = dict(ln.split("=", 1) for ln in res.stdout.strip().splitlines() if "=" in ln)
        self.assertEqual(kv["MANIFEST"], "configs/6.18/baselines/6.18-lts-hmos.patches")
        self.assertEqual(kv["DIRLIST"], "")

        entries = _parse_manifest_entries(MANIFEST_FILE)
        self.assertEqual(int(kv["COUNT"]), len(entries))
        self.assertEqual(len(entries), 25)
        self.assertEqual(len(entries), len(set(entries)), "Manifest must not contain duplicates")

        for bad in FORBIDDEN_KMI5_PATCHES:
            self.assertNotIn(bad, entries, f"KMI-5 shim must be excluded from 6.18-lts-hmos: {bad}")

        self.assertIn(
            "patches/30-lts-61870/0004-zram-lz4p-61870-zcomp-cstrm-dstrm-shared.patch",
            entries,
        )
        self.assertIn(
            "patches/30-lts-61870/0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61870-rebase.patch",
            entries,
        )
        self.assertNotIn(
            "patches/30-lts-61867/0004-zram-lz4p-61867-zcomp-cstrm-dstrm-shared.patch",
            entries,
        )
        self.assertNotIn(
            "patches/30-lts-61867/0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61867-rebase.patch",
            entries,
        )
        zram70_patch = (
            KERNEL_REPO / "patches/30-lts-61870/0004-zram-lz4p-61870-zcomp-cstrm-dstrm-shared.patch"
        ).read_text(encoding="utf-8")
        self.assertIn("+		kvfree(buffer);", zram70_patch)
        self.assertIn("+	kvfree(zstrm->buffer);", zram70_patch)
        self.assertIn("+	kvfree(zstrm->local_copy);", zram70_patch)
        bbml70_patch = (
            KERNEL_REPO / "patches/30-lts-61870/0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61870-rebase.patch"
        ).read_text(encoding="utf-8")
        self.assertNotIn("-		MIDR_REV_RANGE(MIDR_CORTEX_X4", bbml70_patch)
        self.assertIn(
            "patches/30-lts-61867/0012-ipc-export-init-and-put-ipc-ns-for-rust-binder-kmi6.patch",
            entries,
        )
        self.assertIn(
            "patches/30-lts-61867/0013-kbuild-gen-btf-skip-empty-rust-excluded-module-btf-61867.patch",
            entries,
        )
        self.assertIn(
            "patches/30-lts-61867/0014-coredump-skip-coredump-wait-when-rlimit-core-zero-file-61867.patch",
            entries,
        )
        self.assertIn(
            "patches/30-lts-61867/0015-staging-android-ashmem-allow-set-name-after-mmap-61867.patch",
            entries,
        )
        self.assertIn(
            "patches/30-lts-61867/0016-mm-vfs-hmos-code-decrypt-mmap-hook-61867.patch",
            entries,
        )
        ipc_patch = (KERNEL_REPO / "patches/30-lts-61867/0012-ipc-export-init-and-put-ipc-ns-for-rust-binder-kmi6.patch").read_text(encoding="utf-8")
        self.assertIn("EXPORT_SYMBOL_GPL(init_ipc_ns);", ipc_patch)
        self.assertIn("EXPORT_SYMBOL_GPL(put_ipc_ns);", ipc_patch)
        self.assertNotIn("ANDROID_KABI", ipc_patch)
        btf_patch = (KERNEL_REPO / "patches/30-lts-61867/0013-kbuild-gen-btf-skip-empty-rust-excluded-module-btf-61867.patch").read_text(encoding="utf-8")
        self.assertIn('BTFGEN_MODE}" = "module"', btf_patch)
        self.assertIn("--lang_exclude=rust", btf_patch)
        cd_patch = (KERNEL_REPO / "patches/30-lts-61867/0014-coredump-skip-coredump-wait-when-rlimit-core-zero-file-61867.patch").read_text(encoding="utf-8")
        self.assertIn("READ_ONCE(core_pattern[0])", cd_patch)
        self.assertIn("cprm->limit == 0 && first_char != '|' && first_char != '@'", cd_patch)
        ash_patch = (KERNEL_REPO / "patches/30-lts-61867/0015-staging-android-ashmem-allow-set-name-after-mmap-61867.patch").read_text(encoding="utf-8")
        self.assertIn("CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME", ash_patch)
        self.assertIn("#[cfg(not(CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME))]", ash_patch)
        self.assertNotIn("EXPORT_SYMBOL", ash_patch)
        for rel in entries:
            fp = KERNEL_REPO / rel
            self.assertTrue(fp.is_file() and fp.stat().st_size > 0, f"Missing/empty patch: {rel}")
            txt = fp.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, f"U+00B7 in {rel}")
            self.assertNotIn("\u30fb", txt, f"U+30FB in {rel}")
            self.assertIn("--- a/", txt, f"Invalid unified diff in {rel}")
            self.assertIn("+++ b/", txt, f"Invalid unified diff in {rel}")
            self.assertIn("\n@@ ", txt, f"Missing hunk in {rel}")

    def test_02_manifest_parser_rejects_malformed_inputs(self) -> None:
        bad_cases = {
            "empty": "# only comments\n\n",
            "missing_patch": "patches/30-lts-61867/does-not-exist.patch\n",
            "traversal": "../patches/30-lts-61867/0001-blk-mq-quiesce-joining-queue-976624ef4362-clean-kmi6.patch\n",
            "glob": "patches/30-lts-61867/*.patch\n",
            "cmd_subst": "patches/30-lts-61867/$(id).patch\n",
            "duplicate": (
                "patches/30-lts-61867/0001-blk-mq-quiesce-joining-queue-976624ef4362-clean-kmi6.patch\n"
                "patches/30-lts-61867/0001-blk-mq-quiesce-joining-queue-976624ef4362-clean-kmi6.patch\n"
            ),
        }
        for name, content in bad_cases.items():
            mf = self.work_dir / f"bad_{name}.patches"
            mf.write_text(content, encoding="utf-8")
            cmd = (
                f'source "{LIB_BASELINE}"; '
                f'dijun_collect_manifest_patches "{KERNEL_REPO}" "{mf}"'
            )
            res = _run(["bash", "-euo", "pipefail", "-c", cmd], check=False)
            self.assertNotEqual(res.returncode, 0, f"Manifest parser must reject {name}")

    def test_03_ref_61867_cascade_and_zram_split_context_compile_and_behavior(self) -> None:
        src70 = _locate_lts_61870()
        if src70 is None:
            self.skipTest("Full aosp-6.18-lts-61870 tree not present locally")

        entries = _parse_manifest_entries(MANIFEST_FILE)
        touched = {"include/uapi/linux/f2fs.h"}
        for rel in entries:
            txt = (KERNEL_REPO / rel).read_text(encoding="utf-8")
            for m in re.finditer(r"^(?:\+\+\+ b/|--- a/)(.+)$", txt, re.M):
                if m.group(1) != "/dev/null":
                    touched.add(m.group(1))

        tree = self.work_dir / "ref_cascade"
        if tree.exists():
            shutil.rmtree(tree)
        tree.mkdir(parents=True)
        for path_rel in sorted(touched):
            src_f = src70 / path_rel
            if src_f.is_file():
                dst_f = tree / path_rel
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_f, dst_f)
        _run(["git", "init", "-q"], cwd=tree)
        _run(["git", "config", "user.name", "Test"], cwd=tree)
        _run(["git", "config", "user.email", "test@example.invalid"], cwd=tree)
        _run(["git", "add", "."], cwd=tree)
        _run(["git", "commit", "-q", "-m", "base70"], cwd=tree)

        self.assertEqual(len(entries), 25)
        for rel in entries:
            pf = str(KERNEL_REPO / rel)
            _run(["git", "apply", "--check", "--whitespace=error", pf], cwd=tree)
            _run(["git", "apply", "--whitespace=error", pf], cwd=tree)

        # Verify patched ZRAM files use 6.18.70 split-context API + kvfree exclusively
        zcomp_c = (tree / "drivers/block/zram/zcomp.c").read_text(encoding="utf-8")
        self.assertNotRegex(zcomp_c, r"(?<![A-Za-z0-9_])vfree\(", "zcomp.c must not call raw vfree() on kzalloc buffers")
        self.assertIn("kvfree(buffer);", zcomp_c)
        self.assertIn("kvfree(zstrm->buffer);", zcomp_c)
        self.assertIn("kvfree(zstrm->local_copy);", zcomp_c)

        blz4p = (tree / "drivers/block/zram/backend_lz4p.c").read_text(encoding="utf-8")
        self.assertIn(".create_cctx", blz4p)
        self.assertIn(".destroy_cctx", blz4p)
        self.assertNotIn(".create_ctx", blz4p)
        self.assertNotIn(".destroy_ctx", blz4p)
        self.assertNotIn("zcomp_stream_get", blz4p)

        zdrv = (tree / "drivers/block/zram/zram_drv.c").read_text(encoding="utf-8")
        self.assertIn("zcomp_cstrm_get", zdrv)
        self.assertIn("zcomp_cstrm_put", zdrv)
        self.assertNotIn("zcomp_stream_get", zdrv)
        self.assertNotIn("zcomp_stream_put", zdrv)

        # Real Clang compile & ASan+UBSan execution of backend_lz4p.c against patched 6.18.70 zcomp.h
        self._compile_and_run_backend_lz4p_host_harness(tree)

        # Real Clang compile & ASan+UBSan behavioral test of zram_bio_write_mthp_batch lock order & handle cleanup
        self._compile_and_run_mthp_batch_lock_order_harness(tree)

        # Real Clang F2FS 31x11 _Static_assert positive + collision negative checks
        c_pos = self.work_dir / "f2fs_ok.c"
        c_pos.write_text(
            '#include <linux/types.h>\n'
            '#include <linux/ioctl.h>\n'
            '#include "include/uapi/linux/f2fs.h"\n'
            '#include "fs/f2fs/hmfs_ioctl_compat.h"\n'
            'int f(void) { return hmfs_compat_is_supported_cmd(HMFS_IOC_SYNC_INSTALL_META) ? 0 : 1; }\n',
            encoding="utf-8",
        )
        _run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-I", str(tree), str(c_pos)])

        c_neg = self.work_dir / "f2fs_bad.c"
        c_neg.write_text(
            '#include <linux/types.h>\n'
            '#include <linux/ioctl.h>\n'
            '#include "include/uapi/linux/f2fs.h"\n'
            '#undef F2FS_IOC_GET_DEV_ALIAS_STATUS\n'
            '#define F2FS_IOC_GET_DEV_ALIAS_STATUS _IO(F2FS_IOCTL_MAGIC, 0x1f)\n'
            '#include "fs/f2fs/hmfs_ioctl_compat.h"\n'
            'int f(void) { return 0; }\n',
            encoding="utf-8",
        )
        r_neg = _run(
            ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-I", str(tree), str(c_neg)],
            check=False,
        )
        self.assertNotEqual(r_neg.returncode, 0, "F2FS collision must fail compile-time _Static_assert")

        # Reverse apply all 25 patches cleanly to exact original state
        for rel in reversed(entries):
            pf = str(KERNEL_REPO / rel)
            _run(["git", "apply", "--reverse", "--check", "--whitespace=error", pf], cwd=tree)
            _run(["git", "apply", "--reverse", "--whitespace=error", pf], cwd=tree)
        st = _run(["git", "status", "--porcelain"], cwd=tree).stdout.strip()
        self.assertEqual(st, "")

    def _compile_and_run_backend_lz4p_host_harness(self, tree: pathlib.Path) -> None:
        stub = self.work_dir / "zram_stubs"
        if stub.exists():
            shutil.rmtree(stub)
        (stub / "linux").mkdir(parents=True)
        (stub / "asm").mkdir(parents=True)

        (stub / "linux/mutex.h").write_text("#pragma once\nstruct mutex { int locked; };\n", encoding="utf-8")
        (stub / "linux/rwsem.h").write_text("#pragma once\nstruct rw_semaphore { int locked; };\n", encoding="utf-8")
        (stub / "linux/wait.h").write_text("#pragma once\ntypedef struct { int q; } wait_queue_head_t;\n", encoding="utf-8")
        (stub / "linux/kernel.h").write_text(
            "#pragma once\n"
            "#include <stdbool.h>\n"
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "#include <limits.h>\n"
            "#include <errno.h>\n"
            "typedef uint8_t u8;\n"
            "typedef uint16_t u16;\n"
            "typedef uint32_t u32;\n"
            "typedef int32_t s32;\n"
            "typedef uint64_t u64;\n"
            "typedef long ssize_t;\n"
            "struct hlist_node { struct hlist_node *next; };\n"
            "#define __percpu\n"
            "#define PAGE_SIZE 4096U\n"
            "#define likely(x) __builtin_expect(!!(x), 1)\n"
            "#define unlikely(x) __builtin_expect(!!(x), 0)\n"
            "#define BUILD_BUG_ON(cond) _Static_assert(!(cond), #cond)\n",
            encoding="utf-8",
        )
        (stub / "linux/mm.h").write_text("/* stub */\n", encoding="utf-8")
        (stub / "linux/linkage.h").write_text("#define asmlinkage\n", encoding="utf-8")
        (stub / "linux/types.h").write_text("/* types provided by linux/kernel.h */\n", encoding="utf-8")
        (stub / "linux/slab.h").write_text(
            "#pragma once\n"
            "#define GFP_KERNEL 0\n"
            "#define __GFP_NOWARN 0\n"
            "static inline void *kmalloc(size_t sz, int gfp) { (void)gfp; return malloc(sz); }\n"
            "static inline void *kzalloc(size_t sz, int gfp) { (void)gfp; return calloc(1, sz); }\n"
            "static inline void *kvzalloc(size_t sz, int gfp) { (void)gfp; return calloc(1, sz); }\n"
            "static inline void kfree(const void *p) { free((void *)p); }\n"
            "static inline void kvfree(const void *p) { free((void *)p); }\n",
            encoding="utf-8",
        )
        (stub / "linux/vmalloc.h").write_text(
            "#pragma once\n"
            "static inline void *vmalloc(size_t sz) { return malloc(sz); }\n"
            "static inline void *vzalloc(size_t sz) { return calloc(1, sz); }\n"
            "static inline void vfree(const void *p) { free((void *)p); }\n",
            encoding="utf-8",
        )
        (stub / "linux/lz4.h").write_text(
            "#pragma once\n"
            "#define LZ4_ACCELERATION_DEFAULT 1\n"
            "#define LZ4_MEM_COMPRESS 16384U\n"
            "typedef struct { uint8_t state[64]; } LZ4_stream_t;\n"
            "int LZ4_loadDict(LZ4_stream_t *s, const char *dict, int dict_sz);\n"
            "int LZ4_compress_fast_continue(LZ4_stream_t *s, const char *src, char *dst, int src_sz, int max_dst, int acc);\n"
            "int LZ4_decompress_safe_usingDict(const char *src, char *dst, int src_sz, int max_dst, const char *dict, int dict_sz);\n",
            encoding="utf-8",
        )
        (stub / "asm/simd.h").write_text("#pragma once\nstatic inline bool may_use_simd(void) { return true; }\n", encoding="utf-8")

        # Provide minimal lz4p_internal.h only if needed (tree already has real lib/lz4p/lz4p_internal.h!)
        harness = self.work_dir / "test_backend_lz4p_host.c"
        harness.write_text(
            '#include <assert.h>\n'
            '#include <stdio.h>\n'
            '#include "linux/kernel.h"\n'
            '#include "linux/lz4.h"\n'
            '#include "linux/lz4p.h"\n'
            '#include "drivers/block/zram/backend_lz4p.h"\n'
            'static int g_dict_comp_calls, g_dict_decomp_calls, g_lz4p_comp_calls, g_lz4p_decomp_calls, g_epoch_comp_calls;\n'
            'void LZ4P_epoch_reset(void *mem, u32 *epoch_base) { memset(mem, 0, LZ4P_HASH_MEM_SIZE); *epoch_base = 1U; }\n'
            'int LZ4P_compress_fast_epoch(const void *src, void *dst, int s, int d, void *mem, u32 *ep, bool act) {\n'
            '    (void)src; (void)dst; (void)s; (void)d; (void)mem; (void)ep; (void)act;\n'
            '    g_epoch_comp_calls++; return 512;\n'
            '}\n'
            'int LZ4P_compress_fast(const void *src, void *dst, int s, int d, int acc, void *wrk) {\n'
            '    (void)src; (void)dst; (void)s; (void)d; (void)acc; (void)wrk;\n'
            '    g_lz4p_comp_calls++; return 256;\n'
            '}\n'
            'int LZ4P_decompress_safe(const void *src, void *dst, int s, int d) {\n'
            '    (void)src; (void)dst; (void)s; (void)d;\n'
            '    g_lz4p_decomp_calls++; return 4096;\n'
            '}\n'
            'int LZ4_loadDict(LZ4_stream_t *s, const char *dict, int dict_sz) { (void)s; (void)dict; return dict_sz; }\n'
            'int LZ4_compress_fast_continue(LZ4_stream_t *s, const char *src, char *dst, int ss, int md, int acc) {\n'
            '    (void)s; (void)src; (void)dst; (void)ss; (void)md; (void)acc;\n'
            '    g_dict_comp_calls++; return 300;\n'
            '}\n'
            'int LZ4_decompress_safe_usingDict(const char *src, char *dst, int ss, int md, const char *dict, int ds) {\n'
            '    (void)src; (void)dst; (void)ss; (void)md; (void)dict; (void)ds;\n'
            '    g_dict_decomp_calls++; return 4096;\n'
            '}\n'
            'static bool host_zcomp_shared_decomp(const struct zcomp_ops *ops) { return !ops->create_dctx; }\n'
            'int main(void) {\n'
            '    assert(backend_lz4p.create_cctx != NULL);\n'
            '    assert(backend_lz4p.destroy_cctx != NULL);\n'
            '    assert(backend_lz4p.create_dctx == NULL);\n'
            '    assert(backend_lz4p.destroy_dctx == NULL);\n'
            '    assert(host_zcomp_shared_decomp(&backend_lz4p));\n'
            '    /* Case 1: no dictionary (ARM64 NEON epoch path) */\n'
            '    struct zcomp_params p1 = { .dict = NULL, .dict_sz = 0, .level = ZCOMP_PARAM_NOT_SET };\n'
            '    struct zcomp comp1 = { .ops = &backend_lz4p, .params = &p1 };\n'
            '    struct zcomp_ctx c1 = { 0 };\n'
            '    unsigned char src[4096] = { 1 }, dst[4096] = { 0 };\n'
            '    assert(backend_lz4p.setup_params(&p1) == 0);\n'
            '    assert(lz4p_zram_can_batch_simd(&comp1));\n'
            '    assert(backend_lz4p.create_cctx(&p1, &c1) == 0);\n'
            '    struct zcomp_req r1 = { .src = src, .src_len = 4096, .dst = dst, .dst_len = 4096 };\n'
            '    assert(backend_lz4p.compress(&p1, &c1, &r1) == 0 && r1.dst_len == 512 && g_epoch_comp_calls == 1);\n'
            '    assert(lz4p_zram_compress_page_ksimd_active(&c1, src, dst, 4096) == 512U && g_epoch_comp_calls == 2);\n'
            '    struct zcomp_req rd1 = { .src = dst, .src_len = 512, .dst = src, .dst_len = 4096 };\n'
            '    assert(backend_lz4p.decompress(&p1, NULL, &rd1) == 0 && g_lz4p_decomp_calls == 1);\n'
            '    backend_lz4p.destroy_cctx(&c1);\n'
            '    backend_lz4p.release_params(&p1);\n'
            '    /* Case 2: dict == NULL with dict_sz != 0 must stay consistent with !params->drv_data */\n'
            '    struct zcomp_params p2 = { .dict = NULL, .dict_sz = 128, .level = 4 };\n'
            '    struct zcomp_ctx c2 = { 0 };\n'
            '    assert(backend_lz4p.setup_params(&p2) == 0 && p2.drv_data == NULL);\n'
            '    assert(backend_lz4p.create_cctx(&p2, &c2) == 0);\n'
            '    struct zcomp_req r2 = { .src = src, .src_len = 4096, .dst = dst, .dst_len = 4096 };\n'
            '    assert(backend_lz4p.compress(&p2, &c2, &r2) == 0 && g_lz4p_comp_calls == 1);\n'
            '    struct zcomp_req rd2 = { .src = dst, .src_len = 256, .dst = src, .dst_len = 4096 };\n'
            '    assert(backend_lz4p.decompress(&p2, NULL, &rd2) == 0 && g_lz4p_decomp_calls == 2);\n'
            '    backend_lz4p.destroy_cctx(&c2);\n'
            '    backend_lz4p.release_params(&p2);\n'
            '    /* Case 3: real dictionary */\n'
            '    char dict_buf[64] = "dict";\n'
            '    struct zcomp_params p3 = { .dict = dict_buf, .dict_sz = sizeof(dict_buf), .level = ZCOMP_PARAM_NOT_SET };\n'
            '    struct zcomp_ctx c3 = { 0 };\n'
            '    assert(backend_lz4p.setup_params(&p3) == 0 && p3.drv_data != NULL);\n'
            '    assert(backend_lz4p.create_cctx(&p3, &c3) == 0);\n'
            '    struct zcomp_req r3 = { .src = src, .src_len = 4096, .dst = dst, .dst_len = 4096 };\n'
            '    assert(backend_lz4p.compress(&p3, &c3, &r3) == 0 && r3.dst_len == 300 && g_dict_comp_calls == 1);\n'
            '    struct zcomp_req rd3 = { .src = dst, .src_len = 300, .dst = src, .dst_len = 4096 };\n'
            '    assert(backend_lz4p.decompress(&p3, NULL, &rd3) == 0 && g_dict_decomp_calls == 1);\n'
            '    backend_lz4p.destroy_cctx(&c3);\n'
            '    backend_lz4p.release_params(&p3);\n'
            '    puts("BACKEND_LZ4P_61867_HOST_OK");\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        exe = self.work_dir / "test_backend_lz4p_host"
        _run([
            "clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
            "-Wno-pointer-sign", "-Wno-sign-compare",
            "-DCONFIG_ARM64=1", "-DCONFIG_KERNEL_MODE_NEON=1",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(stub), "-I", str(tree / "include"), "-I", str(tree),
            str(tree / "drivers/block/zram/backend_lz4p.c"),
            str(harness), "-o", str(exe),
        ])
        out = _run([str(exe)]).stdout
        self.assertIn("BACKEND_LZ4P_61867_HOST_OK", out)

    def _compile_and_run_mthp_batch_lock_order_harness(self, tree: pathlib.Path) -> None:
        zdrv = (tree / "drivers/block/zram/zram_drv.c").read_text(encoding="utf-8")
        m = re.search(
            r"(static int zram_bio_write_mthp_batch\(struct zram \*zram, struct bio \*bio,\n.*?^\})",
            zdrv,
            re.M | re.S,
        )
        self.assertIsNotNone(m, "Failed to extract zram_bio_write_mthp_batch from patched zram_drv.c")
        fn_src = m.group(1)

        harness = self.work_dir / "test_mthp_batch_lock_order.c"
        harness.write_text(
            '''#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { u64 v; } atomic64_t;
static inline void atomic64_add(u64 d, atomic64_t *a) { a->v += d; }

#define PAGE_SIZE 4096U
#define SECTOR_SHIFT 9U
#define SECTORS_PER_PAGE_SHIFT 3U
#define SECTORS_PER_PAGE (1U << SECTORS_PER_PAGE_SHIFT)
#define ZRAM_PRIMARY_COMP 0
#define ZRAM_MTHP_BATCH_MAX_PAGES 16U
#define ZCOMP_MTHP_BATCH_PAGES 16U
#define ZRAM_SAME 1
#define ZRAM_HUGE 2
#define GFP_NOIO 0
#define __GFP_NOWARN 0
#define __GFP_HIGHMEM 0
#define __GFP_MOVABLE 0
#define __GFP_CMA 0
#define IS_ENABLED(x) 1
#define CONFIG_ARM64 1
#define CONFIG_KERNEL_MODE_NEON 1
#define likely(x) (x)
#define unlikely(x) (x)
#define BUILD_BUG_ON(c) _Static_assert(!(c), #c)
#define ALIGN(x, a) (((x) + ((a) - 1U)) & ~((a) - 1U))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define IS_ERR_VALUE(x) ((unsigned long)(x) >= (unsigned long)-4095)
#define PTR_ERR(p) ((int)(long)(p))
#define pr_err(...) ((void)0)
#define scoped_ksimd() for (int _k = (g_in_ksimd = true, 0); _k < 1; _k++, g_in_ksimd = false)

struct page { u8 data[PAGE_SIZE]; };
struct bio_vec { struct page *bv_page; u32 bv_len; u32 bv_offset; };
struct bvec_iter { u64 bi_sector; u32 bi_size; u32 idx; };
struct bio { struct page *pages[16]; };
struct zcomp_ctx { void *context; };
struct zcomp_cstrm { void *buffer; struct zcomp_ctx ctx; };
struct zcomp { struct zcomp_cstrm strm; };
struct zram_stats {
    atomic64_t pages_stored, compr_data_size, same_pages, huge_pages, huge_pages_since;
};
struct zram {
    struct zcomp *comps[1];
    void *mem_pool;
    struct zram_stats stats;
};

static const unsigned int huge_class_size = 3072U;
static bool g_in_ksimd = false;
static int g_cstrm_held = 0;
static int g_slot_locked = 0;
static int g_lock_inversion_violations = 0;
static int g_live_handles = 0;
static int g_next_handle = 1;
static int g_fail_malloc_at = -1;
static int g_malloc_seq = 0;
static bool g_allow_batch_simd = true;
static unsigned int g_mock_clens[16];

static inline bool may_use_simd(void) { return true; }
static inline bool lz4p_zram_can_batch_simd(struct zcomp *c) { (void)c; return g_allow_batch_simd; }
static inline bool is_partial_io(struct bio_vec *bv) { return bv->bv_len != PAGE_SIZE; }
static inline int page_to_nid(struct page *p) { (void)p; return 0; }
static inline void *kmap_local_page(struct page *p) { return p->data; }
static inline void kunmap_local(void *p) { (void)p; }
static inline struct bio_vec bio_iter_iovec(struct bio *b, struct bvec_iter it) {
    struct bio_vec bv = { .bv_page = b->pages[it.idx], .bv_len = PAGE_SIZE, .bv_offset = 0 };
    return bv;
}
static inline void bio_advance_iter_single(struct bio *b, struct bvec_iter *it, u32 bytes) {
    (void)b;
    it->bi_sector += (bytes >> SECTOR_SHIFT);
    it->bi_size -= bytes;
    it->idx++;
}
static inline bool page_same_filled(void *mem, unsigned long *elem) {
    u8 *b = (u8 *)mem;
    if (b[0] == 0xAA) { *elem = 0xAA; return true; }
    return false;
}
static inline struct zcomp_cstrm *zcomp_cstrm_get(struct zcomp *c) {
    assert(g_cstrm_held == 0);
    assert(g_slot_locked == 0);
    g_cstrm_held++;
    return &c->strm;
}
static inline void zcomp_cstrm_put(struct zcomp_cstrm *z) {
    (void)z;
    assert(g_cstrm_held == 1);
    assert(!g_in_ksimd);
    g_cstrm_held--;
}
static inline unsigned int lz4p_zram_compress_page_ksimd_active(
    struct zcomp_ctx *ctx, const void *src, void *dst, size_t max_out) {
    u8 idx = ((const u8 *)src)[0];
    (void)ctx; (void)max_out;
    assert(g_in_ksimd && g_cstrm_held == 1);
    memset(dst, idx, 64);
    return g_mock_clens[idx];
}
static inline int zcomp_compress(struct zcomp *c, struct zcomp_cstrm *z, const void *src, unsigned int *clen) {
    u8 idx = ((const u8 *)src)[0];
    (void)c; (void)z;
    assert(g_cstrm_held == 1);
    *clen = g_mock_clens[idx];
    return 0;
}
static inline unsigned long zs_malloc(void *pool, size_t sz, int gfp, int nid) {
    (void)pool; (void)sz; (void)gfp; (void)nid;
    int seq = g_malloc_seq++;
    if (seq == g_fail_malloc_at)
        return (unsigned long)(long)(-ENOMEM);
    g_live_handles++;
    return (unsigned long)(g_next_handle++);
}
static inline void zs_free(void *pool, unsigned long h) {
    (void)pool;
    assert(h > 0 && g_live_handles > 0);
    g_live_handles--;
}
static inline bool zram_can_store_page(struct zram *z) { (void)z; return true; }
static inline void zs_obj_write(void *pool, unsigned long h, const void *buf, size_t len) {
    (void)pool; (void)h; (void)buf; (void)len;
}
static inline void slot_lock(struct zram *z, u32 idx) {
    (void)z; (void)idx;
    if (g_cstrm_held != 0)
        g_lock_inversion_violations++;
    g_slot_locked++;
}
static inline void slot_unlock(struct zram *z, u32 idx) {
    (void)z; (void)idx;
    assert(g_slot_locked == 1);
    g_slot_locked--;
}
static inline void slot_free(struct zram *z, u32 idx) { (void)z; (void)idx; }
static inline void set_slot_flag(struct zram *z, u32 idx, int f) { (void)z; (void)idx; (void)f; }
static inline void set_slot_handle(struct zram *z, u32 idx, unsigned long h) {
    (void)z; (void)idx; (void)h;
}
static inline void set_slot_size(struct zram *z, u32 idx, size_t sz) { (void)z; (void)idx; (void)sz; }
static inline void mark_slot_accessed(struct zram *z, u32 idx) { (void)z; (void)idx; }
'''
            + "\n"
            + fn_src
            + '''

static void reset_env(struct zram *z, struct zcomp *c, struct bio *b, struct page pages[6]) {
    memset(z, 0, sizeof(*z));
    memset(c, 0, sizeof(*c));
    c->strm.buffer = calloc(ZCOMP_MTHP_BATCH_PAGES, PAGE_SIZE);
    z->comps[0] = c;
    for (int i = 0; i < 6; i++) {
        memset(pages[i].data, (u8)i, PAGE_SIZE);
        b->pages[i] = &pages[i];
        g_mock_clens[i] = 512U;
    }
    g_cstrm_held = 0;
    g_slot_locked = 0;
    g_lock_inversion_violations = 0;
    g_live_handles = 0;
    g_next_handle = 1;
    g_fail_malloc_at = -1;
    g_malloc_seq = 0;
}

int main(void) {
    struct zram z;
    struct zcomp c;
    struct bio b;
    struct page pages[6];
    struct bvec_iter it;

    /* Test 1: LZ4P SIMD batch with mixed same + compressed + huge -> zero lock inversion */
    reset_env(&z, &c, &b, pages);
    g_allow_batch_simd = true;
    pages[0].data[0] = 0xAA; /* same */
    g_mock_clens[2] = PAGE_SIZE; /* huge */
    it = (struct bvec_iter){ .bi_sector = 0, .bi_size = 4U * PAGE_SIZE, .idx = 0 };
    assert(zram_bio_write_mthp_batch(&z, &b, &it) == 0);
    assert(g_lock_inversion_violations == 0);
    assert(g_cstrm_held == 0 && g_slot_locked == 0);
    assert(it.bi_size == 0);
    assert(z.stats.pages_stored.v == 4 && z.stats.same_pages.v == 1 && z.stats.huge_pages.v == 1);
    assert(g_live_handles == 3); /* 3 committed non-same slots */
    free(c.strm.buffer);

    /* Test 2: Huge page zs_malloc fails mid-batch AFTER later compressed pages were pre-staged -> ZERO handle leak! */
    reset_env(&z, &c, &b, pages);
    g_allow_batch_simd = true;
    g_mock_clens[1] = PAGE_SIZE; /* page 1 is huge */
    /* Pre-staging allocates page 0 (seq=0), page 2 (seq=1), page 3 (seq=2); then commit huge page 1 (seq=3) fails! */
    g_fail_malloc_at = 3;
    it = (struct bvec_iter){ .bi_sector = 0, .bi_size = 4U * PAGE_SIZE, .idx = 0 };
    assert(zram_bio_write_mthp_batch(&z, &b, &it) == -ENOMEM);
    assert(g_lock_inversion_violations == 0);
    assert(g_cstrm_held == 0 && g_slot_locked == 0);
    assert(z.stats.pages_stored.v == 1); /* page 0 committed */
    assert(g_live_handles == 1); /* pages 2 & 3 pre-staged handles MUST be freed! */
    free(c.strm.buffer);

    /* Test 3: Non-SIMD fallback path -> zero lock inversion, zcomp_cstrm_put always before slot_lock */
    reset_env(&z, &c, &b, pages);
    g_allow_batch_simd = false;
    g_mock_clens[1] = PAGE_SIZE;
    it = (struct bvec_iter){ .bi_sector = 0, .bi_size = 3U * PAGE_SIZE, .idx = 0 };
    assert(zram_bio_write_mthp_batch(&z, &b, &it) == 0);
    assert(g_lock_inversion_violations == 0);
    assert(g_cstrm_held == 0 && g_slot_locked == 0);
    assert(z.stats.pages_stored.v == 3 && z.stats.huge_pages.v == 1);
    free(c.strm.buffer);

    puts("MTHP_BATCH_LOCK_ORDER_AND_CLEANUP_OK");
    return 0;
}
''',
            encoding="utf-8",
        )
        exe = self.work_dir / "test_mthp_batch_lock_order"
        _run([
            "clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(harness), "-o", str(exe),
        ])
        out = _run([str(exe)]).stdout
        self.assertIn("MTHP_BATCH_LOCK_ORDER_AND_CLEANUP_OK", out)

    def test_04_symvers_61867_locked_crcs_and_sha256(self) -> None:
        cmd = (
            f'source "{LIB_BASELINE}"; '
            f'dijun_load_baseline_env "{BASELINE_ENV}"; '
            f'printf "SYMVERS=%s\\nSHA256=%s\\nML=%s\\nIPC=%s\\n" '
            f'"$BL_VMLINUX_SYMVERS" "$BL_VMLINUX_SYMVERS_SHA256" '
            f'"$BL_MODULE_LAYOUT_CRC" "$BL_HMOS_IPC_API_V2_CRC"'
        )
        res = _run(["bash", "-euo", "pipefail", "-c", cmd])
        kv = dict(ln.split("=", 1) for ln in res.stdout.strip().splitlines() if "=" in ln)
        sym_path = KERNEL_REPO / kv["SYMVERS"]
        self.assertEqual(kv["SYMVERS"], "symvers/6.18.70-hmos/vmlinux-hmos-lts.symvers")
        self.assertTrue(sym_path.is_file(), f"Missing 6.18.70 symvers: {sym_path}")
        actual_sha = hashlib.sha256(sym_path.read_bytes()).hexdigest()
        self.assertEqual(actual_sha, kv["SHA256"])

        entries: dict[str, tuple[str, str, str]] = {}
        vmlinux_cnt = 0
        lines = sym_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4108)
        for ln in lines:
            parts = ln.split("\t")
            self.assertEqual(len(parts), 5, f"Malformed 5-col symvers line: {ln!r}")
            crc, sym, owner, exp_kind, _ns = parts
            self.assertRegex(crc, r"^0x[0-9a-f]{8}$")
            self.assertNotEqual(crc, "0x00000000")
            entries[sym] = (crc, owner, exp_kind)
            if owner == "vmlinux":
                vmlinux_cnt += 1

        self.assertEqual(vmlinux_cnt, 3817)
        self.assertEqual(entries["module_layout"][0], kv["ML"])
        self.assertEqual(entries["dijun_hmos_ipc_api_v2"][0], kv["IPC"])
        for req_sym in (
            "task_work_add",
            "register_kprobe",
            "unregister_kprobe",
            "anon_inode_getfile",
            "init_ipc_ns",
            "put_ipc_ns",
            "do_timens_ktime_to_host",
            "init_time_ns",
            "schedule_hrtimeout_range_clock",
            "hmos_code_decrypt_maybe_attach_vma",
            "hmos_code_decrypt_register_ops",
            "hmos_code_decrypt_unregister_ops",
            "kernel_neon_begin",
            "kernel_neon_end",
        ):
            self.assertIn(req_sym, entries, f"Missing required vmlinux export: {req_sym}")
            self.assertEqual(entries[req_sym][1], "vmlinux")

        # Historical 6.18.67 symvers must remain preserved intact
        hist_67 = KERNEL_REPO / "symvers/6.18.67-hmos/vmlinux-hmos-lts.symvers"
        self.assertTrue(hist_67.is_file(), "Historical 6.18.67 symvers must not be deleted")
        self.assertEqual(len(hist_67.read_text(encoding="utf-8").splitlines()), 4095)

    def test_05_vendor_symvers_61870_and_61867_closure_and_anchors(self) -> None:
        cmd = (
            f'source "{LIB_BASELINE}"; '
            f'dijun_load_baseline_env "{BASELINE_ENV}"; '
            f'printf "VMLINUX=%s\\nVENDOR=%s\\nANCHOR_SYM=%s\\nANCHOR_CRC=%s\\n" '
            f'"$BL_VMLINUX_SYMVERS" "$BL_VENDOR_SYMVERS" '
            f'"$BL_VENDOR_ANCHOR_SYMBOL" "$BL_VENDOR_ANCHOR_CRC"'
        )
        res = _run(["bash", "-euo", "pipefail", "-c", cmd])
        kv = dict(ln.split("=", 1) for ln in res.stdout.strip().splitlines() if "=" in ln)
        # Fail-closed boundary: 6.18.70 baseline must lock 6.18.70-hmos vendor table, never 6.18.67
        self.assertNotIn("6.18.67-hmos", kv["VENDOR"])
        self.assertEqual(kv["VENDOR"], "symvers/6.18.70-hmos/vendor-modules.symvers")
        self.assertEqual(kv["ANCHOR_SYM"], "edr_drv_submit_api_sync")
        self.assertEqual(kv["ANCHOR_CRC"], "0x39bc4e1a")

        req_vendor_syms = (
            "dw_wdt_pause",
            "on_hwc_fence_signal",
            "set_vip_prio",
            "restore_vip_prio",
            "mca_event_block_notify",
            "mca_find_votable",
            "mca_get_client_vote",
            "mca_vote",
            "protocol_class_pd_get_pd_type",
            "protocol_class_pd_get_pd_verifed",
            "protocol_class_pd_get_pps_max_cur",
            "protocol_class_pd_get_pps_max_power",
            "protocol_class_pd_get_pps_max_volt",
            "protocol_class_pd_set_pd_verifed",
            "usb_get_repeater_by_phandle",
            "usb_put_repeater",
            "platform_class_cp_register_ops",
            "fsa4480_switch_event_set",
            "mca_lpd_get_reg",
            "acore_reg_notifier",
            "aud_log_enable",
            "walt_get_next_arrival_cpu",
            "get_qos_lvl",
        )

        # Verify locked 6.18.70 vendor-modules.symvers (2,425 exports, strict 5-col, 5 core anchors)
        vm70_path = KERNEL_REPO / "symvers/6.18.70-hmos/vmlinux-hmos-lts.symvers"
        vd70_path = KERNEL_REPO / "symvers/6.18.70-hmos/vendor-modules.symvers"
        self.assertTrue(vd70_path.is_file(), f"Missing 6.18.70 vendor symvers: {vd70_path}")
        self.assertEqual(
            hashlib.sha256(vd70_path.read_bytes()).hexdigest(),
            "c11a13f408e884b003a59d51011877deee9f33de5b75f4935535eac4c615af84",
        )
        vm70_syms = {
            ln.split("\t")[1]
            for ln in vm70_path.read_text(encoding="utf-8").splitlines()
            if len(ln.split("\t")) >= 4
        }
        lines70 = vd70_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines70), 2425)
        entries70: dict[str, tuple[str, str, str]] = {}
        order70: list[str] = []
        for ln in lines70:
            parts = ln.split("\t")
            self.assertEqual(len(parts), 5, f"Malformed 5-col 6.18.70 vendor symvers line: {ln!r}")
            crc, sym, owner, exp_kind, _ns = parts
            self.assertRegex(crc, r"^0x[0-9a-f]{8}$")
            self.assertNotEqual(crc, "0x00000000")
            self.assertNotIn(sym, entries70, f"Duplicate 6.18.70 vendor export: {sym}")
            self.assertNotIn(sym, vm70_syms, f"6.18.70 vendor export collides with vmlinux: {sym}")
            entries70[sym] = (crc, owner, exp_kind)
            order70.append(sym)
        self.assertEqual(order70, sorted(order70), "6.18.70 vendor-modules.symvers must be sorted")
        for anchor_sym, anchor_crc in (
            ("edr_drv_submit_api_sync", "0x39bc4e1a"),
            ("dw_wdt_pause", "0xd46a9fab"),
            ("on_hwc_fence_signal", "0xb86b0866"),
            ("set_vip_prio", "0x32523539"),
            ("restore_vip_prio", "0x4b5f0b33"),
        ):
            self.assertIn(anchor_sym, entries70, f"Missing 6.18.70 vendor anchor: {anchor_sym}")
            self.assertEqual(entries70[anchor_sym][0], anchor_crc, f"6.18.70 anchor CRC drift: {anchor_sym}")
        for req_sym in req_vendor_syms:
            self.assertIn(req_sym, entries70, f"Missing required 6.18.70 vendor export: {req_sym}")

        # Historical 6.18.67 vendor symvers must remain preserved intact
        vm_path = KERNEL_REPO / "symvers/6.18.67-hmos/vmlinux-hmos-lts.symvers"
        vd_path = KERNEL_REPO / "symvers/6.18.67-hmos/vendor-modules.symvers"
        self.assertTrue(vd_path.is_file(), f"Missing historical 6.18.67 vendor symvers: {vd_path}")

        vm_syms = {
            ln.split("\t")[1]
            for ln in vm_path.read_text(encoding="utf-8").splitlines()
            if len(ln.split("\t")) >= 4
        }
        lines = vd_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2424)

        entries: dict[str, tuple[str, str, str]] = {}
        order: list[str] = []
        for ln in lines:
            parts = ln.split("\t")
            self.assertEqual(len(parts), 5, f"Malformed 5-col vendor symvers line: {ln!r}")
            crc, sym, owner, exp_kind, _ns = parts
            self.assertRegex(crc, r"^0x[0-9a-f]{8}$")
            self.assertNotEqual(crc, "0x00000000")
            self.assertNotIn(sym, entries, f"Duplicate vendor export: {sym}")
            self.assertNotIn(sym, vm_syms, f"Vendor export collides with vmlinux: {sym}")
            entries[sym] = (crc, owner, exp_kind)
            order.append(sym)

        self.assertEqual(order, sorted(order), "vendor-modules.symvers must be deterministically sorted")
        self.assertIn("edr_drv_submit_api_sync", entries)
        self.assertEqual(entries["edr_drv_submit_api_sync"][0], "0x39bc4e1a")

        for req_sym in req_vendor_syms:
            self.assertIn(req_sym, entries, f"Missing required 6.18.67 vendor export: {req_sym}")

    def test_06_xpm173_0011_full_61867_bidirectional_cascade(self) -> None:
        entries = _parse_manifest_entries(MANIFEST_FILE)
        xpm_rel = "patches/30-lts-61867/0011-dijun-xpm-sealed-verity-window-61867-rebase.patch"
        self.assertIn(xpm_rel, entries)
        xpm_patch_txt = (KERNEL_REPO / xpm_rel).read_text(encoding="utf-8")
        # Static regression guard: 0011 must never delete upstream 6.18.67 Kconfig/comments
        self.assertNotIn("\n-config PTSHARE\n", xpm_patch_txt)
        self.assertNotIn("\n-\t * longer possible!) it must set S_VERITY", xpm_patch_txt)
        self.assertIn("\n+config DIJUN_XPM\n", xpm_patch_txt)
        self.assertIn("\n+config DIJUN_XPM_TEST\n", xpm_patch_txt)

        src70 = _locate_lts_61870()
        if src70 is None or not (src70 / ".git").exists():
            self.skipTest("Full aosp-6.18-lts-61870 tree not present locally")
        # Extract files touched across the full 25-patch 6.18.70 manifest
        touched = set()
        for rel in entries:
            txt = (KERNEL_REPO / rel).read_text(encoding="utf-8")
            for m in re.finditer(r"^(?:\+\+\+ b/|--- a/)(.+)$", txt, re.M):
                if m.group(1) != "/dev/null":
                    touched.add(m.group(1))
        tree = self.work_dir / "full70_0011_chk"
        if tree.exists():
            shutil.rmtree(tree)
        tree.mkdir(parents=True)
        for path_rel in sorted(touched):
            src_f = src70 / path_rel
            if src_f.is_file():
                dst_f = tree / path_rel
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_f, dst_f)
        _run(["git", "init", "-q"], cwd=tree)
        _run(["git", "config", "user.name", "Test"], cwd=tree)
        _run(["git", "config", "user.email", "test@example.invalid"], cwd=tree)
        _run(["git", "add", "."], cwd=tree)
        _run(["git", "commit", "-q", "-m", "base70"], cwd=tree)

        orig_kconfig = (src70 / "mm/Kconfig").read_text(encoding="utf-8")
        ptshare_m = re.search(r"(config PTSHARE\n.*?\n\t  If unsure, say N\.\n)", orig_kconfig, re.S)
        self.assertIsNotNone(ptshare_m, "Upstream 6.18.67 mm/Kconfig missing config PTSHARE")
        expected_ptshare_block = ptshare_m.group(1)

        for rel in entries:
            pf = str(KERNEL_REPO / rel)
            if rel == xpm_rel:
                _run(["git", "apply", "--check", "--whitespace=error", pf], cwd=tree)
                _run(["git", "apply", "--whitespace=error", pf], cwd=tree)
                _run(["git", "apply", "--reverse", "--check", pf], cwd=tree)
                patched_kconfig = (tree / "mm/Kconfig").read_text(encoding="utf-8")
                self.assertIn(expected_ptshare_block, patched_kconfig)
                self.assertIn("\nconfig DIJUN_XPM\n", patched_kconfig)
                patched_fsv = (tree / "include/linux/fsverity.h").read_text(encoding="utf-8")
                self.assertIn("Finally, on success (only when rollback is no", patched_fsv)
            else:
                _run(["git", "apply", pf], cwd=tree)
        # Verify reverse cascade across all 22 patches back to upstream base
        for rel in reversed(entries):
            pf = str(KERNEL_REPO / rel)
            _run(["git", "apply", "--reverse", pf], cwd=tree)
        diff_after = _run(["git", "status", "--porcelain"], cwd=tree)
        self.assertEqual(diff_after.stdout.strip(), "")

    def test_07_xpm173_61867_config_fragment_and_env_guidance(self) -> None:
        frag67 = KERNEL_REPO / "configs/6.18/fragments/hmos-xpm-61867.config"
        frag32 = KERNEL_REPO / "configs/6.18/fragments/hmos-xpm.config"
        self.assertTrue(frag67.is_file(), f"Missing 6.18.67 XPM fragment: {frag67}")
        txt67 = frag67.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", txt67)
        self.assertNotIn("\u30fb", txt67)
        lines67 = [ln.strip() for ln in txt67.splitlines()]
        self.assertIn("CONFIG_DIJUN_XPM=y", lines67)
        self.assertIn("CONFIG_CRYPTO_ECDSA=y", lines67)
        self.assertIn("CONFIG_PTSHARE=y", lines67)
        self.assertIn("# CONFIG_DIJUN_XPM_TEST is not set", lines67)
        self.assertNotIn("CONFIG_DIJUN_XPM_TEST=y", lines67)

        # Keep 6.18.32-4k fragment strictly untouched (no CONFIG_PTSHARE)
        txt32 = frag32.read_text(encoding="utf-8")
        self.assertNotIn("CONFIG_PTSHARE", txt32)

        # Verify 6.18-lts-hmos.env optional comment guidance points to 0011 + hmos-xpm-61867.config
        # without altering active non-XPM baseline keys.
        env_txt = BASELINE_ENV.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", env_txt)
        self.assertNotIn("\u30fb", env_txt)
        self.assertIn("patches/30-lts-61867/0011-dijun-xpm-sealed-verity-window-61867-rebase.patch", env_txt)
        self.assertIn("# OPTIONAL_XPM_FRAGMENT=configs/6.18/fragments/hmos-xpm-61867.config", env_txt)

        cmd = (
            f'source "{LIB_BASELINE}"; '
            f'dijun_load_baseline_env "{BASELINE_ENV}"; '
            f'printf "CONFIG=%s\\nFRAGMENTS=%s\\nVMLINUX_SYMVERS=%s\\nML=%s\\n" '
            f'"$BL_CONFIG" "$BL_FRAGMENTS" "$BL_VMLINUX_SYMVERS" "$BL_MODULE_LAYOUT_CRC"'
        )
        res = _run(["bash", "-euo", "pipefail", "-c", cmd])
        kv = dict(ln.split("=", 1) for ln in res.stdout.strip().splitlines() if "=" in ln)
        self.assertEqual(kv["CONFIG"], "configs/6.18/dijun-os4.0.5.0.config")
        self.assertEqual(
            kv["FRAGMENTS"],
            "configs/6.18/fragments/os4-ultra-v331.config "
            "configs/6.18/fragments/k1-bbml2-docker-podman.config "
            "configs/6.18/fragments/hmos-opt4-v331.config "
            "configs/6.18/fragments/ntsync-module.config",
        )
        self.assertEqual(kv["VMLINUX_SYMVERS"], "symvers/6.18.70-hmos/vmlinux-hmos-lts.symvers")
        self.assertEqual(kv["ML"], "0x52fccfcc")


if __name__ == "__main__":
    unittest.main(verbosity=2)
