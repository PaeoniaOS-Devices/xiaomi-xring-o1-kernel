#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression suite for patches/20-hmos and 30-lts-61867/0011 Kconfig guards, SPDX headers, mailinfo, and C compile checks."""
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
HMOS_DIR = KERNEL_REPO / "patches/20-hmos"
LTS_DIR = KERNEL_REPO / "patches/30-lts-61867"
HMOS_FRAG = KERNEL_REPO / "configs/6.18/fragments/hmos-opt4-v331.config"
HMOS_ENV_32 = KERNEL_REPO / "configs/6.18/baselines/os4.0.5.0-hmos-opt4.env"
HMOS_ENV_67 = KERNEL_REPO / "configs/6.18/baselines/6.18-lts-hmos.env"
HMOS_MANIFEST = KERNEL_REPO / "configs/6.18/baselines/6.18-lts-hmos.patches"
PATCH_0006 = HMOS_DIR / "0006-proc-hmos-sched-qos-rtg-ctrl-hooks.patch"
PATCH_0007 = HMOS_DIR / "0007-proc-hmos-xpm-region-safe-zero-hook.patch"
PATCH_0009 = HMOS_DIR / "0009-dijun-xpm-sealed-verity-window.patch"
PATCH_0011 = LTS_DIR / "0011-dijun-xpm-sealed-verity-window-61867-rebase.patch"
PATCH_0014 = LTS_DIR / "0014-coredump-skip-coredump-wait-when-rlimit-core-zero-file-61867.patch"
PATCH_0015 = LTS_DIR / "0015-staging-android-ashmem-allow-set-name-after-mmap-61867.patch"
PATCH_0016 = LTS_DIR / "0016-mm-vfs-hmos-code-decrypt-mmap-hook-61867.patch"

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
PP_IF_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef)\b(.*)")
PP_ELSE_RE = re.compile(r"^\s*#\s*(elif|else)\b(.*)")
PP_END_RE = re.compile(r"^\s*#\s*endif\b")


def _run(
    cmd: list[str],
    cwd: pathlib.Path | None = None,
    stdin_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, cwd=cwd, input=stdin_bytes, capture_output=True, check=False)


def _split_diff_files(patch_text: str) -> dict[str, list[str]]:
    """Return mapping of target path -> unified diff lines for that file."""
    files: dict[str, list[str]] = {}
    cur_path: str | None = None
    for ln in patch_text.splitlines():
        if ln.startswith("diff --git "):
            parts = ln.split()
            cur_path = parts[-1][2:] if parts[-1].startswith("b/") else parts[-1]
            files[cur_path] = [ln]
        elif cur_path is not None:
            files[cur_path].append(ln)
    return files


def _iter_hunks(file_lines: list[str]) -> list[tuple[str, list[str]]]:
    hunks: list[tuple[str, list[str]]] = []
    i = 0
    while i < len(file_lines):
        if HUNK_RE.match(file_lines[i]):
            hdr = file_lines[i]
            body: list[str] = []
            j = i + 1
            while j < len(file_lines) and not HUNK_RE.match(file_lines[j]):
                body.append(file_lines[j])
                j += 1
            hunks.append((hdr, body))
            i = j
        else:
            i += 1
    return hunks


def _verify_hunk_counts(patch_path: pathlib.Path) -> None:
    text = patch_path.read_text(encoding="utf-8")
    files = _split_diff_files(text)
    if not files:
        raise AssertionError(f"No diff --git sections in {patch_path}")
    for fpath, flines in files.items():
        hunks = _iter_hunks(flines)
        if not hunks:
            raise AssertionError(f"No hunks for {fpath} in {patch_path}")
        prev_old_end = 0
        prev_new_end = 0
        for hdr, body in hunks:
            m = HUNK_RE.match(hdr)
            assert m is not None
            old_start = int(m.group(1))
            old_exp = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_exp = int(m.group(4)) if m.group(4) is not None else 1
            old_got = 0
            new_got = 0
            for bln in body:
                if bln in ("-- ", "--") and old_got == old_exp and new_got == new_exp:
                    break
                if bln.startswith("\\ No newline"):
                    continue
                if bln.startswith("+"):
                    new_got += 1
                elif bln.startswith("-"):
                    old_got += 1
                elif bln.startswith(" "):
                    old_got += 1
                    new_got += 1
                else:
                    raise AssertionError(f"Invalid hunk line in {patch_path} ({fpath}): {bln!r}")
            if old_got != old_exp or new_got != new_exp:
                raise AssertionError(
                    f"Hunk count mismatch in {patch_path} ({fpath}) {hdr}: "
                    f"got -{old_got} +{new_got}"
                )
            if old_exp > 0 and old_start < prev_old_end:
                raise AssertionError(f"Overlapping/unsorted old hunk in {patch_path} ({fpath}): {hdr}")
            if new_exp > 0 and new_start < prev_new_end:
                raise AssertionError(f"Overlapping/unsorted new hunk in {patch_path} ({fpath}): {hdr}")
            prev_old_end = old_start + old_exp
            prev_new_end = new_start + new_exp


def _eval_ifdef_lines(lines: list[str], macro: str, enabled: bool) -> list[str]:
    """Simulate #ifdef/#else/#endif filtering strictly for `macro`."""
    stack: list[tuple[str | None, bool]] = []
    emitted: list[str] = []
    for raw in lines:
        ln = raw[1:] if raw.startswith("+") else raw
        m_if = PP_IF_RE.match(ln)
        if m_if:
            kw, expr = m_if.group(1), m_if.group(2).strip()
            if kw == "ifdef" and expr == macro:
                stack.append((macro, enabled))
            elif kw == "ifndef" and expr == macro:
                stack.append((macro, not enabled))
            else:
                stack.append((None, True))
            continue
        m_else = PP_ELSE_RE.match(ln)
        if m_else:
            if not stack:
                raise AssertionError(f"Unmatched {ln!r}")
            t_mac, act = stack.pop()
            if t_mac == macro:
                stack.append((macro, not act))
            else:
                stack.append((t_mac, act))
            continue
        if PP_END_RE.match(ln):
            if not stack:
                raise AssertionError(f"Unmatched #endif: {ln!r}")
            stack.pop()
            continue
        if all(active for _, active in stack):
            emitted.append(ln)
    if stack:
        raise AssertionError(f"Unclosed preprocessor conditional(s) for {macro}: {stack}")
    return emitted


def _check_new_lines_macro_guard(
    added_lines: list[str], macro: str, needle_re: re.Pattern[str], expect_count: int
) -> tuple[int, int]:
    """Check that needle_re appears expect_count times when macro=1 and 0 times when macro=0."""
    on_lines = _eval_ifdef_lines(added_lines, macro, True)
    off_lines = _eval_ifdef_lines(added_lines, macro, False)
    on_hits = sum(1 for ln in on_lines if needle_re.search(ln))
    off_hits = sum(1 for ln in off_lines if needle_re.search(ln))
    if on_hits != expect_count:
        raise AssertionError(f"With {macro}=1 expected {expect_count} matches for {needle_re.pattern}, got {on_hits}")
    if off_hits != 0:
        raise AssertionError(f"With {macro}=0 expected 0 matches for {needle_re.pattern}, got {off_hits}")
    return on_hits, off_hits


def _extract_added(file_lines: list[str]) -> list[str]:
    return [ln[1:] for ln in file_lines if ln.startswith("+") and not ln.startswith("+++")]


def _extract_hunk_added_blocks(file_lines: list[str]) -> list[list[str]]:
    """Return list of added-only line blocks, one per hunk."""
    return [[ln[1:] for ln in body if ln.startswith("+")] for _, body in _iter_hunks(file_lines)]


def _check_new_file_spdx(patch_path: pathlib.Path) -> list[tuple[str, str]]:
    lines = patch_path.read_text(encoding="utf-8").splitlines()
    checked: list[tuple[str, str]] = []
    for i, ln in enumerate(lines):
        if ln.startswith("new file mode"):
            diff_hdr = lines[i - 1] if i > 0 else ""
            target = diff_hdr.split()[-1][2:]
            if not target.endswith((".c", ".h")):
                continue
            head: list[str] = []
            for j in range(i, min(i + 20, len(lines))):
                if HUNK_RE.match(lines[j]):
                    head = [h[1:] for h in lines[j + 1 : j + 6] if h.startswith("+")]
                    break
            spdx_lines = [h for h in head if "SPDX-License-Identifier:" in h]
            if not spdx_lines:
                raise AssertionError(f"Missing SPDX-License-Identifier in new file {target} ({patch_path.name})")
            if not re.search(r"SPDX-License-Identifier:\s+GPL-2\.0(?:-only|-or-later)?\b", spdx_lines[0]):
                raise AssertionError(f"Invalid SPDX identifier in {target} ({patch_path.name}): {spdx_lines[0]!r}")
            checked.append((target, spdx_lines[0]))
    return checked


def _find_compiler_and_nm() -> tuple[str, str]:
    cc = shutil.which("clang") or shutil.which("gcc")
    nm = shutil.which("llvm-nm") or shutil.which("nm")
    if not cc or not nm:
        raise RuntimeError("Neither clang/gcc nor nm/llvm-nm found on PATH")
    return cc, nm


def _nm_defined_symbols(nm: str, obj_path: pathlib.Path) -> set[str]:
    r = _run([nm, "--defined-only", "-g", str(obj_path)])
    if r.returncode != 0:
        raise AssertionError(f"nm failed on {obj_path}: {r.stderr.decode(errors='replace')}")
    syms: set[str] = set()
    for ln in r.stdout.decode(errors="replace").splitlines():
        parts = ln.split()
        if len(parts) >= 3:
            syms.add(parts[2])
    return syms


def _nm_all_defined_symbols(nm: str, obj_path: pathlib.Path) -> set[str]:
    r = _run([nm, "--defined-only", str(obj_path)])
    if r.returncode != 0:
        raise AssertionError(f"nm failed on {obj_path}: {r.stderr.decode(errors='replace')}")
    syms: set[str] = set()
    for ln in r.stdout.decode(errors="replace").splitlines():
        parts = ln.split()
        if len(parts) >= 3:
            syms.add(parts[2])
    return syms


class HmosPatchesGuardsTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-hmos-guards-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-hmos-guards-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def test_01_0009_and_0011_code_sign_guarded_by_dijun_xpm(self) -> None:
        # Negative self-check: unguarded case must fail
        with self.assertRaises(AssertionError):
            _check_new_lines_macro_guard(
                ["\tcase FS_IOC_ENABLE_CODE_SIGN:"],
                "CONFIG_DIJUN_XPM",
                re.compile(r"\bcase\s+FS_IOC_ENABLE_CODE_SIGN\s*:"),
                1,
            )

        case_re = re.compile(r"\bcase\s+FS_IOC_ENABLE_CODE_SIGN\s*:")
        for patch in (PATCH_0009, PATCH_0011):
            with self.subTest(patch=patch.name):
                files = _split_diff_files(patch.read_text(encoding="utf-8"))
                ext4_added = _extract_added(files["fs/ext4/ioctl.c"])
                f2fs_added = _extract_added(files["fs/f2fs/file.c"])
                enable_added = _extract_added(files["fs/verity/enable.c"])
                hdr_added = _extract_added(files["include/linux/fsverity.h"])

                _check_new_lines_macro_guard(ext4_added, "CONFIG_DIJUN_XPM", case_re, 2)
                _check_new_lines_macro_guard(f2fs_added, "CONFIG_DIJUN_XPM", case_re, 2)
                _check_new_lines_macro_guard(
                    f2fs_added,
                    "CONFIG_DIJUN_XPM",
                    re.compile(r"\bstatic\s+int\s+f2fs_ioc_enable_code_sign\s*\("),
                    1,
                )
                _check_new_lines_macro_guard(
                    enable_added,
                    "CONFIG_DIJUN_XPM",
                    re.compile(r"\bint\s+fsverity_ioctl_enable_code_sign\s*\("),
                    1,
                )
                _check_new_lines_macro_guard(
                    enable_added,
                    "CONFIG_DIJUN_XPM",
                    re.compile(r"\bstatic\s+int\s+enable_code_sign\s*\("),
                    1,
                )
                on_hdr = _eval_ifdef_lines(hdr_added, "CONFIG_DIJUN_XPM", True)
                off_hdr = _eval_ifdef_lines(hdr_added, "CONFIG_DIJUN_XPM", False)
                self.assertTrue(any(ln.startswith("int fsverity_ioctl_enable_code_sign(") for ln in on_hdr))
                self.assertTrue(any("return -EOPNOTSUPP;" in ln for ln in off_hdr))

    def test_02_0006_proc_sched_exports_and_dual_hmos_env_guarded(self) -> None:
        files = _split_diff_files(PATCH_0006.read_text(encoding="utf-8"))
        # Negative self-check: unguarded EXPORT_SYMBOL_GPL must fail
        with self.assertRaises(AssertionError):
            _check_new_lines_macro_guard(
                ["EXPORT_SYMBOL_GPL(dijun_register_proc_sched_fops);"],
                "CONFIG_DIJUN_HMOS_IPC_API",
                re.compile(r"\bEXPORT_SYMBOL_GPL\s*\("),
                1,
            )
        base_added = _extract_added(files["fs/proc/base.c"])
        hdr_added = _extract_added(files["include/linux/dijun_proc_sched.h"])

        _check_new_lines_macro_guard(
            base_added,
            "CONFIG_DIJUN_HMOS_IPC_API",
            re.compile(r"\bEXPORT_SYMBOL_GPL\s*\(\s*dijun_register_proc_sched_fops\s*\)"),
            1,
        )
        _check_new_lines_macro_guard(
            base_added,
            "CONFIG_DIJUN_HMOS_IPC_API",
            re.compile(r"\bEXPORT_SYMBOL_GPL\s*\(\s*dijun_unregister_proc_sched_fops\s*\)"),
            1,
        )
        _check_new_lines_macro_guard(
            base_added,
            "CONFIG_DIJUN_HMOS_IPC_API",
            re.compile(r'\bREG\s*\(\s*"sched_(?:qos|rtg)_ctrl"'),
            4,
        )
        _check_new_lines_macro_guard(
            base_added,
            "CONFIG_DIJUN_HMOS_IPC_API",
            re.compile(r"#include\s+<linux/dijun_proc_sched\.h>"),
            1,
        )
        on_hdr = _eval_ifdef_lines(hdr_added, "CONFIG_DIJUN_HMOS_IPC_API", True)
        off_hdr = _eval_ifdef_lines(hdr_added, "CONFIG_DIJUN_HMOS_IPC_API", False)
        self.assertTrue(any(ln.startswith("int dijun_register_proc_sched_fops(") for ln in on_hdr))
        self.assertTrue(any("return -EOPNOTSUPP;" in ln for ln in off_hdr))

        # Both HMOS baseline .env files MUST pull in hmos-opt4-v331.config where CONFIG_DIJUN_HMOS_IPC_API=y
        frag_txt = HMOS_FRAG.read_text(encoding="utf-8")
        self.assertIn("CONFIG_DIJUN_HMOS_IPC_API=y", frag_txt)
        for env_file in (HMOS_ENV_32, HMOS_ENV_67):
            env_txt = env_file.read_text(encoding="utf-8")
            self.assertIn("configs/6.18/fragments/hmos-opt4-v331.config", env_txt, env_file.name)

    def test_03_all_new_c_h_files_and_headers_have_valid_spdx(self) -> None:
        hmos_patches = sorted(HMOS_DIR.glob("000[1-9]-*.patch"))
        lts_patches = sorted(LTS_DIR.glob("00[0-1][0-9]-*.patch"))
        self.assertEqual(len(hmos_patches), 9)
        self.assertEqual(len(lts_patches), 16)

        new_c_h_count = 0
        for pf in [*hmos_patches, *lts_patches]:
            txt = pf.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, f"U+00B7 in {pf}")
            self.assertNotIn("\u30fb", txt, f"U+30FB in {pf}")
            new_c_h_count += len(_check_new_file_spdx(pf))
        self.assertGreaterEqual(new_c_h_count, 25)

        for pf in [*hmos_patches, PATCH_0011, PATCH_0014, PATCH_0015, PATCH_0016]:
            head = "\n".join(pf.read_text(encoding="utf-8").splitlines()[:16])
            self.assertIn("SPDX-License-Identifier: GPL-2.0-only", head, pf.name)
            self.assertIn(
                "Signed-off-by: Hi-Jiajun <Hi-Jiajun@users.noreply.github.com>",
                pf.read_text(encoding="utf-8"),
                pf.name,
            )

    def test_04_git_mailinfo_and_hunk_structure_valid(self) -> None:
        hmos_patches = sorted(HMOS_DIR.glob("000[1-9]-*.patch"))
        for pf in [*hmos_patches, PATCH_0011, PATCH_0014, PATCH_0015, PATCH_0016]:
            _verify_hunk_counts(pf)
            msg_out = self.work_dir / f"{pf.stem}.msg"
            patch_out = self.work_dir / f"{pf.stem}.patch"
            with pf.open("rb") as fh:
                r = subprocess.run(
                    ["git", "mailinfo", str(msg_out), str(patch_out)],
                    stdin=fh,
                    capture_output=True,
                    text=True,
                    check=False,
                )
            self.assertEqual(r.returncode, 0, f"git mailinfo failed on {pf.name}: {r.stderr}")
            self.assertEqual(r.stderr.strip(), "", f"Unexpected git mailinfo warning on {pf.name}: {r.stderr}")
            kv = {}
            for ln in r.stdout.splitlines():
                if ": " in ln:
                    k, v = ln.split(": ", 1)
                    kv[k] = v.strip()
            for req in ("Author", "Email", "Subject", "Date"):
                self.assertTrue(kv.get(req), f"Missing mailinfo field {req} in {pf.name}: {r.stdout!r}")
            self.assertEqual(kv["Email"], "Hi-Jiajun@users.noreply.github.com", pf.name)
            self.assertGreater(patch_out.stat().st_size, 0, f"Empty patch body from mailinfo on {pf.name}")

    def test_05_real_tree_git_apply_check_zero_whitespace_errors(self) -> None:
        sep_src = pathlib.Path.home() / "kernel-src/linux-6.18-gki-ref"
        lts_src = None
        for cand in (
            os.environ.get("KERNEL_AUDIT_SRC"),
            str(pathlib.Path.home() / "kernel-src/aosp-6.18-lts-61870"),
            str(pathlib.Path.home() / ".cache/paeonia-tmp/kernel-src/aosp-6.18-lts-61870"),
        ):
            if cand and pathlib.Path(cand).is_dir():
                lts_src = pathlib.Path(cand)
                break
        checked_any = False

        if sep_src.is_dir():
            sep_commit = "b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3"
            if _run(["git", "-C", str(sep_src), "cat-file", "-e", f"{sep_commit}^{{commit}}"]).returncode == 0:
                checked_any = True
                tree = self.work_dir / "apply_sep"
                tree.mkdir()
                p_arch = subprocess.Popen(["git", "-C", str(sep_src), "archive", sep_commit], stdout=subprocess.PIPE)
                assert p_arch.stdout is not None
                p_tar = subprocess.run(["tar", "-x", "-C", str(tree)], stdin=p_arch.stdout, check=False)
                p_arch.stdout.close()
                self.assertEqual(p_arch.wait(), 0)
                self.assertEqual(p_tar.returncode, 0)
                self.assertEqual(_run(["git", "-C", str(tree), "init", "-q"]).returncode, 0)
                base_patches = (
                    sorted((KERNEL_REPO / "patches/00-upstream-lts").glob("*.patch"))
                    + sorted((KERNEL_REPO / "patches/10-xring-opt").glob("*.patch"))
                )
                for pf in base_patches:
                    r = _run(["git", "-C", str(tree), "apply", str(pf)])
                    self.assertEqual(r.returncode, 0, f"sep base apply failed on {pf.name}: {r.stderr.decode(errors='replace')}")
                for pf in sorted(HMOS_DIR.glob("000[1-9]-*.patch")):
                    r_chk = _run(["git", "-C", str(tree), "apply", "--check", "--whitespace=error", str(pf)])
                    self.assertEqual(r_chk.returncode, 0, f"sep 20-hmos check failed on {pf.name}: {r_chk.stderr.decode(errors='replace')}")
                    r_app = _run(["git", "-C", str(tree), "apply", "--whitespace=error", str(pf)])
                    self.assertEqual(r_app.returncode, 0, f"sep 20-hmos apply failed on {pf.name}: {r_app.stderr.decode(errors='replace')}")
                for pf in (PATCH_0009, PATCH_0007, PATCH_0006):
                    r_rev = _run(["git", "-C", str(tree), "apply", "--reverse", "--check", "--whitespace=error", str(pf)])
                    self.assertEqual(r_rev.returncode, 0, f"sep reverse check failed on {pf.name}: {r_rev.stderr.decode(errors='replace')}")
                    self.assertEqual(_run(["git", "-C", str(tree), "apply", "--reverse", "--whitespace=error", str(pf)]).returncode, 0)

        if lts_src is not None and lts_src.is_dir():
            lts_commit = "9a2b741e393318774a1b39b2dbc293e0415e9219"
            if _run(["git", "-C", str(lts_src), "cat-file", "-e", f"{lts_commit}^{{commit}}"]).returncode == 0:
                checked_any = True
                tree = self.work_dir / "apply_lts"
                tree.mkdir()
                p_arch = subprocess.Popen(["git", "-C", str(lts_src), "archive", lts_commit], stdout=subprocess.PIPE)
                assert p_arch.stdout is not None
                p_tar = subprocess.run(["tar", "-x", "-C", str(tree)], stdin=p_arch.stdout, check=False)
                p_arch.stdout.close()
                self.assertEqual(p_arch.wait(), 0)
                self.assertEqual(p_tar.returncode, 0)
                self.assertEqual(_run(["git", "-C", str(tree), "init", "-q"]).returncode, 0)
                entries = [
                    ln.strip()
                    for ln in HMOS_MANIFEST.read_text(encoding="utf-8").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")
                ]
                strict_ws = {
                    *(f"patches/20-hmos/{p.name}" for p in HMOS_DIR.glob("000[1-9]-*.patch")),
                    f"patches/30-lts-61867/{PATCH_0011.name}",
                    f"patches/30-lts-61867/{PATCH_0015.name}",
                    f"patches/30-lts-61867/{PATCH_0016.name}",
                    "patches/30-lts-61870/0004-zram-lz4p-61870-zcomp-cstrm-dstrm-shared.patch",
                    "patches/30-lts-61870/0006-arm64-bbml2-errata-safe-allowlist-and-rodata-noalias-61870-rebase.patch",
                }
                for rel in entries:
                    pf = KERNEL_REPO / rel
                    ws_flag = ["--whitespace=error"] if rel in strict_ws else []
                    r_chk = _run(["git", "-C", str(tree), "apply", "--check", *ws_flag, str(pf)])
                    self.assertEqual(r_chk.returncode, 0, f"lts check failed on {rel}: {r_chk.stderr.decode(errors='replace')}")
                    r_app = _run(["git", "-C", str(tree), "apply", *ws_flag, str(pf)])
                    self.assertEqual(r_app.returncode, 0, f"lts apply failed on {rel}: {r_app.stderr.decode(errors='replace')}")
                # Bidirectional reverse check on 0016 -> 0015, then 0011 -> 0007 -> 0006
                for pf in (PATCH_0016, PATCH_0015, PATCH_0011, PATCH_0007, PATCH_0006):
                    r_rev = _run(["git", "-C", str(tree), "apply", "--reverse", "--check", "--whitespace=error", str(pf)])
                    self.assertEqual(r_rev.returncode, 0, f"lts reverse check failed on {pf.name}: {r_rev.stderr.decode(errors='replace')}")
                    self.assertEqual(_run(["git", "-C", str(tree), "apply", "--reverse", "--whitespace=error", str(pf)]).returncode, 0)

        if not checked_any:
            self.skipTest("Neither linux-6.18-gki-ref nor aosp-6.18-lts-61870 local tree is available")

    def test_06_real_c_compiler_dual_branch_guards(self) -> None:
        cc, nm = _find_compiler_and_nm()
        cdir = self.work_dir / "cc_dual"
        cdir.mkdir()
        common_flags = [
            "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Werror=unused-function", "-Wno-unused-parameter",
        ]

        # --- Part A: 0006 fs/proc/base.c + include/linux/dijun_proc_sched.h ---
        f0006 = _split_diff_files(PATCH_0006.read_text(encoding="utf-8"))
        hdr_0006 = "\n".join(_extract_added(f0006["include/linux/dijun_proc_sched.h"])) + "\n"
        base_blocks = _extract_hunk_added_blocks(f0006["fs/proc/base.c"])
        # Hunk 0: #include; Hunk 1: lock/globals/register/unregister/exports/ops; Hunk 2: tgid REG; Hunk 3: tid REG
        inc_blk = "\n".join(base_blocks[0])
        # Replace #include <linux/dijun_proc_sched.h> by local header path while keeping #ifdef intact
        inc_blk = inc_blk.replace("<linux/dijun_proc_sched.h>", '"dijun_proc_sched.h"')
        body_blk = "\n".join(base_blocks[1])
        tgid_blk = "\n".join(base_blocks[2])
        tid_blk = "\n".join(base_blocks[3])

        # Build minimal fake linux/errno.h and linux/fs.h inside cdir/inc/linux/
        inc_linux = cdir / "inc/linux"
        inc_linux.mkdir(parents=True)
        (inc_linux / "errno.h").write_text(
            "#ifndef _FAKE_LINUX_ERRNO_H\n#define _FAKE_LINUX_ERRNO_H\n#include_next <linux/errno.h>\n#endif\n",
            encoding="utf-8",
        )
        (inc_linux / "fs.h").write_text(
            "#ifndef _FAKE_LINUX_FS_H\n#define _FAKE_LINUX_FS_H\n"
            "struct inode; struct file;\n"
            "struct file_operations {\n"
            "  void *owner;\n"
            "  int (*open)(struct inode *, struct file *);\n"
            "  long (*unlocked_ioctl)(struct file *, unsigned int, unsigned long);\n"
            "  long (*compat_ioctl)(struct file *, unsigned int, unsigned long);\n"
            "  int (*release)(struct inode *, struct file *);\n"
            "};\n"
            "#endif\n",
            encoding="utf-8",
        )
        (cdir / "dijun_proc_sched.h").write_text(hdr_0006, encoding="utf-8")
        (cdir / "mock_0006.h").write_text(
            "static inline void mutex_lock(int *m) { (void)m; }\n"
            "static inline void mutex_unlock(int *m) { (void)m; }\n"
            "static inline void rcu_read_lock(void) {}\n"
            "static inline void rcu_read_unlock(void) {}\n"
            "static inline void synchronize_rcu(void) {}\n"
            "static inline bool try_module_get(void *o) { (void)o; return true; }\n"
            "static inline void module_put(void *o) { (void)o; }\n",
            encoding="utf-8",
        )

        proc_src = f"""
#include <stdbool.h>
#include <stddef.h>
#include <errno.h>
#include <linux/fs.h>
struct inode {{ int dummy; }};
struct file {{ void *private_data; }};
struct pid_entry {{ const char *name; unsigned int mode; const struct file_operations *fops; }};
#define S_IRUGO 0444U
#define S_IWUGO 0222U
#define REG(n, m, f) {{ n, m, &(f) }}
#define __rcu
#define DEFINE_MUTEX(x) int x = 0
#define rcu_assign_pointer(p, v) ((p) = (v))
#define rcu_dereference(p) (p)
#include "mock_0006.h"
#define EXPORT_SYMBOL_GPL(sym) const char __export_sym_##sym[] = #sym
{inc_blk}
{body_blk}
const struct pid_entry tgid_base_stuff[] = {{
    {{ "sentinel", 0, NULL }},
{tgid_blk}
}};
const struct pid_entry tid_base_stuff[] = {{
    {{ "sentinel", 0, NULL }},
{tid_blk}
}};
int call_register_stub_check(void) {{
#ifdef CONFIG_DIJUN_HMOS_IPC_API
    return dijun_register_proc_sched_fops(NULL, NULL);
#else
    return -EOPNOTSUPP;
#endif
}}
size_t tgid_entry_count(void) {{ return sizeof(tgid_base_stuff) / sizeof(tgid_base_stuff[0]); }}
size_t tid_entry_count(void) {{ return sizeof(tid_base_stuff) / sizeof(tid_base_stuff[0]); }}
"""
        proc_c = cdir / "test_0006.c"
        proc_c.write_text(proc_src, encoding="utf-8")

        for val in (1, 0):
            macro_flag = ["-DCONFIG_DIJUN_HMOS_IPC_API=1"] if val else []
            obj = cdir / f"test_0006_{val}.o"
            rc = _run([cc, *common_flags, f"-I{cdir}", f"-I{cdir / 'inc'}", *macro_flag, "-c", str(proc_c), "-o", str(obj)])
            self.assertEqual(rc.returncode, 0, f"0006 compile failed (IPC_API={val}):\n{rc.stderr.decode(errors='replace')}")
            syms = _nm_defined_symbols(nm, obj)
            exp_syms = {
                "dijun_register_proc_sched_fops",
                "dijun_unregister_proc_sched_fops",
                "__export_sym_dijun_register_proc_sched_fops",
                "__export_sym_dijun_unregister_proc_sched_fops",
            }
            if val:
                self.assertTrue(exp_syms.issubset(syms), f"Missing symbols for IPC_API=1: {exp_syms - syms}")
            else:
                self.assertEqual(exp_syms & syms, set(), f"Unexpected leaked symbols for IPC_API=0: {exp_syms & syms}")

        # Runtime check of 0006 proc entry counts + header stubs
        for val, exp_cnt in ((1, 3), (0, 1)):
            macro_flag = ["-DCONFIG_DIJUN_HMOS_IPC_API=1"] if val else []
            proc_main = cdir / f"main_0006_{val}.c"
            proc_main.write_text(
                "#include <errno.h>\n#include <stddef.h>\n"
                "extern size_t tgid_entry_count(void);\n"
                "extern size_t tid_entry_count(void);\n"
                "extern int call_register_stub_check(void);\n"
                "int main(void) {\n"
                f"  if (tgid_entry_count() != {exp_cnt} || tid_entry_count() != {exp_cnt}) return 1;\n"
                f"  int rc = call_register_stub_check();\n"
                f"  return rc == {'0' if val else '-EOPNOTSUPP'} ? 0 : 2;\n"
                "}\n",
                encoding="utf-8",
            )
            exe_0006 = cdir / f"exe_0006_{val}"
            rc = _run([
                cc, *common_flags, f"-I{cdir}", f"-I{cdir / 'inc'}", *macro_flag,
                str(cdir / f"test_0006_{val}.o"), str(proc_main), "-o", str(exe_0006),
            ])
            self.assertEqual(rc.returncode, 0, rc.stderr.decode(errors="replace"))
            rr = _run([str(exe_0006)])
            self.assertEqual(rr.returncode, 0, f"0006 runtime check failed (IPC_API={val}, rc={rr.returncode})")

        proc_stub_main = cdir / "main_0006_off.c"
        proc_stub_main.write_text(
            '#include <errno.h>\n#include <stddef.h>\n#include "dijun_proc_sched.h"\n'
            "int main(void) {\n"
            "  dijun_unregister_proc_sched_fops();\n"
            "  return dijun_register_proc_sched_fops(NULL, NULL) == -EOPNOTSUPP ? 0 : 1;\n"
            "}\n",
            encoding="utf-8",
        )
        exe_0006_hdr = cdir / "exe_0006_hdr_off"
        rc = _run([cc, *common_flags, f"-I{cdir}", f"-I{cdir / 'inc'}", str(proc_stub_main), "-o", str(exe_0006_hdr)])
        self.assertEqual(rc.returncode, 0, rc.stderr.decode(errors="replace"))
        self.assertEqual(_run([str(exe_0006_hdr)]).returncode, 0)

        # --- Part B: 0009 and 0011 ext4/f2fs/verity/fsverity.h under CONFIG_DIJUN_XPM=1/0 ---
        for label, patch in (("0009", PATCH_0009), ("0011", PATCH_0011)):
            with self.subTest(compiler_patch=label):
                pf = _split_diff_files(patch.read_text(encoding="utf-8"))
                ext4_blks = _extract_hunk_added_blocks(pf["fs/ext4/ioctl.c"])
                f2fs_blks = _extract_hunk_added_blocks(pf["fs/f2fs/file.c"])
                enable_blks = _extract_hunk_added_blocks(pf["fs/verity/enable.c"])
                fsverity_hdr_blk = "\n".join(_extract_hunk_added_blocks(pf["include/linux/fsverity.h"])[0])
                (cdir / f"fsverity_{label}.h").write_text(fsverity_hdr_blk + "\n", encoding="utf-8")

                mock_vh = cdir / f"mock_verity_{label}.h"
                mock_vh.write_text(
                    "static inline struct inode *file_inode(struct file *f) { return f->f_inode; }\n"
                    "static inline struct super_block *F2FS_I_SB(struct inode *i) { return i->i_sb; }\n"
                    "static inline bool ext4_has_feature_verity(struct super_block *sb) { (void)sb; return true; }\n"
                    "static inline bool f2fs_sb_has_verity(struct super_block *sb) { (void)sb; return true; }\n"
                    "static inline void f2fs_update_time(struct super_block *sb, int flags) { (void)sb; (void)flags; }\n"
                    "static inline long i_size_read(const struct inode *i) { (void)i; return 4096; }\n"
                    "static inline void *kzalloc(size_t n, int g) { (void)g; return calloc(1, n); }\n"
                    "static inline void kfree(const void *p) { free((void *)p); }\n"
                    "static inline unsigned int ilog2(u32 v) { unsigned int r = 0; while (v >>= 1) r++; return r; }\n"
                    "static inline bool is_power_of_2(u32 v) { return v != 0 && (v & (v - 1)) == 0; }\n"
                    "static inline unsigned long copy_from_user(void *dst, const void *src, size_t n) { (void)dst; (void)src; (void)n; return 1; }\n"
                    "static inline void *memchr_inv(const void *s, int c, size_t n) { (void)s; (void)c; (void)n; return NULL; }\n"
                    "static inline int file_permission(struct file *f, int m) { (void)f; (void)m; return 0; }\n"
                    "static inline int mnt_want_write_file(struct file *f) { (void)f; return 0; }\n"
                    "static inline void mnt_drop_write_file(struct file *f) { (void)f; }\n"
                    "static inline int deny_write_access(struct file *f) { (void)f; return 0; }\n"
                    "static inline void allow_write_access(struct file *f) { (void)f; }\n"
                    "static inline void inode_lock(struct inode *i) { (void)i; }\n"
                    "static inline void inode_unlock(struct inode *i) { (void)i; }\n"
                    "static inline int fsverity_init_merkle_tree_params_size(\n"
                    "    struct merkle_tree_params *p, const struct inode *i, u32 a, u32 b, const u8 *s, size_t ss, u64 ds) {\n"
                    "  (void)p; (void)i; (void)a; (void)b; (void)s; (void)ss; (void)ds; return -EOPNOTSUPP;\n"
                    "}\n"
                    "static inline void fsverity_desc_set_cs_ext(\n"
                    "    struct fsverity_descriptor *d, u32 f, u32 ps, u64 to, u64 po, u8 v) {\n"
                    "  (void)d; (void)f; (void)ps; (void)to; (void)po; (void)v;\n"
                    "}\n"
                    "static inline int build_merkle_tree_size(struct file *f, const struct merkle_tree_params *p, u8 *r, u64 ds) {\n"
                    "  (void)f; (void)p; (void)r; (void)ds; return -EOPNOTSUPP;\n"
                    "}\n"
                    "static inline struct fsverity_info *fsverity_create_info(struct inode *i, const struct fsverity_descriptor *d) {\n"
                    "  (void)i; (void)d; return ERR_PTR(-EOPNOTSUPP);\n"
                    "}\n"
                    "static inline int fsverity_set_info(struct fsverity_info *vi) { (void)vi; return -EOPNOTSUPP; }\n"
                    "static inline void fsverity_free_info(struct fsverity_info *vi) { (void)vi; }\n"
                    "static inline void fsverity_remove_info(struct fsverity_info *vi) { (void)vi; }\n"
                    "static inline void fsverity_report_valid_sig(const struct inode *i, const u8 *s, size_t n) {\n"
                    "  (void)i; (void)s; (void)n;\n"
                    "}\n",
                    encoding="utf-8",
                )
                verity_c = cdir / f"test_{label}.c"
                verity_src = f"""
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t __le32;
typedef uint64_t __le64;
#define __user
#define __force
#define GFP_KERNEL 0
#define MAY_WRITE 2
#define FMODE_READ 1
#define PAGE_SIZE 4096UL
#define FS_VERITY_MAX_DIGEST_SIZE 64U
#define FS_VERITY_MAX_SIGNATURE_SIZE 2048U
#define FS_VERITY_CS_FLAG_MERKLE_INLINED 0x00000001U
#define FS_VERITY_CS_FLAG_DESC_MASK 0x0000000fU
#define FS_VERITY_CS_FLAG_ALL_MASK 0x0000006fU
#define REQ_TIME 0
#define ENOIOCTLCMD 515
#define BUILD_BUG_ON(c) _Static_assert(!(c), "BUILD_BUG_ON: " #c)
#define IS_ALIGNED(x, a) (((x) & ((typeof(x))(a) - 1)) == 0)
#define IS_VERITY(inode) ((void)(inode), false)
#define IS_APPEND(inode) ((void)(inode), false)
#define S_ISDIR(m) (((m) & 0170000U) == 0040000U)
#define S_ISREG(m) (((m) & 0170000U) == 0100000U)
#define WARN_ON_ONCE(x) (x)
#define ERR_PTR(e) ((void *)(intptr_t)(e))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define PTR_ERR(p) ((int)(intptr_t)(p))
#define cpu_to_le32(x) (x)
#define cpu_to_le64(x) (x)
#define le32_to_cpu(x) (x)
#define sizeof_field(t, f) sizeof(((t *)0)->f)
#define struct_size(p, member, count) (sizeof(*(p)) + (count) * sizeof((p)->member[0]))
#define u64_to_user_ptr(x) ((void *)(uintptr_t)(x))
#define FS_IOC_ENABLE_CODE_SIGN _IOW('f', 200, struct code_sign_enable_arg)

struct code_sign_enable_arg {{
  u32 version, hash_algorithm, block_size, salt_size;
  u64 salt_ptr;
  u32 sig_size, __reserved1;
  u64 sig_ptr;
  u64 __reserved2[5];
  u32 __reserved3, pgtypeinfo_size;
  u64 pgtypeinfo_off, tree_offset, root_hash_ptr, data_size;
  u32 flags, cs_version;
}};
struct fsverity_descriptor {{
  u8 version, hash_algorithm, log_blocksize, salt_size;
  u32 sig_size;
  u64 data_size;
  u8 root_hash[64];
  u8 salt[32];
  u8 __reserved[144];
  u8 signature[];
}};
struct merkle_tree_params {{ u64 block_size, tree_size; size_t digest_size; void *hashstate; }};
struct fsverity_info {{ int dummy; }};
struct inode; struct file; struct super_block;
struct fsverity_operations {{
  int (*begin_enable_verity)(struct file *);
  int (*end_enable_verity)(struct file *, const struct fsverity_descriptor *, size_t, u64);
}};
struct super_block {{ const struct fsverity_operations *s_vop; }};
struct inode {{ struct super_block *i_sb; unsigned long i_ino; unsigned int i_mode; }};
struct file {{ struct inode *f_inode; unsigned int f_mode; }};

#define f2fs_warn(sb, fmt, ...) do {{ (void)(sb); }} while (0)
#define fsverity_err(inode, fmt, ...) do {{ (void)(inode); }} while (0)
#define trace_fsverity_enable(inode, params) do {{ (void)(inode); (void)(params); }} while (0)
#define trace_fsverity_tree_done(inode, vi, params) do {{ (void)(inode); (void)(vi); (void)(params); }} while (0)
#include "mock_verity_{label}.h"

/* Real include/linux/fsverity.h hunk slice */
#include "fsverity_{label}.h"

/* Real fs/verity/enable.c hunk slice (enable_code_sign + fsverity_ioctl_enable_code_sign) */
{chr(10).join(enable_blks[2])}

/* Real fs/ext4/ioctl.c hunk slices */
long test_ext4_ioctl(struct file *filp, unsigned int cmd, unsigned long arg) {{
  struct super_block *sb = filp->f_inode->i_sb;
  (void)sb;
  switch (cmd) {{
{chr(10).join(ext4_blks[0])}
  default: return -ENOTTY;
  }}
}}
long test_ext4_compat(unsigned int cmd) {{
  switch (cmd) {{
{chr(10).join(ext4_blks[1])}
    return 0;
  default: return -ENOIOCTLCMD;
  }}
}}

/* Real fs/f2fs/file.c hunk slices */
{chr(10).join(f2fs_blks[0])}
long test_f2fs_ioctl(struct file *filp, unsigned int cmd, unsigned long arg) {{
  switch (cmd) {{
{chr(10).join(f2fs_blks[1])}
  default: return -ENOTTY;
  }}
}}
long test_f2fs_compat(unsigned int cmd) {{
  switch (cmd) {{
{chr(10).join(f2fs_blks[2])}
    return 0;
  default: return -ENOIOCTLCMD;
  }}
}}

#ifdef TEST_MAIN
int main(void) {{
  struct fsverity_operations vops = {{ 0 }};
  struct super_block sb = {{ &vops }};
  struct inode ino = {{ &sb, 1, 0100644U }};
  struct file f = {{ &ino, FMODE_READ }};
  long e1 = test_ext4_ioctl(&f, FS_IOC_ENABLE_CODE_SIGN, 0);
  long e2 = test_ext4_compat(FS_IOC_ENABLE_CODE_SIGN);
  long f1 = test_f2fs_ioctl(&f, FS_IOC_ENABLE_CODE_SIGN, 0);
  long f2 = test_f2fs_compat(FS_IOC_ENABLE_CODE_SIGN);
  int stub = fsverity_ioctl_enable_code_sign(&f, NULL);
#ifdef CONFIG_DIJUN_XPM
  /* copy_from_user mock returns 1 -> -EFAULT confirms real handler ran */
  return (e1 == -EFAULT && e2 == 0 && f1 == -EFAULT && f2 == 0 && stub == -EFAULT) ? 0 : 2;
#else
  /* CONFIG_DIJUN_XPM=0 -> ioctls fall through and inline stub returns -EOPNOTSUPP */
  return (e1 == -ENOTTY && e2 == -ENOIOCTLCMD && f1 == -ENOTTY && f2 == -ENOIOCTLCMD && stub == -EOPNOTSUPP) ? 0 : 3;
#endif
}}
#endif
"""
                verity_c.write_text(verity_src, encoding="utf-8")

                for val in (1, 0):
                    macro_flag = ["-DCONFIG_DIJUN_XPM=1"] if val else []
                    obj = cdir / f"test_{label}_{val}.o"
                    obj_nm = cdir / f"test_{label}_{val}_nm.o"
                    rc = _run([cc, *common_flags, f"-I{cdir}", *macro_flag, "-c", str(verity_c), "-o", str(obj)])
                    self.assertEqual(
                        rc.returncode, 0,
                        f"{label} compile failed (XPM={val}):\n{rc.stderr.decode(errors='replace')}",
                    )
                    rc_nm = _run([cc, *common_flags, "-O0", "-fno-inline", f"-I{cdir}", *macro_flag, "-c", str(verity_c), "-o", str(obj_nm)])
                    self.assertEqual(
                        rc_nm.returncode, 0,
                        f"{label} -O0 compile failed (XPM={val}):\n{rc_nm.stderr.decode(errors='replace')}",
                    )
                    all_syms = _nm_all_defined_symbols(nm, obj_nm)
                    glob_syms = _nm_defined_symbols(nm, obj)
                    glob_syms_nm = _nm_defined_symbols(nm, obj_nm)
                    if val:
                        self.assertIn("fsverity_ioctl_enable_code_sign", glob_syms, f"{label} XPM=1 missing global enable_code_sign")
                        self.assertIn("fsverity_ioctl_enable_code_sign", glob_syms_nm, f"{label} XPM=1 missing global enable_code_sign (-O0)")
                        self.assertTrue(any(s.startswith("enable_code_sign") for s in all_syms), f"{label} XPM=1 missing enable_code_sign")
                        self.assertTrue(any(s.startswith("f2fs_ioc_enable_code_sign") for s in all_syms), f"{label} XPM=1 missing f2fs_ioc_enable_code_sign")
                    else:
                        self.assertNotIn("fsverity_ioctl_enable_code_sign", glob_syms, f"{label} XPM=0 leaked global fsverity_ioctl_enable_code_sign")
                        self.assertNotIn("fsverity_ioctl_enable_code_sign", glob_syms_nm, f"{label} XPM=0 leaked global fsverity_ioctl_enable_code_sign (-O0)")
                        self.assertFalse(any(s.startswith("enable_code_sign") for s in all_syms), f"{label} XPM=0 leaked enable_code_sign")
                        self.assertFalse(any(s.startswith("f2fs_ioc_enable_code_sign") for s in all_syms), f"{label} XPM=0 leaked f2fs_ioc_enable_code_sign")

                    exe = cdir / f"exe_{label}_{val}"
                    rc_exe = _run([cc, *common_flags, f"-I{cdir}", *macro_flag, "-DTEST_MAIN", str(verity_c), "-o", str(exe)])
                    self.assertEqual(rc_exe.returncode, 0, f"{label} link failed (XPM={val}):\n{rc_exe.stderr.decode(errors='replace')}")
                    rr = _run([str(exe)])
                    self.assertEqual(rr.returncode, 0, f"{label} runtime check failed (XPM={val}, rc={rr.returncode})")


if __name__ == "__main__":
    unittest.main(verbosity=2)
