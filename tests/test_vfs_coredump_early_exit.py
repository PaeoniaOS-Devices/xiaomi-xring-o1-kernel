#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host regression and negative-mutation runner for 0014 vfs_coredump early-exit patch."""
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
PATCH_FILE = KERNEL_REPO / "patches/30-lts-61867/0014-coredump-skip-coredump-wait-when-rlimit-core-zero-file-61867.patch"
C_HARNESS = SCRIPT_DIR / "test_vfs_coredump_early_exit.c"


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


def _extract_coredump_skip(src: str) -> str:
    m = re.search(
        r"static inline bool coredump_skip\(const struct coredump_params \*cprm,\s*"
        r"const struct linux_binfmt \*binfmt\)\s*\{.*?\n\}",
        src,
        re.S,
    )
    if not m:
        raise RuntimeError("Could not extract coredump_skip() from fs/coredump.c")
    return m.group(0) + "\n"


def _run(cmd: list[str], cwd: pathlib.Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)


class VfsCoredumpEarlyExitTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-vfs-coredump-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-vfs-coredump-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def test_01_patch_format_hygiene_and_zero_export_abi(self) -> None:
        txt = PATCH_FILE.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", txt)
        self.assertNotIn("\u30fb", txt)
        self.assertIn("--- a/fs/coredump.c", txt)
        self.assertIn("+++ b/fs/coredump.c", txt)
        self.assertNotIn("EXPORT_SYMBOL", txt)
        diff_part = txt.split("diff --git", 1)[1]
        added_lines = [
            ln for ln in diff_part.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
        self.assertTrue(added_lines, "Patch must add lines")
        for ln in added_lines:
            self.assertNotIn("struct ", ln, f"Unexpected struct ABI line: {ln}")
            self.assertNotIn("EXPORT_SYMBOL", ln, f"Unexpected export line: {ln}")

    def test_02_apply_reverse_and_asan_ubsan_matrix(self) -> None:
        ksrc = _locate_kernel_src()
        cd_src = ksrc / "fs/coredump.c"
        if not cd_src.is_file():
            self.skipTest(f"Kernel source {cd_src} not present")

        tree = self.work_dir / "tree"
        (tree / "fs").mkdir(parents=True)
        shutil.copy2(cd_src, tree / "fs/coredump.c")

        unpatched_skip = _extract_coredump_skip((tree / "fs/coredump.c").read_text(encoding="utf-8"))

        r_chk = _run(["git", "apply", "--check", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_chk.returncode, 0, r_chk.stderr)
        r_app = _run(["git", "apply", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_app.returncode, 0, r_app.stderr)

        patched_skip = _extract_coredump_skip((tree / "fs/coredump.c").read_text(encoding="utf-8"))

        r_rev_chk = _run(["git", "apply", "--reverse", "--check", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_rev_chk.returncode, 0, r_rev_chk.stderr)
        r_rev = _run(["git", "apply", "--reverse", "--whitespace=error", str(PATCH_FILE)], cwd=tree)
        self.assertEqual(r_rev.returncode, 0, r_rev.stderr)
        self.assertEqual((tree / "fs/coredump.c").read_bytes(), cd_src.read_bytes())

        clang = shutil.which("clang") or "clang"
        pos_inc = self.work_dir / "pos"
        pos_inc.mkdir()
        (pos_inc / "coredump_skip_extracted.inc").write_text(patched_skip, encoding="utf-8")

        modes = [
            ("normal", ["-O2", "-g", "-Wall", "-Wextra", "-Werror"], {}),
            (
                "asan_ubsan_lsan",
                ["-O1", "-g", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined,leak", "-fno-sanitize-recover=all"],
                {
                    "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1:abort_on_error=0",
                    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
                },
            ),
        ]
        for mname, flags, eenv in modes:
            exe = pos_inc / f"harness_{mname}"
            cc = _run([clang, "-std=c11", f"-I{pos_inc}", str(C_HARNESS), "-o", str(exe), *flags])
            self.assertEqual(cc.returncode, 0, f"{mname} compile fail: {cc.stderr}")
            env = dict(os.environ)
            env.update(eenv)
            rr = _run([str(exe)], env=env)
            self.assertEqual(rr.returncode, 0, f"{mname} fail: stdout={rr.stdout}\nstderr={rr.stderr}")
            self.assertIn("VFS_COREDUMP_EARLY_EXIT_PASS cases=13 failures=0", rr.stdout)

        # Negative mutation: unpatched coredump_skip() MUST fail the limit==0 file cases
        mut_inc = self.work_dir / "mut"
        mut_inc.mkdir()
        (mut_inc / "coredump_skip_extracted.inc").write_text(unpatched_skip, encoding="utf-8")
        mexe = mut_inc / "harness_mut"
        cc_m = _run([clang, "-std=c11", f"-I{mut_inc}", str(C_HARNESS), "-o", str(mexe), "-O1", "-g"])
        self.assertEqual(cc_m.returncode, 0, cc_m.stderr)
        rm = _run([str(mexe)])
        self.assertEqual(rm.returncode, 42, f"Unpatched must fail with rc=42, got {rm.returncode}")
        self.assertIn("[FAIL] LIMIT0_CORE_SKIPS_WAIT", rm.stderr)
        self.assertIn("[FAIL] LIMIT0_ABSPATH_SKIPS_WAIT", rm.stderr)
        self.assertIn("[FAIL] LIMIT0_EMPTY_SKIPS_WAIT", rm.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
