#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host regression gate for XPM 173 (0011) Cmd 6/7 policy core, O2 + ASan/UBSan, and Kconfig defaults."""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parents[1]
PATCH_0011 = KERNEL_REPO / "patches/30-lts-61867/0011-dijun-xpm-sealed-verity-window-61867-rebase.patch"
ENV_67 = KERNEL_REPO / "configs/6.18/baselines/6.18-lts-hmos.env"
XPM_FRAG = KERNEL_REPO / "configs/6.18/fragments/hmos-xpm-61867.config"
KMOD_DIR = KERNEL_REPO / "kmod"
TEST_C = SCRIPT_DIR / "test_xpm_cmd67.c"


def _extract_new_file_from_patch(patch_text: str, rel_path: str) -> str:
    marker = f"diff --git a/{rel_path} b/{rel_path}\n"
    idx = patch_text.find(marker)
    if idx < 0:
        raise AssertionError(f"Missing {rel_path} in {PATCH_0011}")
    next_diff = patch_text.find("\ndiff --git ", idx + len(marker))
    section = patch_text[idx:] if next_diff < 0 else patch_text[idx:next_diff]
    hunk_pos = section.find("\n@@ ")
    if hunk_pos < 0:
        raise AssertionError(f"Missing hunk for {rel_path}")
    body = section[section.find("\n", hunk_pos + 1) + 1 :]
    lines = []
    for ln in body.splitlines():
        if ln.startswith("+"):
            lines.append(ln[1:])
    return "\n".join(lines) + "\n"


class XpmCmd67GateTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-xpm-cmd67-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-xpm-cmd67-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def test_01_0011_patch_mailinfo_and_default_kconfig_off(self) -> None:
        txt = PATCH_0011.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", txt)
        self.assertNotIn("\u30fb", txt)
        self.assertIn("SPDX-License-Identifier: GPL-2.0-only", txt)
        self.assertIn("Signed-off-by: Hi-Jiajun <Hi-Jiajun@users.noreply.github.com>", txt)
        self.assertIn("XPM_SET_JITFORT_WHITELIST", txt)
        self.assertIn("XPM_SET_CLOUD_POLICY", txt)
        self.assertIn("xpm_ioctl_set_jitfort_whitelist", txt)
        self.assertIn("xpm_ioctl_set_cloud_policy", txt)
        self.assertIn("memdup_user", txt)
        self.assertIn("memzero_explicit", txt)
        self.assertNotIn("EXPORT_SYMBOL", _extract_new_file_from_patch(txt, "mm/dijun_xpm.c"))

        r = subprocess.run(
            ["git", "mailinfo", "/dev/null", "/dev/null"],
            input=PATCH_0011.read_bytes(),
            capture_output=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr.decode(errors="replace"))
        self.assertEqual(r.stderr.strip(), b"")

        # Keep CONFIG_DIJUN_XPM=n default in 6.18-lts-hmos.env; fragment stays optional
        env_txt = ENV_67.read_text(encoding="utf-8")
        self.assertNotIn("hmos-xpm-61867.config\" ", env_txt)
        for ln in env_txt.splitlines():
            if ln.startswith("FRAGMENTS="):
                self.assertNotIn("hmos-xpm", ln)
        frag_txt = XPM_FRAG.read_text(encoding="utf-8")
        self.assertIn("CONFIG_DIJUN_XPM=y", frag_txt)
        self.assertIn("# CONFIG_DIJUN_XPM_TEST is not set", frag_txt)

    def test_02_compile_and_run_cmd67_o2_and_asan_ubsan(self) -> None:
        txt = PATCH_0011.read_text(encoding="utf-8")
        hdr = _extract_new_file_from_patch(txt, "include/linux/dijun_xpm_policy.h")
        (self.work_dir / "dijun_xpm_policy.h").write_text(hdr, encoding="utf-8")

        cc = shutil.which("clang") or shutil.which("cc")
        self.assertIsNotNone(cc)
        for label, extra in (
            ("o2", ["-O2"]),
            ("asan_ubsan", ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined"]),
        ):
            exe = self.work_dir / f"test_xpm_cmd67_{label}"
            rc = subprocess.run(
                [
                    cc, "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                    *extra,
                    f"-I{self.work_dir}",
                    f"-I{KMOD_DIR}",
                    str(TEST_C),
                    "-o", str(exe),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rc.returncode, 0, f"{label} compile failed:\n{rc.stderr}")
            rr = subprocess.run([str(exe)], capture_output=True, text=True, check=False)
            self.assertEqual(rr.returncode, 0, f"{label} run failed:\n{rr.stdout}\n{rr.stderr}")
            self.assertIn("fail=0", rr.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
