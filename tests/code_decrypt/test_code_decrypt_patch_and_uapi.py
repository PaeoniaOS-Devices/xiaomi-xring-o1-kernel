#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host regression tests for 0016 code_decrypt mmap hook patch, whitelist, and module wiring."""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parents[1]
PATCH_0016 = KERNEL_REPO / "patches/30-lts-61867/0016-mm-vfs-hmos-code-decrypt-mmap-hook-61867.patch"
MANIFEST = KERNEL_REPO / "configs/6.18/baselines/6.18-lts-hmos.patches"
WHITELIST = KERNEL_REPO / "configs/6.18/ksym-whitelist-hmos-opt4.txt"
KMOD_KBUILD = KERNEL_REPO / "kmod/Kbuild"
MOD_DIR = KERNEL_REPO / "kmod/dijun_hmos_code_decrypt"

NEW_GPL_EXPORTS = (
    "hmos_code_decrypt_maybe_attach_vma",
    "hmos_code_decrypt_register_ops",
    "hmos_code_decrypt_unregister_ops",
)


class CodeDecryptPatchAndWiringTests(unittest.TestCase):
    def test_01_patch_0016_hygiene_and_mailinfo(self) -> None:
        self.assertTrue(PATCH_0016.is_file(), f"Missing {PATCH_0016}")
        txt = PATCH_0016.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", txt)
        self.assertNotIn("\u30fb", txt)
        self.assertIn("SPDX-License-Identifier: GPL-2.0-only", txt)
        self.assertIn("Signed-off-by: Hi-Jiajun <Hi-Jiajun@users.noreply.github.com>", txt)
        self.assertIn("O_HMOS_CODE_DECRYPT", txt)
        self.assertIn("0x40000000U", txt)
        self.assertIn("hmos_code_decrypt_maybe_attach_vma(vma);", txt)
        for sym in NEW_GPL_EXPORTS:
            self.assertIn(f"EXPORT_SYMBOL_GPL({sym});", txt)

        # Ensure mailinfo parses cleanly with zero warnings
        r = subprocess.run(
            ["git", "mailinfo", "/dev/null", "/dev/null"],
            input=PATCH_0016.read_bytes(),
            capture_output=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr.decode(errors="replace"))
        self.assertEqual(r.stderr.strip(), b"")
        out = r.stdout.decode(errors="replace")
        self.assertIn("Email: Hi-Jiajun@users.noreply.github.com", out)
        self.assertIn("Subject: mm/vfs: add filesystem-agnostic HMOS code_decrypt mmap hook (6.18.67)", out)

    def test_02_manifest_order_after_0011_and_count_25(self) -> None:
        entries = [
            ln.strip()
            for ln in MANIFEST.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(entries), 25)
        self.assertEqual(len(entries), len(set(entries)))
        p0011 = "patches/30-lts-61867/0011-dijun-xpm-sealed-verity-window-61867-rebase.patch"
        p0016 = "patches/30-lts-61867/0016-mm-vfs-hmos-code-decrypt-mmap-hook-61867.patch"
        self.assertIn(p0011, entries)
        self.assertIn(p0016, entries)
        self.assertGreater(entries.index(p0016), entries.index(p0011))

    def test_03_whitelist_sorted_unique_and_contains_3_new_gpl_symbols(self) -> None:
        lines = WHITELIST.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, sorted(lines), "ksym-whitelist-hmos-opt4.txt must stay ASCII-sorted")
        self.assertEqual(len(lines), len(set(lines)), "ksym-whitelist-hmos-opt4.txt has duplicate entries")
        sym_set = set(lines)
        for sym in NEW_GPL_EXPORTS:
            self.assertIn(sym, sym_set)

    def test_04_kmod_wiring_and_dev_mode_0660(self) -> None:
        self.assertIn("obj-m += dijun_hmos_code_decrypt/", KMOD_KBUILD.read_text(encoding="utf-8"))
        for fn in ("Kbuild", "hmos_code_decrypt.c", "hmos_code_decrypt_core.h", "hmos_code_decrypt_uapi.h"):
            self.assertTrue((MOD_DIR / fn).is_file(), f"Missing {MOD_DIR / fn}")
        mod_c = (MOD_DIR / "hmos_code_decrypt.c").read_text(encoding="utf-8")
        self.assertIn('.mode = 0660', mod_c)
        self.assertIn('hmos_cd_dev_name = "code_decrypt"', mod_c)
        self.assertIn('MODULE_LICENSE("GPL")', mod_c)

    def test_05_non_unloadable_and_signed_pgoff_hardening(self) -> None:
        mod_c = (MOD_DIR / "hmos_code_decrypt.c").read_text(encoding="utf-8")
        # Strip C block and line comments before asserting code-only invariants
        code_only = re.sub(r"/\*.*?\*/", "", mod_c, flags=re.S)
        code_only = re.sub(r"//[^\n]*", "", code_only)
        # P1-3: non-unloadable module eliminates vm_ops->close module_put race
        self.assertNotIn("module_exit(", code_only)
        self.assertNotIn("module_put(", code_only)
        self.assertNotIn("__module_get(", code_only)
        self.assertIn("#ifdef HMOS_CODE_DECRYPT_HOST_TEST", code_only)
        # P0-2: signed loff_t pgoff cap and unsigned fault window helper
        self.assertIn("((u64)LLONG_MAX >> PAGE_SHIFT)", code_only)
        self.assertIn("hmos_cd_calc_fault_window(", code_only)
        self.assertNotIn("(loff_t)page_off", code_only)


if __name__ == "__main__":
    unittest.main(verbosity=2)
