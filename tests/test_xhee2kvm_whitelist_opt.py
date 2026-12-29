#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression checks for xhee2kvm ksym whitelist exports and legacy opt-in add-on compatibility."""
from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WL = ROOT / "configs/6.18/ksym-whitelist-hmos-opt4.txt"
ADDON_WL = ROOT / "configs/6.18/ksym-whitelist-xhee2kvm-opt.txt"
BUILD_KERNEL = ROOT / "scripts/build-kernel.sh"
EXPECTED_ADDON_SYMS = ["kernel_neon_begin", "kernel_neon_end"]


class TestXhee2KvmWhitelistOpt(unittest.TestCase):
    def test_default_whitelist_includes_xhee2kvm_exports(self) -> None:
        raw_lines = DEFAULT_WL.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(raw_lines), 5096)
        self.assertEqual(raw_lines, sorted(raw_lines), "default whitelist must stay ASCII-sorted")
        self.assertEqual(len(raw_lines), len(set(raw_lines)), "default whitelist has duplicates")
        for sym in EXPECTED_ADDON_SYMS:
            self.assertIn(sym, raw_lines)

    def test_addon_whitelist_minimal_and_sorted(self) -> None:
        raw_lines = ADDON_WL.read_text(encoding="utf-8").splitlines()
        self.assertEqual(raw_lines, EXPECTED_ADDON_SYMS)
        rx = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
        for sym in raw_lines:
            self.assertRegex(sym, rx)

    def test_build_kernel_syntax_and_help(self) -> None:
        res = subprocess.run(["bash", "-n", str(BUILD_KERNEL)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        h = subprocess.run(["bash", str(BUILD_KERNEL), "--help"], capture_output=True, text=True)
        self.assertEqual(h.returncode, 0, h.stderr)
        self.assertIn("--extra-whitelist", h.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
