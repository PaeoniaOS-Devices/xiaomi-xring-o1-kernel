#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regression checks for /dev/dec DAC permissions in kmod/dijun_hmos_sec_dlp.c."""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
SEC_DLP_C = ROOT / "kmod/dijun_hmos_sec_dlp.c"
SEC_DLP_H = ROOT / "kmod/dijun_hmos_sec_dlp.h"


class TestSecDlpDevMode(unittest.TestCase):
    def setUp(self) -> None:
        self.c_text = SEC_DLP_C.read_text(encoding="utf-8")
        self.h_text = SEC_DLP_H.read_text(encoding="utf-8")

    def test_dec_misc_mode_is_0666_and_matches_header_comment(self) -> None:
        self.assertIn(
            "/dev/dec uses MISC_DYNAMIC_MINOR (0666 under SELinux dev_dec)",
            self.c_text,
        )
        m = re.search(
            r"static\s+struct\s+miscdevice\s+g_dec_misc\s*=\s*\{([^}]*)\};",
            self.c_text,
            re.S,
        )
        self.assertIsNotNone(m, "g_dec_misc definition missing")
        body = m.group(1)
        self.assertRegex(body, r'\.name\s*=\s*"dec"\s*,')
        self.assertRegex(body, r"\.mode\s*=\s*0666\s*,")
        self.assertNotIn("0660", body)

    def test_dec_open_has_no_extra_dac_gate(self) -> None:
        m = re.search(
            r"static\s+int\s+dijun_dec_open\s*\([^)]*\)\s*\{([^}]*)\}",
            self.c_text,
            re.S,
        )
        self.assertIsNotNone(m, "dijun_dec_open definition missing")
        self.assertRegex(m.group(1), r"\breturn\s+0\s*;")

    def test_proc_nodes_remain_unchanged(self) -> None:
        for node in ("revoke_switch", "checkpoint", "whitelist"):
            self.assertRegex(
                self.c_text,
                rf'proc_create\("{node}",\s*0660,\s*g_cp_dir,',
            )
        self.assertRegex(
            self.c_text,
            r'proc_create\("monitor",\s*0444,\s*g_cp_dir,',
        )
        self.assertRegex(
            self.c_text,
            r'proc_create\("kernel_sg",\s*0660,\s*NULL,',
        )

    def test_leaf_module_exports_none_and_clean_chars(self) -> None:
        for txt in (self.c_text, self.h_text):
            self.assertNotRegex(txt, r"\bEXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL)?\s*\(")
            self.assertNotIn("\u00b7", txt)
            self.assertNotIn("\u30fb", txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
