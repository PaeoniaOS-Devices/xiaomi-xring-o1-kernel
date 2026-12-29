#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Positive and negative regression suite for Commit 0004/0005 build, KMI 5-part,
and verification gate hardening (Codex audit P1-19..P1-26 & baseline.1 B1..B6):
  - P1-26 / B2: tests/xpm/verify_5part_kmi_gate.py extended modversions
                (__version_ext_crcs / __version_ext_names + __versions) parsing,
                in-board module_layout enforcement & per-module details,
                conflict/truncation/trailing/empty fail-closed gates
  - P1-21 / B6: scripts/verify.sh fail-closed explicit ref, non-existent
                KERNEL_AUDIT_SRC, and non-empty patch dir checks
  - P1-19:      SOURCE_COMMIT drift guard in lib-baseline.sh, build-kernel.sh,
                build-extmod.sh
  - P1-20 / B4 & P1-22: missing required fragment/patch dir fail-closed,
                strict git apply without fuzzy patch fallback, and no
                cross-baseline implicit profile mixing
  - P1-23 / B3: extmod prep-cache v3 SHA-256 key sensitivity (including
                materialized source/patch state & bindgen), stale cache
                invalidation, and mandatory cache-hit config/pahole re-verify
  - P1-24:      duplicate .ko basename clobber guard & current-run-only manifest
  - P1-25 / B1: strict token/boundary toolchain checks (CLANG, CLANG_FULL,
                RUSTC, RUST_BUILD, BINDGEN) and parsed toolchain manifest output
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parent
LIB_BASELINE = KERNEL_REPO / "scripts/lib-baseline.sh"
BUILD_KERNEL = KERNEL_REPO / "scripts/build-kernel.sh"
BUILD_EXTMOD = KERNEL_REPO / "scripts/build-extmod.sh"
VERIFY_SH = KERNEL_REPO / "scripts/verify.sh"
KMI_GATE_PY = KERNEL_REPO / "tests/xpm/verify_5part_kmi_gate.py"


def _load_kmi_gate_module():
    spec = importlib.util.spec_from_file_location("verify_5part_kmi_gate", KMI_GATE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(
    cmd: list[str],
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if check and res.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={res.returncode}): {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def _build_synthetic_ko(
    path: pathlib.Path,
    legacy_versions: list[tuple[str, int]] | None = None,
    ext_versions: list[tuple[str, int]] | None = None,
    raw_sections: dict[str, bytes] | None = None,
    exports: list[tuple[str, int]] | None = None,
) -> pathlib.Path:
    """Build a minimal valid little-endian ELF64 relocatable .ko with chosen sections."""
    sec_payloads: list[tuple[str, int, bytes, int, int]] = []  # (name, sh_type, data, sh_link, sh_entsize)

    if legacy_versions is not None:
        buf = bytearray()
        for sym, crc in legacy_versions:
            raw_name = sym.encode("ascii")[:55]
            buf.extend(struct.pack("<Q", crc))
            buf.extend(raw_name.ljust(56, b"\x00"))
        sec_payloads.append(("__versions", 1, bytes(buf), 0, 0))

    if ext_versions is not None:
        crc_buf = bytearray()
        name_buf = bytearray()
        for sym, crc in ext_versions:
            crc_buf.extend(struct.pack("<I", crc))
            name_buf.extend(sym.encode("ascii") + b"\x00")
        name_buf.append(0)  # trailing NUL padding matching Linux 6.18 modpost
        sec_payloads.append(("__version_ext_crcs", 1, bytes(crc_buf), 0, 0))
        sec_payloads.append(("__version_ext_names", 1, bytes(name_buf), 0, 0))

    if raw_sections:
        for nm, data in raw_sections.items():
            sec_payloads.append((nm, 1, data, 0, 0))

    if exports:
        strtab = bytearray(b"\x00")
        symtab = bytearray(b"\x00" * 24)  # STN_UNDEF
        for sym, crc in exports:
            off = len(strtab)
            strtab.extend(f"__crc_{sym}".encode("ascii") + b"\x00")
            # STB_GLOBAL=1, STT_NOTYPE=0 -> st_info=0x10; SHN_ABS=0xFFF1
            symtab.extend(struct.pack("<IBBHQQ", off, 0x10, 0, 0xFFF1, crc, 0))
        strtab_idx = 1 + len(sec_payloads) + 1
        sec_payloads.append((".symtab", 2, bytes(symtab), strtab_idx, 24))
        sec_payloads.append((".strtab", 3, bytes(strtab), 0, 0))

    shstrtab = bytearray(b"\x00")
    name_offsets = [0]
    for nm, _, _, _, _ in sec_payloads:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(nm.encode("ascii") + b"\x00")
    shstr_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    all_secs = [
        (0, 0, b"", 0, 0),  # SHT_NULL
        *[(name_offsets[i + 1], t, d, lk, es) for i, (_, t, d, lk, es) in enumerate(sec_payloads)],
        (shstr_name_off, 3, bytes(shstrtab), 0, 0),
    ]
    shstrndx = len(all_secs) - 1

    # Lay out file: 64B ELF header + section payloads (8-byte aligned) + section headers
    body = bytearray(64)
    shdrs = bytearray()
    for n_off, sh_type, data, sh_link, sh_entsize in all_secs:
        if sh_type == 0:
            shdrs.extend(struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            continue
        while len(body) % 8 != 0:
            body.append(0)
        sh_off = len(body)
        body.extend(data)
        shdrs.extend(
            struct.pack("<IIQQQQIIQQ", n_off, sh_type, 0, 0, sh_off, len(data), sh_link, 0, 1, sh_entsize)
        )

    while len(body) % 8 != 0:
        body.append(0)
    e_shoff = len(body)
    body.extend(shdrs)

    # ELF64 LE header
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        1,          # ET_REL
        183,        # EM_AARCH64
        1,          # EV_CURRENT
        0,          # e_entry
        0,          # e_phoff
        e_shoff,    # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        len(all_secs),
        shstrndx,
    )
    body[:64] = ehdr
    path.write_bytes(bytes(body))
    return path


class KmiAndBuildGatesTests(unittest.TestCase):
    work_dir: pathlib.Path
    fake_bin: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-gates-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-gates-"))

        # Fake executable clang/rustc/bindgen stubs for early CLI gate testing (no real compile)
        cls.fake_bin = cls.work_dir / "fake_bin"
        cls.fake_bin.mkdir()
        for tool, ver in (
            ("clang", "Android (15323222, +pgo, based on r584948c) clang version 22.0.1"),
            ("rustc", "rustc 1.91.1.p3 (Android Rust Toolchain version 15551131-linux-x86)"),
            ("bindgen", "bindgen 0.73.2"),
        ):
            p = cls.fake_bin / tool
            p.write_text(f"#!/bin/sh\necho '{ver}'\n", encoding="utf-8")
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
        (cls.work_dir / "fake_rust_src").mkdir()

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def _make_fake_kernel_src(self, name: str, version: tuple[int, int, int] = (6, 18, 32), commit: str | None = None, as_git: bool = False) -> pathlib.Path:
        d = self.work_dir / name
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        (d / "Makefile").write_text(
            f"VERSION = {version[0]}\nPATCHLEVEL = {version[1]}\nSUBLEVEL = {version[2]}\n",
            encoding="utf-8",
        )
        if as_git:
            _run(["git", "init", "-q"], cwd=d)
            _run(["git", "config", "user.name", "Test"], cwd=d)
            _run(["git", "config", "user.email", "test@example.invalid"], cwd=d)
            _run(["git", "add", "."], cwd=d)
            _run(["git", "commit", "-q", "-m", "init"], cwd=d)
        elif commit is not None:
            (d / ".source_commit").write_text(commit + "\n", encoding="utf-8")
        return d

    def test_01_p1_26_kmi_extended_modversions_positive_and_negative(self) -> None:
        mod = _load_kmi_gate_module()
        long_sym = "rust_very_long_symbol_name_exceeding_fifty_five_characters_for_618_ext_modversions"
        assert len(long_sym) > 55

        # Case A: extended-only .ko (6.18 CONFIG_EXTENDED_MODVERSIONS)
        ko_ext = _build_synthetic_ko(
            self.work_dir / "ext_only.ko",
            ext_versions=[("module_layout", 0x60801DB3), (long_sym, 0x11223344), ("inter_sym", 0xAABBCCDD)],
        )
        imp, exp = mod.parse_ko(ko_ext)
        self.assertEqual(imp, {"module_layout": 0x60801DB3, long_sym: 0x11223344, "inter_sym": 0xAABBCCDD})
        self.assertEqual(exp, {})

        # Case B: legacy __versions only + __crc_ export
        ko_leg = _build_synthetic_ko(
            self.work_dir / "legacy_only.ko",
            legacy_versions=[("module_layout", 0x60801DB3), ("printk", 0xCAFEBABE)],
            exports=[("inter_sym", 0xAABBCCDD)],
        )
        imp_l, exp_l = mod.parse_ko(ko_leg)
        self.assertEqual(imp_l, {"module_layout": 0x60801DB3, "printk": 0xCAFEBABE})
        self.assertEqual(exp_l, {"inter_sym": 0xAABBCCDD})

        # Case C: dual (__versions + __version_ext_*) consistent merge
        ko_dual = _build_synthetic_ko(
            self.work_dir / "dual_ok.ko",
            legacy_versions=[("module_layout", 0x60801DB3)],
            ext_versions=[("module_layout", 0x60801DB3), (long_sym, 0x11223344)],
        )
        imp_d, _ = mod.parse_ko(ko_dual)
        self.assertEqual(imp_d, {"module_layout": 0x60801DB3, long_sym: 0x11223344})

        # Case D: dual CRC conflict MUST fail-closed
        ko_conflict = _build_synthetic_ko(
            self.work_dir / "dual_conflict.ko",
            legacy_versions=[("module_layout", 0x60801DB3)],
            ext_versions=[("module_layout", 0xDEADBEEF)],
        )
        with self.assertRaises(ValueError):
            mod.parse_ko(ko_conflict)

        # Case E: missing __version_ext_names MUST fail-closed
        ko_half = _build_synthetic_ko(
            self.work_dir / "half_ext.ko",
            raw_sections={"__version_ext_crcs": struct.pack("<I", 0x60801DB3)},
        )
        with self.assertRaises(ValueError):
            mod.parse_ko(ko_half)

        # Case F: truncated __version_ext_names MUST fail-closed
        ko_trunc = _build_synthetic_ko(
            self.work_dir / "trunc_ext.ko",
            raw_sections={
                "__version_ext_crcs": struct.pack("<II", 0x60801DB3, 0x11223344),
                "__version_ext_names": b"module_layout\x00",
            },
        )
        with self.assertRaises(ValueError):
            mod.parse_ko(ko_trunc)

        # Case G: trailing extra symbol in __version_ext_names MUST fail-closed
        ko_extra = _build_synthetic_ko(
            self.work_dir / "extra_ext.ko",
            raw_sections={
                "__version_ext_crcs": struct.pack("<I", 0x60801DB3),
                "__version_ext_names": b"module_layout\x00extra_sym\x00",
            },
        )
        with self.assertRaises(ValueError):
            mod.parse_ko(ko_extra)

        # Case H: misaligned __version_ext_crcs MUST fail-closed
        ko_misaligned = _build_synthetic_ko(
            self.work_dir / "misaligned_ext.ko",
            raw_sections={
                "__version_ext_crcs": b"\x01\x02\x03",
                "__version_ext_names": b"a\x00",
            },
        )
        with self.assertRaises(ValueError):
            mod.parse_ko(ko_misaligned)

        # Case I..L: evaluate_kmi_gate positive & negative matrices
        sv = {"module_layout": 0x60801DB3, long_sym: 0x11223344, "printk": 0xCAFEBABE}
        all_imp = [("p1", "ext_only.ko", imp), ("p1", "legacy_only.ko", imp_l)]
        all_exp = {"inter_sym": {0xAABBCCDD}}
        rep_ok = mod.evaluate_kmi_gate(sv, all_imp, all_exp, imp_d, {"p1": 2}, expected_in_board_count=2)
        self.assertTrue(rep_ok["passed"], rep_ok)
        self.assertEqual(rep_ok["schema_version"], "xpm173-5part-kmi-gate-v3")
        self.assertEqual(rep_ok["companion_ko_imports_verified"], 2)
        self.assertEqual(rep_ok["vmlinux_symbol_imports_verified"], 4)
        self.assertEqual(rep_ok["inter_ko_symbol_imports_verified"], 1)
        self.assertEqual(rep_ok["in_board_ko_missing_module_layout"], 0)
        self.assertEqual(len(rep_ok["in_board_ko_details"]), 2)
        self.assertTrue(all(d["has_module_layout"] and d["module_layout_ok"] and d["passed"] for d in rep_ok["in_board_ko_details"]))
        self.assertTrue(rep_ok["companion_ko_detail"]["has_module_layout"])
        self.assertTrue(rep_ok["companion_ko_detail"]["module_layout_ok"])

        # Negative (B2): in-board .ko missing module_layout despite other valid imports MUST fail
        rep_board_no_ml = mod.evaluate_kmi_gate(
            sv,
            [("p1", "ext_only.ko", imp), ("p1", "no_ml_board.ko", {"printk": 0xCAFEBABE})],
            all_exp,
            imp_d,
            {"p1": 2},
            expected_in_board_count=2,
        )
        self.assertFalse(rep_board_no_ml["passed"], rep_board_no_ml)
        self.assertEqual(rep_board_no_ml["in_board_ko_missing_module_layout"], 1)
        self.assertEqual(rep_board_no_ml["in_board_ko_missing_module_layout_modules"], ["p1/no_ml_board.ko"])
        bad_det = [d for d in rep_board_no_ml["in_board_ko_details"] if d["module"] == "no_ml_board.ko"][0]
        self.assertEqual(bad_det["import_count"], 1)
        self.assertFalse(bad_det["has_module_layout"])
        self.assertFalse(bad_det["module_layout_ok"])
        self.assertEqual(bad_det["matched_count"], 1)
        self.assertFalse(bad_det["passed"])

        # Negative (B2): in-board .ko with mismatched module_layout CRC MUST fail
        rep_board_bad_ml = mod.evaluate_kmi_gate(
            sv,
            [("p1", "bad_ml.ko", {"module_layout": 0xDEADBEEF, "printk": 0xCAFEBABE})],
            all_exp,
            imp_d,
            {"p1": 1},
            expected_in_board_count=1,
        )
        self.assertFalse(rep_board_bad_ml["passed"])
        self.assertEqual(rep_board_bad_ml["in_board_ko_crc_mismatch"], 1)
        self.assertFalse(rep_board_bad_ml["in_board_ko_details"][0]["module_layout_ok"])

        # Negative (B2): module_layout exported only by another .ko MUST NOT satisfy vmlinux check
        sv_no_ml = {long_sym: 0x11223344, "printk": 0xCAFEBABE}
        rep_inter_ml = mod.evaluate_kmi_gate(
            sv_no_ml,
            [("p1", "legacy_only.ko", imp_l)],
            {"module_layout": {0x60801DB3}},
            imp_d,
            {"p1": 1},
            expected_in_board_count=1,
        )
        self.assertFalse(rep_inter_ml["passed"])
        self.assertFalse(rep_inter_ml["in_board_ko_details"][0]["module_layout_ok"])

        # Negative: companion has empty modversions -> MUST fail (old bug allowed comp_ok==0!)
        rep_empty_comp = mod.evaluate_kmi_gate(sv, all_imp, all_exp, {}, {"p1": 2}, expected_in_board_count=2)
        self.assertFalse(rep_empty_comp["passed"])

        # Negative: companion missing module_layout -> MUST fail
        rep_no_ml = mod.evaluate_kmi_gate(sv, all_imp, all_exp, {long_sym: 0x11223344}, {"p1": 2}, expected_in_board_count=2)
        self.assertFalse(rep_no_ml["passed"])

        # Negative: unversioned in-board .ko -> MUST fail
        rep_unver = mod.evaluate_kmi_gate(
            sv, [("p1", "unver.ko", {})], all_exp, imp_d, {"p1": 1}, expected_in_board_count=1
        )
        self.assertFalse(rep_unver["passed"])
        self.assertEqual(rep_unver["in_board_ko_unversioned"], 1)

        # Negative: CRC drift in extended-only long symbol -> MUST fail!
        bad_sv = dict(sv)
        bad_sv[long_sym] = 0x99999999
        rep_drift = mod.evaluate_kmi_gate(bad_sv, all_imp, all_exp, imp_d, {"p1": 2}, expected_in_board_count=2)
        self.assertFalse(rep_drift["passed"])
        self.assertEqual(rep_drift["in_board_ko_crc_mismatch"], 1)
        self.assertTrue(len(rep_drift["companion_ko_failures"]) == 1)

    def test_02_p1_21_verify_sh_fail_closed_ref_and_patch_dirs(self) -> None:
        # Direct dijun_collect_dir_patches checks: missing dir, empty dir, 0-byte patch, valid dirs
        empty_dir = self.work_dir / "empty_pdir"
        empty_dir.mkdir()
        zero_dir = self.work_dir / "zero_pdir"
        zero_dir.mkdir()
        (zero_dir / "0001-empty.patch").write_text("", encoding="utf-8")

        for label, arg in (
            ("missing_dir", str(self.work_dir / "no_such_dir")),
            ("empty_dir", str(empty_dir)),
            ("zero_byte_patch", str(zero_dir)),
        ):
            r = _run(
                ["bash", "-euo", "pipefail", "-c", f'source "{LIB_BASELINE}"; dijun_collect_dir_patches "{KERNEL_REPO}" "{arg}"'],
                check=False,
            )
            self.assertNotEqual(r.returncode, 0, f"dijun_collect_dir_patches must reject {label}")

        r_ok = _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_collect_dir_patches "{KERNEL_REPO}" "patches/00-upstream-lts patches/10-xring-opt patches/20-hmos"; echo "${{#DIJUN_RESOLVED_PATCHES[@]}}"',
            ]
        )
        self.assertGreaterEqual(int(r_ok.stdout.strip()), 15)

        # Live scripts/verify.sh fail-closed test when explicit KERNEL_AUDIT_REF is unresolvable
        fake_git = self._make_fake_kernel_src("audit_git", as_git=True)
        env = dict(os.environ)
        env["KERNEL_AUDIT_SRC"] = str(fake_git)
        env["KERNEL_AUDIT_REF"] = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        res = _run(["bash", str(VERIFY_SH)], cwd=KERNEL_REPO, env=env, check=False)
        self.assertNotEqual(res.returncode, 0, "verify.sh MUST fail when explicit KERNEL_AUDIT_REF cannot resolve")
        self.assertIn("拒绝静默回退 HEAD", res.stdout)

        # Codex non-blocking #1: explicit non-existent KERNEL_AUDIT_SRC MUST fail instead of silent skip
        env_missing = dict(os.environ)
        env_missing["KERNEL_AUDIT_SRC"] = str(self.work_dir / "nonexistent-kernel-audit-src")
        env_missing.pop("KERNEL_AUDIT_REF", None)
        res_missing = _run(["bash", str(VERIFY_SH)], cwd=KERNEL_REPO, env=env_missing, check=False)
        self.assertNotEqual(res_missing.returncode, 0, "verify.sh MUST fail when explicit KERNEL_AUDIT_SRC does not exist")
        self.assertIn("拒绝静默跳过级联补丁校验", res_missing.stdout)

    def test_03_p1_19_source_commit_validation(self) -> None:
        expected = "b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3"
        drifted = "ecdaacc9a0ee87eaf9544e1836d86bd9d590312e"

        git_src = self._make_fake_kernel_src("ksrc_git", as_git=True)
        git_head = _run(["git", "rev-parse", "HEAD"], cwd=git_src).stdout.strip()
        marker_ok = self._make_fake_kernel_src("ksrc_marker_ok", commit=expected)
        marker_bad = self._make_fake_kernel_src("ksrc_marker_bad", commit=drifted)
        marker_none = self._make_fake_kernel_src("ksrc_marker_none")

        def chk(src: pathlib.Path, exp: str, allow: int = 0) -> int:
            r = _run(
                ["bash", "-euo", "pipefail", "-c", f'source "{LIB_BASELINE}"; dijun_check_source_commit "{src}" "{exp}" test {allow}'],
                check=False,
            )
            return r.returncode

        self.assertEqual(chk(git_src, git_head, 0), 0)
        self.assertNotEqual(chk(git_src, expected, 0), 0)
        self.assertEqual(chk(git_src, expected, 1), 0)
        self.assertEqual(chk(marker_ok, expected, 0), 0)
        self.assertNotEqual(chk(marker_bad, expected, 0), 0)
        self.assertNotEqual(chk(marker_none, expected, 0), 0)
        self.assertEqual(chk(marker_none, expected, 1), 0)

        # CLI-level rejection by build-extmod.sh & build-kernel.sh on drifted 6.18.32 tree
        env = dict(os.environ)
        env["CLANG_BIN"] = str(self.fake_bin)
        env["RUSTC"] = str(self.fake_bin / "rustc")
        env["RUST_LIB_SRC"] = str(self.work_dir / "fake_rust_src")
        env["BINDGEN"] = str(self.fake_bin / "bindgen")

        r_ext = _run(
            [
                "bash", str(BUILD_EXTMOD),
                "--kernel-src", str(marker_bad),
                "--mod-src", str(KERNEL_REPO / "kmod"),
                "--out", str(self.work_dir / "out_drift_ext"),
                "--baseline", "os4.0.5.0",
                "--profile", "hmos-opt4",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r_ext.returncode, 0)
        self.assertIn("SOURCE_COMMIT", r_ext.stderr)

        r_kern = _run(
            [
                "bash", str(BUILD_KERNEL),
                "--source", str(marker_bad),
                "--out", str(self.work_dir / "out_drift_kern"),
                "--baseline", "os4.0.5.0",
                "--profile", "hmos-opt4",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r_kern.returncode, 0)
        self.assertIn("SOURCE_COMMIT", r_kern.stderr)

    def test_04_p1_20_p1_22_missing_fragments_and_no_cross_baseline_mix(self) -> None:
        ksrc_4040 = self._make_fake_kernel_src("ksrc_4040", commit="ecdaacc9a0ee87eaf9544e1836d86bd9d590312e")
        ksrc_4050 = self._make_fake_kernel_src("ksrc_4050", commit="b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3")
        ksrc_61870 = self._make_fake_kernel_src(
            "ksrc_61870", version=(6, 18, 70), commit="9a2b741e393318774a1b39b2dbc293e0415e9219"
        )
        ksrc_61867_stale = self._make_fake_kernel_src(
            "ksrc_61867_stale", version=(6, 18, 67), commit="3a182c7628ca5d85d08438b5772e0033a5a6b35a"
        )
        env = dict(os.environ)
        env["CLANG_BIN"] = str(self.fake_bin)
        env["RUSTC"] = str(self.fake_bin / "rustc")
        env["RUST_LIB_SRC"] = str(self.work_dir / "fake_rust_src")
        env["BINDGEN"] = str(self.fake_bin / "bindgen")

        # P1-22: os4.0.4.0 + hmos-opt4 MUST be rejected by BOTH build-extmod.sh and build-kernel.sh
        r1 = _run(
            [
                "bash", str(BUILD_EXTMOD),
                "--kernel-src", str(ksrc_4040),
                "--mod-src", str(KERNEL_REPO / "kmod"),
                "--out", str(self.work_dir / "out_mix1"),
                "--baseline", "os4.0.4.0",
                "--profile", "hmos-opt4",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r1.returncode, 0)
        self.assertIn("禁止跨基线隐式混用 profile", r1.stderr)

        r2 = _run(
            [
                "bash", str(BUILD_KERNEL),
                "--source", str(ksrc_4040),
                "--out", str(self.work_dir / "out_mix2"),
                "--baseline", "os4.0.4.0",
                "--profile", "hmos-opt4",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("禁止跨基线隐式混用 profile", r2.stderr)

        # P1-22: 6.18-lts-hmos + pure/os4-ultra MUST be rejected
        r3 = _run(
            [
                "bash", str(BUILD_EXTMOD),
                "--kernel-src", str(ksrc_61870),
                "--mod-src", str(KERNEL_REPO / "kmod"),
                "--out", str(self.work_dir / "out_mix3"),
                "--baseline", "6.18-lts-hmos",
                "--profile", "pure",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r3.returncode, 0)
        self.assertIn("禁止跨基线隐式混用 profile", r3.stderr)

        # Boundary negative check: stale 6.18.67 source tree MUST be rejected against 6.18.70 baseline
        r3_stale = _run(
            [
                "bash", str(BUILD_EXTMOD),
                "--kernel-src", str(ksrc_61867_stale),
                "--mod-src", str(KERNEL_REPO / "kmod"),
                "--out", str(self.work_dir / "out_stale67"),
                "--baseline", "6.18-lts-hmos",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r3_stale.returncode, 0)
        self.assertIn("6.18.67", r3_stale.stderr)
        self.assertIn("6.18.70", r3_stale.stderr)

        # P1-20: baseline-env with missing fragment MUST fail-closed in BOTH scripts
        bad_frag_env = self.work_dir / "bad_frag.env"
        bad_frag_env.write_text(
            "BASELINE_ID=test-bad-frag\n"
            "KERNEL_VERSION=6.18.32\n"
            "SOURCE_COMMIT=b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3\n"
            "KMI_GENERATION=5\n"
            "PROFILE=hmos-opt4\n"
            "CONFIG=configs/6.18/dijun-os4.0.5.0.config\n"
            "FRAGMENTS=\"configs/6.18/fragments/does-not-exist.config\"\n"
            "WHITELIST=configs/6.18/ksym-whitelist-hmos-opt4.txt\n"
            "VMLINUX_SYMVERS=symvers/vmlinux-hmos-opt4-v331.symvers\n"
            "UTS_RELEASE=6.18.32-4k\n"
            "VERMAGIC=\"6.18.32-4k SMP preempt mod_unload modversions aarch64\"\n"
            "PATCH_DIR_LIST=\"patches/00-upstream-lts patches/10-xring-opt patches/20-hmos\"\n",
            encoding="utf-8",
        )
        r4 = _run(
            [
                "bash", str(BUILD_EXTMOD),
                "--kernel-src", str(ksrc_4050),
                "--mod-src", str(KERNEL_REPO / "kmod"),
                "--out", str(self.work_dir / "out_frag1"),
                "--baseline-env", str(bad_frag_env),
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r4.returncode, 0)
        self.assertIn("必需配置片段缺失或为空", r4.stderr)

        r5 = _run(
            [
                "bash", str(BUILD_KERNEL),
                "--source", str(ksrc_4050),
                "--out", str(self.work_dir / "out_frag2"),
                "--baseline-env", str(bad_frag_env),
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r5.returncode, 0)
        self.assertIn("必需配置片段缺失或为空", r5.stderr)

        # P1-20: baseline-env with missing patch directory MUST fail-closed in build-kernel.sh
        bad_pdir_env = self.work_dir / "bad_pdir.env"
        bad_pdir_env.write_text(
            "BASELINE_ID=test-bad-pdir\n"
            "KERNEL_VERSION=6.18.32\n"
            "SOURCE_COMMIT=b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3\n"
            "KMI_GENERATION=5\n"
            "PROFILE=hmos-opt4\n"
            "CONFIG=configs/6.18/dijun-os4.0.5.0.config\n"
            "FRAGMENTS=\"configs/6.18/fragments/hmos-opt4-v331.config\"\n"
            "WHITELIST=configs/6.18/ksym-whitelist-hmos-opt4.txt\n"
            "UTS_RELEASE=6.18.32-4k\n"
            "VERMAGIC=\"6.18.32-4k SMP preempt mod_unload modversions aarch64\"\n"
            "PATCH_DIR_LIST=\"patches/no-such-dir\"\n",
            encoding="utf-8",
        )
        r6 = _run(
            [
                "bash", str(BUILD_KERNEL),
                "--source", str(ksrc_4050),
                "--out", str(self.work_dir / "out_pdir"),
                "--baseline-env", str(bad_pdir_env),
                "--apply-patches",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(r6.returncode, 0)
        self.assertIn("必需补丁目录不存在", r6.stderr)

    def test_05_p1_23_extmod_prep_cache_key_sensitivity(self) -> None:
        ksrc = self._make_fake_kernel_src("ksrc_key", commit="b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3")
        (ksrc / "include/linux").mkdir(parents=True)
        (ksrc / "include/linux/dijun_probe.h").write_text("#define DIJUN_TAG 1\n", encoding="utf-8")
        cfg = self.work_dir / "base.config"
        cfg.write_text("CONFIG_FOO=y\n", encoding="utf-8")
        wl = self.work_dir / "wl.txt"
        wl.write_text("printk\n", encoding="utf-8")
        frag = self.work_dir / "f1.config"
        frag.write_text("CONFIG_BAR=y\n", encoding="utf-8")

        def compute(
            *,
            src=ksrc,
            cfg_p=cfg,
            wl_p=wl,
            req="CONFIG_HZ=250",
            clang_v="clang 22.0.1",
            rustc_v="",
            bindgen_v="bindgen 0.73.2",
            have_rust="0",
            need_sign="0",
            frags=(frag,),
        ) -> str:
            frag_args = " ".join(f'"{f}"' for f in frags)
            cmd = (
                f'source "{LIB_BASELINE}"; '
                f'dijun_compute_extmod_prep_tag "{src}" "os4.0.5.0-hmos-opt4" "hmos-opt4" '
                f'"{cfg_p}" "{wl_p}" "-4k" "6.18.32-4k" "{req}" "250" "124" "128" '
                f'"{clang_v}" "{rustc_v}" "{bindgen_v}" "{have_rust}" "{need_sign}" {frag_args}'
            )
            return _run(["bash", "-euo", "pipefail", "-c", cmd]).stdout.strip()

        base_key = compute()
        self.assertTrue(base_key.startswith("v3_"))
        self.assertEqual(base_key, compute(), "Identical inputs must produce identical key")

        # 1. Prep mode (sign_scripts 0 -> 1)
        self.assertNotEqual(base_key, compute(need_sign="1"))
        # 2. Toolchain clang version change
        self.assertNotEqual(base_key, compute(clang_v="clang 23.0.0"))
        # 3. Rust toggle / rustc version / bindgen version
        self.assertNotEqual(base_key, compute(have_rust="1", rustc_v="rustc 1.91.1"))
        self.assertNotEqual(base_key, compute(bindgen_v="bindgen 0.72.0"))
        # 4. Required kconfigs change
        self.assertNotEqual(base_key, compute(req="CONFIG_HZ=250 CONFIG_CGROUP_DEVICE=y"))
        # 5. Fragment content change
        frag.write_text("CONFIG_BAR=n\n", encoding="utf-8")
        k_frag_mut = compute()
        self.assertNotEqual(base_key, k_frag_mut)
        frag.write_text("CONFIG_BAR=y\n", encoding="utf-8")
        # 6. Base config content change
        cfg.write_text("CONFIG_FOO=n\n", encoding="utf-8")
        self.assertNotEqual(base_key, compute())
        cfg.write_text("CONFIG_FOO=y\n", encoding="utf-8")
        # 7. Whitelist content change
        wl.write_text("printk\nkmalloc\n", encoding="utf-8")
        self.assertNotEqual(base_key, compute())
        wl.write_text("printk\n", encoding="utf-8")
        # 8. Source commit change
        (ksrc / ".source_commit").write_text("ecdaacc9a0ee87eaf9544e1836d86bd9d590312e\n", encoding="utf-8")
        self.assertNotEqual(base_key, compute())
        (ksrc / ".source_commit").write_text("b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3\n", encoding="utf-8")
        # 9. Materialized source edit under SAME .source_commit (non-Git exported tree)
        (ksrc / "include/linux/dijun_probe.h").write_text("#define DIJUN_TAG 2\n", encoding="utf-8")
        self.assertNotEqual(base_key, compute(), "Materialized header edit under same .source_commit MUST invalidate key")
        (ksrc / "include/linux/dijun_probe.h").write_text("#define DIJUN_TAG 1\n", encoding="utf-8")
        self.assertEqual(base_key, compute())
        # 10. Materialized patch diff & untracked file under SAME Git HEAD
        git_src = self._make_fake_kernel_src("ksrc_git_key", as_git=True)
        git_base_key = compute(src=git_src)
        (git_src / "Makefile").write_text("VERSION = 6\nPATCHLEVEL = 18\nSUBLEVEL = 32\n# patched\n", encoding="utf-8")
        self.assertNotEqual(git_base_key, compute(src=git_src), "Dirty Git diff under same HEAD MUST invalidate key")
        _run(["git", "checkout", "--", "Makefile"], cwd=git_src)
        self.assertEqual(git_base_key, compute(src=git_src))
        (git_src / "untracked_patch_hdr.h").write_text("/* new header */\n", encoding="utf-8")
        self.assertNotEqual(git_base_key, compute(src=git_src), "Untracked materialized file under same HEAD MUST invalidate key")
        (git_src / "untracked_patch_hdr.h").unlink()
        self.assertEqual(git_base_key, compute(src=git_src))
        # 11. Kernel Makefile version change
        (ksrc / "Makefile").write_text("VERSION = 6\nPATCHLEVEL = 18\nSUBLEVEL = 67\n", encoding="utf-8")
        self.assertNotEqual(base_key, compute())

    def test_06_p1_24_duplicate_ko_guard_and_current_run_manifest_only(self) -> None:
        extmod_txt = BUILD_EXTMOD.read_text(encoding="utf-8")
        self.assertIn("SEEN_KO_SRC", extmod_txt)
        self.assertIn("检测到重名 .ko 平铺覆盖冲突", extmod_txt)
        self.assertIn("GATED_KO_NAMES", extmod_txt)
        self.assertNotIn("glob.glob(os.path.join(out_dir, '*.ko'))", extmod_txt)

        # Exercise the exact duplicate-basename check logic in bash
        dup_test_dir = self.work_dir / "dup_kos"
        (dup_test_dir / "mod/a").mkdir(parents=True)
        (dup_test_dir / "mod/b").mkdir(parents=True)
        (dup_test_dir / "out_kos").mkdir(parents=True)
        (dup_test_dir / "mod/a/foo.ko").write_bytes(b"A")
        (dup_test_dir / "mod/b/foo.ko").write_bytes(b"B")

        script = (
            f'set -euo pipefail; WORK="{dup_test_dir}"; '
            'mapfile -t BUILT_KOS < <(find "$WORK/mod" -name "*.ko" | sort); '
            'declare -A SEEN_KO_SRC=(); '
            'for ko in "${BUILT_KOS[@]}"; do '
            '  ko_bn=$(basename "$ko"); ko_rel="${ko#"$WORK/mod/"}"; '
            '  if [ -n "${SEEN_KO_SRC[$ko_bn]:-}" ]; then '
            '    echo "COLLISION: $ko_bn (${SEEN_KO_SRC[$ko_bn]} vs $ko_rel)" >&2; exit 1; '
            '  fi; '
            '  SEEN_KO_SRC["$ko_bn"]="$ko_rel"; '
            '  cp "$ko" "$WORK/out_kos/$ko_bn"; '
            'done'
        )
        r_dup = _run(["bash", "-c", script], check=False)
        self.assertNotEqual(r_dup.returncode, 0, "Duplicate .ko basenames must fail before clobber")
        self.assertIn("COLLISION: foo.ko", r_dup.stderr)

    def _make_stub_tool(self, directory: pathlib.Path, name: str, output_line: str) -> pathlib.Path:
        directory.mkdir(parents=True, exist_ok=True)
        p = directory / name
        p.write_text(f"#!/bin/sh\necho '{output_line}'\n", encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        return p

    def test_07_p1_23_extmod_cache_invalidation_and_hit_reverify(self) -> None:
        ksrc = self._make_fake_kernel_src("ksrc_cache_hit", commit="b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3")
        (ksrc / "scripts").mkdir(parents=True)
        fake_cfg_tool = ksrc / "scripts/config"
        fake_cfg_tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_cfg_tool.chmod(fake_cfg_tool.stat().st_mode | stat.S_IXUSR)

        fake_pahole_dir = self.work_dir / "fake_pahole"
        fake_pahole = self._make_stub_tool(fake_pahole_dir, "pahole", "v1.31")

        # Fake make that fails with a distinct sentinel if invoked (so cache-hit vs cold-rebuild is observable)
        fake_make_dir = self.work_dir / "fake_make_bin"
        fake_make = fake_make_dir / "make"
        fake_make_dir.mkdir(parents=True, exist_ok=True)
        fake_make.write_text("#!/bin/sh\necho 'FAKE_MAKE_INVOKED' >&2\nexit 99\n", encoding="utf-8")
        fake_make.chmod(fake_make.stat().st_mode | stat.S_IXUSR)

        bl_env = self.work_dir / "cache_hit_test.env"
        bl_env.write_text(
            "BASELINE_ID=test-cache-hit\n"
            "KERNEL_VERSION=6.18.32\n"
            "SOURCE_COMMIT=b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3\n"
            "KMI_GENERATION=5\n"
            "PROFILE=hmos-opt4\n"
            "CLANG_VERSION=r584948c\n"
            "CLANG_FULL=\"Android (15323222) clang 22.0.1\"\n"
            "PAHOLE_VERSION_MIN=124\n"
            "CONFIG=configs/6.18/dijun-os4.0.5.0.config\n"
            "FRAGMENTS=\"configs/6.18/fragments/hmos-opt4-v331.config\"\n"
            "WHITELIST=configs/6.18/ksym-whitelist-hmos-opt4.txt\n"
            "VMLINUX_SYMVERS=symvers/vmlinux-hmos-opt4-v331.symvers\n"
            "MODULE_LAYOUT_CRC=0x60801db3\n"
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "CONFIG_LOCALVERSION_AUTO=n\n"
            "CONFIG_MODVERSIONS=y\n"
            "UTS_RELEASE=6.18.32-4k\n"
            "VERMAGIC=\"6.18.32-4k SMP preempt mod_unload modversions aarch64\"\n"
            "REQUIRED_KCONFIGS=\"CONFIG_HZ=250 CONFIG_ARM64_ERRATUM_3821522=y\"\n",
            encoding="utf-8",
        )

        # Compute exact expected v3 prep key for this cache test
        clang_ver = "Android (15323222, +pgo, based on r584948c) clang version 22.0.1"
        prep_tag = _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; '
                f'dijun_compute_extmod_prep_tag "{ksrc}" "test-cache-hit" "hmos-opt4" '
                f'"{KERNEL_REPO / "configs/6.18/dijun-os4.0.5.0.config"}" '
                f'"{KERNEL_REPO / "configs/6.18/ksym-whitelist-hmos-opt4.txt"}" '
                f'"-4k" "6.18.32-4k" "CONFIG_HZ=250 CONFIG_ARM64_ERRATUM_3821522=y" '
                f'"250" "124" "131" "{clang_ver}" "" "" "0" "0" '
                f'"{KERNEL_REPO / "configs/6.18/fragments/hmos-opt4-v331.config"}"',
            ]
        ).stdout.strip()
        self.assertTrue(prep_tag.startswith("v3_"))

        env = dict(os.environ)
        env["CLANG_BIN"] = str(self.fake_bin)
        env.pop("RUSTC", None)
        env.pop("RUST_LIB_SRC", None)
        env.pop("BINDGEN", None)
        env["PATH"] = f"{fake_make_dir}:{env.get('PATH', '')}"

        def run_extmod(cache_dir: pathlib.Path, out_name: str) -> subprocess.CompletedProcess[str]:
            return _run(
                [
                    "bash", str(BUILD_EXTMOD),
                    "--kernel-src", str(ksrc),
                    "--mod-src", str(KERNEL_REPO / "kmod"),
                    "--out", str(self.work_dir / out_name),
                    "--baseline-env", str(bl_env),
                    "--pahole", str(fake_pahole),
                    "--prep-cache", str(cache_dir),
                ],
                env=env,
                check=False,
            )

        # 1. Stale v2_ cache MUST trigger rebuild ("重建准备缓存") instead of reusing cache
        stale_cache = self.work_dir / "cache_stale_v2"
        stale_cache.mkdir()
        (stale_cache / ".prep_ok").write_text("v2_00000000000000000000000000000000\n", encoding="utf-8")
        r_stale = run_extmod(stale_cache, "out_stale")
        self.assertIn("重建准备缓存", r_stale.stdout)
        self.assertIn("FAKE_MAKE_INVOKED", r_stale.stderr)

        # Helper to populate a matching-key prep cache with controlled .config content
        def populate_cache(cache_dir: pathlib.Path, config_text: str) -> None:
            if cache_dir.exists():
                shutil.rmtree(cache_dir)
            (cache_dir / "include/config").mkdir(parents=True)
            (cache_dir / ".prep_ok").write_text(prep_tag + "\n", encoding="utf-8")
            (cache_dir / ".config").write_text(config_text, encoding="utf-8")
            (cache_dir / "include/config/kernel.release").write_text("6.18.32-4k\n", encoding="utf-8")

        # 2. Cache HIT missing required kconfig MUST fail closed before reaching make
        bad_req_cache = self.work_dir / "cache_hit_bad_req"
        populate_cache(
            bad_req_cache,
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "CONFIG_PAHOLE_VERSION=131\n",
        )
        r_bad_req = run_extmod(bad_req_cache, "out_bad_req")
        self.assertNotEqual(r_bad_req.returncode, 0)
        self.assertIn("复用准备缓存", r_bad_req.stdout)
        self.assertIn("必选内核配置未生效: CONFIG_ARM64_ERRATUM_3821522=y", r_bad_req.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_bad_req.stderr)

        # 3. Cache HIT with stale/low PAHOLE_VERSION MUST fail closed
        bad_pahole_cache = self.work_dir / "cache_hit_bad_pahole"
        populate_cache(
            bad_pahole_cache,
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "CONFIG_PAHOLE_VERSION=120\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
        )
        r_bad_ph = run_extmod(bad_pahole_cache, "out_bad_ph")
        self.assertNotEqual(r_bad_ph.returncode, 0)
        self.assertIn("复用准备缓存", r_bad_ph.stdout)
        self.assertIn("CONFIG_PAHOLE_VERSION", r_bad_ph.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_bad_ph.stderr)

        # 4. Cache HIT with BTF silently disabled MUST fail closed
        bad_btf_cache = self.work_dir / "cache_hit_bad_btf"
        populate_cache(
            bad_btf_cache,
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "# CONFIG_DEBUG_INFO_BTF is not set\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
        )
        r_bad_btf = run_extmod(bad_btf_cache, "out_bad_btf")
        self.assertNotEqual(r_bad_btf.returncode, 0)
        self.assertIn("复用准备缓存", r_bad_btf.stdout)
        self.assertIn("CONFIG_DEBUG_INFO_BTF", r_bad_btf.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_bad_btf.stderr)

        # 5. Valid Cache HIT passes re-verification and advances to module build
        good_cache = self.work_dir / "cache_hit_good"
        populate_cache(
            good_cache,
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
        )
        r_good = run_extmod(good_cache, "out_good_hit")
        self.assertIn("复用准备缓存", r_good.stdout)
        self.assertIn("缓存命中配置一致性复核 PASS", r_good.stdout)
        self.assertIn("FAKE_MAKE_INVOKED", r_good.stderr)

    def test_08_p1_25_strict_toolchain_exact_tokens_and_bindgen(self) -> None:
        def chk_tc(label: str, expected: str, actual: str, tool_path: str = "") -> int:
            r = _run(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'source "{LIB_BASELINE}"; dijun_check_toolchain_version "$1" "$2" "$3" 1 "$4"',
                    "--", label, expected, actual, tool_path,
                ],
                check=False,
            )
            return r.returncode

        # Exact CLANG revision boundary: r584948c MUST NOT match r584948c1
        self.assertEqual(
            chk_tc("CLANG", "r584948c", "Android (15323222, +pgo, based on r584948c) clang version 22.0.1"),
            0,
        )
        self.assertNotEqual(
            chk_tc("CLANG", "r584948c", "Android (15323222, +pgo, based on r584948c1) clang version 22.0.1"),
            0,
        )
        self.assertNotEqual(
            chk_tc("CLANG", "r584948c", "Android (15323222) clang version 22.0.1 (r584948c1)"),
            0,
        )

        # CLANG_FULL structured build + version equality
        self.assertEqual(
            chk_tc("CLANG_FULL", "Android (15323222) clang 22.0.1", "Android (15323222, +pgo, based on r584948c) clang version 22.0.1"),
            0,
        )
        self.assertNotEqual(
            chk_tc("CLANG_FULL", "Android (15323222) clang 22.0.1", "Android (153232220, +pgo, based on r584948c) clang version 22.0.1"),
            0,
        )
        self.assertNotEqual(
            chk_tc("CLANG_FULL", "Android (15323222) clang 22.0.1", "Android (15323222, +pgo, based on r584948c) clang version 22.0.10"),
            0,
        )

        # Exact RUSTC version boundary: 1.91.1.p3 MUST NOT match 1.91.1.p30
        self.assertEqual(chk_tc("RUSTC", "1.91.1.p3", "rustc 1.91.1.p3"), 0)
        self.assertNotEqual(chk_tc("RUSTC", "1.91.1.p3", "rustc 1.91.1.p30"), 0)
        # Real Android rustc -dev convention requires exact path component match
        self.assertEqual(
            chk_tc(
                "RUSTC", "1.91.1.p3",
                "rustc 1.91.1-dev (ed61e7d7e 2025-11-07) (Android Rust Toolchain version 15551131-linux-x86)",
                "/opt/rust/1.91.1.p3/bin/rustc",
            ),
            0,
        )
        self.assertNotEqual(
            chk_tc(
                "RUSTC", "1.91.1.p3",
                "rustc 1.91.1-dev (ed61e7d7e 2025-11-07) (Android Rust Toolchain version 15551131-linux-x86)",
                "/opt/rust/1.91.1.p30/bin/rustc",
            ),
            0,
        )
        self.assertNotEqual(
            chk_tc(
                "RUSTC", "1.91.1.p3",
                "rustc 1.91.1-dev (ed61e7d7e 2025-11-07) (Android Rust Toolchain version 15551131-linux-x86)",
                "",
            ),
            0,
        )

        # RUST_BUILD exact numeric boundary
        self.assertEqual(
            chk_tc("RUST_BUILD", "15551131", "rustc 1.91.1-dev (ed61e7d7e 2025-11-07) (Android Rust Toolchain version 15551131-linux-x86)"),
            0,
        )
        self.assertNotEqual(
            chk_tc("RUST_BUILD", "15551131", "rustc 1.91.1-dev (ed61e7d7e 2025-11-07) (Android Rust Toolchain version 155511310-linux-x86)"),
            0,
        )
        self.assertNotEqual(
            chk_tc("RUST_BUILD", "15551131", "rustc 1.91.1.p3"),
            0,
        )

        # BINDGEN exact version boundary
        self.assertEqual(chk_tc("BINDGEN", "0.73.2", "bindgen 0.73.2"), 0)
        self.assertNotEqual(chk_tc("BINDGEN", "0.73.2", "bindgen 0.73.20"), 0)
        self.assertNotEqual(chk_tc("BINDGEN", "0.73.2", "bindgen 0.72.0"), 0)

        # Verify parsed toolchain manifest JSON helper accuracy
        tc_json_out = _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; '
                'BL_CLANG_VERSION=r584948c; BL_CLANG_FULL="Android (15323222) clang 22.0.1"; '
                'BL_RUST_VERSION=1.91.1.p3; BL_RUST_BUILD=15551131; BL_BINDGEN_VERSION=0.73.2; '
                'dijun_format_toolchain_manifest_json '
                '"Android (15323222, +pgo, based on r584948c) clang version 22.0.1" '
                '"rustc 1.91.1-dev (ed61e7d7e 2025-11-07) (Android Rust Toolchain version 15551131-linux-x86)" '
                '"/opt/rust/1.91.1.p3/bin/rustc" "bindgen 0.73.2" "132" "1" "1"',
            ]
        ).stdout.strip()
        import json
        tc_doc = json.loads(tc_json_out)
        self.assertEqual(tc_doc["clang"]["rev"], "r584948c")
        self.assertEqual(tc_doc["clang"]["build"], "15323222")
        self.assertEqual(tc_doc["clang"]["version"], "22.0.1")
        self.assertEqual(tc_doc["rustc"]["version"], "1.91.1-dev")
        self.assertEqual(tc_doc["rustc"]["path_version"], "1.91.1.p3")
        self.assertEqual(tc_doc["rustc"]["build"], "15551131")
        self.assertEqual(tc_doc["bindgen"]["version"], "0.73.2")
        self.assertEqual(tc_doc["pahole_version"], 132)
        self.assertTrue(tc_doc["strict_toolchain"])

        # CLI-level rejection by BOTH build-kernel.sh and build-extmod.sh under --strict-toolchain
        ksrc = self._make_fake_kernel_src("ksrc_tc_cli", commit="b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3")
        bad_cases = (
            (
                "clang_r584948c1",
                "Android (15323222, +pgo, based on r584948c1) clang version 22.0.1",
                "rustc 1.91.1.p3 (Android Rust Toolchain version 15551131-linux-x86)",
                "bindgen 0.73.2",
                "(CLANG)",
            ),
            (
                "clang_full_bad_build",
                "Android (153232220, +pgo, based on r584948c) clang version 22.0.1",
                "rustc 1.91.1.p3 (Android Rust Toolchain version 15551131-linux-x86)",
                "bindgen 0.73.2",
                "(CLANG_FULL)",
            ),
            (
                "rustc_1911p30",
                "Android (15323222, +pgo, based on r584948c) clang version 22.0.1",
                "rustc 1.91.1.p30 (Android Rust Toolchain version 15551131-linux-x86)",
                "bindgen 0.73.2",
                "(RUSTC)",
            ),
            (
                "rust_build_bad",
                "Android (15323222, +pgo, based on r584948c) clang version 22.0.1",
                "rustc 1.91.1.p3 (Android Rust Toolchain version 155511310-linux-x86)",
                "bindgen 0.73.2",
                "(RUST_BUILD)",
            ),
            (
                "bindgen_bad",
                "Android (15323222, +pgo, based on r584948c) clang version 22.0.1",
                "rustc 1.91.1.p3 (Android Rust Toolchain version 15551131-linux-x86)",
                "bindgen 0.73.20",
                "(BINDGEN)",
            ),
        )
        for cname, c_ver, r_ver, b_ver, expect_tag in bad_cases:
            tdir = self.work_dir / f"tc_{cname}"
            self._make_stub_tool(tdir, "clang", c_ver)
            self._make_stub_tool(tdir, "rustc", r_ver)
            self._make_stub_tool(tdir, "bindgen", b_ver)
            env = dict(os.environ)
            env["CLANG_BIN"] = str(tdir)
            env["RUSTC"] = str(tdir / "rustc")
            env["RUST_LIB_SRC"] = str(self.work_dir / "fake_rust_src")
            env["BINDGEN"] = str(tdir / "bindgen")

            rk = _run(
                [
                    "bash", str(BUILD_KERNEL),
                    "--source", str(ksrc),
                    "--out", str(self.work_dir / f"out_k_{cname}"),
                    "--baseline", "os4.0.5.0-pure",
                    "--strict-toolchain",
                ],
                env=env,
                check=False,
            )
            self.assertNotEqual(rk.returncode, 0, f"build-kernel.sh must reject {cname}")
            self.assertIn(expect_tag, rk.stderr, f"build-kernel.sh stderr mismatch for {cname}: {rk.stderr}")

            rext = _run(
                [
                    "bash", str(BUILD_EXTMOD),
                    "--kernel-src", str(ksrc),
                    "--mod-src", str(KERNEL_REPO / "kmod"),
                    "--out", str(self.work_dir / f"out_e_{cname}"),
                    "--baseline", "os4.0.5.0-pure",
                    "--strict-toolchain",
                ],
                env=env,
                check=False,
            )
            self.assertNotEqual(rext.returncode, 0, f"build-extmod.sh must reject {cname}")
            self.assertIn(expect_tag, rext.stderr, f"build-extmod.sh stderr mismatch for {cname}: {rext.stderr}")

    def test_09_p1_20_build_kernel_no_fuzzy_patch_fallback(self) -> None:
        bk_txt = BUILD_KERNEL.read_text(encoding="utf-8")
        self.assertNotIn("patch -d", bk_txt, "build-kernel.sh MUST NOT keep fuzzy patch fallback")

        ksrc = self._make_fake_kernel_src("ksrc_fuzzy_patch", commit="b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3")
        orig_txt = "line1\nline2\nline3\nTARGET_OLD\nline5\nline6\nline7\n"
        (ksrc / "ctx_target.txt").write_text(orig_txt, encoding="utf-8")

        # Patch with drifted outer context lines (GNU patch would fuzz-apply with fuzz=1, git apply MUST reject)
        fuzzy_patch = self.work_dir / "0001-fuzzy-context.patch"
        fuzzy_patch.write_text(
            "--- a/ctx_target.txt\n"
            "+++ b/ctx_target.txt\n"
            "@@ -1,7 +1,7 @@\n"
            " WRONG_LINE_1\n"
            " line2\n"
            " line3\n"
            "-TARGET_OLD\n"
            "+TARGET_NEW\n"
            " line5\n"
            " line6\n"
            " WRONG_LINE_7\n",
            encoding="utf-8",
        )
        pdir = self.work_dir / "fuzzy_pdir"
        pdir.mkdir(exist_ok=True)
        shutil.copy2(fuzzy_patch, pdir / "0001-fuzzy-context.patch")

        fuzzy_env = self.work_dir / "fuzzy_patch.env"
        fuzzy_env.write_text(
            "BASELINE_ID=test-fuzzy-patch\n"
            "KERNEL_VERSION=6.18.32\n"
            "SOURCE_COMMIT=b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3\n"
            "KMI_GENERATION=5\n"
            "PROFILE=hmos-opt4\n"
            "CONFIG=configs/6.18/dijun-os4.0.5.0.config\n"
            "FRAGMENTS=\"configs/6.18/fragments/hmos-opt4-v331.config\"\n"
            "WHITELIST=configs/6.18/ksym-whitelist-hmos-opt4.txt\n"
            "UTS_RELEASE=6.18.32-4k\n"
            "VERMAGIC=\"6.18.32-4k SMP preempt mod_unload modversions aarch64\"\n"
            f"PATCH_DIR_LIST=\"{pdir}\"\n",
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["CLANG_BIN"] = str(self.fake_bin)
        env["RUSTC"] = str(self.fake_bin / "rustc")
        env["RUST_LIB_SRC"] = str(self.work_dir / "fake_rust_src")
        env["BINDGEN"] = str(self.fake_bin / "bindgen")

        res = _run(
            [
                "bash", str(BUILD_KERNEL),
                "--source", str(ksrc),
                "--out", str(self.work_dir / "out_fuzzy"),
                "--baseline-env", str(fuzzy_env),
                "--apply-patches",
            ],
            env=env,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0, "build-kernel.sh MUST fail immediately on fuzzy context mismatch")
        self.assertIn("补丁严格匹配校验失败", res.stderr)
        self.assertEqual(
            (ksrc / "ctx_target.txt").read_text(encoding="utf-8"),
            orig_txt,
            "Target file must remain completely untouched after rejected patch",
        )

    def test_10_p1_23_b3_bidirectional_btf_rust_and_zero_pahole_guard(self) -> None:
        # 1. Unit-level bidirectional BTF/Rust checks in dijun_check_config_pahole
        def chk_pahole(cfg_text: str, min_ver: int, want_btf: int, want_rust: int, tag: str) -> subprocess.CompletedProcess[str]:
            cfg_file = self.work_dir / f"cfg_b3_{tag}.config"
            cfg_file.write_text(cfg_text, encoding="utf-8")
            return _run(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'source "{LIB_BASELINE}"; dijun_check_config_pahole "$1" "$2" "$3" "$4"',
                    "--", str(cfg_file), str(min_ver), str(want_btf), str(want_rust),
                ],
                check=False,
            )

        # Negative: want_rust=0 but .config has CONFIG_RUST=y -> MUST reject
        r_u_rust = chk_pahole(
            "CONFIG_DEBUG_INFO_BTF=y\nCONFIG_RUST=y\nCONFIG_PAHOLE_VERSION=131\n",
            124, 1, 0, "want_rust0_has1",
        )
        self.assertNotEqual(r_u_rust.returncode, 0, "dijun_check_config_pahole must reject unexpected CONFIG_RUST=y")
        self.assertIn("期望关闭 CONFIG_RUST", r_u_rust.stderr)

        # Negative: want_btf=0 but .config has CONFIG_DEBUG_INFO_BTF=y -> MUST reject
        r_u_btf = chk_pahole(
            "CONFIG_DEBUG_INFO_BTF=y\n# CONFIG_RUST is not set\nCONFIG_PAHOLE_VERSION=131\n",
            124, 0, 0, "want_btf0_has1",
        )
        self.assertNotEqual(r_u_btf.returncode, 0, "dijun_check_config_pahole must reject unexpected CONFIG_DEBUG_INFO_BTF=y")
        self.assertIn("期望关闭 CONFIG_DEBUG_INFO_BTF", r_u_btf.stderr)

        # Negative: forward direction still rejects silently disabled BTF / Rust
        r_u_btf_off = chk_pahole(
            "# CONFIG_DEBUG_INFO_BTF is not set\n# CONFIG_RUST is not set\nCONFIG_PAHOLE_VERSION=131\n",
            124, 1, 0, "want_btf1_has0",
        )
        self.assertNotEqual(r_u_btf_off.returncode, 0)
        self.assertIn("CONFIG_DEBUG_INFO_BTF", r_u_btf_off.stderr)

        r_u_rust_off = chk_pahole(
            "CONFIG_DEBUG_INFO_BTF=y\n# CONFIG_RUST is not set\nCONFIG_PAHOLE_VERSION=131\n",
            124, 1, 1, "want_rust1_has0",
        )
        self.assertNotEqual(r_u_rust_off.returncode, 0)
        self.assertIn("CONFIG_RUST", r_u_rust_off.stderr)

        # Positive: matching bidirectional combinations pass
        self.assertEqual(
            chk_pahole("# CONFIG_DEBUG_INFO_BTF is not set\n# CONFIG_RUST is not set\n", 124, 0, 0, "ok_00").returncode,
            0,
        )
        self.assertEqual(
            chk_pahole("CONFIG_DEBUG_INFO_BTF=y\n# CONFIG_RUST is not set\nCONFIG_PAHOLE_VERSION=131\n", 124, 1, 0, "ok_10").returncode,
            0,
        )
        self.assertEqual(
            chk_pahole("CONFIG_DEBUG_INFO_BTF=y\nCONFIG_RUST=y\nCONFIG_PAHOLE_VERSION=131\n", 124, 1, 1, "ok_11").returncode,
            0,
        )

        # 2. End-to-end build-extmod.sh cache-hit re-verification matrix
        ksrc = self._make_fake_kernel_src("ksrc_b3_matrix", commit="b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3")
        (ksrc / "scripts").mkdir(parents=True)
        fake_cfg_tool = ksrc / "scripts/config"
        fake_cfg_tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_cfg_tool.chmod(fake_cfg_tool.stat().st_mode | stat.S_IXUSR)

        fake_make_dir = self.work_dir / "fake_make_b3"
        fake_make_dir.mkdir(parents=True, exist_ok=True)
        fake_make = fake_make_dir / "make"
        fake_make.write_text("#!/bin/sh\necho 'FAKE_MAKE_INVOKED' >&2\nexit 99\n", encoding="utf-8")
        fake_make.chmod(fake_make.stat().st_mode | stat.S_IXUSR)

        pahole_131 = self._make_stub_tool(self.work_dir / "pahole_b3_131", "pahole", "v1.31")
        pahole_132 = self._make_stub_tool(self.work_dir / "pahole_b3_132", "pahole", "v1.32")
        pahole_broken = self._make_stub_tool(self.work_dir / "pahole_b3_zero", "pahole", "broken-no-ver")

        clang_ver = "Android (15323222, +pgo, based on r584948c) clang version 22.0.1"
        rustc_ver = "rustc 1.91.1.p3 (Android Rust Toolchain version 15551131-linux-x86)"
        bindgen_ver = "bindgen 0.73.2"
        frag_hmos = KERNEL_REPO / "configs/6.18/fragments/hmos-opt4-v331.config"
        wl_hmos = KERNEL_REPO / "configs/6.18/ksym-whitelist-hmos-opt4.txt"
        base_btf = KERNEL_REPO / "configs/6.18/dijun-os4.0.5.0.config"

        base_no_btf = self.work_dir / "base_b3_no_btf.config"
        base_no_btf.write_text(
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "# CONFIG_DEBUG_INFO_BTF is not set\n"
            "# CONFIG_RUST is not set\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            encoding="utf-8",
        )

        base_rust_only = self.work_dir / "base_b3_rust_only.config"
        base_rust_only.write_text(
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "# CONFIG_DEBUG_INFO_BTF is not set\n"
            "CONFIG_RUST=y\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            encoding="utf-8",
        )

        def write_env(name: str, cfg_path: pathlib.Path) -> pathlib.Path:
            p = self.work_dir / f"b3_{name}.env"
            p.write_text(
                f"BASELINE_ID=test-b3-{name}\n"
                "KERNEL_VERSION=6.18.32\n"
                "SOURCE_COMMIT=b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3\n"
                "KMI_GENERATION=5\n"
                "PROFILE=hmos-opt4\n"
                "CLANG_VERSION=r584948c\n"
                "CLANG_FULL=\"Android (15323222) clang 22.0.1\"\n"
                "RUST_VERSION=1.91.1.p3\n"
                "RUST_BUILD=15551131\n"
                "BINDGEN_VERSION=0.73.2\n"
                "PAHOLE_VERSION_MIN=124\n"
                f"CONFIG={cfg_path}\n"
                f"FRAGMENTS=\"{frag_hmos}\"\n"
                f"WHITELIST={wl_hmos}\n"
                "VMLINUX_SYMVERS=symvers/vmlinux-hmos-opt4-v331.symvers\n"
                "MODULE_LAYOUT_CRC=0x60801db3\n"
                "CONFIG_HZ=250\n"
                "CONFIG_LOCALVERSION=\"-4k\"\n"
                "CONFIG_LOCALVERSION_AUTO=n\n"
                "CONFIG_MODVERSIONS=y\n"
                "UTS_RELEASE=6.18.32-4k\n"
                "VERMAGIC=\"6.18.32-4k SMP preempt mod_unload modversions aarch64\"\n"
                "REQUIRED_KCONFIGS=\"CONFIG_HZ=250 CONFIG_ARM64_ERRATUM_3821522=y\"\n",
                encoding="utf-8",
            )
            return p

        env_btf = write_env("btf", base_btf)
        env_no_btf = write_env("nobtf", base_no_btf)
        env_rust_only = write_env("rustonly", base_rust_only)

        def run_cache_case(
            case_name: str,
            bl_env: pathlib.Path,
            bl_id: str,
            base_cfg: pathlib.Path,
            pahole_bin: pathlib.Path,
            pahole_ver: str,
            config_text: str,
            with_rust: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            prep_tag = _run(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'source "{LIB_BASELINE}"; '
                    f'dijun_compute_extmod_prep_tag "{ksrc}" "{bl_id}" "hmos-opt4" '
                    f'"{base_cfg}" "{wl_hmos}" "-4k" "6.18.32-4k" '
                    f'"CONFIG_HZ=250 CONFIG_ARM64_ERRATUM_3821522=y" "250" "124" "{pahole_ver}" '
                    f'"{clang_ver}" "{rustc_ver if with_rust else ""}" "{bindgen_ver if with_rust else ""}" '
                    f'"{"1" if with_rust else "0"}" "0" "{frag_hmos}"',
                ]
            ).stdout.strip()
            cache_dir = self.work_dir / f"cache_b3_{case_name}"
            if cache_dir.exists():
                shutil.rmtree(cache_dir)
            (cache_dir / "include/config").mkdir(parents=True)
            (cache_dir / ".prep_ok").write_text(prep_tag + "\n", encoding="utf-8")
            (cache_dir / ".config").write_text(config_text, encoding="utf-8")
            (cache_dir / "include/config/kernel.release").write_text("6.18.32-4k\n", encoding="utf-8")

            run_env = dict(os.environ)
            run_env["CLANG_BIN"] = str(self.fake_bin)
            run_env["PATH"] = f"{fake_make_dir}:{run_env.get('PATH', '')}"
            if with_rust:
                run_env["RUSTC"] = str(self.fake_bin / "rustc")
                run_env["RUST_LIB_SRC"] = str(self.work_dir / "fake_rust_src")
                run_env["BINDGEN"] = str(self.fake_bin / "bindgen")
            else:
                run_env.pop("RUSTC", None)
                run_env.pop("RUST_LIB_SRC", None)
                run_env.pop("BINDGEN", None)

            return _run(
                [
                    "bash", str(BUILD_EXTMOD),
                    "--kernel-src", str(ksrc),
                    "--mod-src", str(KERNEL_REPO / "kmod"),
                    "--out", str(self.work_dir / f"out_b3_{case_name}"),
                    "--baseline-env", str(bl_env),
                    "--pahole", str(pahole_bin),
                    "--prep-cache", str(cache_dir),
                ],
                env=run_env,
                check=False,
            )

        # Case 1: want_rust=0 (pure C mode) but cached .config has CONFIG_RUST=y -> MUST reject
        r_rust_leak = run_cache_case(
            "want_rust0_has_rust1",
            env_btf, "test-b3-btf", base_btf, pahole_131, "131",
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "CONFIG_RUST=y\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            with_rust=False,
        )
        self.assertNotEqual(r_rust_leak.returncode, 0)
        self.assertIn("复用准备缓存", r_rust_leak.stdout)
        self.assertIn("期望关闭 CONFIG_RUST", r_rust_leak.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_rust_leak.stderr)

        # Case 2: want_btf=0 but cached .config has CONFIG_DEBUG_INFO_BTF=y -> MUST reject
        r_btf_leak = run_cache_case(
            "want_btf0_has_btf1",
            env_no_btf, "test-b3-nobtf", base_no_btf, pahole_131, "131",
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "# CONFIG_RUST is not set\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            with_rust=False,
        )
        self.assertNotEqual(r_btf_leak.returncode, 0)
        self.assertIn("复用准备缓存", r_btf_leak.stdout)
        self.assertIn("期望关闭 CONFIG_DEBUG_INFO_BTF", r_btf_leak.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_btf_leak.stderr)

        # Positive control for want_btf=0, want_rust=0 even with PAHOLE_DETECTED_VER=0 -> MUST pass re-verify
        r_nobtf_ok = run_cache_case(
            "want_btf0_rust0_ok",
            env_no_btf, "test-b3-nobtf", base_no_btf, pahole_broken, "0",
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "# CONFIG_DEBUG_INFO_BTF is not set\n"
            "# CONFIG_RUST is not set\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            with_rust=False,
        )
        self.assertIn("复用准备缓存", r_nobtf_ok.stdout)
        self.assertIn("缓存命中配置一致性复核 PASS", r_nobtf_ok.stdout)
        self.assertIn("FAKE_MAKE_INVOKED", r_nobtf_ok.stderr)

        # Case 3a: want_btf=1, cached CONFIG_PAHOLE_VERSION=131, current PAHOLE_DETECTED_VER=0 -> MUST reject
        r_zero_ph_btf = run_cache_case(
            "want_btf1_pahole0",
            env_btf, "test-b3-btf", base_btf, pahole_broken, "0",
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "# CONFIG_RUST is not set\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            with_rust=False,
        )
        self.assertNotEqual(r_zero_ph_btf.returncode, 0)
        self.assertIn("复用准备缓存", r_zero_ph_btf.stdout)
        self.assertIn("未能探测到有效 PAHOLE_VERSION", r_zero_ph_btf.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_zero_ph_btf.stderr)

        # Case 3b: want_rust=1, cached CONFIG_PAHOLE_VERSION=131, current PAHOLE_DETECTED_VER=0 -> MUST reject
        r_zero_ph_rust = run_cache_case(
            "want_rust1_pahole0",
            env_rust_only, "test-b3-rustonly", base_rust_only, pahole_broken, "0",
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "# CONFIG_DEBUG_INFO_BTF is not set\n"
            "CONFIG_RUST=y\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            with_rust=True,
        )
        self.assertNotEqual(r_zero_ph_rust.returncode, 0)
        self.assertIn("复用准备缓存", r_zero_ph_rust.stdout)
        self.assertIn("未能探测到有效 PAHOLE_VERSION", r_zero_ph_rust.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_zero_ph_rust.stderr)

        # Case 4a: PAHOLE 131 (cached) vs 132 (current toolchain, both >= min) -> MUST reject
        r_ph_131_132 = run_cache_case(
            "pahole_131_vs_132",
            env_btf, "test-b3-btf", base_btf, pahole_132, "132",
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "# CONFIG_RUST is not set\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            with_rust=False,
        )
        self.assertNotEqual(r_ph_131_132.returncode, 0)
        self.assertIn("复用准备缓存", r_ph_131_132.stdout)
        self.assertIn("CONFIG_PAHOLE_VERSION='131' 与当前工具链 PAHOLE_VERSION='132' 不一致", r_ph_131_132.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_ph_131_132.stderr)

        # Case 4b: HZ 250 (expected) vs 100 (cached) -> MUST reject
        r_hz_250_100 = run_cache_case(
            "hz_250_vs_100",
            env_btf, "test-b3-btf", base_btf, pahole_131, "131",
            "CONFIG_HZ=100\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "# CONFIG_RUST is not set\n"
            "CONFIG_PAHOLE_VERSION=131\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n",
            with_rust=False,
        )
        self.assertNotEqual(r_hz_250_100.returncode, 0)
        self.assertIn("复用准备缓存", r_hz_250_100.stdout)
        self.assertIn("CONFIG_HZ 必须保持 250", r_hz_250_100.stderr)
        self.assertNotIn("FAKE_MAKE_INVOKED", r_hz_250_100.stderr)

    def test_p1_01_hmos_v338_full_table_symvers_gate(self) -> None:
        """P1-01: Default HMOS KMI baseline aligns to v338 (4,082 exports) with strict full-table gate."""
        kmi_check = KERNEL_REPO / "tools/kmi-check.py"
        if not kmi_check.is_file():
            _sdk_env = os.environ.get("GKI_SDK_TOOLS", "").strip()
            _sdk_cands = []
            if _sdk_env:
                _sdk_cands.append(pathlib.Path(_sdk_env))
            _sdk_cands.extend([
                KERNEL_REPO / ".gki-sdk/gki_porting_sdk/tools",
                KERNEL_REPO.parents[1] / "PaeoniaOS/gki-sdk/gki_porting_sdk/tools",
                KERNEL_REPO.parent / "gki-sdk/gki_porting_sdk/tools",
            ])
            for _cand in _sdk_cands:
                if (_cand / "kmi-check.py").is_file():
                    kmi_check = _cand / "kmi-check.py"
                    break
            else:
                try:
                    import gki_porting_sdk as _gki_sdk
                    _pkg_tool = pathlib.Path(_gki_sdk.__file__).resolve().parent / "tools/kmi-check.py"
                    if _pkg_tool.is_file():
                        kmi_check = _pkg_tool
                except ImportError:
                    pass
        v338_sym = KERNEL_REPO / "symvers/vmlinux-hmos-opt4-v338.symvers"
        v332_sym = KERNEL_REPO / "symvers/vmlinux-hmos-opt4-v332.symvers"
        pure_sym = KERNEL_REPO / "symvers/6.18.32-os4.0.5.0/vmlinux-pure.symvers"
        hmos_env = KERNEL_REPO / "configs/6.18/baselines/os4.0.5.0-hmos-opt4.env"

        self.assertTrue(v338_sym.is_file())
        env_txt = hmos_env.read_text(encoding="utf-8")
        self.assertIn("VMLINUX_SYMVERS=symvers/vmlinux-hmos-opt4-v338.symvers", env_txt)

        # Positive: full-table alignment against pure (3,642) & v332 (4,078) + 4 newly aligned exports
        for base_sym in (pure_sym, v332_sym):
            r_ok = _run(
                [
                    sys.executable, "-B", str(kmi_check),
                    "--stock-symvers", str(base_sym),
                    "--our-symvers", str(v338_sym),
                    "--strict-full-table",
                    "--expect-count", "4082",
                    "--require-symbol", "module_layout=0x60801db3",
                    "--require-symbol", "dijun_hmos_ipc_api_v2=0xcf4c0200",
                    "--require-symbol", "dijun_register_proc_sched_fops=0x17750956",
                    "--require-symbol", "dijun_unregister_proc_sched_fops=0xd272d446",
                    "--require-symbol", "init_ipc_ns=0xd7012f93",
                    "--require-symbol", "put_ipc_ns=0xcc4a9ee8",
                ],
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

        # Negative 1: missing 1 of the 4 v338 exports MUST fail closed
        v338_lines = v338_sym.read_text(encoding="utf-8").splitlines()
        missing_sym = self.work_dir / "v338_missing_one.symvers"
        missing_sym.write_text(
            "\n".join(ln for ln in v338_lines if "\tput_ipc_ns\t" not in ln) + "\n",
            encoding="utf-8",
        )
        r_miss = _run(
            [
                sys.executable, "-B", str(kmi_check),
                "--stock-symvers", str(v332_sym),
                "--our-symvers", str(missing_sym),
                "--strict-full-table",
                "--expect-count", "4082",
                "--require-symbol", "put_ipc_ns=0xcc4a9ee8",
            ],
            check=False,
        )
        self.assertNotEqual(r_miss.returncode, 0)
        self.assertIn("KMI_FULL_TABLE_GATE_FAIL", r_miss.stderr)
        self.assertIn("put_ipc_ns", r_miss.stderr)

        # Negative 2: single CRC drift in any of 4,078 baseline symbols MUST fail closed
        drifted_lines = []
        drifted_done = False
        for ln in v338_lines:
            if not drifted_done and "\tclear_page\t" in ln:
                drifted_lines.append(ln.replace("0x5ce70f36", "0xdeadbeef", 1))
                drifted_done = True
            else:
                drifted_lines.append(ln)
        self.assertTrue(drifted_done)
        drifted_sym = self.work_dir / "v338_crc_drift.symvers"
        drifted_sym.write_text("\n".join(drifted_lines) + "\n", encoding="utf-8")
        r_drift = _run(
            [
                sys.executable, "-B", str(kmi_check),
                "--stock-symvers", str(v332_sym),
                "--our-symvers", str(drifted_sym),
                "--strict-full-table",
                "--expect-count", "4082",
            ],
            check=False,
        )
        self.assertNotEqual(r_drift.returncode, 0)
        self.assertIn("crc_diff=1(clear_page)", r_drift.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
