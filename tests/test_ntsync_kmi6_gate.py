#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""Unit tests for Wave L4-K-OptB CONFIG_NTSYNC=m KMI-6 gate and repo contract."""
from __future__ import annotations

import importlib.util
import pathlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parent
GATE_PY = KERNEL_REPO / "tools" / "verify-ntsync-kmi6-gate.py"
LIB_BASELINE = KERNEL_REPO / "scripts" / "lib-baseline.sh"
BUILD_KERNEL = KERNEL_REPO / "scripts" / "build-kernel.sh"
ENV_67 = KERNEL_REPO / "configs" / "6.18" / "baselines" / "6.18-lts-hmos.env"
FRAG_NTSYNC = KERNEL_REPO / "configs" / "6.18" / "fragments" / "ntsync-module.config"
WL_FILE = KERNEL_REPO / "configs" / "6.18" / "ksym-whitelist-hmos-opt4.txt"


def _load_gate():
    spec = importlib.util.spec_from_file_location("verify_ntsync_kmi6_gate", GATE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_synthetic_ko(
    path: pathlib.Path,
    *,
    this_module_size: int = 0x680,
    versions: list[tuple[str, int]] | None = None,
    kcfi_syms: list[tuple[str, int]] | None = None,
    signed: bool = True,
    tail_garbage: bytes = b"",
) -> pathlib.Path:
    sec_payloads: list[tuple[str, int, bytes, int, int, int]] = []
    sec_payloads.append((".gnu.linkonce.this_module", 1, b"\x00" * this_module_size, 0, 0, 8))
    if versions is not None:
        buf = bytearray()
        for sym, crc in versions:
            buf.extend(struct.pack("<Q", crc))
            buf.extend(sym.encode("ascii").ljust(56, b"\x00"))
        sec_payloads.append(("__versions", 1, bytes(buf), 0, 0, 8))
    if kcfi_syms is not None:
        strtab = bytearray(b"\x00")
        symtab = bytearray(b"\x00" * 24)
        for sym, val in kcfi_syms:
            off = len(strtab)
            strtab.extend(sym.encode("ascii") + b"\x00")
            symtab.extend(struct.pack("<IBBHQQ", off, 0x10, 0, 0xFFF1, val, 0))
        strtab_idx = 1 + len(sec_payloads) + 1
        sec_payloads.append((".symtab", 2, bytes(symtab), strtab_idx, 24, 8))
        sec_payloads.append((".strtab", 3, bytes(strtab), 0, 0, 1))

    shstr = bytearray(b"\x00")
    offs = [0]
    for nm, *_ in sec_payloads:
        offs.append(len(shstr))
        shstr.extend(nm.encode("ascii") + b"\x00")
    shstr_off_name = len(shstr)
    shstr.extend(b".shstrtab\x00")

    all_secs = [
        (0, 0, b"", 0, 0, 0),
        *[
            (offs[i + 1], t, d, lk, es, al)
            for i, (_, t, d, lk, es, al) in enumerate(sec_payloads)
        ],
        (shstr_off_name, 3, bytes(shstr), 0, 0, 1),
    ]
    shstrndx = len(all_secs) - 1

    body = bytearray(64)
    shdrs = bytearray()
    for n_off, sh_type, data, sh_link, sh_entsize, align in all_secs:
        if sh_type == 0:
            shdrs.extend(struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            continue
        while len(body) % 8 != 0:
            body.append(0)
        sh_off = len(body)
        body.extend(data)
        shdrs.extend(
            struct.pack(
                "<IIQQQQIIQQ", n_off, sh_type, 0, 0, sh_off, len(data), sh_link, 0, align, sh_entsize
            )
        )
    while len(body) % 8 != 0:
        body.append(0)
    e_shoff = len(body)
    body.extend(shdrs)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        1,
        183,
        1,
        0,
        0,
        e_shoff,
        0,
        64,
        0,
        0,
        64,
        len(all_secs),
        shstrndx,
    )
    body[:64] = ehdr
    if signed:
        body.extend(b"~Module signature appended~\n")
    if tail_garbage:
        body.extend(tail_garbage)
    path.write_bytes(bytes(body))
    return path


class NtsyncKmi6GateTests(unittest.TestCase):
    work_dir: pathlib.Path
    gate: object

    @classmethod
    def setUpClass(cls) -> None:
        cls.gate = _load_gate()
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-ntsync-kmi6-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-ntsync-kmi6-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def _make_stub_tools(
        self,
        tag: str,
        undef_syms: list[str],
        vermagic: str,
        *,
        name: str = "ntsync",
        lic: str = "GPL",
        depends: str = "",
        sig_id: str = "PKCS#7",
        sig_hashalgo: str = "sha512",
    ) -> tuple[str, str]:
        d = self.work_dir / f"stubs_{tag}"
        d.mkdir(parents=True, exist_ok=True)
        nm_p = d / "nm"
        nm_lines = "\n".join(f"                 U {s}" for s in undef_syms)
        nm_p.write_text(f"#!/bin/sh\ncat <<'EOF'\n{nm_lines}\nEOF\n", encoding="utf-8")
        nm_p.chmod(nm_p.stat().st_mode | stat.S_IXUSR)
        mi_p = d / "modinfo"
        mi_p.write_text(
            "#!/bin/sh\ncat <<'EOF'\n"
            f"name:           {name}\n"
            f"license:        {lic}\n"
            f"depends:        {depends}\n"
            f"vermagic:       {vermagic}\n"
            f"sig_id:         {sig_id}\n"
            f"sig_hashalgo:   {sig_hashalgo}\n"
            "EOF\n",
            encoding="utf-8",
        )
        mi_p.chmod(mi_p.stat().st_mode | stat.S_IXUSR)
        return str(nm_p), str(mi_p)

    def test_01_repo_whitelist_standalone_and_config_wiring(self) -> None:
        wl_text = WL_FILE.read_text(encoding="utf-8")
        standalone = self.gate.check_whitelist_standalone(wl_text, expected_count=5096)
        self.assertTrue(standalone["passed"], standalone)
        self.assertEqual(
            standalone["approved_present"],
            ["do_timens_ktime_to_host", "init_time_ns", "schedule_hrtimeout_range_clock"],
        )

        # Verify delta contract purely offline without depending on private git commit SHAs
        approved = set(self.gate.APPROVED_NEW_EXPORTS)
        synthetic_base = "\n".join(ln for ln in wl_text.splitlines() if ln not in approved) + "\n"
        wl_res = self.gate.check_whitelist_delta(
            synthetic_base,
            wl_text,
            expected_base_count=5093,
            expected_new_count=5096,
        )
        self.assertTrue(wl_res["passed"], wl_res)
        self.assertEqual(
            wl_res["added"],
            ["do_timens_ktime_to_host", "init_time_ns", "schedule_hrtimeout_range_clock"],
        )
        self.assertEqual(wl_res["removed"], [])

        frag_res = self.gate.check_fragment_ntsync_module(FRAG_NTSYNC)
        self.assertTrue(frag_res["passed"], frag_res)

        env_res = self.gate.check_baseline_env(ENV_67)
        self.assertTrue(env_res["passed"], env_res)

        bk_txt = BUILD_KERNEL.read_text(encoding="utf-8")
        self.assertIn("drivers/android/binder/rust_binder.ko", bk_txt)
        self.assertIn("drivers/misc/ntsync.ko", bk_txt)
        self.assertIn("scripts/sign-file", bk_txt)
        self.assertIn("kcfi-ko-gate.py", bk_txt)
        self.assertIn("grep -q '^CONFIG_NTSYNC=m$' \"$OUT/.config\"", bk_txt)

        # Behavioral check on the missing-ntsync.ko fail-closed guard from build-kernel.sh
        fake_out = self.work_dir / "fake_out_missing_ntsync"
        fake_out.mkdir(exist_ok=True)
        (fake_out / ".config").write_text("CONFIG_NTSYNC=m\n", encoding="utf-8")
        r_guard = subprocess.run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'OUT="{fake_out}"; '
                'if grep -q \'^CONFIG_NTSYNC=m$\' "$OUT/.config" && [ ! -r "$OUT/drivers/misc/ntsync.ko" ]; then '
                'echo "MISSING_NTSYNC_KO" >&2; exit 1; fi',
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(r_guard.returncode, 0)
        self.assertIn("MISSING_NTSYNC_KO", r_guard.stderr)

    def test_02_pure_c_extmod_not_blocked_and_kernel_requires_ntsync_m(self) -> None:
        cfg_ext = self.work_dir / "extmod_pure_c.config"
        cfg_ext.write_text(
            "CONFIG_HZ=250\n"
            "CONFIG_ARM64_ERRATUM_3821522=y\n"
            "CONFIG_CGROUP_DEVICE=y\n"
            "CONFIG_POSIX_MQUEUE=y\n"
            "CONFIG_POSIX_MQUEUE_SYSCTL=y\n",
            encoding="utf-8",
        )
        r_ext = subprocess.run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{ENV_67}"; '
                'dijun_verify_required_kconfigs "$1" "$BL_REQUIRED_KCONFIGS" "$BL_BASELINE_ID"',
                "--", str(cfg_ext),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_ext.returncode, 0, r_ext.stderr)

        cfg_y = self.work_dir / "kernel_ntsync_y.config"
        cfg_y.write_text(
            "CONFIG_DIJUN_HMOS_ASHMEM_POST_MMAP_SET_NAME=y\nCONFIG_NTSYNC=y\n",
            encoding="utf-8",
        )
        r_y = subprocess.run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{ENV_67}"; '
                'dijun_verify_required_kconfigs "$1" "$BL_KERNEL_REQUIRED_KCONFIGS" "$BL_BASELINE_ID"',
                "--", str(cfg_y),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(r_y.returncode, 0, "KERNEL_REQUIRED_KCONFIGS must reject CONFIG_NTSYNC=y")
        self.assertIn("CONFIG_NTSYNC=m", r_y.stderr)

    def test_03_whitelist_and_fragment_negative_cases(self) -> None:
        base = "alpha\nbeta\ngamma\n"
        ok = "\n".join(sorted(["alpha", "beta", "gamma", *self.gate.APPROVED_NEW_EXPORTS])) + "\n"
        self.assertTrue(self.gate.check_whitelist_delta(base, ok)["passed"])

        # Negative: 4th forged symbol in whitelist
        extra = "\n".join(sorted(["alpha", "beta", "gamma", "forged_sym", *self.gate.APPROVED_NEW_EXPORTS])) + "\n"
        r_extra = self.gate.check_whitelist_delta(base, extra)
        self.assertFalse(r_extra["passed"])
        self.assertIn("forged_sym", str(r_extra["errors"]))

        # Negative: unsorted whitelist
        unsorted = "gamma\nalpha\nbeta\n" + "\n".join(self.gate.APPROVED_NEW_EXPORTS) + "\n"
        self.assertFalse(self.gate.check_whitelist_delta(base, unsorted)["passed"])

        # Negative: duplicate entry
        dup = ok + "alpha\n"
        self.assertFalse(self.gate.check_whitelist_delta(base, dup)["passed"])

        # Negative: missing one approved symbol (delta and standalone)
        missing = "\n".join(sorted(["alpha", "beta", "gamma", "init_time_ns", "do_timens_ktime_to_host"])) + "\n"
        self.assertFalse(self.gate.check_whitelist_delta(base, missing)["passed"])
        self.assertFalse(self.gate.check_whitelist_standalone(missing)["passed"])

        # Negative: CONFIG_NTSYNC=y fragment
        frag_y = self.work_dir / "bad_y.config"
        frag_y.write_text("CONFIG_NTSYNC=y\n", encoding="utf-8")
        self.assertFalse(self.gate.check_fragment_ntsync_module(frag_y)["passed"])

        frag_off = self.work_dir / "bad_off.config"
        frag_off.write_text("# CONFIG_NTSYNC is not set\n", encoding="utf-8")
        self.assertFalse(self.gate.check_fragment_ntsync_module(frag_off)["passed"])

        bad_env = self.work_dir / "bad_shared.env"
        bad_env.write_text(
            'FRAGMENTS="configs/6.18/fragments/ntsync-module.config"\n'
            'REQUIRED_KCONFIGS="CONFIG_NTSYNC=m"\n'
            'KERNEL_REQUIRED_KCONFIGS="CONFIG_NTSYNC=m"\n',
            encoding="utf-8",
        )
        self.assertFalse(self.gate.check_baseline_env(bad_env)["passed"])

    def test_04_symvers_namespace_delta_and_negative_matrix(self) -> None:
        sym_f = self.work_dir / "ns.symvers"
        sym_f.write_text(
            "0x52fccfcc\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\t\n"
            "0x9949bff5\tmisc_register\tvmlinux\tEXPORT_SYMBOL\tMY_NS\n",
            encoding="utf-8",
        )
        parsed, errs = self.gate.parse_symvers(sym_f)
        self.assertEqual(errs, [])
        self.assertEqual(parsed["module_layout"], ("0x52fccfcc", "vmlinux", "EXPORT_SYMBOL", ""))
        self.assertEqual(parsed["misc_register"], ("0x9949bff5", "vmlinux", "EXPORT_SYMBOL", "MY_NS"))

        base_map = {
            "module_layout": ("0x52fccfcc", "vmlinux", "EXPORT_SYMBOL", ""),
            "misc_register": ("0x9949bff5", "vmlinux", "EXPORT_SYMBOL", "MY_NS"),
        }
        p1_map = dict(base_map)
        p1_map["do_timens_ktime_to_host"] = ("0xa789b650", "vmlinux", "EXPORT_SYMBOL_GPL", "")
        p1_map["init_time_ns"] = ("0x5492849f", "vmlinux", "EXPORT_SYMBOL_GPL", "")
        p1_map["schedule_hrtimeout_range_clock"] = ("0x8616e24b", "vmlinux", "EXPORT_SYMBOL_GPL", "")

        self.assertTrue(
            self.gate.check_symvers_delta(
                base_map, p1_map, expected_base_count=2, expected_target_count=5
            )["passed"]
        )
        self.assertTrue(
            self.gate.check_symvers_exact_equal(p1_map, dict(p1_map), expected_count=5)["passed"]
        )

        # Negative (P1-1): existing symbol namespace drift in delta & pass1_vs_pass2 MUST fail
        ns_drift = dict(p1_map)
        ns_drift["misc_register"] = ("0x9949bff5", "vmlinux", "EXPORT_SYMBOL", "OTHER_NS")
        r_ns_delta = self.gate.check_symvers_delta(base_map, ns_drift)
        self.assertFalse(r_ns_delta["passed"])
        self.assertIn("changed symbols", str(r_ns_delta["errors"]))
        self.assertFalse(self.gate.check_symvers_exact_equal(p1_map, ns_drift)["passed"])

        # Negative (P1-1): approved new symbol carrying non-empty namespace MUST fail
        bad_new_ns = dict(p1_map)
        bad_new_ns["init_time_ns"] = ("0x5492849f", "vmlinux", "EXPORT_SYMBOL_GPL", "RESTRICTED_NS")
        r_new_ns = self.gate.check_symvers_delta(base_map, bad_new_ns)
        self.assertFalse(r_new_ns["passed"])
        self.assertIn("namespace='RESTRICTED_NS'", str(r_new_ns["errors"]))

        # Negative: forged 4th symbol MUST fail
        forged = dict(p1_map)
        forged["forged_fourth_symbol"] = ("0xdeadbeef", "vmlinux", "EXPORT_SYMBOL_GPL", "")
        r_forged = self.gate.check_symvers_delta(base_map, forged)
        self.assertFalse(r_forged["passed"])
        self.assertIn("forged_fourth_symbol", str(r_forged["errors"]))

        # Negative: tampered CRC on existing symbol MUST fail
        tampered = dict(p1_map)
        tampered["misc_register"] = ("0x11111111", "vmlinux", "EXPORT_SYMBOL", "MY_NS")
        r_crc = self.gate.check_symvers_delta(base_map, tampered)
        self.assertFalse(r_crc["passed"])
        self.assertIn("changed symbols", str(r_crc["errors"]))

        # Negative: tampered module_layout MUST fail
        bad_ml = dict(p1_map)
        bad_ml["module_layout"] = ("0xbadc0ffe", "vmlinux", "EXPORT_SYMBOL", "")
        self.assertFalse(self.gate.check_symvers_delta(base_map, bad_ml)["passed"])

        # Negative: deleted existing symbol MUST fail
        deleted = dict(p1_map)
        del deleted["misc_register"]
        self.assertFalse(self.gate.check_symvers_delta(base_map, deleted)["passed"])

        # Negative: wrong export type (non-GPL) or wrong owner MUST fail
        bad_exp = dict(p1_map)
        bad_exp["init_time_ns"] = ("0x5492849f", "vmlinux", "EXPORT_SYMBOL", "")
        self.assertFalse(self.gate.check_symvers_delta(base_map, bad_exp)["passed"])

        # Negative: Pass-1 vs Pass-2 single CRC drift MUST fail
        p2_drift = dict(p1_map)
        p2_drift["init_time_ns"] = ("0x12345678", "vmlinux", "EXPORT_SYMBOL_GPL", "")
        self.assertFalse(self.gate.check_symvers_exact_equal(p1_map, p2_drift)["passed"])

        # Negative: duplicate line in Module.symvers file MUST fail parser
        dup_file = self.work_dir / "dup.symvers"
        dup_file.write_text(
            "0x52fccfcc\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\t\n"
            "0x52fccfcc\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\t\n",
            encoding="utf-8",
        )
        _, dup_errs = self.gate.parse_symvers(dup_file)
        self.assertTrue(dup_errs)

    def test_05_ko_signature_tail_modversions_depends_and_owner_gate(self) -> None:
        symvers = {
            "module_layout": ("0x52fccfcc", "vmlinux", "EXPORT_SYMBOL", ""),
            "do_timens_ktime_to_host": ("0xa789b650", "vmlinux", "EXPORT_SYMBOL_GPL", ""),
            "init_time_ns": ("0x5492849f", "vmlinux", "EXPORT_SYMBOL_GPL", ""),
            "schedule_hrtimeout_range_clock": ("0x8616e24b", "vmlinux", "EXPORT_SYMBOL_GPL", ""),
        }
        undef = ["do_timens_ktime_to_host", "init_time_ns", "schedule_hrtimeout_range_clock"]
        vers_all = [
            ("module_layout", 0x52FCCFCC),
            ("do_timens_ktime_to_host", 0xA789B650),
            ("init_time_ns", 0x5492849F),
            ("schedule_hrtimeout_range_clock", 0x8616E24B),
        ]
        vermagic = self.gate.DEFAULT_EXPECTED_VERMAGIC
        nm_bin, mi_bin = self._make_stub_tools("ok", undef, vermagic)

        ko_ok = _build_synthetic_ko(self.work_dir / "ntsync_ok.ko", versions=vers_all, signed=True)
        res_ok = self.gate.check_ko_artifact(
            ko_ok,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_bin,
            modinfo_bin=mi_bin,
        )
        self.assertTrue(res_ok["passed"], res_ok)

        # Negative (P1-2): undef symbol missing from __versions CRC table MUST fail
        ko_miss_crc = _build_synthetic_ko(
            self.work_dir / "ntsync_miss_crc.ko",
            versions=[("module_layout", 0x52FCCFCC), ("do_timens_ktime_to_host", 0xA789B650)],
            signed=True,
        )
        res_miss_crc = self.gate.check_ko_artifact(
            ko_miss_crc,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_bin,
            modinfo_bin=mi_bin,
        )
        self.assertFalse(res_miss_crc["passed"])
        self.assertIn("missing from modversions", str(res_miss_crc["errors"]))

        # Negative (P1-2): non-empty modinfo depends MUST fail
        nm_dep, mi_dep = self._make_stub_tools("dep", undef, vermagic, depends="helper_mod")
        res_dep = self.gate.check_ko_artifact(
            ko_ok,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_dep,
            modinfo_bin=mi_dep,
        )
        self.assertFalse(res_dep["passed"])
        self.assertIn("modinfo depends='helper_mod'", str(res_dep["errors"]))

        # Negative (P1-2): undef symbol owned by non-vmlinux module MUST fail
        symvers_ext_owner = dict(symvers)
        symvers_ext_owner["init_time_ns"] = ("0x5492849f", "other_mod", "EXPORT_SYMBOL_GPL", "")
        res_owner = self.gate.check_ko_artifact(
            ko_ok,
            symvers_ext_owner,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_bin,
            modinfo_bin=mi_bin,
        )
        self.assertFalse(res_owner["passed"])
        self.assertIn("not owned by vmlinux", str(res_owner["errors"]))

        # Negative: unsigned .ko MUST fail
        ko_unsigned = _build_synthetic_ko(self.work_dir / "ntsync_unsigned.ko", versions=vers_all, signed=False)
        res_uns = self.gate.check_ko_artifact(
            ko_unsigned,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_bin,
            modinfo_bin=mi_bin,
        )
        self.assertFalse(res_uns["passed"])
        self.assertIn("NOT signed", str(res_uns["errors"]))

        # Negative (P1-3): signature magic not at file tail MUST fail
        ko_mid_magic = _build_synthetic_ko(
            self.work_dir / "ntsync_mid_magic.ko",
            versions=vers_all,
            signed=True,
            tail_garbage=b"TRAILING",
        )
        res_mid = self.gate.check_ko_artifact(
            ko_mid_magic,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_bin,
            modinfo_bin=mi_bin,
        )
        self.assertFalse(res_mid["passed"])
        self.assertIn("not at file tail", str(res_mid["errors"]))

        # Negative (P1-3): sig_hashalgo sha1 MUST fail
        nm_sha1, mi_sha1 = self._make_stub_tools("sha1", undef, vermagic, sig_hashalgo="sha1")
        res_sha1 = self.gate.check_ko_artifact(
            ko_ok,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_sha1,
            modinfo_bin=mi_sha1,
        )
        self.assertFalse(res_sha1["passed"])
        self.assertIn("sig_hashalgo='sha1'", str(res_sha1["errors"]))

        # Negative (P1-3): non-PKCS#7 sig_id MUST fail
        nm_sigid, mi_sigid = self._make_stub_tools("sigid", undef, vermagic, sig_id="RSA")
        res_sigid = self.gate.check_ko_artifact(
            ko_ok,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_sigid,
            modinfo_bin=mi_sigid,
        )
        self.assertFalse(res_sigid["passed"])
        self.assertIn("sig_id='RSA'", str(res_sigid["errors"]))

        # Negative: wrong vermagic MUST fail
        nm_bad, mi_bad = self._make_stub_tools("vm", undef, "6.18.32-4k SMP preempt mod_unload modversions aarch64")
        res_vm = self.gate.check_ko_artifact(
            ko_ok,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_bad,
            modinfo_bin=mi_bad,
        )
        self.assertFalse(res_vm["passed"])
        self.assertIn("vermagic", str(res_vm["errors"]))

        # Negative: mismatched __versions CRC MUST fail
        ko_bad_crc = _build_synthetic_ko(
            self.work_dir / "ntsync_bad_crc.ko",
            versions=[
                ("module_layout", 0x52FCCFCC),
                ("do_timens_ktime_to_host", 0xDEADBEEF),
                ("init_time_ns", 0x5492849F),
                ("schedule_hrtimeout_range_clock", 0x8616E24B),
            ],
            signed=True,
        )
        res_bad_crc = self.gate.check_ko_artifact(
            ko_bad_crc,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            nm_bin=nm_bin,
            modinfo_bin=mi_bin,
        )
        self.assertFalse(res_bad_crc["passed"])
        self.assertIn("CRC mismatch", str(res_bad_crc["errors"]))

    def test_06_cli_isolated_symvers_and_vmlinux_kcfi_fail_closed(self) -> None:
        sym_f = self.work_dir / "solo.symvers"
        sym_f.write_text(
            "0x52fccfcc\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\t\n",
            encoding="utf-8",
        )
        # Default CLI works standalone without hardcoding private git SHA
        r_default = subprocess.run(
            ["python3", "-B", str(GATE_PY), "--repo-root", str(KERNEL_REPO)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_default.returncode, 0, r_default.stderr)
        self.assertIn("[PASS] whitelist_standalone", r_default.stdout)

        # Explicit missing git ref MUST fail closed
        r_bad_ref = subprocess.run(
            [
                "python3", "-B", str(GATE_PY),
                "--repo-root", str(KERNEL_REPO),
                "--base-wl-git-ref", "nonexistent-ref-xyz-12345",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(r_bad_ref.returncode, 0)

        # Isolated single symvers arg MUST fail closed
        for flag in ("--baseline-symvers", "--pass1-symvers", "--pass2-symvers"):
            r_solo = subprocess.run(
                ["python3", "-B", str(GATE_PY), "--repo-root", str(KERNEL_REPO), flag, str(sym_f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_solo.returncode, 0, f"{flag} alone must fail")
            self.assertIn("isolated symvers argument", r_solo.stderr)

        # Empty vmlinux_kcfi & missing KCFI typeid on ntsync.ko MUST fail closed
        symvers = {
            "module_layout": ("0x52fccfcc", "vmlinux", "EXPORT_SYMBOL", ""),
            "do_timens_ktime_to_host": ("0xa789b650", "vmlinux", "EXPORT_SYMBOL_GPL", ""),
            "init_time_ns": ("0x5492849f", "vmlinux", "EXPORT_SYMBOL_GPL", ""),
            "schedule_hrtimeout_range_clock": ("0x8616e24b", "vmlinux", "EXPORT_SYMBOL_GPL", ""),
        }
        undef = ["do_timens_ktime_to_host", "init_time_ns", "schedule_hrtimeout_range_clock"]
        vers_all = [
            ("module_layout", 0x52FCCFCC),
            ("do_timens_ktime_to_host", 0xA789B650),
            ("init_time_ns", 0x5492849F),
            ("schedule_hrtimeout_range_clock", 0x8616E24B),
        ]
        vermagic = self.gate.DEFAULT_EXPECTED_VERMAGIC
        nm_bin, mi_bin = self._make_stub_tools("kcfi", undef, vermagic)
        ko_kcfi = _build_synthetic_ko(
            self.work_dir / "ntsync_kcfi.ko",
            versions=vers_all,
            kcfi_syms=[("__kcfi_typeid_compat_ptr_ioctl", 0x12345678)],
            signed=True,
        )
        fake_kcfi_mod = self.gate._load_kcfi_gate_module()

        fake_vm_path = self.work_dir / "fake_vmlinux"
        fake_vm_path.write_bytes(b"")

        # Empty vmlinux KCFI map -> FAIL
        with mock.patch.object(self.gate, "_load_kcfi_gate_module", return_value=fake_kcfi_mod):
            with mock.patch.object(fake_kcfi_mod, "load_vmlinux_kcfi", return_value={}):
                res_empty_vm = self.gate.check_ko_artifact(
                    ko_kcfi,
                    symvers,
                    expected_name="ntsync",
                    expected_license="GPL",
                    expected_vermagic=vermagic,
                    expected_depends="",
                    expected_undef_count=3,
                    require_signed=True,
                    require_vmlinux_owner=True,
                    require_all_kcfi_in_vmlinux=True,
                    vmlinux_path=fake_vm_path,
                    nm_bin=nm_bin,
                    modinfo_bin=mi_bin,
                )
        self.assertFalse(res_empty_vm["passed"])
        self.assertIn("0 __kcfi_typeid_* symbols", str(res_empty_vm["errors"]))

        # Non-empty vmlinux KCFI map missing ntsync's typeid -> FAIL for ntsync
        with mock.patch.object(self.gate, "_load_kcfi_gate_module", return_value=fake_kcfi_mod):
            with mock.patch.object(
                fake_kcfi_mod,
                "load_vmlinux_kcfi",
                return_value={"__kcfi_typeid_other_sym": "0xabcdef01"},
            ):
                res_miss_kcfi = self.gate.check_ko_artifact(
                    ko_kcfi,
                    symvers,
                    expected_name="ntsync",
                    expected_license="GPL",
                    expected_vermagic=vermagic,
                    expected_depends="",
                    expected_undef_count=3,
                    require_signed=True,
                    require_vmlinux_owner=True,
                    require_all_kcfi_in_vmlinux=True,
                    vmlinux_path=fake_vm_path,
                    nm_bin=nm_bin,
                    modinfo_bin=mi_bin,
                )
        self.assertFalse(res_miss_kcfi["passed"])
        self.assertIn("KCFI typeid missing from vmlinux", str(res_miss_kcfi["errors"]))

        # Opus P1-1: require_all_kcfi_in_vmlinux=True with vmlinux_path=None MUST fail closed
        res_no_vm = self.gate.check_ko_artifact(
            ko_kcfi,
            symvers,
            expected_name="ntsync",
            expected_license="GPL",
            expected_vermagic=vermagic,
            expected_depends="",
            expected_undef_count=3,
            require_signed=True,
            require_vmlinux_owner=True,
            require_all_kcfi_in_vmlinux=True,
            vmlinux_path=None,
            nm_bin=nm_bin,
            modinfo_bin=mi_bin,
        )
        self.assertFalse(res_no_vm["passed"])
        self.assertIn("--vmlinux is required", str(res_no_vm["errors"]))

        # Opus P1-1: CLI passing --ntsync-ko without --vmlinux MUST return non-zero
        sym_p2 = self.work_dir / "pair_p2.symvers"
        sym_p2.write_text(
            "0x52fccfcc\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\t\n"
            "0xa789b650\tdo_timens_ktime_to_host\tvmlinux\tEXPORT_SYMBOL_GPL\t\n"
            "0x5492849f\tinit_time_ns\tvmlinux\tEXPORT_SYMBOL_GPL\t\n"
            "0x8616e24b\tschedule_hrtimeout_range_clock\tvmlinux\tEXPORT_SYMBOL_GPL\t\n",
            encoding="utf-8",
        )
        r_no_vm_cli = subprocess.run(
            [
                "python3", "-B", str(GATE_PY),
                "--repo-root", str(KERNEL_REPO),
                "--pass1-symvers", str(sym_p2),
                "--pass2-symvers", str(sym_p2),
                "--ntsync-ko", str(ko_kcfi),
                "--expected-new-symvers-count", "4",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(r_no_vm_cli.returncode, 0)
        self.assertIn("--ntsync-ko requires --vmlinux", r_no_vm_cli.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
