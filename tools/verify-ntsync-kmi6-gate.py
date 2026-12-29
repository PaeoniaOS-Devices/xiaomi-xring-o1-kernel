#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""Offline KMI-6 & module integrity regression gate for CONFIG_NTSYNC=m (Wave L4-K-OptB).

Checks:
  1. ksym-whitelist-hmos-opt4.txt is strictly sorted, unique, clean, and has the
     exact +3 / -0 delta over the baseline whitelist:
       - do_timens_ktime_to_host
       - init_time_ns
       - schedule_hrtimeout_range_clock
  2. configs/6.18/fragments/ntsync-module.config declares CONFIG_NTSYNC=m only
     (never =y), and 6.18-lts-hmos.env wires it into FRAGMENTS and
     KERNEL_REQUIRED_KCONFIGS without leaking into shared REQUIRED_KCONFIGS.
  3. Module.symvers delta:
       - baseline -> Pass-1: exact +3 / -0 / ~0, all 3 new
         symbols are vmlinux EXPORT_SYMBOL_GPL with non-zero CRC, and
         module_layout matches 0x52fccfcc.
       - Pass-1 vs Pass-2 ThinLTO (default 4,108 on 6.18.70-4k): 100% identical
         after sorting.
  4. Optional .ko checks (ntsync.ko / rust_binder.ko):
       - kcfi-ko-gate (this_module=0x680, got_relocs=0, weak_undef=0, signed=1)
       - optional vmlinux __kcfi_typeid_* cross-check
       - modinfo vermagic, name, and license checks
       - llvm-nm -u undefined symbols 100% closed in Pass-2 Module.symvers
       - ELF __versions / __version_ext_* CRC values 100% match Pass-2 Module.symvers
         (including module_layout)
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
from typing import Any

sys.dont_write_bytecode = True

APPROVED_NEW_EXPORTS = (
    "do_timens_ktime_to_host",
    "init_time_ns",
    "schedule_hrtimeout_range_clock",
)
DEFAULT_MODULE_LAYOUT_CRC = 0x52FCCFCC
DEFAULT_EXPECTED_VERMAGIC = "6.18.70-4k SMP preempt mod_unload modversions aarch64"
DEFAULT_FRAGMENT_REL = "configs/6.18/fragments/ntsync-module.config"
DEFAULT_BASE_WL_COUNT = 5093
DEFAULT_NEW_WL_COUNT = 5096
DEFAULT_BASE_SYMVERS_COUNT = 4105
DEFAULT_NEW_SYMVERS_COUNT = 4108
MODULE_SIG_MAGIC = b"~Module signature appended~\n"

SYM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HEX_CRC_RE = re.compile(r"^0[xX][0-9a-fA-F]{1,8}$")

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
def _resolve_kcfi_gate_path() -> pathlib.Path:
    import os as _os
    _local = REPO_ROOT / "tools" / "kcfi-ko-gate.py"
    if _local.is_file():
        return _local
    _sdk_env = _os.environ.get("GKI_SDK_TOOLS", "").strip()
    _cands: list[pathlib.Path] = []
    if _sdk_env:
        _cands.append(pathlib.Path(_sdk_env))
    _cands.append(REPO_ROOT / ".gki-sdk" / "gki_porting_sdk" / "tools")
    if len(REPO_ROOT.parents) > 1:
        _cands.append(REPO_ROOT.parents[1] / "PaeoniaOS" / "gki-sdk" / "gki_porting_sdk" / "tools")
    _cands.append(REPO_ROOT.parent / "gki-sdk" / "gki_porting_sdk" / "tools")
    for _cand in _cands:
        if (_cand / "kcfi-ko-gate.py").is_file():
            return _cand / "kcfi-ko-gate.py"
    try:
        import gki_porting_sdk as _gki_sdk
        _pkg_tool = pathlib.Path(_gki_sdk.__file__).resolve().parent / "tools" / "kcfi-ko-gate.py"
        if _pkg_tool.is_file():
            return _pkg_tool
    except ImportError:
        pass
    return _local


KCFI_GATE_PATH = _resolve_kcfi_gate_path()


def _load_kcfi_gate_module() -> Any:
    spec = importlib.util.spec_from_file_location("kcfi_ko_gate", KCFI_GATE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load {KCFI_GATE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_whitelist_text(text: str, label: str) -> tuple[list[str], list[str]]:
    """Validate whitelist syntax, uniqueness, and ASCII sort order."""
    errors: list[str] = []
    lines = text.splitlines()
    if not lines:
        return [], [f"{label}: whitelist is empty"]

    seen: set[str] = set()
    dups: list[str] = []
    for idx, line in enumerate(lines, 1):
        if not line or line != line.strip() or line.startswith("#"):
            errors.append(f"{label}:{idx}: invalid blank/comment/padded line: {line!r}")
            continue
        if not SYM_RE.match(line):
            errors.append(f"{label}:{idx}: invalid symbol name: {line!r}")
            continue
        if line in seen:
            dups.append(line)
        seen.add(line)
    if dups:
        errors.append(f"{label}: duplicate symbols ({len(dups)}): {sorted(set(dups))[:10]}")
    if lines != sorted(lines):
        for i in range(len(lines) - 1):
            if lines[i] > lines[i + 1]:
                errors.append(
                    f"{label}: not ASCII-sorted at line {i + 1}: {lines[i]!r} > {lines[i + 1]!r}"
                )
                break
    return lines, errors


def check_whitelist_delta(
    base_text: str,
    new_text: str,
    *,
    approved: tuple[str, ...] = APPROVED_NEW_EXPORTS,
    expected_base_count: int | None = None,
    expected_new_count: int | None = None,
) -> dict[str, Any]:
    base_lines, base_errs = parse_whitelist_text(base_text, "base_whitelist")
    new_lines, new_errs = parse_whitelist_text(new_text, "new_whitelist")
    errors = base_errs + new_errs

    if expected_base_count is not None and len(base_lines) != expected_base_count:
        errors.append(
            f"base_whitelist line count {len(base_lines)} != expected {expected_base_count}"
        )
    if expected_new_count is not None and len(new_lines) != expected_new_count:
        errors.append(
            f"new_whitelist line count {len(new_lines)} != expected {expected_new_count}"
        )

    base_set = set(base_lines)
    new_set = set(new_lines)
    added = sorted(new_set - base_set)
    removed = sorted(base_set - new_set)
    expected_added = sorted(approved)

    if removed:
        errors.append(f"whitelist removed symbols ({len(removed)}): {removed}")
    if added != expected_added:
        errors.append(f"whitelist added symbols mismatch: got={added} expected={expected_added}")

    return {
        "check": "whitelist_delta",
        "base_count": len(base_lines),
        "new_count": len(new_lines),
        "added": added,
        "removed": removed,
        "errors": errors,
        "passed": len(errors) == 0,
    }


def check_whitelist_standalone(
    text: str,
    *,
    approved: tuple[str, ...] = APPROVED_NEW_EXPORTS,
    expected_count: int | None = None,
) -> dict[str, Any]:
    lines, errors = parse_whitelist_text(text, "whitelist")
    if expected_count is not None and len(lines) != expected_count:
        errors.append(f"whitelist line count {len(lines)} != expected {expected_count}")
    sym_set = set(lines)
    missing = sorted(s for s in approved if s not in sym_set)
    if missing:
        errors.append(f"whitelist missing approved exports: {missing}")
    return {
        "check": "whitelist_standalone",
        "count": len(lines),
        "approved_present": sorted(s for s in approved if s in sym_set),
        "missing": missing,
        "errors": errors,
        "passed": len(errors) == 0,
    }


def check_fragment_ntsync_module(path: pathlib.Path) -> dict[str, Any]:
    errors: list[str] = []
    if not path.is_file():
        return {
            "check": "ntsync_fragment",
            "path": str(path),
            "errors": [f"missing fragment: {path}"],
            "passed": False,
        }
    lines = path.read_text(encoding="utf-8").splitlines()
    assignments: list[str] = []
    for idx, raw in enumerate(lines, 1):
        ln = raw.strip()
        if not ln:
            continue
        if ln.startswith("#"):
            if "CONFIG_NTSYNC is not set" in ln:
                errors.append(f"{path}:{idx}: forbids '# CONFIG_NTSYNC is not set'")
            continue
        assignments.append(ln)
    if assignments != ["CONFIG_NTSYNC=m"]:
        errors.append(
            f"{path}: fragment must declare exactly ['CONFIG_NTSYNC=m'], got {assignments}"
        )
    return {
        "check": "ntsync_fragment",
        "path": str(path),
        "assignments": assignments,
        "errors": errors,
        "passed": len(errors) == 0,
    }


def _parse_env_assignments(env_path: pathlib.Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        key, val = ln.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        vals[key] = val
    return vals


def check_baseline_env(
    env_path: pathlib.Path,
    *,
    fragment_rel: str = DEFAULT_FRAGMENT_REL,
) -> dict[str, Any]:
    errors: list[str] = []
    if not env_path.is_file():
        return {
            "check": "baseline_env",
            "path": str(env_path),
            "errors": [f"missing baseline env: {env_path}"],
            "passed": False,
        }
    vals = _parse_env_assignments(env_path)
    fragments = shlex.split(vals.get("FRAGMENTS", ""))
    req_kconfigs = shlex.split(vals.get("REQUIRED_KCONFIGS", ""))
    kern_req_kconfigs = shlex.split(vals.get("KERNEL_REQUIRED_KCONFIGS", ""))

    if fragment_rel not in fragments:
        errors.append(f"{env_path}: FRAGMENTS missing {fragment_rel!r}: {fragments}")
    if any(tok.startswith("CONFIG_NTSYNC=") for tok in req_kconfigs):
        errors.append(
            f"{env_path}: CONFIG_NTSYNC must not be placed in shared REQUIRED_KCONFIGS: {req_kconfigs}"
        )
    if "CONFIG_NTSYNC=m" not in kern_req_kconfigs:
        errors.append(
            f"{env_path}: KERNEL_REQUIRED_KCONFIGS missing 'CONFIG_NTSYNC=m': {kern_req_kconfigs}"
        )
    if "CONFIG_NTSYNC=y" in kern_req_kconfigs or "CONFIG_NTSYNC=n" in kern_req_kconfigs:
        errors.append(
            f"{env_path}: KERNEL_REQUIRED_KCONFIGS contains contradictory CONFIG_NTSYNC entry: {kern_req_kconfigs}"
        )

    return {
        "check": "baseline_env",
        "path": str(env_path),
        "fragments": fragments,
        "kernel_required_kconfigs": kern_req_kconfigs,
        "errors": errors,
        "passed": len(errors) == 0,
    }


def check_dot_config_ntsync(config_path: pathlib.Path) -> dict[str, Any]:
    errors: list[str] = []
    if not config_path.is_file():
        return {
            "check": "dot_config_ntsync",
            "path": str(config_path),
            "errors": [f"missing .config: {config_path}"],
            "passed": False,
        }
    hits: list[str] = []
    for raw in config_path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw.strip()
        if ln.startswith("CONFIG_NTSYNC=") or ln == "# CONFIG_NTSYNC is not set":
            hits.append(ln)
    if hits != ["CONFIG_NTSYNC=m"]:
        errors.append(f"{config_path}: expected exact ['CONFIG_NTSYNC=m'], got {hits}")
    return {
        "check": "dot_config_ntsync",
        "path": str(config_path),
        "entries": hits,
        "errors": errors,
        "passed": len(errors) == 0,
    }


def parse_symvers(path: pathlib.Path) -> tuple[dict[str, tuple[str, str, str, str]], list[str]]:
    """Parse Module.symvers into {symbol: (crc_0x8hex, module, export_type, namespace)}."""
    errors: list[str] = []
    if not path.is_file():
        return {}, [f"missing Module.symvers: {path}"]
    out: dict[str, tuple[str, str, str, str]] = {}
    dups: list[str] = []
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        return {}, [f"{path}: empty Module.symvers"]
    for idx, raw in enumerate(raw_lines, 1):
        if not raw.strip():
            errors.append(f"{path}:{idx}: unexpected blank line")
            continue
        cols = raw.split("\t") if "\t" in raw else raw.split()
        if len(cols) < 3 or len(cols) > 5:
            errors.append(f"{path}:{idx}: invalid column count ({len(cols)}): {raw!r}")
            continue
        crc_raw, sym, mod_name = cols[0].strip(), cols[1].strip(), cols[2].strip()
        exp_type = cols[3].strip() if len(cols) >= 4 else ""
        namespace = cols[4].strip() if len(cols) >= 5 else ""
        if not HEX_CRC_RE.match(crc_raw):
            errors.append(f"{path}:{idx}: invalid CRC {crc_raw!r}")
            continue
        if not SYM_RE.match(sym):
            errors.append(f"{path}:{idx}: invalid symbol {sym!r}")
            continue
        crc_norm = f"0x{int(crc_raw, 16):08x}"
        if sym in out:
            dups.append(sym)
        out[sym] = (crc_norm, mod_name, exp_type, namespace)
    if dups:
        errors.append(f"{path}: duplicate symbols ({len(dups)}): {sorted(set(dups))[:10]}")
    return out, errors


def check_symvers_delta(
    base_map: dict[str, tuple[str, str, str, str]],
    target_map: dict[str, tuple[str, str, str, str]],
    *,
    label: str = "baseline_vs_target",
    approved: tuple[str, ...] = APPROVED_NEW_EXPORTS,
    expected_module_layout: int = DEFAULT_MODULE_LAYOUT_CRC,
    expected_base_count: int | None = None,
    expected_target_count: int | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    if expected_base_count is not None and len(base_map) != expected_base_count:
        errors.append(f"{label}: baseline count {len(base_map)} != expected {expected_base_count}")
    if expected_target_count is not None and len(target_map) != expected_target_count:
        errors.append(
            f"{label}: target count {len(target_map)} != expected {expected_target_count}"
        )

    expected_ml = f"0x{expected_module_layout:08x}"
    for side, smap in (("baseline", base_map), ("target", target_map)):
        if "module_layout" not in smap:
            errors.append(f"{label}: {side} missing module_layout")
        elif smap["module_layout"][0] != expected_ml:
            errors.append(
                f"{label}: {side} module_layout={smap['module_layout'][0]} != {expected_ml}"
            )

    added = sorted(target_map.keys() - base_map.keys())
    removed = sorted(base_map.keys() - target_map.keys())
    changed: list[dict[str, Any]] = []
    for sym in sorted(base_map.keys() & target_map.keys()):
        if base_map[sym] != target_map[sym]:
            changed.append(
                {"symbol": sym, "base": list(base_map[sym]), "target": list(target_map[sym])}
            )

    expected_added = sorted(approved)
    if removed:
        errors.append(f"{label}: removed symbols ({len(removed)}): {removed[:10]}")
    if changed:
        errors.append(f"{label}: changed symbols ({len(changed)}): {changed[:10]}")
    if added != expected_added:
        errors.append(f"{label}: added symbols mismatch: got={added} expected={expected_added}")

    new_details: dict[str, list[str]] = {}
    for sym in added:
        crc_norm, mod_name, exp_type, namespace = target_map[sym]
        new_details[sym] = [crc_norm, mod_name, exp_type, namespace]
        if sym in expected_added:
            if crc_norm == "0x00000000":
                errors.append(f"{label}: approved symbol {sym} has zero CRC")
            if mod_name != "vmlinux":
                errors.append(f"{label}: approved symbol {sym} owner={mod_name!r} != 'vmlinux'")
            if exp_type != "EXPORT_SYMBOL_GPL":
                errors.append(
                    f"{label}: approved symbol {sym} export_type={exp_type!r} != 'EXPORT_SYMBOL_GPL'"
                )
            if namespace != "":
                errors.append(
                    f"{label}: approved symbol {sym} namespace={namespace!r} != ''"
                )

    return {
        "check": label,
        "base_count": len(base_map),
        "target_count": len(target_map),
        "added": added,
        "added_details": new_details,
        "removed": removed,
        "changed": changed,
        "module_layout": target_map.get("module_layout", ("MISSING", "", "", ""))[0],
        "errors": errors,
        "passed": len(errors) == 0,
    }


def check_symvers_exact_equal(
    pass1_map: dict[str, tuple[str, str, str, str]],
    pass2_map: dict[str, tuple[str, str, str, str]],
    *,
    expected_count: int | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    if expected_count is not None:
        if len(pass1_map) != expected_count:
            errors.append(f"pass1_vs_pass2: pass1 count {len(pass1_map)} != {expected_count}")
        if len(pass2_map) != expected_count:
            errors.append(f"pass1_vs_pass2: pass2 count {len(pass2_map)} != {expected_count}")
    added = sorted(pass2_map.keys() - pass1_map.keys())
    removed = sorted(pass1_map.keys() - pass2_map.keys())
    changed = [
        {"symbol": sym, "pass1": list(pass1_map[sym]), "pass2": list(pass2_map[sym])}
        for sym in sorted(pass1_map.keys() & pass2_map.keys())
        if pass1_map[sym] != pass2_map[sym]
    ]
    if added:
        errors.append(f"pass1_vs_pass2: added in pass2 ({len(added)}): {added[:10]}")
    if removed:
        errors.append(f"pass1_vs_pass2: removed in pass2 ({len(removed)}): {removed[:10]}")
    if changed:
        errors.append(f"pass1_vs_pass2: changed in pass2 ({len(changed)}): {changed[:10]}")
    return {
        "check": "pass1_vs_pass2_symvers",
        "pass1_count": len(pass1_map),
        "pass2_count": len(pass2_map),
        "added": added,
        "removed": removed,
        "changed": changed,
        "errors": errors,
        "passed": len(errors) == 0,
    }


def _cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\x00", off)
    raw = buf[off:] if end < 0 else buf[off:end]
    return raw.decode("utf-8", errors="replace")


def parse_ko_modversions(ko_path: pathlib.Path) -> dict[str, int]:
    """Parse __versions and optional __version_ext_{crcs,names} from ELF64 LE .ko."""
    blob = ko_path.read_bytes()
    if len(blob) < 64 or blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1:
        raise ValueError(f"not a valid ELF64 LE file: {ko_path}")
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    if e_shnum == 0 or e_shstrndx >= e_shnum or e_shoff + e_shnum * e_shentsize > len(blob):
        raise ValueError(f"corrupt ELF section header table: {ko_path}")
    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", blob, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off, shstr_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    if shstr_off + shstr_sz > len(blob):
        raise ValueError(f"corrupt .shstrtab bounds: {ko_path}")
    shstr = blob[shstr_off : shstr_off + shstr_sz]

    sections: dict[str, bytes] = {}
    for sh in shdrs:
        if sh[1] == 0:
            continue
        name = _cstr(shstr, sh[0])
        if name in ("__versions", "__version_ext_crcs", "__version_ext_names"):
            off, sz = sh[4], sh[5]
            if off + sz > len(blob):
                raise ValueError(f"section {name} out of bounds in {ko_path}")
            sections[name] = blob[off : off + sz]

    imports: dict[str, int] = {}
    if "__versions" in sections:
        data = sections["__versions"]
        if len(data) % 64 != 0:
            raise ValueError(f"__versions size {len(data)} not multiple of 64 in {ko_path}")
        for pos in range(0, len(data), 64):
            crc = struct.unpack_from("<Q", data, pos)[0] & 0xFFFFFFFF
            name_raw = data[pos + 8 : pos + 64]
            nul = name_raw.find(b"\x00")
            if nul < 0:
                raise ValueError(f"unterminated symbol name in __versions at {pos} in {ko_path}")
            sym = name_raw[:nul].decode("ascii")
            if not sym:
                raise ValueError(f"empty symbol name in __versions at {pos} in {ko_path}")
            if sym in imports and imports[sym] != crc:
                raise ValueError(f"CRC conflict in __versions for {sym}: {ko_path}")
            imports[sym] = crc

    has_ext_crcs = "__version_ext_crcs" in sections
    has_ext_names = "__version_ext_names" in sections
    if has_ext_crcs != has_ext_names:
        raise ValueError(f"incomplete extended modversions sections in {ko_path}")
    if has_ext_crcs and has_ext_names:
        crc_data = sections["__version_ext_crcs"]
        name_data = sections["__version_ext_names"]
        if len(crc_data) % 4 != 0:
            raise ValueError(f"__version_ext_crcs misaligned in {ko_path}")
        n_crcs = len(crc_data) // 4
        if name_data and not name_data.endswith(b"\x00"):
            raise ValueError(f"__version_ext_names missing trailing NUL in {ko_path}")
        parts = name_data.rstrip(b"\x00").split(b"\x00") if name_data.rstrip(b"\x00") else []
        if len(parts) != n_crcs:
            raise ValueError(
                f"extended modversions count mismatch: crcs={n_crcs} names={len(parts)} in {ko_path}"
            )
        for idx, raw_name in enumerate(parts):
            sym = raw_name.decode("ascii")
            if not sym:
                raise ValueError(f"empty extended modversions name at {idx} in {ko_path}")
            crc = struct.unpack_from("<I", crc_data, idx * 4)[0]
            if sym in imports and imports[sym] != crc:
                raise ValueError(
                    f"CRC conflict between __versions and __version_ext_* for {sym}: "
                    f"0x{imports[sym]:08x} != 0x{crc:08x}"
                )
            imports[sym] = crc

    return imports


def _collect_nm_undefined(ko_path: pathlib.Path, nm_bin: str | None) -> list[str]:
    tool = nm_bin or shutil.which("llvm-nm") or shutil.which("nm")
    if not tool:
        raise RuntimeError("neither llvm-nm nor nm found on PATH")
    res = subprocess.run([tool, "-u", str(ko_path)], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"{tool} -u failed (rc={res.returncode}): {res.stderr.strip()}")
    undef: list[str] = []
    for raw in res.stdout.splitlines():
        cols = raw.split()
        if len(cols) >= 2 and cols[0] in ("U", "w"):
            undef.append(cols[1])
    return sorted(set(undef))


def _parse_modinfo(ko_path: pathlib.Path, modinfo_bin: str | None) -> dict[str, str]:
    tool = modinfo_bin or shutil.which("modinfo")
    if not tool:
        raise RuntimeError("modinfo not found on PATH")
    res = subprocess.run([tool, str(ko_path)], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"{tool} failed (rc={res.returncode}): {res.stderr.strip()}")
    info: dict[str, str] = {}
    for raw in res.stdout.splitlines():
        if ":" not in raw:
            continue
        k, v = raw.split(":", 1)
        info[k.strip()] = v.strip()
    return info


def check_ko_artifact(
    ko_path: pathlib.Path,
    symvers_map: dict[str, tuple[str, str, str, str]],
    *,
    label: str = "ko_artifact",
    expected_name: str | None = None,
    expected_license: str | None = None,
    expected_vermagic: str | None = DEFAULT_EXPECTED_VERMAGIC,
    expected_depends: str | None = None,
    expected_undef_count: int | None = None,
    require_signed: bool = True,
    require_vmlinux_owner: bool = False,
    require_all_kcfi_in_vmlinux: bool = False,
    vmlinux_path: pathlib.Path | None = None,
    nm_bin: str | None = None,
    modinfo_bin: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    if not ko_path.is_file():
        return {
            "check": label,
            "path": str(ko_path),
            "errors": [f"missing module: {ko_path}"],
            "passed": False,
        }

    kcfi_mod = _load_kcfi_gate_module()
    kcfi_res = kcfi_mod.audit_one_ko(str(ko_path))
    if not kcfi_res["passed"]:
        errors.extend([f"kcfi-ko-gate: {e}" for e in kcfi_res["errors"]])

    ko_blob = ko_path.read_bytes()
    sig_magic_at_tail = ko_blob.endswith(MODULE_SIG_MAGIC)
    if require_signed:
        if not kcfi_res["signed_pkcs7"]:
            errors.append(f"{ko_path.name}: module is NOT signed (signed=0)")
        if not sig_magic_at_tail:
            errors.append(f"{ko_path.name}: module signature magic not at file tail")

    kcfi_mismatches: list[dict[str, str]] = []
    kcfi_missing: list[str] = []
    vmlinux_kcfi_count = 0
    if vmlinux_path is None:
        if require_all_kcfi_in_vmlinux:
            errors.append(
                f"{ko_path.name}: --vmlinux is required when require_all_kcfi_in_vmlinux=True"
            )
    else:
        vmlinux_kcfi = kcfi_mod.load_vmlinux_kcfi(str(vmlinux_path))
        vmlinux_kcfi_count = len(vmlinux_kcfi)
        if vmlinux_kcfi_count == 0:
            errors.append(f"{ko_path.name}: vmlinux {vmlinux_path} has 0 __kcfi_typeid_* symbols")
        for sym, val in sorted(kcfi_res["kcfi_typeids"].items()):
            if sym not in vmlinux_kcfi:
                kcfi_missing.append(sym)
            elif vmlinux_kcfi[sym] != val:
                kcfi_mismatches.append({"symbol": sym, "ko": val, "vmlinux": vmlinux_kcfi[sym]})
        if require_all_kcfi_in_vmlinux and kcfi_missing:
            errors.append(
                f"{ko_path.name}: KCFI typeid missing from vmlinux ({len(kcfi_missing)}): {kcfi_missing}"
            )
        if kcfi_mismatches:
            errors.append(f"vmlinux KCFI typeid mismatches: {kcfi_mismatches}")

    need_modinfo = (
        require_signed
        or expected_name is not None
        or expected_license is not None
        or expected_vermagic is not None
        or expected_depends is not None
    )
    modinfo: dict[str, str] = {}
    if need_modinfo:
        modinfo = _parse_modinfo(ko_path, modinfo_bin)
        if require_signed:
            if modinfo.get("sig_id") != "PKCS#7":
                errors.append(
                    f"{ko_path.name}: modinfo sig_id={modinfo.get('sig_id')!r} != 'PKCS#7'"
                )
            if modinfo.get("sig_hashalgo") != "sha512":
                errors.append(
                    f"{ko_path.name}: modinfo sig_hashalgo={modinfo.get('sig_hashalgo')!r} != 'sha512'"
                )
        if expected_name is not None and modinfo.get("name") != expected_name:
            errors.append(
                f"{ko_path.name}: modinfo name={modinfo.get('name')!r} != {expected_name!r}"
            )
        if expected_license is not None and modinfo.get("license") != expected_license:
            errors.append(
                f"{ko_path.name}: modinfo license={modinfo.get('license')!r} != {expected_license!r}"
            )
        if expected_vermagic is not None and modinfo.get("vermagic") != expected_vermagic:
            errors.append(
                f"{ko_path.name}: modinfo vermagic={modinfo.get('vermagic')!r} != {expected_vermagic!r}"
            )
        if expected_depends is not None and modinfo.get("depends", "") != expected_depends:
            errors.append(
                f"{ko_path.name}: modinfo depends={modinfo.get('depends', '')!r} != {expected_depends!r}"
            )

    undef_syms = _collect_nm_undefined(ko_path, nm_bin)
    if expected_undef_count is not None and len(undef_syms) != expected_undef_count:
        errors.append(
            f"{ko_path.name}: undefined symbol count {len(undef_syms)} != expected {expected_undef_count}"
        )
    missing_undef = sorted(s for s in undef_syms if s not in symvers_map)
    if missing_undef:
        errors.append(
            f"{ko_path.name}: unresolved nm -u symbols ({len(missing_undef)}): {missing_undef[:20]}"
        )
    non_vmlinux_undef: list[dict[str, str]] = []
    if require_vmlinux_owner:
        non_vmlinux_undef = [
            {"symbol": s, "owner": symvers_map[s][1]}
            for s in undef_syms
            if s in symvers_map and symvers_map[s][1] != "vmlinux"
        ]
        if non_vmlinux_undef:
            errors.append(
                f"{ko_path.name}: undefined symbols not owned by vmlinux ({len(non_vmlinux_undef)}): {non_vmlinux_undef[:10]}"
            )

    modver_missing: list[str] = []
    modver_crc_mismatch: list[dict[str, str]] = []
    missing_from_modversions: list[str] = []
    modversions: dict[str, int] = {}
    try:
        modversions = parse_ko_modversions(ko_path)
    except ValueError as exc:
        errors.append(f"{ko_path.name}: modversions parse error: {exc}")
    else:
        if not modversions:
            errors.append(f"{ko_path.name}: empty modversions")
        elif "module_layout" not in modversions:
            errors.append(f"{ko_path.name}: modversions missing module_layout")
        missing_from_modversions = sorted(set(undef_syms) - set(modversions))
        if missing_from_modversions:
            errors.append(
                f"{ko_path.name}: undef symbols missing from modversions ({len(missing_from_modversions)}): {missing_from_modversions[:20]}"
            )
        for sym, crc in sorted(modversions.items()):
            crc_hex = f"0x{crc:08x}"
            if sym not in symvers_map:
                modver_missing.append(sym)
            elif symvers_map[sym][0] != crc_hex:
                modver_crc_mismatch.append(
                    {"symbol": sym, "ko": crc_hex, "symvers": symvers_map[sym][0]}
                )
        if modver_missing:
            errors.append(
                f"{ko_path.name}: modversions missing from symvers ({len(modver_missing)}): {modver_missing[:20]}"
            )
        if modver_crc_mismatch:
            errors.append(
                f"{ko_path.name}: modversions CRC mismatch ({len(modver_crc_mismatch)}): {modver_crc_mismatch[:10]}"
            )

    return {
        "check": label,
        "path": str(ko_path),
        "this_module_size_hex": kcfi_res["this_module_size_hex"],
        "got_relocation_count": kcfi_res["got_relocation_count"],
        "weak_undef_count": len(kcfi_res["weak_undef_symbols"]),
        "signed_pkcs7": kcfi_res["signed_pkcs7"],
        "sig_magic_at_tail": sig_magic_at_tail,
        "sig_id": modinfo.get("sig_id"),
        "sig_hashalgo": modinfo.get("sig_hashalgo"),
        "vmlinux_kcfi_count": vmlinux_kcfi_count,
        "kcfi_missing": kcfi_missing,
        "kcfi_mismatches": kcfi_mismatches,
        "vermagic": modinfo.get("vermagic"),
        "depends": modinfo.get("depends", ""),
        "name": modinfo.get("name"),
        "license": modinfo.get("license"),
        "undef_count": len(undef_syms),
        "undef_missing": missing_undef,
        "non_vmlinux_undef": non_vmlinux_undef,
        "missing_from_modversions": missing_from_modversions,
        "modversions_count": len(modversions),
        "modversions_missing": modver_missing,
        "modversions_crc_mismatch": modver_crc_mismatch,
        "errors": errors,
        "passed": len(errors) == 0,
    }


def _read_git_file(repo_root: pathlib.Path, ref: str, rel_path: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "show", f"{ref}:{rel_path}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git show {ref}:{rel_path} failed: {res.stderr.strip()}")
    return res.stdout


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify Wave L4-K-OptB CONFIG_NTSYNC=m KMI-6 gate")
    ap.add_argument("--repo-root", type=pathlib.Path, default=REPO_ROOT)
    ap.add_argument("--whitelist", type=pathlib.Path, default=None)
    ap.add_argument("--base-whitelist", type=pathlib.Path, default=None)
    ap.add_argument("--base-wl-git-ref", default=None)
    ap.add_argument("--expected-base-wl-count", type=int, default=DEFAULT_BASE_WL_COUNT)
    ap.add_argument("--expected-new-wl-count", type=int, default=DEFAULT_NEW_WL_COUNT)
    ap.add_argument("--fragment", type=pathlib.Path, default=None)
    ap.add_argument("--baseline-env", type=pathlib.Path, default=None)
    ap.add_argument("--config", type=pathlib.Path, default=None)
    ap.add_argument("--baseline-symvers", type=pathlib.Path, default=None)
    ap.add_argument("--pass1-symvers", type=pathlib.Path, default=None)
    ap.add_argument("--pass2-symvers", type=pathlib.Path, default=None)
    ap.add_argument("--expected-base-symvers-count", type=int, default=DEFAULT_BASE_SYMVERS_COUNT)
    ap.add_argument("--expected-new-symvers-count", type=int, default=DEFAULT_NEW_SYMVERS_COUNT)
    ap.add_argument("--expected-module-layout", default=f"0x{DEFAULT_MODULE_LAYOUT_CRC:08x}")
    ap.add_argument("--ntsync-ko", type=pathlib.Path, default=None)
    ap.add_argument("--rust-binder-ko", type=pathlib.Path, default=None)
    ap.add_argument("--vmlinux", type=pathlib.Path, default=None)
    ap.add_argument("--expected-vermagic", default=DEFAULT_EXPECTED_VERMAGIC)
    ap.add_argument("--expected-undef-count", type=int, default=37)
    ap.add_argument("--nm-bin", default=None)
    ap.add_argument("--modinfo-bin", default=None)
    ap.add_argument("--json", type=pathlib.Path, default=None)
    args = ap.parse_args(argv)

    repo_root = args.repo_root.resolve()
    wl_path = args.whitelist or (repo_root / "configs/6.18/ksym-whitelist-hmos-opt4.txt")
    frag_path = args.fragment or (repo_root / DEFAULT_FRAGMENT_REL)
    env_path = args.baseline_env or (repo_root / "configs/6.18/baselines/6.18-lts-hmos.env")
    expected_ml = int(args.expected_module_layout, 0)

    checks: list[dict[str, Any]] = []

    if args.base_whitelist is not None:
        base_wl_text = args.base_whitelist.read_text(encoding="utf-8")
        checks.append(
            check_whitelist_delta(
                base_wl_text,
                wl_path.read_text(encoding="utf-8"),
                expected_base_count=args.expected_base_wl_count,
                expected_new_count=args.expected_new_wl_count,
            )
        )
    elif args.base_wl_git_ref is not None:
        try:
            base_wl_text = _read_git_file(
                repo_root, args.base_wl_git_ref, "configs/6.18/ksym-whitelist-hmos-opt4.txt"
            )
        except RuntimeError as exc:
            checks.append({"check": "whitelist_delta", "errors": [str(exc)], "passed": False})
        else:
            checks.append(
                check_whitelist_delta(
                    base_wl_text,
                    wl_path.read_text(encoding="utf-8"),
                    expected_base_count=args.expected_base_wl_count,
                    expected_new_count=args.expected_new_wl_count,
                )
            )
    else:
        checks.append(
            check_whitelist_standalone(
                wl_path.read_text(encoding="utf-8"),
                expected_count=args.expected_new_wl_count,
            )
        )
    checks.append(check_fragment_ntsync_module(frag_path))
    checks.append(check_baseline_env(env_path))

    if args.config is not None:
        checks.append(check_dot_config_ntsync(args.config))

    provided_symvers = [
        name
        for name, val in (
            ("--baseline-symvers", args.baseline_symvers),
            ("--pass1-symvers", args.pass1_symvers),
            ("--pass2-symvers", args.pass2_symvers),
        )
        if val is not None
    ]
    if len(provided_symvers) == 1:
        checks.append(
            {
                "check": "symvers_cli_pairing",
                "errors": [
                    f"isolated symvers argument {provided_symvers[0]} is not allowed; "
                    "pass at least two of --baseline-symvers, --pass1-symvers, --pass2-symvers"
                ],
                "passed": False,
            }
        )

    base_map: dict[str, tuple[str, str, str, str]] = {}
    p1_map: dict[str, tuple[str, str, str, str]] = {}
    p2_map: dict[str, tuple[str, str, str, str]] = {}

    if args.baseline_symvers is not None:
        base_map, errs = parse_symvers(args.baseline_symvers)
        if errs:
            checks.append({"check": "parse_baseline_symvers", "errors": errs, "passed": False})
    if args.pass1_symvers is not None:
        p1_map, errs = parse_symvers(args.pass1_symvers)
        if errs:
            checks.append({"check": "parse_pass1_symvers", "errors": errs, "passed": False})
    if args.pass2_symvers is not None:
        p2_map, errs = parse_symvers(args.pass2_symvers)
        if errs:
            checks.append({"check": "parse_pass2_symvers", "errors": errs, "passed": False})

    if base_map and p1_map:
        checks.append(
            check_symvers_delta(
                base_map,
                p1_map,
                label="baseline_vs_pass1_symvers",
                expected_module_layout=expected_ml,
                expected_base_count=args.expected_base_symvers_count,
                expected_target_count=args.expected_new_symvers_count,
            )
        )
    if base_map and p2_map:
        checks.append(
            check_symvers_delta(
                base_map,
                p2_map,
                label="baseline_vs_pass2_symvers",
                expected_module_layout=expected_ml,
                expected_base_count=args.expected_base_symvers_count,
                expected_target_count=args.expected_new_symvers_count,
            )
        )
    if p1_map and p2_map:
        checks.append(
            check_symvers_exact_equal(
                p1_map, p2_map, expected_count=args.expected_new_symvers_count
            )
        )

    ko_symvers = p2_map or p1_map
    if args.ntsync_ko is not None:
        if not ko_symvers:
            checks.append(
                {
                    "check": "ntsync_ko",
                    "errors": ["--ntsync-ko requires --pass2-symvers or --pass1-symvers"],
                    "passed": False,
                }
            )
        elif args.vmlinux is None:
            checks.append(
                {
                    "check": "ntsync_ko",
                    "errors": ["--ntsync-ko requires --vmlinux for KCFI typeid cross-check"],
                    "passed": False,
                }
            )
        else:
            checks.append(
                check_ko_artifact(
                    args.ntsync_ko,
                    ko_symvers,
                    label="ntsync_ko",
                    expected_name="ntsync",
                    expected_license="GPL",
                    expected_vermagic=args.expected_vermagic,
                    expected_depends="",
                    expected_undef_count=args.expected_undef_count,
                    require_signed=True,
                    require_vmlinux_owner=True,
                    require_all_kcfi_in_vmlinux=True,
                    vmlinux_path=args.vmlinux,
                    nm_bin=args.nm_bin,
                    modinfo_bin=args.modinfo_bin,
                )
            )

    if args.rust_binder_ko is not None:
        if not ko_symvers:
            checks.append(
                {
                    "check": "rust_binder_ko",
                    "errors": ["--rust-binder-ko requires --pass2-symvers or --pass1-symvers"],
                    "passed": False,
                }
            )
        else:
            checks.append(
                check_ko_artifact(
                    args.rust_binder_ko,
                    ko_symvers,
                    label="rust_binder_ko",
                    expected_name="rust_binder",
                    expected_vermagic=args.expected_vermagic,
                    expected_depends="",
                    expected_undef_count=None,
                    require_signed=True,
                    require_vmlinux_owner=False,
                    require_all_kcfi_in_vmlinux=False,
                    vmlinux_path=args.vmlinux,
                    nm_bin=args.nm_bin,
                    modinfo_bin=args.modinfo_bin,
                )
            )

    failed = sum(1 for c in checks if not c["passed"])
    summary = {"total": len(checks), "failed": failed, "passed": failed == 0, "checks": checks}

    for c in checks:
        status = "PASS" if c["passed"] else "FAIL"
        print(f"[{status}] {c['check']}")
        for err in c["errors"]:
            print(f"       ERROR: {err}", file=sys.stderr)

    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
