#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify ThinLTO Module.symvers & companion module against offline 5-partition in-board .ko modules.

Supports both legacy Linux __versions sections and Linux 6.18+
CONFIG_EXTENDED_MODVERSIONS (__version_ext_crcs + __version_ext_names).
"""
from __future__ import annotations

import argparse
import bisect
import gzip
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True


def extract_partition_from_super(
    super_path: pathlib.Path,
    part_candidates: str | tuple[str, ...],
    out_img: pathlib.Path,
) -> pathlib.Path:
    candidates: tuple[str, ...] = (part_candidates,) if isinstance(part_candidates, str) else tuple(part_candidates)
    if not candidates:
        raise ValueError("part_candidates must be non-empty")
    with super_path.open("rb") as f:
        hdr = f.read(28)
        if len(hdr) < 28:
            raise RuntimeError(f"Super image too short ({len(hdr)} B): {super_path}")
        magic = struct.unpack_from("<I", hdr, 0)[0]
        chunks: list[tuple[int, int, int, int]] = []
        starts: list[int] = []
        if magic == 0xED26FF3A:
            _, _, _, fhdr_sz, chdr_sz, blk_sz, _, total_chunks, _ = struct.unpack("<IHHHHIIII", hdr)
            f.seek(fhdr_sz)
            lpos = 0
            for _ in range(total_chunks):
                ctype, _, csz, tsz = struct.unpack("<HHII", f.read(chdr_sz)[:12])
                llen = csz * blk_sz
                dlen = tsz - chdr_sz
                dpos = f.tell()
                if ctype == 0xCAC1:
                    chunks.append((lpos, lpos + llen, 1, dpos))
                    starts.append(lpos)
                elif ctype == 0xCAC2:
                    fill_word = struct.unpack("<I", f.read(4))[0]
                    chunks.append((lpos, lpos + llen, 2, fill_word))
                    starts.append(lpos)
                elif ctype == 0xCAC3:
                    chunks.append((lpos, lpos + llen, 3, 0))
                    starts.append(lpos)
                f.seek(dpos + dlen)
                lpos += llen
        else:
            sz = super_path.stat().st_size
            chunks.append((0, sz, 1, 0))
            starts.append(0)

        def read_logical(off: int, length: int) -> bytes:
            buf = bytearray()
            cur = off
            end = off + length
            while cur < end:
                idx = bisect.bisect_right(starts, cur) - 1
                cs, ce, kind, pay = chunks[idx]
                take = min(end, ce) - cur
                if kind == 1:
                    f.seek(pay + (cur - cs))
                    buf.extend(f.read(take))
                elif kind == 2:
                    pat = struct.pack("<I", pay) * ((take + 3) // 4)
                    buf.extend(pat[:take])
                else:
                    buf.extend(b"\x00" * take)
                cur += take
            return bytes(buf)

        def copy_logical(off: int, length: int, dst) -> None:
            cur = off
            end = off + length
            while cur < end:
                idx = bisect.bisect_right(starts, cur) - 1
                cs, ce, kind, pay = chunks[idx]
                take = min(end, ce) - cur
                if kind == 1:
                    f.seek(pay + (cur - cs))
                    rem = take
                    while rem > 0:
                        blk = f.read(min(rem, 4 * 1024 * 1024))
                        dst.write(blk)
                        rem -= len(blk)
                elif kind == 2:
                    pat = struct.pack("<I", pay) * 1024
                    rem = take
                    while rem > 0:
                        n = min(rem, len(pat))
                        dst.write(pat[:n])
                        rem -= n
                else:
                    z = b"\x00" * (1024 * 1024)
                    rem = take
                    while rem > 0:
                        n = min(rem, len(z))
                        dst.write(z[:n])
                        rem -= n
                cur += take

        geom = read_logical(4096, 64)
        gmagic, _, _, max_sz, slot_cnt, _ = struct.unpack_from("<II32sIII", geom, 0)
        if gmagic != 0x616C4467:
            raise RuntimeError("Invalid LpMetadataGeometry magic")
        found: dict[str, tuple[int, int]] = {}
        tables = b""
        e_off = e_esz = 0
        for slot in range(slot_cnt):
            base = 4096 * 3 + slot * max_sz
            mhdr = read_logical(base, 256)
            mmagic, _, _, hsz = struct.unpack_from("<IHHI", mhdr, 0)
            if mmagic != 0x414C5030:
                continue
            tables_sz = struct.unpack_from("<I", mhdr, 44)[0]
            p_off, p_num, p_esz = struct.unpack_from("<III", mhdr, 80)
            e_off, _, e_esz = struct.unpack_from("<III", mhdr, 92)
            tables = read_logical(base + hsz, tables_sz)
            for i in range(p_num):
                ent = tables[p_off + i * p_esz : p_off + (i + 1) * p_esz]
                nm = ent[:36].split(b"\x00", 1)[0].decode("ascii", "ignore")
                if nm in candidates:
                    _, first_ext, num_ext = struct.unpack_from("<III", ent, 36)
                    found[nm] = (first_ext, num_ext)
            if found:
                break
        target = next((found[c] for c in candidates if c in found), None)
        if target is None:
            raise RuntimeError(f"Partitions {candidates} not found in {super_path}")
        out_img.parent.mkdir(parents=True, exist_ok=True)
        with out_img.open("wb") as out_f:
            for ei in range(target[0], target[0] + target[1]):
                ee = tables[e_off + ei * e_esz : e_off + (ei + 1) * e_esz]
                n_sec, ttype, tdata, _ = struct.unpack_from("<QIQI", ee, 0)
                nbytes = n_sec * 512
                if ttype == 0:
                    copy_logical(tdata * 512, nbytes, out_f)
                else:
                    z = b"\x00" * (1024 * 1024)
                    rem = nbytes
                    while rem > 0:
                        n = min(rem, len(z))
                        out_f.write(z[:n])
                        rem -= n
    return out_img


def decompress_ramdisk(blob: bytes) -> bytes:
    if blob[:4] in (b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18"):
        return subprocess.check_output(["lz4", "-d", "-c"], input=blob)
    if blob[:2] == b"\x1f\x8b":
        return gzip.decompress(blob)
    if blob[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.check_output(["zstd", "-d", "-c"], input=blob)
    if blob[:6] == b"070701":
        return blob
    raise RuntimeError(f"Unknown ramdisk magic: {blob[:8].hex()}")


def extract_cpio_kos(cpio: bytes, dst: pathlib.Path) -> list[pathlib.Path]:
    dst.mkdir(parents=True, exist_ok=True)
    pos, out = 0, []
    while pos + 110 <= len(cpio) and cpio[pos : pos + 6] == b"070701":
        nsz = int(cpio[pos + 94 : pos + 102], 16)
        fsz = int(cpio[pos + 54 : pos + 62], 16)
        nm = cpio[pos + 110 : pos + 110 + nsz - 1].decode("utf-8", "ignore")
        dpos = (pos + 110 + nsz + 3) & ~3
        if nm == "TRAILER!!!":
            break
        if nm.endswith(".ko"):
            p = dst / pathlib.Path(nm).name
            p.write_bytes(cpio[dpos : dpos + fsz])
            out.append(p)
        pos = (dpos + fsz + 3) & ~3
    return out


def _parse_ext_modversions(crc_sec: bytes, name_sec: bytes, label: str) -> dict[str, int]:
    """Parse Linux 6.18+ CONFIG_EXTENDED_MODVERSIONS (__version_ext_crcs + __version_ext_names)."""
    if len(crc_sec) % 4 != 0:
        raise ValueError(f"{label}: __version_ext_crcs length {len(crc_sec)} is not a multiple of 4")
    count = len(crc_sec) // 4
    out: dict[str, int] = {}
    pos = 0
    for idx in range(count):
        crc = struct.unpack_from("<I", crc_sec, idx * 4)[0]
        end = name_sec.find(b"\x00", pos)
        if end < 0 or end == pos:
            raise ValueError(
                f"{label}: __version_ext_names truncated or empty entry at index {idx}/{count}"
            )
        sym = name_sec[pos:end].decode("ascii", "strict")
        pos = end + 1
        if sym in out and out[sym] != crc:
            raise ValueError(
                f"{label}: conflicting __version_ext_crcs entries for {sym}: "
                f"{hex(out[sym])} vs {hex(crc)}"
            )
        out[sym] = crc
    tail = name_sec[pos:]
    if any(byte != 0 for byte in tail):
        raise ValueError(
            f"{label}: __version_ext_names has extra unconsumed symbol names beyond {count} CRCs"
        )
    return out


def parse_ko(p: pathlib.Path) -> tuple[dict[str, int], dict[str, int]]:
    b = p.read_bytes()
    if len(b) < 64 or b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        raise ValueError(f"{p.name}: not a valid little-endian ELF64 object")
    e_shoff = struct.unpack_from("<Q", b, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 58)
    if e_shoff == 0 or e_shentsize < 64 or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise ValueError(f"{p.name}: malformed ELF64 section header table")
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = b[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]
    sec_by_name = {}
    symtab = None
    for idx, s in enumerate(shdrs):
        nm = shstr[s[0] : shstr.find(b"\x00", s[0])].decode("ascii", "ignore")
        sec_by_name[nm] = (idx, s)
        if s[1] == 2:
            symtab = (idx, s)

    imports: dict[str, int] = {}
    has_ext_crcs = "__version_ext_crcs" in sec_by_name
    has_ext_names = "__version_ext_names" in sec_by_name
    if has_ext_crcs != has_ext_names:
        raise ValueError(
            f"{p.name}: incomplete extended modversions sections "
            f"(crcs={has_ext_crcs}, names={has_ext_names})"
        )
    if has_ext_crcs and has_ext_names:
        _, s_crc = sec_by_name["__version_ext_crcs"]
        _, s_nam = sec_by_name["__version_ext_names"]
        ext_imp = _parse_ext_modversions(
            b[s_crc[4] : s_crc[4] + s_crc[5]],
            b[s_nam[4] : s_nam[4] + s_nam[5]],
            p.name,
        )
        imports.update(ext_imp)

    if "__versions" in sec_by_name:
        _, s = sec_by_name["__versions"]
        sec = b[s[4] : s[4] + s[5]]
        if len(sec) % 64 != 0:
            raise ValueError(f"{p.name}: __versions length {len(sec)} is not a multiple of 64")
        for off in range(0, len(sec), 64):
            crc = struct.unpack_from("<Q", sec, off)[0] & 0xFFFFFFFF
            sn = sec[off + 8 : off + 64].split(b"\x00", 1)[0].decode("ascii", "ignore")
            if sn:
                if sn in imports and imports[sn] != crc:
                    raise ValueError(
                        f"{p.name}: CRC mismatch between __version_ext_* and __versions for {sn}: "
                        f"{hex(imports[sn])} vs {hex(crc)}"
                    )
                imports[sn] = crc

    exports: dict[str, int] = {}
    if symtab:
        _, st = symtab
        strsh = shdrs[st[6]]
        strtab = b[strsh[4] : strsh[4] + strsh[5]]
        entsz = st[9] or 24
        for i in range(st[5] // entsz):
            st_name, _, _, st_shndx, st_value, _ = struct.unpack_from("<IBBHQQ", b, st[4] + i * entsz)
            sn = strtab[st_name : strtab.find(b"\x00", st_name)].decode("ascii", "ignore")
            if sn.startswith("__crc_"):
                if st_shndx == 0xFFF1:
                    exports[sn[6:]] = st_value & 0xFFFFFFFF
                elif 0 < st_shndx < len(shdrs):
                    s = shdrs[st_shndx]
                    exports[sn[6:]] = struct.unpack_from("<I", b, s[4] + st_value)[0]
    return imports, exports


def evaluate_kmi_gate(
    sv_cur: dict[str, int],
    all_imports: list[tuple[str, str, dict[str, int]]],
    all_exports: dict[str, set[int]],
    comp_imp: dict[str, int],
    part_counts: dict[str, int],
    expected_in_board_count: int = 0,
    parse_errors: list[str] | None = None,
) -> dict[str, object]:
    parse_errs = list(parse_errors or [])
    comp_ok = 0
    comp_missing = 0
    comp_mismatch = 0
    comp_bad: list[tuple[str, str, str]] = []
    comp_has_ml = "module_layout" in comp_imp
    comp_ml_ok = False
    if not comp_imp:
        comp_bad.append(("<no-modversions>", "MISSING", "REQUIRED"))
    elif not comp_has_ml:
        comp_bad.append(("module_layout", "MISSING", hex(sv_cur.get("module_layout", -1))))
        comp_missing += 1
    for sym, crc in sorted(comp_imp.items()):
        if sym in sv_cur and sv_cur[sym] == crc:
            comp_ok += 1
            if sym == "module_layout":
                comp_ml_ok = True
        else:
            comp_bad.append((sym, hex(crc), hex(sv_cur.get(sym, -1))))
            if sym in sv_cur:
                comp_mismatch += 1
            else:
                comp_missing += 1

    companion_detail = {
        "import_count": len(comp_imp),
        "has_module_layout": comp_has_ml,
        "module_layout_crc": hex(comp_imp["module_layout"]) if comp_has_ml else None,
        "module_layout_ok": comp_ml_ok,
        "matched_count": comp_ok,
        "missing_count": comp_missing,
        "mismatch_count": comp_mismatch,
        "passed": comp_ok > 0 and comp_has_ml and comp_ml_ok and not comp_bad,
    }

    vmlinux_ok, inter_ko_ok = 0, 0
    missing, mismatch, unversioned_kos, missing_module_layout_kos = [], [], [], []
    module_details: list[dict[str, object]] = []

    for part, name, imp in all_imports:
        mod_has_ml = "module_layout" in imp
        mod_ml_ok = False
        mod_vm_ok = 0
        mod_inter_ok = 0
        mod_missing = 0
        mod_mismatch = 0

        if not imp:
            unversioned_kos.append((part, name))
            missing_module_layout_kos.append((part, name))
            module_details.append({
                "partition": part,
                "module": name,
                "import_count": 0,
                "has_module_layout": False,
                "module_layout_crc": None,
                "module_layout_ok": False,
                "vmlinux_matched": 0,
                "inter_ko_matched": 0,
                "matched_count": 0,
                "missing_count": 0,
                "mismatch_count": 0,
                "passed": False,
            })
            continue

        if not mod_has_ml:
            missing_module_layout_kos.append((part, name))

        for sym, crc in sorted(imp.items()):
            if sym == "module_layout":
                if "module_layout" in sv_cur:
                    if sv_cur["module_layout"] == crc:
                        vmlinux_ok += 1
                        mod_vm_ok += 1
                        mod_ml_ok = True
                    else:
                        mismatch.append((part, name, sym, hex(crc), hex(sv_cur["module_layout"])))
                        mod_mismatch += 1
                else:
                    missing.append((part, name, sym, hex(crc)))
                    mod_missing += 1
            elif sym in sv_cur:
                if sv_cur[sym] == crc:
                    vmlinux_ok += 1
                    mod_vm_ok += 1
                else:
                    mismatch.append((part, name, sym, hex(crc), hex(sv_cur[sym])))
                    mod_mismatch += 1
            elif sym in all_exports:
                if crc in all_exports[sym]:
                    inter_ko_ok += 1
                    mod_inter_ok += 1
                else:
                    mismatch.append((part, name, sym, hex(crc), [hex(x) for x in sorted(all_exports[sym])]))
                    mod_mismatch += 1
            else:
                missing.append((part, name, sym, hex(crc)))
                mod_missing += 1

        module_details.append({
            "partition": part,
            "module": name,
            "import_count": len(imp),
            "has_module_layout": mod_has_ml,
            "module_layout_crc": hex(imp["module_layout"]) if mod_has_ml else None,
            "module_layout_ok": mod_ml_ok,
            "vmlinux_matched": mod_vm_ok,
            "inter_ko_matched": mod_inter_ok,
            "matched_count": mod_vm_ok + mod_inter_ok,
            "missing_count": mod_missing,
            "mismatch_count": mod_mismatch,
            "passed": (
                mod_has_ml
                and mod_ml_ok
                and mod_missing == 0
                and mod_mismatch == 0
            ),
        })

    ko_count_ok = (
        False
        if expected_in_board_count < 0
        else (
            len(all_imports) == expected_in_board_count
            if expected_in_board_count > 0
            else len(all_imports) > 0
        )
    )
    passed = (
        ko_count_ok
        and comp_ok > 0
        and comp_has_ml
        and comp_ml_ok
        and not comp_bad
        and not unversioned_kos
        and not missing_module_layout_kos
        and not parse_errs
        and not missing
        and not mismatch
    )
    return {
        "schema_version": "xpm173-5part-kmi-gate-v3",
        "symvers_exports": len(sv_cur),
        "symvers_drift_vs_baseline": 0,
        "companion_ko_imports_verified": comp_ok,
        "companion_ko_failures": comp_bad,
        "companion_ko_detail": companion_detail,
        "partition_ko_counts": part_counts,
        "total_in_board_kos": len(all_imports),
        "vmlinux_symbol_imports_verified": vmlinux_ok,
        "inter_ko_symbol_imports_verified": inter_ko_ok,
        "in_board_ko_unversioned": len(unversioned_kos),
        "in_board_ko_missing_module_layout": len(missing_module_layout_kos),
        "in_board_ko_missing_module_layout_modules": [f"{p}/{n}" for p, n in missing_module_layout_kos],
        "in_board_ko_parse_errors": parse_errs,
        "in_board_ko_missing_sym": len(missing),
        "in_board_ko_crc_mismatch": len(mismatch),
        "in_board_ko_details": module_details,
        "passed": passed,
    }


def load_symvers(p: pathlib.Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for ln in p.read_text(encoding="utf-8").splitlines():
        ps = ln.split("\t")
        if len(ps) >= 2:
            out[ps[1]] = int(ps[0], 16)
    return out


def _resolve_img(images_dir: pathlib.Path, *names: str) -> pathlib.Path:
    for name in names:
        cand = images_dir / name
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"Missing partition image in {images_dir} (tried: {', '.join(names)})")


def _slot_img_candidates(stem: str, slot: str) -> tuple[str, ...]:
    if slot == "a":
        return (f"{stem}_a.img", f"{stem}.img")
    if slot == "b":
        return (f"{stem}_b.img", f"{stem}.img")
    return (f"{stem}_b.img", f"{stem}_a.img", f"{stem}.img")


def _slot_super_candidates(stem: str, slot: str) -> tuple[str, ...]:
    if slot == "a":
        return (f"{stem}_a", stem)
    if slot == "b":
        return (f"{stem}_b", stem)
    return (f"{stem}_b", f"{stem}_a", stem)


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify ThinLTO Module.symvers & companion ko vs 5-part in-board .ko")
    ap.add_argument("--symvers", required=True, help="ThinLTO Module.symvers")
    ap.add_argument("--baseline-symvers", required=True, help="Reference baseline Module.symvers")
    ap.add_argument("--companion-ko", required=True, help="Built companion codesign .ko")
    ap.add_argument(
        "--images-dir",
        required=True,
        help="Directory containing vendor_boot[_a|_b].img, init_boot[_a|_b].img, recovery[_a|_b].img, and super.img",
    )
    ap.add_argument(
        "--slot",
        choices=("auto", "b", "a"),
        default="auto",
        help="Target A/B slot preference for partition images and super logical partitions (default: auto)",
    )
    ap.add_argument("--fsck-erofs", default=shutil.which("fsck.erofs") or "fsck.erofs", help="Path to fsck.erofs")
    ap.add_argument("--expected-ko-count", type=int, default=0, help="Optional exact expected in-board .ko count (0 = >0)")
    ap.add_argument("--scratch-dir", required=True, help="NVMe scratch temp dir")
    ap.add_argument("--json", required=True, help="Output JSON report path")
    args = ap.parse_args()

    if args.expected_ko_count < 0:
        ap.error("--expected-ko-count must be >= 0")

    images_dir = pathlib.Path(args.images_dir).resolve()
    fsck_erofs = shutil.which(args.fsck_erofs) or args.fsck_erofs
    if not pathlib.Path(fsck_erofs).is_file():
        raise FileNotFoundError(f"Missing fsck.erofs executable: {args.fsck_erofs}")

    five_parts = {
        "1_vendor_boot": _resolve_img(images_dir, *_slot_img_candidates("vendor_boot", args.slot)),
        "2_init_boot": _resolve_img(images_dir, *_slot_img_candidates("init_boot", args.slot)),
        "3_recovery": _resolve_img(images_dir, *_slot_img_candidates("recovery", args.slot)),
        "super": _resolve_img(images_dir, "super.img"),
    }

    sv_cur = load_symvers(pathlib.Path(args.symvers))
    sv_base = load_symvers(pathlib.Path(args.baseline_symvers))
    missing_base = sorted(set(sv_base) - set(sv_cur))
    added_base = sorted(set(sv_cur) - set(sv_base))
    crc_drift_base = sorted(s for s in (set(sv_base) & set(sv_cur)) if sv_base[s] != sv_cur[s])
    if missing_base or added_base or crc_drift_base:
        raise RuntimeError(f"Module.symvers drift vs baseline: miss={len(missing_base)} add={len(added_base)} crc={len(crc_drift_base)}")

    scratch = pathlib.Path(args.scratch_dir)
    scratch.mkdir(parents=True, exist_ok=True)
    tmp_work = pathlib.Path(tempfile.mkdtemp(prefix="xpm_5part_", dir=str(scratch)))
    try:
        vb = five_parts["1_vendor_boot"].read_bytes()
        if len(vb) < 2104:
            raise RuntimeError(f"vendor_boot image too short ({len(vb)} B): {five_parts['1_vendor_boot']}")
        _, _, page_sz, _, _, vram_sz = struct.unpack_from("<8sIIIII", vb, 0)
        hdr_sz, _ = struct.unpack_from("<II", vb, 2096)
        off_ram = ((hdr_sz + page_sz - 1) // page_sz) * page_sz
        extract_cpio_kos(decompress_ramdisk(vb[off_ram : off_ram + vram_sz]), tmp_work / "1_vendor_boot")

        for tag in ("2_init_boot", "3_recovery"):
            raw = five_parts[tag].read_bytes()
            if len(raw) < 4096:
                raise RuntimeError(f"{tag} image too short ({len(raw)} B): {five_parts[tag]}")
            ksize, rsize = struct.unpack_from("<II", raw, 8)
            off_r = 4096 + ((ksize + 4095) // 4096) * 4096
            extract_cpio_kos(decompress_ramdisk(raw[off_r : off_r + rsize]), tmp_work / tag)

        lp_dir = tmp_work / "_lp"
        lp_dir.mkdir()
        extract_partition_from_super(five_parts["super"], _slot_super_candidates("vendor_dlkm", args.slot), lp_dir / "vendor_dlkm.img")
        extract_partition_from_super(five_parts["super"], _slot_super_candidates("vendor", args.slot), lp_dir / "vendor.img")
        for tag, fn in (("4_vendor_dlkm", "vendor_dlkm.img"), ("5_vendor", "vendor.img")):
            ext = tmp_work / f"_ext_{tag}"
            subprocess.run(
                [str(fsck_erofs), f"--extract={ext}", "--overwrite", str(lp_dir / fn)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            dst = tmp_work / tag
            dst.mkdir(parents=True, exist_ok=True)
            for ko in sorted(ext.rglob("*.ko")):
                shutil.copy2(ko, dst / ko.name)
            shutil.rmtree(ext)

        all_exports: dict[str, set[int]] = {}
        all_imports: list[tuple[str, str, dict[str, int]]] = []
        part_counts: dict[str, int] = {}
        parse_errors: list[str] = []
        for pdir in sorted(tmp_work.iterdir()):
            if not pdir.is_dir() or pdir.name.startswith("_"):
                continue
            kos = sorted(pdir.glob("*.ko"))
            part_counts[pdir.name] = len(kos)
            for ko in kos:
                try:
                    imp, exp = parse_ko(ko)
                except ValueError as exc:
                    parse_errors.append(f"{pdir.name}/{ko.name}: {exc}")
                    continue
                for k, v in exp.items():
                    all_exports.setdefault(k, set()).add(v)
                all_imports.append((pdir.name, ko.name, imp))

        try:
            comp_imp, _ = parse_ko(pathlib.Path(args.companion_ko))
        except ValueError as exc:
            parse_errors.append(f"companion:{pathlib.Path(args.companion_ko).name}: {exc}")
            comp_imp = {}

        report = evaluate_kmi_gate(
            sv_cur=sv_cur,
            all_imports=all_imports,
            all_exports=all_exports,
            comp_imp=comp_imp,
            part_counts=part_counts,
            expected_in_board_count=args.expected_ko_count,
            parse_errors=parse_errors,
        )
        report["slot_mode"] = args.slot
        out_p = pathlib.Path(args.json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        if not report["passed"]:
            return 1
        return 0
    finally:
        shutil.rmtree(tmp_work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
