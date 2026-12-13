#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Verify ThinLTO Module.symvers & companion module against offline 5-partition in-board .ko modules."""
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
    part_candidates: tuple[str, ...],
    out_img: pathlib.Path,
) -> pathlib.Path:
    with super_path.open("rb") as f:
        hdr = f.read(28)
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
                if nm in part_candidates:
                    _, first_ext, num_ext = struct.unpack_from("<III", ent, 36)
                    found[nm] = (first_ext, num_ext)
            if found:
                break
        target = next((found[c] for c in part_candidates if c in found), None)
        if target is None:
            raise RuntimeError(f"Partitions {part_candidates} not found in {super_path}")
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


def parse_ko(p: pathlib.Path) -> tuple[dict[str, int], dict[str, int]]:
    b = p.read_bytes()
    e_shoff = struct.unpack_from("<Q", b, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 58)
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
    if "__versions" in sec_by_name:
        _, s = sec_by_name["__versions"]
        sec = b[s[4] : s[4] + s[5]]
        for off in range(0, len(sec), 64):
            crc = struct.unpack_from("<Q", sec, off)[0] & 0xFFFFFFFF
            sn = sec[off + 8 : off + 64].split(b"\x00", 1)[0].decode("ascii", "ignore")
            if sn:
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


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify ThinLTO Module.symvers & companion ko vs 5-part in-board .ko")
    ap.add_argument("--symvers", required=True, help="ThinLTO Module.symvers")
    ap.add_argument("--baseline-symvers", required=True, help="Reference baseline Module.symvers")
    ap.add_argument("--companion-ko", required=True, help="Built companion codesign .ko")
    ap.add_argument(
        "--images-dir",
        required=True,
        help="Directory containing vendor_boot[_b].img, init_boot[_b].img, recovery[_b].img, and super.img",
    )
    ap.add_argument("--fsck-erofs", default=shutil.which("fsck.erofs") or "fsck.erofs", help="Path to fsck.erofs")
    ap.add_argument("--expected-ko-count", type=int, default=0, help="Optional exact expected in-board .ko count (0 = >0)")
    ap.add_argument("--scratch-dir", required=True, help="NVMe scratch temp dir")
    ap.add_argument("--json", required=True, help="Output JSON report path")
    args = ap.parse_args()

    images_dir = pathlib.Path(args.images_dir).resolve()
    fsck_erofs = shutil.which(args.fsck_erofs) or args.fsck_erofs
    if not pathlib.Path(fsck_erofs).is_file():
        raise FileNotFoundError(f"Missing fsck.erofs executable: {args.fsck_erofs}")

    five_parts = {
        "1_vendor_boot": _resolve_img(images_dir, "vendor_boot_b.img", "vendor_boot.img"),
        "2_init_boot": _resolve_img(images_dir, "init_boot_b.img", "init_boot.img"),
        "3_recovery": _resolve_img(images_dir, "recovery_b.img", "recovery.img"),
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
        _, _, page_sz, _, _, vram_sz = struct.unpack_from("<8sIIIII", vb, 0)
        hdr_sz, _ = struct.unpack_from("<II", vb, 2096)
        off_ram = ((hdr_sz + page_sz - 1) // page_sz) * page_sz
        extract_cpio_kos(decompress_ramdisk(vb[off_ram : off_ram + vram_sz]), tmp_work / "1_vendor_boot")

        for tag in ("2_init_boot", "3_recovery"):
            raw = five_parts[tag].read_bytes()
            ksize, rsize = struct.unpack_from("<II", raw, 8)
            off_r = 4096 + ((ksize + 4095) // 4096) * 4096
            extract_cpio_kos(decompress_ramdisk(raw[off_r : off_r + rsize]), tmp_work / tag)

        lp_dir = tmp_work / "_lp"
        lp_dir.mkdir()
        extract_partition_from_super(five_parts["super"], ("vendor_dlkm_b", "vendor_dlkm_a", "vendor_dlkm"), lp_dir / "vendor_dlkm.img")
        extract_partition_from_super(five_parts["super"], ("vendor_b", "vendor_a", "vendor"), lp_dir / "vendor.img")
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
        for pdir in sorted(tmp_work.iterdir()):
            if not pdir.is_dir() or pdir.name.startswith("_"):
                continue
            kos = sorted(pdir.glob("*.ko"))
            part_counts[pdir.name] = len(kos)
            for ko in kos:
                imp, exp = parse_ko(ko)
                for k, v in exp.items():
                    all_exports.setdefault(k, set()).add(v)
                all_imports.append((pdir.name, ko.name, imp))

        comp_imp, _ = parse_ko(pathlib.Path(args.companion_ko))
        comp_ok = 0
        comp_bad = []
        for sym, crc in comp_imp.items():
            if sym in sv_cur and sv_cur[sym] == crc:
                comp_ok += 1
            else:
                comp_bad.append((sym, hex(crc), hex(sv_cur.get(sym, -1))))

        vmlinux_ok, inter_ko_ok = 0, 0
        missing, mismatch = [], []
        for part, name, imp in all_imports:
            for sym, crc in imp.items():
                if sym in sv_cur:
                    if sv_cur[sym] == crc:
                        vmlinux_ok += 1
                    else:
                        mismatch.append((part, name, sym, hex(crc), hex(sv_cur[sym])))
                elif sym in all_exports:
                    if crc in all_exports[sym]:
                        inter_ko_ok += 1
                    else:
                        mismatch.append((part, name, sym, hex(crc), [hex(x) for x in all_exports[sym]]))
                else:
                    missing.append((part, name, sym, hex(crc)))

        ko_count_ok = (len(all_imports) == args.expected_ko_count) if args.expected_ko_count > 0 else (len(all_imports) > 0)
        report = {
            "schema_version": "xpm-5part-kmi-gate-v1",
            "symvers_exports": len(sv_cur),
            "symvers_drift_vs_baseline": 0,
            "companion_ko_imports_verified": comp_ok,
            "companion_ko_failures": comp_bad,
            "partition_ko_counts": part_counts,
            "total_in_board_kos": len(all_imports),
            "vmlinux_symbol_imports_verified": vmlinux_ok,
            "inter_ko_symbol_imports_verified": inter_ko_ok,
            "in_board_ko_missing_sym": len(missing),
            "in_board_ko_crc_mismatch": len(mismatch),
            "passed": (ko_count_ok and not missing and not mismatch and not comp_bad),
        }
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
