#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""从 OS4.0.5.0 重构 DTBO 源码与 overlays/hmos-usb-peripheral.dts 无损构建 dtbo-os4050-hmos.img。

工作原理：
  1. 解析 overlays/hmos-usb-peripheral.dts 中 `&usb { ... };` 块内的属性行；
  2. 对 dts-reconstructed/6.18.21-os4.0.5.0/dtbo/entry00..07*.dts 的 `&usb` 对应片段
     （`u3-eye-param-device = ...;` 之后）无损注入该组属性，输出到构建工作目录；
  3. 调用宿主 `dtc -q -@ -I dts -O dtb` 编译全部 8 个 `.dtbo` 条目；
  4. 调用 `tools/mkdtboimg.py` 连续打包生成 `dtbo-os4050-hmos.img`（可选 `--pad-24m` 零填充至 24 MiB）。
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True

DTBO_PART_BYTES_24M = 25165824


def extract_usb_overlay_props(overlay_dts_path):
    txt = open(overlay_dts_path, "r", encoding="utf-8").read()
    m = re.search(r"&usb\s*\{([^}]*)\}\s*;", txt, flags=re.S)
    if not m:
        raise SystemExit(f"未在 {overlay_dts_path} 中找到 `&usb {{ ... }};` 片段")
    props = []
    for raw in m.group(1).splitlines():
        s = raw.strip()
        if not s or s.startswith("//") or s.startswith("/*") or s.startswith("*"):
            continue
        if not s.endswith(";"):
            raise SystemExit(f"overlay 属性行缺少分号: {s}")
        props.append(s)
    if not props:
        raise SystemExit(f"{overlay_dts_path} 中 `&usb` 属性列表为空")
    return props


def strip_preexisting_fixup_nodes(entry_dts_txt):
    """剥离反编译 DTS 中残留的顶层 __fixups__ / __local_fixups__ 节点。

    dtc 1.7.x 在编译 /plugin/ 源码时不会覆盖已有 fixup 节点，而是追加重复偏移，
    导致 fdtoverlay/引导阶段对本地 phandle 施加双倍偏移。剥离后交由 dtc -@
    从 <&label> 与 <&{/fragment@...}> 重新生成，兼容 dtc 1.7.x 且与 dtc 1.8+ 逐字节等价。
    """
    mask_re = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|&\{[^}]*\}')
    node_re = re.compile(r"^\s*(?:__fixups__|__local_fixups__)\s*\{\s*$")
    out = []
    depth = 0
    skipping = False
    skip_target_depth = 0
    in_block_comment = False
    for ln in entry_dts_txt.splitlines(keepends=True):
        scan = ln
        if in_block_comment:
            end_c = scan.find("*/")
            if end_c < 0:
                if not skipping:
                    out.append(ln)
                continue
            scan = scan[end_c + 2:]
            in_block_comment = False
        scan = mask_re.sub("", scan)
        start_c = scan.find("/*")
        if start_c >= 0:
            scan = scan[:start_c]
            in_block_comment = True
        opens = scan.count("{")
        closes = scan.count("}")
        if not skipping and depth == 1 and node_re.match(scan):
            skipping = True
            skip_target_depth = depth
            depth += opens - closes
            if depth <= skip_target_depth:
                skipping = False
            continue
        depth += opens - closes
        if skipping:
            if depth <= skip_target_depth:
                skipping = False
            continue
        out.append(ln)
    if skipping or depth != 0:
        raise SystemExit(f"DTBO entry DTS 花括号层级异常 (depth={depth}, skipping={skipping})")
    return "".join(out)


def inject_usb_props_into_entry_dts(entry_dts_txt, props):
    marker = "u3-eye-param-device ="
    pos = entry_dts_txt.find(marker)
    if pos < 0:
        raise SystemExit("DTBO entry DTS 未找到 `&usb` 锚点属性 `u3-eye-param-device =`")
    line_start = entry_dts_txt.rfind("\n", 0, pos) + 1
    indent = ""
    for ch in entry_dts_txt[line_start:pos]:
        if ch in (" ", "\t"):
            indent += ch
        else:
            break
    eol = entry_dts_txt.find("\n", pos)
    if eol < 0:
        raise SystemExit("DTBO entry DTS 行尾格式异常")
    eol += 1
    injected = "".join(f"{indent}{p}\n" for p in props)
    return entry_dts_txt[:eol] + injected + entry_dts_txt[eol:]


def main(argv):
    ap = argparse.ArgumentParser(description="构建 OS4.0.5.0 HMOS USB peripheral DTBO 镜像")
    ap.add_argument("--dts-dir", required=True, help="dts-reconstructed/6.18.21-os4.0.5.0/dtbo 目录")
    ap.add_argument("--overlay", required=True, help="overlays/hmos-usb-peripheral.dts 路径")
    ap.add_argument("--out", required=True, help="输出 dtbo-os4050-hmos.img 路径")
    ap.add_argument("--work", required=True, help="中间 .dts/.dtbo 构建目录")
    ap.add_argument("--dtc", default="dtc", help="dtc 可执行程序")
    ap.add_argument("--pad-24m", action="store_true", help="将输出镜像零填充至 24 MiB (25,165,824 B)")
    a = ap.parse_args(argv[1:])

    props = extract_usb_overlay_props(a.overlay)
    os.makedirs(a.work, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)

    dts_files = sorted(fn for fn in os.listdir(a.dts_dir) if fn.endswith(".dts"))
    if len(dts_files) != 8:
        raise SystemExit(f"期望 8 个 DTBO 源码条目，实际找到 {len(dts_files)} 个: {a.dts_dir}")

    built_dtbos = []
    for fn in dts_files:
        src_p = os.path.join(a.dts_dir, fn)
        clean_txt = strip_preexisting_fixup_nodes(open(src_p, "r", encoding="utf-8").read())
        patched_txt = inject_usb_props_into_entry_dts(clean_txt, props)
        work_dts = os.path.join(a.work, fn)
        work_dtbo = os.path.join(a.work, fn[:-4] + ".dtbo")
        with open(work_dts, "w", encoding="utf-8") as f:
            f.write(patched_txt)
        subprocess.run([a.dtc, "-q", "-@", "-I", "dts", "-O", "dtb", "-o", work_dtbo, work_dts], check=True)
        built_dtbos.append(work_dtbo)

    mkdtbo_dir = os.environ.get("GKI_SDK_TOOLS", "")
    if not mkdtbo_dir:
        for _cand in (
            os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".gki-sdk", "gki_porting_sdk", "tools"),
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), "PaeoniaOS", "gki-sdk", "gki_porting_sdk", "tools"),
        ):
            if os.path.isfile(os.path.join(_cand, "mkdtboimg.py")):
                mkdtbo_dir = _cand
                break
    if not mkdtbo_dir:
        try:
            import gki_porting_sdk as _gki_sdk
            mkdtbo_dir = os.path.join(os.path.dirname(_gki_sdk.__file__), "tools")
        except ImportError:
            mkdtbo_dir = os.path.dirname(os.path.abspath(__file__))
    mkdtbo = os.path.join(mkdtbo_dir, "mkdtboimg.py")
    cmd = [sys.executable, "-B", mkdtbo, "--out", a.out]
    for p in built_dtbos:
        cmd.extend(["--entry", p])
    subprocess.run(cmd, check=True)

    raw = open(a.out, "rb").read()
    sha_trim = hashlib.sha256(raw).hexdigest()
    if a.pad_24m:
        if len(raw) > DTBO_PART_BYTES_24M:
            raise SystemExit(f"DTBO 载荷 ({len(raw)} B) 超过 24 MiB 分区上限")
        with open(a.out, "ab") as f:
            f.write(b"\x00" * (DTBO_PART_BYTES_24M - len(raw)))
        sha_full = hashlib.sha256(open(a.out, "rb").read()).hexdigest()
        print(f"DTBO_HMOS_OK out={a.out} dt_table_bytes={len(raw)} dt_table_sha256={sha_trim} padded_24m_sha256={sha_full}")
    else:
        print(f"DTBO_HMOS_OK out={a.out} dt_table_bytes={len(raw)} sha256={sha_trim}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
