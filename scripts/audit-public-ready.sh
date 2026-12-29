#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# PaeoniaOS-Devices/xiaomi-xring-o1-kernel Pure-Source Hygiene & GPL-2.0-only Audit Gate
set -euo pipefail
unset PYTHONHOME PYTHONPATH
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

python3 -B - <<'PY'
import glob
import os
import re
import subprocess
import sys

req_files = [
    "LICENSE",
    "COPYING",
    "LICENSES/preferred/GPL-2.0",
    "LICENSES/exceptions/Linux-syscall-note",
    "LICENSE-MIT",
    "NOTICE",
    "patches/README.md",
    "patches/README.zh-CN.md",
    "overlays/hmos-usb-peripheral.dts",
]
errs = []
for rf in req_files:
    if not os.path.isfile(rf) or os.path.getsize(rf) == 0:
        errs.append(f"missing_license_or_contract:{rf}")

if os.path.exists("dts-reconstructed"):
    errs.append("duplicate_base_dts_present:use_upstream_xiaomi_dijun_devicetree")

FORBIDDEN_EXTS = (".so", ".ko", ".img", ".erofs", ".hap", ".apk", ".ta", ".bin", ".fw", ".dtb", ".dtbo", ".aml", ".pyc", ".key", ".pem", ".der", ".p12", ".ttf", ".otf", ".sdf")
PATS = [
    ("host_home", re.compile(r"(?<![A-Za-z0-9_./-])/" + "home" + r"/(?!runner\b|ubuntu\b|user\b|debian\b|paeonia\b|paeoniaos\b|uniohos\b|builder\b|dev\b|yourname\b)[a-zA-Z0-9._-]+/")),
    ("macos_home", re.compile(r"(?<![A-Za-z0-9_./-])/Users/(?!runner\b|user\b|yourname\b|currentUser\b)[a-zA-Z0-9._-]+/")),
    ("priv_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
]

tracked = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
for f in tracked:
    if os.path.islink(f):
        if not os.path.exists(f):
            errs.append(f"broken_symlink:{f}")
        continue
    if f.lower().endswith(FORBIDDEN_EXTS):
        errs.append(f"forbidden_ext:{f}")
        continue
    raw = open(f, "rb").read()
    if b"\x00" in raw:
        errs.append(f"binary_blob:{f}")
        continue
    try:
        txt = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        errs.append(f"non_utf8:{f}")
        continue
    for label, rx in PATS:
        if rx.search(txt):
            errs.append(f"{label}:{f}")

for pf in sorted(glob.glob("patches/**/*.patch", recursive=True)):
    ptxt = open(pf, encoding="utf-8").read()
    if "--- a/" not in ptxt or "+++ b/" not in ptxt or "\n@@ " not in ptxt:
        errs.append(f"bad_patch_header:{pf}")

if os.path.isdir("kmod"):
    for cf in sorted(glob.glob("kmod/*.c")):
        ctxt = open(cf, encoding="utf-8").read()
        if "SPDX-License-Identifier:" not in ctxt:
            errs.append(f"missing_spdx:{cf}")
        code_only = re.sub(r"/\*.*?\*/|//[^\n]*", "", ctxt, flags=re.S)
        if re.search(r"\bextern\b[^;]*\b__weak\b", code_only) or "__attribute__((weak))" in code_only:
            errs.append(f"weak_extern_got_hazard:{cf}")

base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
rev_range = f"origin/{base_ref}..HEAD" if base_ref else "HEAD~20..HEAD"
try:
    revs = subprocess.check_output(["git", "rev-list", "--no-merges", rev_range], stderr=subprocess.DEVNULL, text=True).splitlines()
except subprocess.CalledProcessError:
    revs = subprocess.check_output(["git", "rev-list", "--no-merges", "--all"], text=True).splitlines()
for rev in revs:
    msg = subprocess.check_output(["git", "show", "-s", "--format=%B", rev], text=True)
    if not re.search(r"^Signed-off-by:[ \t]+.+[ \t]+<[^<>\s@]+@[^<>\s@.]+(?:\.[^<>\s@.]+)+>[ \t\r]*$", msg, re.M):
        errs.append(f"missing_dco:{rev[:12]}")

if errs:
    for e in errs:
        print("FAIL:", e, file=sys.stderr)
    sys.exit(1)
print("PUBLIC-AUDIT PASS")
PY
