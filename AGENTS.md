# AGENTS.md (PaeoniaOS-Devices/xiaomi-xring-o1-kernel)

## 1. Identity & Real Status
- **Repository**: `PaeoniaOS-Devices/xiaomi-xring-o1-kernel` - Linux 6.18 kernel patch stacks, DTBO overlays, and out-of-tree `.ko` sources for Xiaomi XRING O1.
- **Real Status**: `Host-Tested-Only` (CI and clean-container host checks only; downstream hardware bring-up is out-of-band).
- **Scope**: Tooling and source components for porting; **not** a standalone operating system, with **zero** vendor closed-source images, firmware, or proprietary binaries committed.

## 2. Directory Ownership & Key Symbols
- `patches/`: `00-upstream-lts/`, `10-xring-opt/`, `20-hmos/`, `30-lts-61867/`.
- `overlays/`, `include/dt-bindings/`, `configs/6.18/`, `symvers/`, `vendor-modules.symvers`.
- `kmod/`: out-of-tree C kernel modules (`Makefile`, `Kbuild`, `dijun_hmos_ipc/`, `dijun_hmos_vip_bridge.c`, `dijun_rekernel_hmos.c`, `dijun_pps_smartfv_unlock.c`).
- `scripts/`: `verify.sh`, `audit-public-ready.sh`, `build-kernel.sh`, `build-extmod.sh`; `tools/`, `tests/`.

## 3. Clean-Container Verified Commands & CI Boundary
```bash
make overlays
bash scripts/verify.sh  # requires .devicetree and .gki-sdk checkouts + dtc
bash scripts/audit-public-ready.sh --check-history
```
- **CI Verifies**: shell/Python syntax, overlay and DTBO merges against upstream .devicetree and .gki-sdk, verify.sh, and audit-public-ready.sh --check-history.
- **CI Does NOT Verify**: full Linux 6.18 kernel compilation, out-of-tree .ko builds, or on-device boot validation.

## 4. Hard Invariants
- **DCO 1.1**: Every commit requires `Signed-off-by: Name <email>` (`git commit -s`); preserve single-branch `main`.
- **License Boundary**: `GPL-2.0-only` kernel/patches/kmod (`LICENSE`, `COPYING`); helper `scripts/`/`tools/`/`overlays/custom/` carry `MIT`. Never mix `GPL-2.0-only` code into `Apache-2.0`/`MIT` directories or vice versa.
- **Zero Blobs & Zero Private URLs**: No vendor firmware/binaries/closed-source images, no workstation paths, and no uncreated/private repository 404 URLs.
- **No Middot Punctuation**: Keep docs, comments, and templates free of middot characters (`U+00B7` and `U+30FB`).
- **Cross-Repo Doc Sync**: On push/PR changes affecting layout, CLI, or status, sync this `README.md`/`README.zh-CN.md`, `PaeoniaOS/docs`, `PaeoniaOS/PaeoniaOS` (`manifests/devices.toml`), `PaeoniaOS/devices`, and org profile READMEs.

## 5. Anti-Hallucination & Known Limits
- `make dtboimg-hmos` and `make verify` require upstream `Hi-Jiajun/xiaomi-dijun-devicetree` (`.devicetree`) and `PaeoniaOS/gki-sdk` (`.gki-sdk`) plus `dtc`.
- Full kernel `Image` and `.ko` builds require a local Linux 6.18 source checkout and `clang`/`llvm` toolchain via `CLANG_BIN` / `PAEONIA_LLVM_ROOT`.
- Keep `patches/*.patch` under `GPL-2.0-only` with `Linux-syscall-note` preserved where applicable.
- Do not invent unexported scripts, unverified commands, or synthetic device test results; cite exact paths and exit codes.

## 6. PR Discipline
- Keep PRs in **Draft** until local self-checks, DCO sign-off, and cross-repo doc updates are complete.
- Do not insert bare `@username` or `@org/team` mentions in PR text, templates, or code comments.
- Preserve Scheme 1 single-user `.github/CODEOWNERS` routing (no `@.../team-*` entries).
