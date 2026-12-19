#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Positive and negative regression suite for Android container kernel
协同配置选项与 CONFIG_MEMCG_V1 禁开护栏：
  - configs/6.18/fragments/hmos-opt4-v331.config:
      CONFIG_ARCH_MMAP_RND_BITS=24
      CONFIG_ARCH_MMAP_RND_COMPAT_BITS=16
      CONFIG_IP_NF_TARGET_TTL=y
      CONFIG_IP6_NF_TARGET_HL=y
      CONFIG_IP6_NF_NAT=y
      # CONFIG_MEMCG_V1 is not set
  - configs/6.18/baselines/os4.0.5.0-hmos-opt4.env:
      REQUIRED_KCONFIGS locks all 5 options, CONFIG_NETFILTER_XT_TARGET_HL=y,
      prior container options, and explicit CONFIG_MEMCG_V1=n.
  - scripts/lib-baseline.sh:
      dijun_apply_required_kconfigs supports non-HZ integer --set-val entries
      and rejects malformed numeric values;
      dijun_verify_required_kconfigs enforces exact match, contradiction
      detection, and fail-closed rejection when CONFIG_MEMCG_V1 is enabled.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
KERNEL_REPO = SCRIPT_DIR.parent
LIB_BASELINE = KERNEL_REPO / "scripts/lib-baseline.sh"
BUILD_EXTMOD = KERNEL_REPO / "scripts/build-extmod.sh"
HMOS_FRAG = KERNEL_REPO / "configs/6.18/fragments/hmos-opt4-v331.config"
HMOS_ENV = KERNEL_REPO / "configs/6.18/baselines/os4.0.5.0-hmos-opt4.env"

REQUIRED_TOKENS = (
    "CONFIG_HZ=250",
    "CONFIG_CGROUP_DEVICE=y",
    "CONFIG_POSIX_MQUEUE=y",
    "CONFIG_POSIX_MQUEUE_SYSCTL=y",
    "CONFIG_ARCH_MMAP_RND_BITS=24",
    "CONFIG_ARCH_MMAP_RND_COMPAT_BITS=16",
    "CONFIG_IP_NF_TARGET_TTL=y",
    "CONFIG_IP6_NF_TARGET_HL=y",
    "CONFIG_IP6_NF_NAT=y",
    "CONFIG_NETFILTER_XT_TARGET_HL=y",
    "CONFIG_MEMCG_V1=n",
)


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


class AndroidContainerKernelOptionsGateTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        base = pathlib.Path.home() / ".cache/paeonia-tmp"
        if base.is_dir():
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-android-container-kopts-", dir=str(base)))
        else:
            cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-android-container-kopts-"))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def _valid_dot_config(self) -> str:
        return (
            "CONFIG_HZ=250\n"
            "CONFIG_LOCALVERSION=\"-4k\"\n"
            "# CONFIG_LOCALVERSION_AUTO is not set\n"
            "CONFIG_MODVERSIONS=y\n"
            "CONFIG_DEBUG_INFO_BTF=y\n"
            "# CONFIG_RUST is not set\n"
            "CONFIG_PAHOLE_VERSION=132\n"
            "CONFIG_CGROUP_DEVICE=y\n"
            "CONFIG_POSIX_MQUEUE=y\n"
            "CONFIG_POSIX_MQUEUE_SYSCTL=y\n"
            "CONFIG_ARCH_MMAP_RND_BITS=24\n"
            "CONFIG_ARCH_MMAP_RND_COMPAT_BITS=16\n"
            "CONFIG_IP_NF_TARGET_TTL=y\n"
            "CONFIG_IP6_NF_TARGET_HL=y\n"
            "CONFIG_IP6_NF_NAT=y\n"
            "CONFIG_NETFILTER_XT_TARGET_HL=y\n"
            "CONFIG_MEMCG=y\n"
            "# CONFIG_MEMCG_V1 is not set\n"
        )

    def _run_verify_required(self, cfg_text: str, tag: str) -> subprocess.CompletedProcess[str]:
        cfg = self.work_dir / f"verify_{tag}.config"
        cfg.write_text(cfg_text, encoding="utf-8")
        return _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV}"; '
                'dijun_verify_required_kconfigs "$1" "$BL_REQUIRED_KCONFIGS" "$BL_BASELINE_ID"',
                "--", str(cfg),
            ],
            check=False,
        )

    def test_01_hmos_fragment_declares_5_options_and_disables_memcg_v1(self) -> None:
        lines = [ln.strip() for ln in HMOS_FRAG.read_text(encoding="utf-8").splitlines()]
        expected_lines = (
            "CONFIG_ARCH_MMAP_RND_BITS=24",
            "CONFIG_ARCH_MMAP_RND_COMPAT_BITS=16",
            "CONFIG_IP_NF_TARGET_TTL=y",
            "CONFIG_IP6_NF_TARGET_HL=y",
            "CONFIG_IP6_NF_NAT=y",
            "# CONFIG_MEMCG_V1 is not set",
        )
        for item in expected_lines:
            self.assertIn(item, lines, f"Missing {item} in {HMOS_FRAG}")
        self.assertNotIn("CONFIG_MEMCG_V1=y", lines)
        self.assertNotIn("CONFIG_MEMCG_V1=m", lines)

    def test_02_hmos_baseline_env_parses_and_locks_required_kconfigs(self) -> None:
        res = _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV}"; printf "%s\n" "$BL_REQUIRED_KCONFIGS"',
            ]
        )
        tokens = res.stdout.strip().split()
        for tok in REQUIRED_TOKENS:
            self.assertIn(tok, tokens, f"Missing REQUIRED_KCONFIGS token: {tok}")

    def test_03_apply_required_kconfigs_supports_integers_and_rejects_malformed(self) -> None:
        fake_src = self.work_dir / "fake_ksrc_apply"
        (fake_src / "scripts").mkdir(parents=True, exist_ok=True)
        log_file = self.work_dir / "config_invocations.log"
        if log_file.exists():
            log_file.unlink()
        stub = fake_src / "scripts/config"
        stub.write_text(
            f"#!/bin/sh\nprintf '%s\n' \"$*\" >> \"{log_file}\"\n",
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        cfg = self.work_dir / "dummy.config"
        cfg.write_text("", encoding="utf-8")

        _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV}"; '
                'dijun_apply_required_kconfigs "$1" "$2" "$BL_REQUIRED_KCONFIGS"',
                "--", str(fake_src), str(cfg),
            ]
        )
        recorded = log_file.read_text(encoding="utf-8").splitlines()
        self.assertIn(f"--file {cfg} --set-val ARCH_MMAP_RND_BITS 24", recorded)
        self.assertIn(f"--file {cfg} --set-val ARCH_MMAP_RND_COMPAT_BITS 16", recorded)
        self.assertIn(f"--file {cfg} --enable IP_NF_TARGET_TTL", recorded)
        self.assertIn(f"--file {cfg} --enable IP6_NF_TARGET_HL", recorded)
        self.assertIn(f"--file {cfg} --enable IP6_NF_NAT", recorded)
        self.assertIn(f"--file {cfg} --enable NETFILTER_XT_TARGET_HL", recorded)
        self.assertIn(f"--file {cfg} --disable MEMCG_V1", recorded)
        # CONFIG_HZ is intentionally skipped by dijun_apply_required_kconfigs
        self.assertFalse(any("HZ" in ln for ln in recorded))

        # Malformed numeric value MUST fail-closed
        bad = _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_apply_required_kconfigs "$1" "$2" "CONFIG_ARCH_MMAP_RND_BITS=24abc"',
                "--", str(fake_src), str(cfg),
            ],
            check=False,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("非法数值配置", bad.stderr)

    def test_04_verify_required_kconfigs_positive_and_negative_matrix(self) -> None:
        ok = self._run_verify_required(self._valid_dot_config(), "ok")
        self.assertEqual(ok.returncode, 0, f"Expected PASS, stderr={ok.stderr}")

        # Negative 1: CONFIG_MEMCG_V1=y MUST fail
        r_memcg = self._run_verify_required(
            self._valid_dot_config().replace("# CONFIG_MEMCG_V1 is not set", "CONFIG_MEMCG_V1=y"),
            "memcg_y",
        )
        self.assertNotEqual(r_memcg.returncode, 0)
        self.assertIn("CONFIG_MEMCG_V1=n", r_memcg.stderr)

        # Negative 2: contradictory lines (# CONFIG_MEMCG_V1 is not set + CONFIG_MEMCG_V1=y) MUST fail
        r_memcg_dup = self._run_verify_required(
            self._valid_dot_config() + "CONFIG_MEMCG_V1=y\n",
            "memcg_contradict",
        )
        self.assertNotEqual(r_memcg_dup.returncode, 0)
        self.assertIn("CONFIG_MEMCG_V1", r_memcg_dup.stderr)

        # Negative 3: CONFIG_ARCH_MMAP_RND_BITS reverted to 18 MUST fail
        r_rnd64 = self._run_verify_required(
            self._valid_dot_config().replace("CONFIG_ARCH_MMAP_RND_BITS=24", "CONFIG_ARCH_MMAP_RND_BITS=18"),
            "rnd64_18",
        )
        self.assertNotEqual(r_rnd64.returncode, 0)
        self.assertIn("CONFIG_ARCH_MMAP_RND_BITS=24", r_rnd64.stderr)

        # Negative 4: contradictory integer value lines MUST fail
        r_rnd64_dup = self._run_verify_required(
            "CONFIG_ARCH_MMAP_RND_BITS=18\n" + self._valid_dot_config(),
            "rnd64_contradict",
        )
        self.assertNotEqual(r_rnd64_dup.returncode, 0)
        self.assertIn("CONFIG_ARCH_MMAP_RND_BITS", r_rnd64_dup.stderr)

        # Negative 5: CONFIG_ARCH_MMAP_RND_COMPAT_BITS reverted to 11 MUST fail
        r_rnd32 = self._run_verify_required(
            self._valid_dot_config().replace("CONFIG_ARCH_MMAP_RND_COMPAT_BITS=16", "CONFIG_ARCH_MMAP_RND_COMPAT_BITS=11"),
            "rnd32_11",
        )
        self.assertNotEqual(r_rnd32.returncode, 0)
        self.assertIn("CONFIG_ARCH_MMAP_RND_COMPAT_BITS=16", r_rnd32.stderr)

        # Negative 6..9: each required netfilter builtin option disabled or modular MUST fail
        for sym in (
            "CONFIG_IP_NF_TARGET_TTL",
            "CONFIG_IP6_NF_TARGET_HL",
            "CONFIG_IP6_NF_NAT",
            "CONFIG_NETFILTER_XT_TARGET_HL",
        ):
            r_off = self._run_verify_required(
                self._valid_dot_config().replace(f"{sym}=y", f"# {sym} is not set"),
                f"{sym}_off",
            )
            self.assertNotEqual(r_off.returncode, 0, f"{sym} off must fail")
            r_mod = self._run_verify_required(
                self._valid_dot_config().replace(f"{sym}=y", f"{sym}=m"),
                f"{sym}_mod",
            )
            self.assertNotEqual(r_mod.returncode, 0, f"{sym}=m must fail")

    def test_05_build_extmod_cache_hit_rejects_memcg_v1_or_stale_mmap_rnd(self) -> None:
        fake_bin = self.work_dir / "fake_bin_ext"
        fake_bin.mkdir(parents=True, exist_ok=True)
        for tool, ver in (
            ("clang", "Android (15323222, +pgo, based on r584948c) clang version 22.0.1"),
            ("pahole", "v1.32"),
        ):
            p = fake_bin / tool
            p.write_text(f"#!/bin/sh\necho '{ver}'\n", encoding="utf-8")
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
        fake_make_dir = self.work_dir / "fake_make_ext"
        fake_make_dir.mkdir(parents=True, exist_ok=True)
        fake_make = fake_make_dir / "make"
        fake_make.write_text("#!/bin/sh\necho 'FAKE_MAKE_INVOKED' >&2\nexit 99\n", encoding="utf-8")
        fake_make.chmod(fake_make.stat().st_mode | stat.S_IXUSR)

        ksrc = self.work_dir / "ksrc_ext_gate"
        if ksrc.exists():
            shutil.rmtree(ksrc)
        (ksrc / "scripts").mkdir(parents=True)
        (ksrc / "Makefile").write_text("VERSION = 6\nPATCHLEVEL = 18\nSUBLEVEL = 32\n", encoding="utf-8")
        (ksrc / ".source_commit").write_text("b1e96f99cc54fce82ed2e4f3ddc909e5e25fa5a3\n", encoding="utf-8")
        cfg_stub = ksrc / "scripts/config"
        cfg_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cfg_stub.chmod(cfg_stub.stat().st_mode | stat.S_IXUSR)

        prep_tag = _run(
            [
                "bash", "-euo", "pipefail", "-c",
                f'source "{LIB_BASELINE}"; dijun_load_baseline_env "{HMOS_ENV}"; '
                f'read -r -a frags <<< "$BL_FRAGMENTS"; abs_frags=(); '
                f'for f in "${{frags[@]}}"; do abs_frags+=("{KERNEL_REPO}/$f"); done; '
                f'dijun_compute_extmod_prep_tag "{ksrc}" "$BL_BASELINE_ID" "$BL_PROFILE" '
                f'"{KERNEL_REPO}/$BL_CONFIG" "{KERNEL_REPO}/$BL_WHITELIST" "-4k" "6.18.32-4k" '
                f'"$BL_REQUIRED_KCONFIGS" "250" "124" "132" '
                f'"Android (15323222, +pgo, based on r584948c) clang version 22.0.1" "" "" "0" "0" "${{abs_frags[@]}}"',
            ]
        ).stdout.strip()

        for case_name, mut_cfg, expect_err in (
            ("memcg_v1_enabled", self._valid_dot_config().replace("# CONFIG_MEMCG_V1 is not set", "CONFIG_MEMCG_V1=y"), "CONFIG_MEMCG_V1=n"),
            ("mmap_rnd_stale_18", self._valid_dot_config().replace("CONFIG_ARCH_MMAP_RND_BITS=24", "CONFIG_ARCH_MMAP_RND_BITS=18"), "CONFIG_ARCH_MMAP_RND_BITS=24"),
        ):
            cdir = self.work_dir / f"cache_{case_name}"
            if cdir.exists():
                shutil.rmtree(cdir)
            (cdir / "include/config").mkdir(parents=True)
            (cdir / ".prep_ok").write_text(prep_tag + "\n", encoding="utf-8")
            (cdir / ".config").write_text(mut_cfg, encoding="utf-8")
            (cdir / "include/config/kernel.release").write_text("6.18.32-4k\n", encoding="utf-8")

            env = dict(os.environ)
            env["CLANG_BIN"] = str(fake_bin)
            env["PATH"] = f"{fake_make_dir}:{env.get('PATH', '')}"
            for k in ("RUSTC", "RUST_LIB_SRC", "BINDGEN"):
                env.pop(k, None)

            res = _run(
                [
                    "bash", str(BUILD_EXTMOD),
                    "--kernel-src", str(ksrc),
                    "--mod-src", str(KERNEL_REPO / "kmod"),
                    "--out", str(self.work_dir / f"out_{case_name}"),
                    "--baseline-env", str(HMOS_ENV),
                    "--pahole", str(fake_bin / "pahole"),
                    "--prep-cache", str(cdir),
                ],
                env=env,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, f"{case_name} must be rejected on cache hit")
            self.assertIn("复用准备缓存", res.stdout)
            self.assertIn(expect_err, res.stderr)
            self.assertNotIn("FAKE_MAKE_INVOKED", res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
