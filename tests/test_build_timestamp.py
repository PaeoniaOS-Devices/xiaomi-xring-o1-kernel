#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Host automated verification suite for deterministic Git-HEAD-anchored
KBUILD_BUILD_TIMESTAMP / SOURCE_DATE_EPOCH resolution in xiaomi-dijun-kernel.

Verifies:
  1. Anchoring to actual src/xiaomi-dijun-kernel Git HEAD (never 1970-01-01).
  2. Exact UTS_VERSION <= 64-byte compliance under both SMP PREEMPT and
     SMP PREEMPT_DYNAMIC (matching Linux 6.18 init/Makefile:27-38).
  3. 100% byte-identical determinism across host timezones (UTC, Asia/Shanghai,
     America/New_York) and locales (C, zh_CN.UTF-8).
  4. Explicit SOURCE_DATE_EPOCH and KBUILD_BUILD_TIMESTAMP override precedence,
     synchronization, and negative guardrails (octal leading zero, negative,
     overflow, >41B PREEMPT_DYNAMIC truncation, whitespace-only, non-ASCII,
     shell/C breakout chars, newline injection, missing CLI args).
  5. Clean fallback hierarchy (repo Git HEAD -> kernel source Git HEAD ->
     deterministic non-1970 anchor for non-git source tarballs).
  6. Patched build-kernel.sh & build-extmod.sh static syntax (bash -n), zero
     hardcoded 1970 default, and live sourcing behavior in a temporary sandbox.
"""

from __future__ import annotations

import datetime
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from typing import Dict, Optional, Tuple


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent


def _locate_paths() -> Tuple[pathlib.Path, pathlib.Path, Optional[pathlib.Path]]:
    """Works both in delivery out/kernel_timestamp/ and inside src/xiaomi-dijun-kernel/tests/."""
    if (SCRIPT_DIR / "resolve-build-timestamp.sh").is_file():
        helper = SCRIPT_DIR / "resolve-build-timestamp.sh"
        workspace = SCRIPT_DIR.parents[4]
        kernel_repo = workspace / "src/xiaomi-dijun-kernel"
        patch_file = SCRIPT_DIR.parents[1] / "patches/0003-kernel-anchor-kbuild-timestamp-to-git-head.patch"
        return helper, kernel_repo, patch_file if patch_file.is_file() else None
    kernel_repo = SCRIPT_DIR.parent
    helper = kernel_repo / "scripts/resolve-build-timestamp.sh"
    return helper, kernel_repo, None


HELPER_SH, KERNEL_REPO, PATCH_FILE = _locate_paths()


def _run_helper(
    repo: pathlib.Path,
    source: Optional[pathlib.Path] = None,
    env_overrides: Optional[Dict[str, Optional[str]]] = None,
) -> Tuple[int, Dict[str, str], str]:
    env = os.environ.copy()
    env.pop("SOURCE_DATE_EPOCH", None)
    env.pop("KBUILD_BUILD_TIMESTAMP", None)
    if env_overrides:
        for k, v in env_overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
    cmd = ["bash", str(HELPER_SH), "--repo", str(repo)]
    if source is not None:
        cmd += ["--source", str(source)]
    res = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    parsed: Dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k] = v
    return res.returncode, parsed, res.stderr


class KernelBuildTimestampTests(unittest.TestCase):
    work_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        cand = KERNEL_REPO.parents[1] / ".build_tmp" if len(KERNEL_REPO.parents) >= 2 else None
        if cand is not None and cand.is_dir():
            tmp_base = cand
        else:
            tmp_base = pathlib.Path(tempfile.gettempdir())
        cls.work_dir = pathlib.Path(tempfile.mkdtemp(prefix="ut-kernel-ts-", dir=str(tmp_base)))

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "work_dir") and cls.work_dir.exists():
            shutil.rmtree(cls.work_dir)

    def test_01_helper_syntax_and_zero_middle_dot(self) -> None:
        raw = HELPER_SH.read_bytes()
        self.assertNotIn(b"\r", raw, "Shell helper must use Unix LF only")
        txt = raw.decode("utf-8")
        self.assertNotIn("\u00b7", txt)
        self.assertNotIn("1970", txt.replace("1970-01-01", "").replace("回落 1970", ""))
        syn = subprocess.run(["bash", "-n", str(HELPER_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(syn.returncode, 0, syn.stderr)

    def test_02_anchors_to_real_kernel_repo_git_head_and_fits_uts_version(self) -> None:
        if not (KERNEL_REPO / ".git").exists():
            self.skipTest(f"Kernel git repo not found: {KERNEL_REPO}")
        expected_ct = subprocess.check_output(
            ["git", "-C", str(KERNEL_REPO), "log", "-1", "--format=%ct", "HEAD"], text=True
        ).strip()
        dt = datetime.datetime.fromtimestamp(int(expected_ct), tz=datetime.timezone.utc)
        wds = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
        mos = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
        expected_ts = f"{wds[dt.weekday()]} {mos[dt.month]} {dt.day:2d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} UTC {dt.year:04d}"

        rc, kv, err = _run_helper(KERNEL_REPO)
        self.assertEqual(rc, 0, err)
        self.assertEqual(kv.get("SOURCE_DATE_EPOCH"), expected_ct)
        self.assertEqual(kv.get("KBUILD_BUILD_TIMESTAMP"), expected_ts)
        self.assertNotIn("1970", kv["KBUILD_BUILD_TIMESTAMP"])
        # Exact Linux 6.18 init/Makefile UTS_VERSION 64-byte cap check + shell/C generation simulation
        ts = kv["KBUILD_BUILD_TIMESTAMP"]
        self.assertEqual(len(ts.encode("ascii")), 28)
        self.assertLessEqual(len(f"#1 SMP PREEMPT {ts}".encode("ascii")), 64)
        self.assertLessEqual(len(f"#1 SMP PREEMPT_DYNAMIC {ts}".encode("ascii")), 64)
        for preempt in ("PREEMPT", "PREEMPT_DYNAMIC"):
            mk_sim = (
                f'utsver=$(echo \'#\'1 SMP {preempt} "{ts}" | cut -b -64); '
                f'printf \'#define UTS_VERSION "%s"\\n\' "$utsver"'
            )
            sim = subprocess.run(["sh", "-c", mk_sim], capture_output=True, text=True, check=True)
            self.assertEqual(sim.stdout.strip(), f'#define UTS_VERSION "#1 SMP {preempt} {ts}"')

    def test_03_deterministic_across_timezones_and_locales(self) -> None:
        # Synthetic git repo with fixed commit timestamp on both single-digit and two-digit days
        for label, iso_date, exp_epoch, exp_ts in [
            ("single_digit_day", "2026-12-06T09:41:52+08:00", "1796521312", "Sun Dec  6 01:41:52 UTC 2026"),
            ("double_digit_day", "2026-12-16T23:59:59-05:00", "1797483599", "Thu Dec 17 04:59:59 UTC 2026"),
        ]:
            repo = self.work_dir / f"repo_{label}"
            repo.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "README").write_text("seed\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README"], check=True)
            git_env = os.environ.copy()
            git_env.update({
                "GIT_AUTHOR_NAME": "Builder",
                "GIT_AUTHOR_EMAIL": "builder@example.invalid",
                "GIT_COMMITTER_NAME": "Builder",
                "GIT_COMMITTER_EMAIL": "builder@example.invalid",
                "GIT_AUTHOR_DATE": iso_date,
                "GIT_COMMITTER_DATE": iso_date,
            })
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], env=git_env, check=True)

            results = set()
            for tz in ("UTC", "Asia/Shanghai", "America/New_York", "Pacific/Kiritimati"):
                for loc in ("C", "C.UTF-8", "zh_CN.UTF-8"):
                    rc, kv, err = _run_helper(repo, env_overrides={"TZ": tz, "LC_ALL": loc})
                    self.assertEqual(rc, 0, f"{label}/{tz}/{loc}: {err}")
                    self.assertEqual(kv["SOURCE_DATE_EPOCH"], exp_epoch)
                    self.assertEqual(kv["KBUILD_BUILD_TIMESTAMP"], exp_ts)
                    results.add((kv["SOURCE_DATE_EPOCH"], kv["KBUILD_BUILD_TIMESTAMP"]))
            self.assertEqual(len(results), 1)

    def test_04_fallback_hierarchy_source_repo_and_non_git_tarball(self) -> None:
        tarball_repo = self.work_dir / "non_git_repo"
        tarball_repo.mkdir(parents=True, exist_ok=True)
        src_git = self.work_dir / "src_git"
        src_git.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(src_git)], check=True)
        (src_git / "Makefile").write_text("VERSION = 6\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(src_git), "add", "Makefile"], check=True)
        git_env = os.environ.copy()
        git_env.update({
            "GIT_AUTHOR_NAME": "Builder",
            "GIT_AUTHOR_EMAIL": "builder@example.invalid",
            "GIT_COMMITTER_NAME": "Builder",
            "GIT_COMMITTER_EMAIL": "builder@example.invalid",
            "GIT_AUTHOR_DATE": "2026-11-20T12:00:00Z",
            "GIT_COMMITTER_DATE": "2026-11-20T12:00:00Z",
        })
        subprocess.run(["git", "-C", str(src_git), "commit", "-q", "-m", "seed"], env=git_env, check=True)

        # Repo is non-git, source is git -> uses source HEAD
        rc, kv, err = _run_helper(tarball_repo, source=src_git)
        self.assertEqual(rc, 0, err)
        self.assertEqual(kv["KBUILD_BUILD_TIMESTAMP"], "Fri Nov 20 12:00:00 UTC 2026")

        # Neither repo nor source is git -> deterministic non-1970 anchor (identical across runs)
        non_git_src = self.work_dir / "non_git_src"
        non_git_src.mkdir(parents=True, exist_ok=True)
        rc1, kv1, err1 = _run_helper(tarball_repo, source=non_git_src)
        rc2, kv2, err2 = _run_helper(tarball_repo, source=non_git_src, env_overrides={"TZ": "Asia/Tokyo"})
        self.assertEqual((rc1, rc2), (0, 0), err1 + err2)
        self.assertEqual(kv1, kv2)
        self.assertNotIn("1970", kv1["KBUILD_BUILD_TIMESTAMP"])
        self.assertGreater(int(kv1["SOURCE_DATE_EPOCH"]), 1_700_000_000)

    def test_05_overrides_and_negative_guardrails(self) -> None:
        non_git = self.work_dir / "non_git_override"
        non_git.mkdir(parents=True, exist_ok=True)

        # Explicit SOURCE_DATE_EPOCH synchronizes KBUILD_BUILD_TIMESTAMP automatically
        rc, kv, err = _run_helper(non_git, env_overrides={"SOURCE_DATE_EPOCH": "1735689600"})
        self.assertEqual(rc, 0, err)
        self.assertEqual(kv["SOURCE_DATE_EPOCH"], "1735689600")
        self.assertEqual(kv["KBUILD_BUILD_TIMESTAMP"], "Wed Jan  1 00:00:00 UTC 2025")

        # Explicit KBUILD_BUILD_TIMESTAMP honored when valid
        rc, kv, err = _run_helper(non_git, env_overrides={"KBUILD_BUILD_TIMESTAMP": "Sun Dec  6 01:41:52 UTC 2026"})
        self.assertEqual(rc, 0, err)
        self.assertEqual(kv["KBUILD_BUILD_TIMESTAMP"], "Sun Dec  6 01:41:52 UTC 2026")

        # Reject malformed SOURCE_DATE_EPOCH (octal leading zero, negative, non-numeric, overflow)
        for bad_epoch in ("0123", "-1", "abc", "999999999999999"):
            rc, _, _ = _run_helper(non_git, env_overrides={"SOURCE_DATE_EPOCH": bad_epoch})
            self.assertEqual(rc, 2, f"Must reject bad SOURCE_DATE_EPOCH={bad_epoch!r}")

        # Reject oversized (>41B overflows PREEMPT_DYNAMIC 64B cap), whitespace-only,
        # shell/C breakout chars, control chars, non-ASCII, and multiline KBUILD_BUILD_TIMESTAMP
        bad_ts_cases = [
            ("oversized_42b", "A" * 42),
            ("oversized_49b", "A" * 49),
            ("multiline_lf", "Sun Dec  6\n01:41:52 UTC 2026"),
            ("multiline_cr", "Sun Dec  6\r01:41:52 UTC 2026"),
            ("whitespace_only", "     "),
            ("double_quote", 'Sun "Dec" 6 01:41:52 UTC 2026'),
            ("backslash", "Sun Dec \\ 6 01:41:52 UTC 2026"),
            ("dollar_cmd_subst", "$(id) UTC 2026"),
            ("backtick_cmd_subst", "`id` UTC 2026"),
            ("tab_control", "Sun\tDec 6 01:41:52 UTC 2026"),
            ("non_ascii_utf8", "2026年12月6日"),
        ]
        for label, bad_ts in bad_ts_cases:
            rc, _, _ = _run_helper(non_git, env_overrides={"KBUILD_BUILD_TIMESTAMP": bad_ts})
            self.assertEqual(rc, 2, f"Must reject bad KBUILD_BUILD_TIMESTAMP ({label}): {bad_ts!r}")

        # Boundary: exact 41B safe ASCII accepted (#1 SMP PREEMPT_DYNAMIC + 41B == 64B!)
        rc_41, kv_41, err_41 = _run_helper(non_git, env_overrides={"KBUILD_BUILD_TIMESTAMP": "A" * 41})
        self.assertEqual(rc_41, 0, err_41)
        self.assertEqual(kv_41["KBUILD_BUILD_TIMESTAMP"], "A" * 41)

        # Reject missing CLI arg cleanly with exit code 2
        for flag in ("--repo", "--source"):
            r_miss = subprocess.run(["bash", str(HELPER_SH), flag], capture_output=True, text=True, check=False)
            self.assertEqual(r_miss.returncode, 2, f"Missing arg for {flag} must exit 2, got {r_miss.returncode}")

    def test_06_patched_kernel_scripts_apply_syntax_and_zero_1970(self) -> None:
        if PATCH_FILE is not None and (KERNEL_REPO / ".git").exists():
            # Verify patch applies cleanly to real repo (read-only --check!)
            chk = subprocess.run(
                ["git", "-C", str(KERNEL_REPO), "apply", "--check", str(PATCH_FILE)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(chk.returncode, 0, f"git apply --check failed: {chk.stderr}")

            # Apply patch in an isolated scratch copy of scripts/ to validate bash -n & live sourcing
            sandbox = self.work_dir / "kernel_sandbox"
            if sandbox.exists():
                shutil.rmtree(sandbox)
            (sandbox / "scripts").mkdir(parents=True)
            for fn in ("build-kernel.sh", "build-extmod.sh"):
                shutil.copy2(KERNEL_REPO / "scripts" / fn, sandbox / "scripts" / fn)
            subprocess.run(["git", "init", "-q", str(sandbox)], check=True)
            subprocess.run(["git", "-C", str(sandbox), "add", "."], check=True)
            git_env = os.environ.copy()
            git_env.update({
                "GIT_AUTHOR_NAME": "Builder",
                "GIT_AUTHOR_EMAIL": "builder@example.invalid",
                "GIT_COMMITTER_NAME": "Builder",
                "GIT_COMMITTER_EMAIL": "builder@example.invalid",
                "GIT_AUTHOR_DATE": "2026-12-06T09:41:52+08:00",
                "GIT_COMMITTER_DATE": "2026-12-06T09:41:52+08:00",
            })
            subprocess.run(["git", "-C", str(sandbox), "commit", "-q", "-m", "base"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sandbox), "apply", str(PATCH_FILE)], check=True)

            for fn in ("resolve-build-timestamp.sh", "build-kernel.sh", "build-extmod.sh"):
                p = sandbox / "scripts" / fn
                syn = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
                self.assertEqual(syn.returncode, 0, f"bash -n failed for {fn}: {syn.stderr}")
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("Thu Jan  1 00:00:00 UTC 1970", txt, f"1970 default still present in {fn}")
                self.assertNotIn("1700000000", txt, f"Hardcoded 1700000000 still present in {fn}")
                self.assertNotIn("\u00b7", txt, f"U+00B7 found in {fn}")
            # Verify sourcing inside sandbox resolves HEAD timestamp cleanly
            src_cmd = (
                f'unset SOURCE_DATE_EPOCH KBUILD_BUILD_TIMESTAMP; '
                f'source "{sandbox}/scripts/resolve-build-timestamp.sh"; '
                f'resolve_dijun_build_timestamp "{sandbox}" ""; '
                f'printf "%s|%s\\n" "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP"'
            )
            res = subprocess.run(["bash", "-c", src_cmd], capture_output=True, text=True, check=True)
            self.assertEqual(res.stdout.strip(), "1796521312|Sun Dec  6 01:41:52 UTC 2026")
        else:
            # Running directly inside applied kernel repo
            for fn in ("resolve-build-timestamp.sh", "build-kernel.sh", "build-extmod.sh"):
                p = KERNEL_REPO / "scripts" / fn
                self.assertTrue(p.is_file(), f"Missing {p}")
                syn = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
                self.assertEqual(syn.returncode, 0, syn.stderr)
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("Thu Jan  1 00:00:00 UTC 1970", txt)
                self.assertNotIn("1700000000", txt)

    def test_07_v337_builder_patch_applies_and_removes_1970_and_1700000000(self) -> None:
        if PATCH_FILE is None:
            self.skipTest("Standalone kernel-repo test mode (v337 delivery patch not co-located)")
        patch4 = PATCH_FILE.parent / "0004-v337-builder-anchor-timestamp-and-touch-epoch.patch"
        v337_orig = KERNEL_REPO.parents[1] / "local-build/bootb-v337-mod10s-10b-20261206/tools/build_v337_kernel.sh"
        if not patch4.is_file() or not v337_orig.is_file():
            self.skipTest("v337 builder script or patch 0004 not present")
        sandbox = self.work_dir / "v337_sandbox"
        if sandbox.exists():
            shutil.rmtree(sandbox)
        (sandbox / "tools").mkdir(parents=True)
        shutil.copy2(v337_orig, sandbox / "tools/build_v337_kernel.sh")
        subprocess.run(["git", "init", "-q", str(sandbox)], check=True)
        subprocess.run(["git", "-C", str(sandbox), "apply", str(patch4)], check=True)
        patched_p = sandbox / "tools/build_v337_kernel.sh"
        syn = subprocess.run(["bash", "-n", str(patched_p)], capture_output=True, text=True, check=False)
        self.assertEqual(syn.returncode, 0, f"bash -n failed on patched v337 builder: {syn.stderr}")
        txt = patched_p.read_text(encoding="utf-8")
        self.assertNotIn("Thu Jan  1 00:00:00 UTC 1970", txt)
        self.assertNotIn("@1700000000", txt)
        self.assertIn('touch -d "@${SOURCE_DATE_EPOCH}"', txt)
        self.assertIn("resolve-build-timestamp.sh", txt)

        # Extract and execute the timestamp resolution block directly in BOTH modes:
        #   (A) with resolve-build-timestamp.sh present in $KDT
        #   (B) fallback branch when 0004 is applied before 0003 (no resolve-build-timestamp.sh)
        lines = txt.splitlines()
        start_i = next(i for i, ln in enumerate(lines) if ln.startswith('if [ -r "$KDT/scripts/resolve-build-timestamp.sh" ]; then'))
        end_i = next(i for i in range(start_i, len(lines)) if lines[i] == "fi")
        block = "\n".join(lines[start_i : end_i + 1])

        fake_kdt_no_helper = self.work_dir / "fake_kdt_no_helper"
        fake_kdt_no_helper.mkdir(parents=True, exist_ok=True)
        fake_aosp = self.work_dir / "fake_aosp_git"
        if fake_aosp.exists():
            shutil.rmtree(fake_aosp)
        fake_aosp.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(fake_aosp)], check=True)
        (fake_aosp / "Makefile").write_text("VERSION = 6\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(fake_aosp), "add", "Makefile"], check=True)
        genv = os.environ.copy()
        genv.update({
            "GIT_AUTHOR_NAME": "Builder",
            "GIT_AUTHOR_EMAIL": "builder@example.invalid",
            "GIT_COMMITTER_NAME": "Builder",
            "GIT_COMMITTER_EMAIL": "builder@example.invalid",
            "GIT_AUTHOR_DATE": "2026-11-25T08:00:00Z",
            "GIT_COMMITTER_DATE": "2026-11-25T08:00:00Z",
        })
        subprocess.run(["git", "-C", str(fake_aosp), "commit", "-q", "-m", "aosp"], env=genv, check=True)

        # Fallback branch (non-git KDT + git AOSP_GIT) -> anchors to AOSP_GIT HEAD!
        run_fb = subprocess.run(
            ["bash", "-c", f'set -euo pipefail; unset SOURCE_DATE_EPOCH KBUILD_BUILD_TIMESTAMP; KDT="{fake_kdt_no_helper}"; AOSP_GIT="{fake_aosp}";\n{block}\nprintf "%s|%s\\n" "$SOURCE_DATE_EPOCH" "$KBUILD_BUILD_TIMESTAMP"'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(run_fb.returncode, 0, run_fb.stderr)
        self.assertEqual(run_fb.stdout.strip(), "1795593600|Wed Nov 25 08:00:00 UTC 2026")

        # Fallback branch MUST reject malformed octal SOURCE_DATE_EPOCH="08"
        run_bad = subprocess.run(
            ["bash", "-c", f'set -euo pipefail; export SOURCE_DATE_EPOCH=08; unset KBUILD_BUILD_TIMESTAMP; KDT="{fake_kdt_no_helper}"; AOSP_GIT="{fake_aosp}";\n{block}'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(run_bad.returncode, 2, f"0004 fallback must reject octal SOURCE_DATE_EPOCH=08, got rc={run_bad.returncode}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
