#!/usr/bin/env python3
"""Fail-closed verification gate for the antigravity-plugins superproject."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _plugin_verifier import check_tracked_files_hygiene, clean_git_env  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _superproject_files(root: Path) -> list[Path]:
    probe = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        env=clean_git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if probe.returncode == 0:
        out: list[Path] = []
        for rel_b in probe.stdout.split(b"\x00"):
            if not rel_b:
                continue
            p = root / rel_b.decode("utf-8", errors="surrogateescape")
            if p.is_file():
                out.append(p)
        return sorted(out)
    return []


def check_superproject(root: Path) -> list[str]:
    errors: list[str] = []
    for req in (".gitignore", "README.md", "CONTRIBUTING.md", "LICENSE", ".githooks/pre-commit"):
        if not (root / req).is_file():
            errors.append(f"missing {req}")
    if (root / "plugin.json").exists():
        errors.append("superproject root must not contain plugin.json")

    errors.extend(
        check_tracked_files_hygiene(
            root,
            _superproject_files(root),
            extra_forbidden_names=frozenset({"plugin.json"}),
        )
    )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify antigravity-plugins superproject.")
    parser.add_argument("--install-hooks", action="store_true", help="Install hooks on superproject & submodules")
    parser.add_argument("--skip-submodules", action="store_true", help="Skip submodule gate execution")
    parser.add_argument("--offline", action="store_true", help="Skip origin/main ancestor check")
    args = parser.parse_args()

    manage = REPO_ROOT / "scripts" / "manage_submodules.py"
    if args.install_hooks:
        return subprocess.run(
            [sys.executable, "-B", str(manage), "install-hooks"],
            env=clean_git_env(),
            check=False,
        ).returncode

    errors = check_superproject(REPO_ROOT)
    if errors:
        print("VERIFY FAILED (superproject budgets/hygiene):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    tests_dir = REPO_ROOT / "tests"
    if tests_dir.is_dir():
        tp = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(tests_dir), "-v"],
            cwd=str(REPO_ROOT),
            env=clean_git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        print(tp.stdout, end="")
        if tp.returncode != 0 or "skipped=" in tp.stdout:
            print("VERIFY FAILED (superproject unit tests failed or skipped)", file=sys.stderr)
            return 2

    preflight_env = os.environ.get("PREFLIGHT_SANITIZE_PY", "").strip()
    preflight = Path(preflight_env) if preflight_env else REPO_ROOT / "formal-verification" / "scripts" / "preflight_sanitize.py"
    if preflight.is_file():
        sp = subprocess.run(
            [sys.executable, "-B", str(preflight), "--root", str(REPO_ROOT), "--check-skill-decoupling"],
            env=clean_git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        print(sp.stdout, end="")
        if sp.returncode != 0:
            print("VERIFY FAILED (preflight_sanitize rejected superproject)", file=sys.stderr)
            return sp.returncode

    if not args.skip_submodules:
        cmd = [sys.executable, "-B", str(manage), "verify"]
        if args.offline:
            cmd.append("--offline")
        mp = subprocess.run(cmd, cwd=str(REPO_ROOT), env=clean_git_env(), check=False)
        if mp.returncode != 0:
            return mp.returncode

    print("VERIFY PASSED (antigravity-plugins superproject and submodules clean)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
