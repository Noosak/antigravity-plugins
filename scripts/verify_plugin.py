#!/usr/bin/env python3
"""Fail-closed verification gate for the antigravity-plugins superproject."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MD_MAX_LINE_CHARS = 600
PY_MAX_LINES = 800
LF_REQUIRED_SUFFIXES = {".md", ".py", ".sh", ".json", ".toml", ".yaml", ".yml", ".gitignore"}
LF_REQUIRED_NAMES = {"LICENSE", ".gitignore", ".gitmodules", "pre-commit"}
FORBIDDEN_DIRS = {"venvs", ".venv", "node_modules"}
FORBIDDEN_NAMES = {".gitea_token", ".env", "mcp_config.json", "mcp_config.local.json", "plugin.json"}
FORBIDDEN_SUFFIXES = {".token", ".key", ".pem"}


def _superproject_files(root: Path) -> list[Path]:
    probe = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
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

    for item in _superproject_files(root):
        rel = item.relative_to(root).as_posix()
        parts = item.relative_to(root).parts
        name = item.name
        if any(part in FORBIDDEN_DIRS for part in parts):
            errors.append(f"forbidden directory tracked: {rel}")
        if name in FORBIDDEN_NAMES or name.startswith(".env.") or (
            name.startswith("mcp_config") and name.endswith(".json")
        ):
            errors.append(f"forbidden file tracked at superproject root: {rel}")
        if item.suffix.lower() in FORBIDDEN_SUFFIXES:
            errors.append(f"forbidden secret suffix tracked: {rel}")

        suffix = item.suffix.lower()
        check_lf = (
            suffix in LF_REQUIRED_SUFFIXES
            or name in LF_REQUIRED_NAMES
            or ".githooks/" in f"/{rel}"
        )
        if check_lf and b"\r" in item.read_bytes():
            errors.append(f"CR/CRLF line endings found in {rel}")
        if suffix == ".md":
            for lineno, line in enumerate(item.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if len(line) >= MD_MAX_LINE_CHARS:
                    errors.append(f"Markdown line too long ({len(line)} >= {MD_MAX_LINE_CHARS}): {rel}:{lineno}")
        elif suffix == ".py":
            nlines = len(item.read_text(encoding="utf-8", errors="replace").splitlines())
            if nlines >= PY_MAX_LINES:
                errors.append(f"Python file too large ({nlines} >= {PY_MAX_LINES} lines): {rel}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify antigravity-plugins superproject.")
    parser.add_argument("--install-hooks", action="store_true", help="Install hooks on superproject & submodules")
    parser.add_argument("--skip-submodules", action="store_true", help="Skip submodule gate execution")
    parser.add_argument("--offline", action="store_true", help="Skip origin/main ancestor check")
    args = parser.parse_args()

    manage = REPO_ROOT / "scripts" / "manage_submodules.py"
    if args.install_hooks:
        return subprocess.run([sys.executable, "-B", str(manage), "install-hooks"], check=False).returncode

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
        mp = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
        if mp.returncode != 0:
            return mp.returncode

    print("VERIFY PASSED (antigravity-plugins superproject and submodules clean)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
