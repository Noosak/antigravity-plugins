"""Thin transition shim forwarding child verify_plugin.py calls to agy-gate."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_LAUNCHER = _ROOT / "bin" / ("agy-gate-run.cmd" if os.name == "nt" else "agy-gate-run")


def _build_cmd(repo_root, allow_rules_agents_md, rules_max_bytes, exempt_boundary_skills, test_python, skip_tests):
    cmd = [str(_LAUNCHER), "plugin-verify", "--root", str(repo_root), "--rules-max-bytes", str(rules_max_bytes)]
    if allow_rules_agents_md:
        cmd.append("--allow-rules-agents-md")
    if skip_tests:
        cmd.append("--skip-tests")
    for skill in exempt_boundary_skills:
        cmd.extend(["--exempt-boundary-skill", str(skill)])
    if test_python is not None:
        cmd.extend(["--test-python", str(test_python)])
    return cmd


def run_verification(repo_root, allow_rules_agents_md=False, rules_max_bytes=4500, exempt_boundary_skills=(), test_python=None, extra_test_env=None, extra_check_fn=None) -> int:
    env = os.environ.copy()
    if extra_test_env:
        env.update({str(k): str(v) for k, v in extra_test_env.items()})
    rc = subprocess.run(_build_cmd(repo_root, allow_rules_agents_md, rules_max_bytes, exempt_boundary_skills, test_python, False), env=env, check=False).returncode
    if rc == 0 and extra_check_fn is not None:
        return int(extra_check_fn(Path(repo_root)) or 0)
    return rc


def check_repo(repo_root, allow_rules_agents_md=False, rules_max_bytes=4500, exempt_boundary_skills=()) -> list[str]:
    proc = subprocess.run(_build_cmd(repo_root, allow_rules_agents_md, rules_max_bytes, exempt_boundary_skills, None, True), capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    return [] if proc.returncode == 0 else [ln for ln in (proc.stderr or proc.stdout).splitlines() if ln.strip()]


def find_long_prose_lines(text: str, max_chars: int = 360) -> list[tuple[int, int]]:
    proc = subprocess.run([str(_LAUNCHER), "plugin-verify", "--check-prose-stdin", "--max-chars", str(max_chars)], input=text.encode("utf-8"), capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or "agy-gate prose check failed")
    return [(int(a), int(b)) for ln in proc.stdout.decode("utf-8", "replace").splitlines() if ":" in ln for a, b in [ln.split(":", 1)]]
