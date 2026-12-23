#!/usr/bin/env python3
"""Pure-stdlib plugin self-verifier for `Noosak/antigravity-plugins`.

Validates only plugin metadata, LF hygiene, rule byte caps, index config syntax,
and optional plugin self-tests. Never hosts or gates external user projects.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

COMBINED_RULES_MAX_BYTES = 3072
FORBIDDEN_SUPERPROJECT_PATHS = (
    "tools/agy-gate",
    "bin/agy-gate-run",
    "bin/agy-gate-run.cmd",
    "architecture-review/hooks.json",
)
SUPERPROJECT_LF_FILES = (
    ".githooks/pre-commit",
    "AGENTS.md",
    "README.md",
    "CONTRIBUTING.md",
    "config/coarse_routes.toml",
    "scripts/_plugin_verifier.py",
)


def find_long_prose_lines(text: str, max_chars: int = 360) -> list[tuple[int, int]]:
    offset, body = 0, text
    if text.startswith("---\n"):
        end_fm = text.find("\n---\n", 4)
        if end_fm != -1:
            offset = text[: end_fm + 5].count("\n")
            body = text[end_fm + 5 :]
    hits: list[tuple[int, int]] = []
    in_fence = False
    for idx, line in enumerate(body.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if not in_fence and not stripped.startswith("|") and len(line) >= max_chars:
            hits.append((offset + idx, len(line)))
    return hits


def _validate_lf(path: Path, label: str, errors: list[str]) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        errors.append(f"unreadable {label}: {exc}")
        return None
    if b"\r" in raw:
        errors.append(f"CR/CRLF line ending in {label}")
    return raw.decode("utf-8", errors="replace")


def _validate_skill_md(path: Path, label: str, errors: list[str]) -> None:
    text = _validate_lf(path, label, errors)
    if text is None:
        return
    if not text.startswith("---\n"):
        errors.append(f"missing YAML frontmatter in {label}")
        return
    end_fm = text.find("\n---\n", 4)
    if end_fm == -1:
        errors.append(f"unterminated YAML frontmatter in {label}")
        return
    fm = text[4:end_fm]
    if "name:" not in fm or "description:" not in fm:
        errors.append(f"frontmatter missing name/description in {label}")


def check_repo(
    repo_root,
    allow_rules_agents_md: bool = False,
    rules_max_bytes: int = 4500,
    exempt_boundary_skills=(),
) -> list[str]:
    del exempt_boundary_skills
    root = Path(repo_root)
    errors: list[str] = []
    rules_dir = root / "rules"
    if rules_dir.is_dir():
        for rf in sorted(rules_dir.glob("*.md")):
            rel = rf.relative_to(root).as_posix()
            _validate_lf(rf, rel, errors)
            if rel == "rules/AGENTS.md":
                if not allow_rules_agents_md:
                    errors.append("unexpected rules/AGENTS.md in domain plugin")
                elif rf.stat().st_size > rules_max_bytes:
                    errors.append(f"rules/AGENTS.md size={rf.stat().st_size}B > {rules_max_bytes}B")
            elif not allow_rules_agents_md:
                errors.append(f"unexpected rule file in domain plugin: {rel}")
    skills_dir = root / "skills"
    if skills_dir.is_dir():
        for smd in sorted(skills_dir.glob("*/SKILL.md")):
            _validate_skill_md(smd, smd.relative_to(root).as_posix(), errors)
    return errors


def _dir_has_py_tests(tests_dir: Path) -> bool:
    return tests_dir.is_dir() and any(tests_dir.glob("test_*.py"))


def run_verification(
    repo_root,
    allow_rules_agents_md: bool = False,
    rules_max_bytes: int = 4500,
    exempt_boundary_skills=(),
    test_python=None,
    extra_test_env=None,
    extra_check_fn=None,
) -> int:
    root = Path(repo_root)
    errors = check_repo(root, allow_rules_agents_md, rules_max_bytes, exempt_boundary_skills)
    tests_dir = root / "tests"
    if _dir_has_py_tests(tests_dir):
        py_exe = str(test_python) if test_python else sys.executable
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra_test_env:
            env.update({str(k): str(v) for k, v in extra_test_env.items()})
        rc = subprocess.run(
            [py_exe, "-B", "-m", "unittest", "discover", "-s", str(tests_dir), "-v"],
            cwd=str(root),
            env=env,
            check=False,
        ).returncode
        if rc != 0:
            errors.append(f"python unittest failed (exit {rc})")
    if errors:
        print(f"PLUGIN VERIFY FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2
    if extra_check_fn is not None:
        return int(extra_check_fn(root) or 0)
    print(f"PLUGIN VERIFY PASSED | root={root} | errors=0")
    return 0


def verify_superproject(root: Path) -> int:
    errors: list[str] = []
    for rel in FORBIDDEN_SUPERPROJECT_PATHS:
        if (root / rel).exists():
            errors.append(f"forbidden global engine/hook path present: {rel}")
    for rel in SUPERPROJECT_LF_FILES:
        p = root / rel
        if p.is_file():
            _validate_lf(p, rel, errors)
    routes_path = root / "config" / "coarse_routes.toml"
    if not routes_path.is_file():
        errors.append("missing config/coarse_routes.toml")
    else:
        try:
            import tomllib  # Python 3.11+

            tomllib.loads(routes_path.read_text(encoding="utf-8"))
        except ModuleNotFoundError:
            if "schema_version" not in routes_path.read_text(encoding="utf-8"):
                errors.append("invalid config/coarse_routes.toml (missing schema_version)")
        except Exception as exc:
            errors.append(f"invalid config/coarse_routes.toml: {exc}")
    kb_path = root / "global-skill-router" / "kb_providers.json"
    if kb_path.is_file():
        try:
            json.loads(kb_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"invalid global-skill-router/kb_providers.json: {exc}")
    rules_bytes = 0
    for rel in ("architecture-review/rules/AGENTS.md", "global-skill-router/rules/AGENTS.md"):
        p = root / rel
        if p.is_file():
            rules_bytes += p.stat().st_size
    if rules_bytes > COMBINED_RULES_MAX_BYTES:
        errors.append(f"combined active rules/AGENTS.md={rules_bytes}B > {COMBINED_RULES_MAX_BYTES}B")
    if errors:
        print(f"SUPERPROJECT VERIFY FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2
    print(f"SUPERPROJECT VERIFY PASSED | root={root} | rules_bytes={rules_bytes}/{COMBINED_RULES_MAX_BYTES} | errors=0")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--superproject":
        return verify_superproject(Path(argv[1]).resolve())
    print("usage: _plugin_verifier.py --superproject <root>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
