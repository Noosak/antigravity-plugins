"""Shared fail-closed plugin verification kernel for Noosak/* plugin repositories."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

MD_MAX_LINE_CHARS = 650
MD_PROSE_ADVISORY_CHARS = 360
PY_ADVISORY_LINES = 800
PY_MAX_LINES = 1200
AGENTS_MAX_LINE_CHARS = 320
SKILL_DESC_MAX_CHARS = 550
DEFAULT_RULES_MAX_BYTES = 4500
MIN_REFERENCE_MD_LINES = 30
SKILL_ADVISORY_LINES = 250
SKILL_ADVISORY_EXEMPT = ("reverse-engineer-anything",)
_SKILL_MD_REL_LINK_RE = re.compile(r"\]\((\./[^)#\s]+|(?:references|scripts)/[^)#\s]+)\)")
_SKILL_PLUGIN_SPAN_RE = re.compile(
    r"`(?:<plugin>|<skill_dir>|\.)/((?:references|scripts)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)`"
)
LF_REQUIRED_SUFFIXES = {
    ".md", ".py", ".sh", ".ps1", ".json", ".toml", ".tsv",
    ".yaml", ".yml", ".tla", ".cfg", ".smt2", ".gitignore",
}
LF_REQUIRED_NAMES = {"LICENSE", ".gitignore", ".gitmodules", "pre-commit"}
FORBIDDEN_DIRS = {"venvs", ".venv", "node_modules"}
FORBIDDEN_NAMES = {".gitea_token", ".env", "mcp_config.json", "mcp_config.local.json"}
FORBIDDEN_SUFFIXES = {".token", ".key", ".pem"}
BOUNDARY_HEADING = "## Boundary & Stop Conditions"
BOUNDARY_STOP_TOKENS = (
    "[OUT_OF_BOUNDARY]",
    "[BLOCKED_SPEC_UNANCHORED]",
    "[BLOCKED_MISSING_PREREQ]",
    "[ESCALATE_TO_PLANNER]",
    "PARTIAL / UNVERIFIED",
)
KB_SOURCE_KINDS = {
    "mcp_repo",
    "mcp_tool",
    "local_compile_db",
    "local_script",
    "workspace_glob",
}
_GIT_OVERRIDE_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
)


def clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Strip inherited GIT_* hook overrides so subprocesses target their own repo."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_OVERRIDE_VARS}
    if extra:
        env.update(extra)
    return env


def _repo_files(root: Path) -> list[Path]:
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

    skip = {".git", ".venv", "venvs", "__pycache__", "node_modules"}
    return sorted(
        p for p in root.rglob("*") if p.is_file() and not any(s in p.parts for s in skip)
    )


_BLOCK_SCALAR_RE = re.compile(r"^[>|][+-]?$")


def _strip_matching_quotes(value: str) -> str:
    s = value.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        return s[1:-1]
    return s


def parse_skill_frontmatter(text: str) -> tuple[str | None, str | None, list[str]]:
    """Parse YAML frontmatter `name` and single/multi-line `description` values."""
    if not text.startswith("---\n"):
        return None, None, ["missing YAML frontmatter opener"]
    end = text.find("\n---\n", 4)
    if end == -1:
        return None, None, ["unterminated YAML frontmatter"]
    fm_lines = text[4:end].splitlines()
    name: str | None = None
    desc: str | None = None
    i = 0
    while i < len(fm_lines):
        line = fm_lines[i]
        if line.startswith("name:") and name is None:
            name = _strip_matching_quotes(line.split(":", 1)[1])
            i += 1
        elif line.startswith("description:") and desc is None:
            raw_val = line.split(":", 1)[1].strip()
            i += 1
            if _BLOCK_SCALAR_RE.match(raw_val):
                block: list[str] = []
                while i < len(fm_lines) and (not fm_lines[i].strip() or fm_lines[i][0].isspace()):
                    block.append(fm_lines[i].strip())
                    i += 1
                if raw_val.startswith("|"):
                    desc = "\n".join(block).strip()
                else:
                    desc = " ".join(b for b in block if b)
            else:
                parts = [raw_val] if raw_val else []
                while i < len(fm_lines) and fm_lines[i] and fm_lines[i][0].isspace():
                    parts.append(fm_lines[i].strip())
                    i += 1
                desc = _strip_matching_quotes(" ".join(parts))
        else:
            i += 1
    return name, desc, []


def _check_frontmatter(text: str, rel: str, expected_name: str | None = None) -> list[str]:
    actual_name, desc_val, parse_errs = parse_skill_frontmatter(text)
    if parse_errs:
        return [f"{err} in {rel}" for err in parse_errs]
    errs: list[str] = []
    if actual_name is None:
        errs.append(f"frontmatter missing name in {rel}")
    elif expected_name is not None and actual_name != expected_name:
        errs.append(f"frontmatter name '{actual_name}' != directory '{expected_name}' in {rel}")
    if desc_val is None:
        errs.append(f"frontmatter missing description in {rel}")
    elif len(desc_val) > SKILL_DESC_MAX_CHARS:
        errs.append(
            f"frontmatter description too long ({len(desc_val)} > {SKILL_DESC_MAX_CHARS} chars) in {rel}"
        )
    return errs


def _check_agent_markdown(text: str, rel: str, expected_name: str) -> list[str]:
    actual_name, desc_val, parse_errs = parse_skill_frontmatter(text)
    if parse_errs:
        return [f"{err} in {rel}" for err in parse_errs]
    errs: list[str] = []
    if actual_name is None:
        errs.append(f"frontmatter missing name in {rel}")
    elif actual_name != expected_name:
        errs.append(f"frontmatter name '{actual_name}' != file stem '{expected_name}' in {rel}")
    if not desc_val:
        errs.append(f"frontmatter missing description in {rel}")
    elif len(desc_val) > SKILL_DESC_MAX_CHARS:
        errs.append(
            f"frontmatter description too long ({len(desc_val)} > {SKILL_DESC_MAX_CHARS} chars) in {rel}"
        )
    end = text.find("\n---\n", 4)
    fm_lines = [line.strip() for line in text[4:end].splitlines()]
    if not any(re.match(r"^subagent:\s*true$", ln) for ln in fm_lines):
        errs.append(f"frontmatter missing 'subagent: true' in {rel}")
    if not any(re.match(r"^mainAgent:\s*false$", ln) for ln in fm_lines):
        errs.append(f"frontmatter missing 'mainAgent: false' in {rel}")
    if not any(re.match(r"^tools:\s*\[?.+", ln) or ln == "tools:" for ln in fm_lines):
        errs.append(f"frontmatter missing explicit 'tools:' in {rel}")
    return errs


def _check_skill_internal_links(root: Path, skill_md: Path, text: str, rel: str) -> list[str]:
    errs: list[str] = []
    seen: set[str] = set()
    for pat in (_SKILL_MD_REL_LINK_RE, _SKILL_PLUGIN_SPAN_RE):
        for match in pat.finditer(text):
            target = match.group(1)
            if target in seen or any(ch in target for ch in "<*{"):
                continue
            seen.add(target)
            c1 = (skill_md.parent / target).resolve()
            c2 = (root / target).resolve()
            if not c1.exists() and not c2.exists():
                errs.append(f"broken internal link '{target}' in {rel}")
    return errs


def _check_boundary_section(text: str, rel: str) -> list[str]:
    if BOUNDARY_HEADING not in text:
        return [f"missing '{BOUNDARY_HEADING}' section in {rel}"]
    if not any(tok in text for tok in BOUNDARY_STOP_TOKENS):
        return [f"missing canonical stop token in {rel}"]
    return []


def _check_kb_providers(kb_path: Path) -> list[str]:
    try:
        data = json.loads(kb_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"invalid kb_providers.json: {exc}"]
    if not isinstance(data, dict):
        return ["kb_providers.json root must be a JSON object"]

    errs: list[str] = []
    ver = data.get("schema_version")
    if isinstance(ver, bool) or ver != 1:
        errs.append("kb_providers.json schema_version must be 1")
    registry = data.get("registry")
    if not isinstance(registry, str) or not registry.strip():
        errs.append("kb_providers.json registry must be a non-empty string")
    providers = data.get("providers")
    if not isinstance(providers, list) or not providers:
        errs.append("kb_providers.json providers must be a non-empty list")
        return errs

    seen_ids: set[str] = set()
    for idx, entry in enumerate(providers):
        if not isinstance(entry, dict):
            errs.append(f"kb_providers.json providers[{idx}] must be an object")
            continue
        pid = entry.get("id")
        if not isinstance(pid, str) or not pid.strip():
            errs.append(f"kb_providers.json providers[{idx}] id must be a non-empty string")
            pid_label = f"providers[{idx}]"
        elif pid in seen_ids:
            errs.append(f"kb_providers.json duplicate provider id: {pid}")
            pid_label = pid
        else:
            seen_ids.add(pid)
            pid_label = pid
        title = entry.get("title")
        if not isinstance(title, str) or not title.strip():
            errs.append(f"kb_providers.json {pid_label} title must be a non-empty string")
        stop = entry.get("unanchored_stop")
        if stop not in BOUNDARY_STOP_TOKENS:
            errs.append(
                f"kb_providers.json {pid_label} unanchored_stop must be one of {BOUNDARY_STOP_TOKENS}"
            )
        sources = entry.get("sources")
        if not isinstance(sources, list) or not sources:
            errs.append(f"kb_providers.json {pid_label} sources must be a non-empty list")
            continue
        for sidx, src in enumerate(sources):
            if not isinstance(src, dict) or src.get("kind") not in KB_SOURCE_KINDS:
                errs.append(
                    f"kb_providers.json {pid_label} sources[{sidx}] kind must be in {sorted(KB_SOURCE_KINDS)}"
                )
    return errs


def check_tracked_files_hygiene(
    root: Path,
    files: list[Path],
    *,
    extra_forbidden_names: frozenset[str] = frozenset(),
) -> list[str]:
    """Validate forbidden paths, strict LF endings, Markdown line width, and Python length."""
    errors: list[str] = []
    forbidden_names = FORBIDDEN_NAMES | extra_forbidden_names
    for item in files:
        rel_parts = item.relative_to(root).parts
        rel = item.relative_to(root).as_posix()
        name = item.name
        if any(part in FORBIDDEN_DIRS for part in rel_parts):
            errors.append(f"forbidden directory file visible to git: {rel}")
        if name in forbidden_names or name.startswith(".env.") or (
            name.startswith("mcp_config") and name.endswith(".json") and not name.endswith(".example.json")
        ):
            errors.append(f"forbidden local/secret file visible to git: {rel}")
        if item.suffix.lower() in FORBIDDEN_SUFFIXES:
            errors.append(f"forbidden secret suffix visible to git: {rel}")

        suffix = item.suffix.lower()
        check_lf = (
            suffix in LF_REQUIRED_SUFFIXES
            or name in LF_REQUIRED_NAMES
            or ".githooks/" in f"/{rel}"
        )
        if check_lf and b"\r" in item.read_bytes():
            errors.append(f"CR/CRLF line endings found in {rel}")

        if suffix == ".md":
            for lineno, line in enumerate(
                item.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                if len(line) >= MD_MAX_LINE_CHARS:
                    errors.append(
                        f"Markdown line too long ({len(line)} >= {MD_MAX_LINE_CHARS}): {rel}:{lineno}"
                    )
        elif suffix == ".py":
            nlines = len(item.read_text(encoding="utf-8", errors="replace").splitlines())
            if nlines >= PY_MAX_LINES:
                errors.append(f"Python file too large ({nlines} >= {PY_MAX_LINES} lines): {rel}")
    return errors


def find_long_prose_lines(
    text: str,
    max_chars: int = MD_PROSE_ADVISORY_CHARS,
) -> list[tuple[int, int]]:
    """Return `(lineno, length)` for body prose lines exceeding `max_chars`."""
    offset = 0
    body = text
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
        if in_fence or stripped.startswith("|"):
            continue
        if len(line) >= max_chars:
            hits.append((offset + idx, len(line)))
    return hits


def check_repo(
    root: Path,
    *,
    allow_rules_agents_md: bool = False,
    rules_max_bytes: int = DEFAULT_RULES_MAX_BYTES,
    exempt_boundary_skills: tuple[str, ...] = (),
) -> list[str]:
    """Validate budgets, LF hygiene, leak guard, rule placement, and skill boundaries."""
    errors: list[str] = []
    for req in ("plugin.json", "README.md", "CONTRIBUTING.md", "LICENSE", ".githooks/pre-commit"):
        if not (root / req).is_file():
            errors.append(f"missing {req}")

    for json_name in ("plugin.json", "hooks.json"):
        jp = root / json_name
        if jp.is_file():
            try:
                json.loads(jp.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"invalid {json_name}: {exc}")

    kb_path = root / "kb_providers.json"
    if kb_path.is_file():
        errors.extend(_check_kb_providers(kb_path))

    rules_dir = root / "rules"
    if allow_rules_agents_md:
        agents_path = rules_dir / "AGENTS.md"
        if not agents_path.is_file():
            errors.append("missing rules/AGENTS.md")
        else:
            raw_agents = agents_path.read_bytes()
            if len(raw_agents) >= rules_max_bytes:
                errors.append(f"rules/AGENTS.md size {len(raw_agents)} >= {rules_max_bytes} B")
            max_ag = max(
                (len(line) for line in raw_agents.decode("utf-8", errors="replace").splitlines()),
                default=0,
            )
            if max_ag >= AGENTS_MAX_LINE_CHARS:
                errors.append(f"rules/AGENTS.md max line {max_ag} >= {AGENTS_MAX_LINE_CHARS} chars")
    elif rules_dir.is_dir() and list(rules_dir.glob("*.md")):
        errors.append(
            "domain plugin must not contain always-on rules/*.md; move rules into on-demand skills/*/SKILL.md"
        )

    skills_dir = root / "skills"
    if skills_dir.is_dir():
        for skill_md in sorted(skills_dir.glob("*/SKILL.md")):
            rel = skill_md.relative_to(root).as_posix()
            text = skill_md.read_text(encoding="utf-8", errors="replace")
            errors.extend(_check_frontmatter(text, rel, expected_name=skill_md.parent.name))
            errors.extend(_check_skill_internal_links(root, skill_md, text, rel))
            if skill_md.parent.name not in exempt_boundary_skills:
                errors.extend(_check_boundary_section(text, rel))

    agents_dir = root / "agents"
    if agents_dir.is_dir():
        for agent_md in sorted(agents_dir.glob("*.md")):
            rel = agent_md.relative_to(root).as_posix()
            text = agent_md.read_text(encoding="utf-8", errors="replace")
            errors.extend(_check_agent_markdown(text, rel, expected_name=agent_md.stem))

    ref_mds = list(root.glob("skills/*/references/*.md")) + list(root.glob("references/*.md"))
    for ref_md in sorted(ref_mds):
        if not ref_md.is_file():
            continue
        rel = ref_md.relative_to(root).as_posix()
        nlines = len(ref_md.read_text(encoding="utf-8", errors="replace").splitlines())
        if nlines < MIN_REFERENCE_MD_LINES:
            errors.append(
                f"micro-fragment reference markdown ({nlines} < {MIN_REFERENCE_MD_LINES} lines): {rel}; "
                "keep cohesive concepts in SKILL.md or consolidate reference doc"
            )

    errors.extend(check_tracked_files_hygiene(root, _repo_files(root)))
    return errors


def find_preflight_script(root: Path) -> Path | None:
    env_path = os.environ.get("PREFLIGHT_SANITIZE_PY", "").strip()
    if env_path and Path(env_path).is_file():
        return Path(env_path)
    for cand in (
        root / "scripts" / "preflight_sanitize.py",
        root.parent / "formal-verification" / "scripts" / "preflight_sanitize.py",
    ):
        if cand.is_file():
            return cand
    return None


def install_hooks(root: Path) -> int:
    proc = subprocess.run(
        ["git", "-C", str(root), "config", "core.hooksPath", ".githooks"],
        env=clean_git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"ERROR: git config core.hooksPath failed: {proc.stderr.strip()}", file=sys.stderr)
        return proc.returncode
    print(f"Configured git core.hooksPath=.githooks for {root}")
    return 0


def run_verification(
    root: Path,
    *,
    allow_rules_agents_md: bool = False,
    rules_max_bytes: int = DEFAULT_RULES_MAX_BYTES,
    exempt_boundary_skills: tuple[str, ...] = (),
    test_python: str | None = None,
    extra_test_env: dict[str, str] | None = None,
    extra_check_fn: Callable[[Path], int] | None = None,
) -> int:
    """Run full fail-closed verification gate for a plugin repository."""
    parser = argparse.ArgumentParser(description=f"Verify plugin {root.name}.")
    parser.add_argument("--install-hooks", action="store_true", help="Set core.hooksPath=.githooks")
    parser.add_argument(
        "--skip-external-sanitize",
        action="store_true",
        help="Allow running standalone without preflight_sanitize.py",
    )
    parser.add_argument(
        "--allow-missing-z3",
        action="store_true",
        help="Accepted for compatibility with Z3-backed plugins",
    )
    args = parser.parse_args()

    if args.install_hooks:
        return install_hooks(root)

    errors = check_repo(
        root,
        allow_rules_agents_md=allow_rules_agents_md,
        rules_max_bytes=rules_max_bytes,
        exempt_boundary_skills=exempt_boundary_skills,
    )
    if errors:
        print("VERIFY FAILED (budget/hygiene/LF errors):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    if (root / "skills").is_dir():
        for skill_md in sorted((root / "skills").glob("*/SKILL.md")):
            if skill_md.parent.name in SKILL_ADVISORY_EXEMPT:
                continue
            nlines = len(skill_md.read_text(encoding="utf-8", errors="replace").splitlines())
            if nlines > SKILL_ADVISORY_LINES:
                rel = skill_md.relative_to(root).as_posix()
                print(
                    f"ADVISORY: {rel} is {nlines} lines (> {SKILL_ADVISORY_LINES}); "
                    "verify static checks live in scripts/ and external facts in kb_providers.json "
                    "— never shallow-split a cohesive concept."
                )

    for item in _repo_files(root):
        rel = item.relative_to(root).as_posix()
        suffix = item.suffix.lower()
        if suffix == ".py":
            nlines = len(item.read_text(encoding="utf-8", errors="replace").splitlines())
            if nlines > PY_ADVISORY_LINES:
                print(
                    f"ADVISORY: {rel} is {nlines} lines (> {PY_ADVISORY_LINES}); "
                    "split only along true capability seams (1 capability <-> 1 module), never compress formatting."
                )
        elif suffix == ".md":
            text = item.read_text(encoding="utf-8", errors="replace")
            for lineno, length in find_long_prose_lines(text):
                print(
                    f"ADVISORY: {rel}:{lineno} prose line is {length} chars (>= {MD_PROSE_ADVISORY_CHARS}); "
                    "unpack multi-clause bullets (<= 2 invariants/bullet) for small-model recall."
                )

    tests_dir = root / "tests"
    if tests_dir.is_dir() and list(tests_dir.glob("test_*.py")):
        tp = subprocess.run(
            [test_python or sys.executable, "-B", "-m", "unittest", "discover", "-s", str(tests_dir), "-v"],
            cwd=str(root),
            env=clean_git_env(extra_test_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        print(tp.stdout, end="")
        if tp.returncode != 0 or "skipped=" in tp.stdout:
            print("VERIFY FAILED (unit tests failed or skipped)", file=sys.stderr)
            return 2

    if extra_check_fn is not None:
        rc = extra_check_fn(root)
        if rc != 0:
            return rc

    preflight = find_preflight_script(root)
    if preflight is None:
        if args.skip_external_sanitize:
            print(f"VERIFY PARTIAL / UNVERIFIED ({root.name}: external preflight_sanitize skipped)")
            return 0
        print(
            "ERROR: preflight_sanitize.py not found in ../formal-verification/scripts or PREFLIGHT_SANITIZE_PY",
            file=sys.stderr,
        )
        return 2

    sp = subprocess.run(
        [sys.executable, "-B", str(preflight), "--root", str(root), "--check-skill-decoupling"],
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
        print("VERIFY FAILED (preflight_sanitize rejected repo)", file=sys.stderr)
        return sp.returncode

    print(f"VERIFY PASSED ({root.name}: budgets, leak guard, and decoupling checks clean)")
    return 0
