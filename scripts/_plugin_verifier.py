#!/usr/bin/env python3
"""Pure-stdlib plugin verifier, zero-diff route lookup, and submodule sync checker.

Modes:
  _plugin_verifier.py --superproject <root>
  _plugin_verifier.py --route --repo <dir> [--query <topic>] [--files f1,f2] [--json]
  _plugin_verifier.py --sync-status <root>
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path

COMBINED_RULES_MAX_BYTES = 3072
SELF_MAX_LINES = 450
SKIP_DIRS = {".git", "target", "node_modules", "venvs", ".venv", "__pycache__", ".cargo", "build", ".build", "managed_components", ".fw-context"}
_PATH_LEAK_RE = re.compile(r"(?<![A-Za-z0-9_])(?:[A-Za-z]:[\\/][A-Za-z0-9._\\/\-]+|/(?:home|Users)/[A-Za-z0-9._-]+/\S+)")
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
    "config/hooks.json",
    "scripts/_plugin_verifier.py",
    "scripts/skill_recall.py",
    "scripts/skill_recall_hook.py",
    "tests/test_skill_recall.py",
    "tests/test_skill_recall_hook.py",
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


def _check_leaks(root: Path, errors: list[str]) -> None:
    for cur, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            lo = fname.lower()
            if lo == ".env" or lo.startswith(".env.") or lo.endswith((".key", ".token", ".pem")):
                errors.append(f"forbidden secret file: {(Path(cur) / fname).relative_to(root).as_posix()}")
    for md in list(root.glob("rules/*.md")) + list(root.glob("skills/*/SKILL.md")):
        txt = md.read_text(encoding="utf-8", errors="replace")
        m = _PATH_LEAK_RE.search(txt)
        if m:
            errors.append(f"local path leak in {md.relative_to(root).as_posix()}: {m.group(0)}")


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
    _check_leaks(root, errors)
    return errors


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
    if tests_dir.is_dir() and any(tests_dir.glob("test_*.py")):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra_test_env:
            env.update({str(k): str(v) for k, v in extra_test_env.items()})
        rc = subprocess.run(
            [str(test_python) if test_python else sys.executable, "-B", "-m", "unittest", "discover", "-s", str(tests_dir), "-v"],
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


def _load_toml(path: Path) -> dict:
    import tomllib  # Python 3.11+

    return tomllib.loads(path.read_text(encoding="utf-8"))


def verify_superproject(root: Path) -> int:
    errors: list[str] = []
    self_lines = len(Path(__file__).read_text(encoding="utf-8").splitlines())
    if self_lines >= SELF_MAX_LINES:
        errors.append(f"scripts/_plugin_verifier.py lines={self_lines} >= {SELF_MAX_LINES}")
    for rel in FORBIDDEN_SUPERPROJECT_PATHS:
        if (root / rel).exists():
            errors.append(f"forbidden global engine/hook path present: {rel}")
    for rel in SUPERPROJECT_LF_FILES:
        if (root / rel).is_file():
            _validate_lf(root / rel, rel, errors)
    routes_path = root / "config" / "coarse_routes.toml"
    if not routes_path.is_file():
        errors.append("missing config/coarse_routes.toml")
    else:
        try:
            _load_toml(routes_path)
        except Exception as exc:
            errors.append(f"invalid config/coarse_routes.toml: {exc}")
    kb_path = root / "global-skill-router" / "kb_providers.json"
    if kb_path.is_file():
        try:
            json.loads(kb_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"invalid global-skill-router/kb_providers.json: {exc}")
    rules_bytes = sum(
        (root / rel).stat().st_size
        for rel in ("architecture-review/rules/AGENTS.md", "global-skill-router/rules/AGENTS.md")
        if (root / rel).is_file()
    )
    if rules_bytes > COMBINED_RULES_MAX_BYTES:
        errors.append(f"combined active rules/AGENTS.md={rules_bytes}B > {COMBINED_RULES_MAX_BYTES}B")
    tests_dir = root / "tests"
    if not errors and tests_dir.is_dir() and any(tests_dir.glob("test_*.py")):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        rc = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", str(tests_dir), "-v"], cwd=str(root), env=env, check=False).returncode
        if rc != 0:
            errors.append(f"superproject unittest failed (exit {rc})")
    if errors:
        print(f"SUPERPROJECT VERIFY FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2
    print(f"SUPERPROJECT VERIFY PASSED | root={root} | self_lines={self_lines} | rules_bytes={rules_bytes}/{COMBINED_RULES_MAX_BYTES} | errors=0")
    return 0


def _glob_match(rel: str, pattern: str) -> bool:
    pat = pattern.replace("\\", "/")
    if pat.startswith("**/"):
        sub = pat[3:]
        return fnmatch.fnmatch(rel, sub) or fnmatch.fnmatch(rel, pat)
    return fnmatch.fnmatch(rel, pat)


def _walk_shallow(root: Path, max_depth: int = 3, max_files: int = 4096) -> list[str]:
    out: list[str] = []
    for cur, dirs, files in os.walk(root):
        rel_dir = Path(cur).relative_to(root)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        if depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        for fname in sorted(files):
            out.append((rel_dir / fname).as_posix() if str(rel_dir) != "." else fname)
            if len(out) >= max_files:
                return out
    return out


def _git_changed_files(repo: Path) -> list[str]:
    p = subprocess.run(["git", "-C", str(repo), "diff", "--name-only", "HEAD"], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        return []
    return [ln.strip().replace("\\", "/") for ln in p.stdout.splitlines() if ln.strip()]


def route_repo(plugins_root: Path, repo: Path, query: str | None, files_arg: str | None, as_json: bool) -> int:
    cfg = _load_toml(plugins_root / "config" / "coarse_routes.toml")
    kb_path = plugins_root / "global-skill-router" / "kb_providers.json"
    kb_all = json.loads(kb_path.read_text(encoding="utf-8")).get("providers", []) if kb_path.is_file() else []
    shallow = _walk_shallow(repo)
    shallow_names = {p.rsplit("/", 1)[-1] for p in shallow}
    fps, skills, mcps, kb_ids = [], set(), set(), set()
    for fp in cfg.get("repo_fingerprints", []):
        hit = any(f in shallow_names for f in fp.get("files", [])) or any(
            _glob_match(p, g) for g in fp.get("globs", []) for p in shallow
        )
        if hit:
            fps.append(fp["id"])
            skills.add(fp["skill"])
            if fp.get("kb"):
                kb_ids.add(fp["kb"])
    files = [x.strip().replace("\\", "/") for x in files_arg.split(",") if x.strip()] if files_arg else _git_changed_files(repo)
    for r in cfg.get("routes", []):
        if any(
            f.rsplit("/", 1)[-1] in r.get("filenames", [])
            or any(f.endswith(ext) for ext in r.get("extensions", []))
            or any(_glob_match(f, g) for g in r.get("globs", []))
            for f in files
        ):
            skills.add(r["skill"])
            if r.get("mcp_hint"):
                mcps.add(r["mcp_hint"])
    q_low = (query or "").lower()
    q_tokens = set(re.findall(r"[a-z0-9_+-]+", q_low))
    if q_tokens:
        for k, vs in cfg.get("query_routes", {}).items():
            if k.lower() in q_tokens:
                skills.update(vs)
    for r in cfg.get("routes", []):
        if r["skill"] in skills and r.get("mcp_hint"):
            mcps.add(r["mcp_hint"])
    files_low = [f.lower() for f in files]
    kb_hits = [
        kp for kp in kb_all
        if kp["id"] in kb_ids
        or any(mp.lower() in f for mp in kp.get("match_paths", []) for f in files_low)
        or (q_tokens and (q_low == kp["id"].lower() or any(t.lower() in q_tokens for t in kp.get("query_tags", []))))
    ]
    for kp in kb_hits:
        for src in kp.get("sources", []):
            if src.get("server"):
                mcps.add(src["server"])
            for srv in src.get("servers", []):
                mcps.add(srv)
    canonical_mcps = {
        m for m in mcps
        if not any(other != m and other.endswith(f"_{m}") for other in mcps)
    }
    skill_map: dict[str, str] = {}
    for smd in sorted(plugins_root.glob("*/skills/*/SKILL.md")):
        skill_map.setdefault(smd.parent.name, smd.as_posix())
    skill_entries = [{"name": s, "path": skill_map.get(s)} for s in sorted(skills)]
    result = {
        "repo": repo.as_posix(),
        "fingerprints": fps,
        "skills": skill_entries,
        "mcp_hints": sorted(canonical_mcps),
        "kb_providers": [{"id": kp["id"], "sources": kp.get("sources", [])} for kp in kb_hits],
    }
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"ROUTE repo={result['repo']}")
        print(f"FINGERPRINTS [{', '.join(fps)}]")
        print(f"SKILLS [{', '.join(e['name'] for e in skill_entries)}]")
        for e in skill_entries:
            if e["path"]:
                print(f"  - {e['name']}: {e['path']}")
        if canonical_mcps:
            print(f"MCP [{', '.join(sorted(canonical_mcps))}]")
        if kb_hits:
            print(f"KB [{', '.join(kp['id'] for kp in kb_hits)}]")
    return 0


def sync_status(root: Path) -> int:
    p = subprocess.run(["git", "-C", str(root), "submodule", "status"], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        print(f"ERROR: git submodule status failed: {p.stderr.strip()}", file=sys.stderr)
        return 2
    ok = True
    for raw in p.stdout.splitlines():
        if not raw.strip():
            continue
        parts = raw[1:].split()
        link_flag, link_sha, sub_rel = raw[0], parts[0], parts[1]
        sub_dir = root / sub_rel
        head = subprocess.run(["git", "-C", str(sub_dir), "rev-parse", "HEAD"], capture_output=True, text=True, check=False).stdout.strip()
        dirty = len([ln for ln in subprocess.run(["git", "-C", str(sub_dir), "status", "--porcelain"], capture_output=True, text=True, check=False).stdout.splitlines() if ln.strip()])
        lr = subprocess.run(["git", "-C", str(sub_dir), "rev-list", "--left-right", "--count", "HEAD...@{upstream}"], capture_output=True, text=True, check=False)
        lr_parts = lr.stdout.split() if lr.returncode == 0 else []
        if len(lr_parts) < 2:
            ok = False
            print(f"{sub_rel:<24} link={link_sha[:8]} head={head[:8]} dirty={dirty} upstream=NONE DRIFT")
            continue
        ahead, behind = int(lr_parts[0]), int(lr_parts[1])
        aligned = link_flag == " " and head == link_sha and dirty == 0 and ahead == 0 and behind == 0
        if not aligned:
            ok = False
        print(f"{sub_rel:<24} link={link_sha[:8]} head={head[:8]} dirty={dirty} ahead={ahead} behind={behind} {'OK' if aligned else 'DRIFT'}")
    return 0 if ok else 2


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--superproject":
        return verify_superproject(Path(argv[1]).resolve())
    if len(argv) == 2 and argv[0] == "--sync-status":
        return sync_status(Path(argv[1]).resolve())
    if argv and argv[0] == "--route":
        ap = argparse.ArgumentParser(prog="_plugin_verifier.py --route")
        ap.add_argument("--repo", required=True)
        ap.add_argument("--query")
        ap.add_argument("--files")
        ap.add_argument("--json", action="store_true")
        a = ap.parse_args(argv[1:])
        return route_repo(Path(__file__).resolve().parent.parent, Path(a.repo).resolve(), a.query, a.files, a.json)
    print("usage: _plugin_verifier.py <--superproject <root> | --sync-status <root> | --route --repo <dir> [--query q] [--files a,b] [--json]>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
