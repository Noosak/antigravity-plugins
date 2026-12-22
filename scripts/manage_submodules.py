#!/usr/bin/env python3
"""Manage and fail-closed verify the 9 Noosak/* plugin Git submodules.

Usage:
    python scripts/manage_submodules.py status
    python scripts/manage_submodules.py install-hooks
    python scripts/manage_submodules.py verify [--offline]
    python scripts/manage_submodules.py sync-pointers
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _plugin_verifier import clean_git_env, parse_skill_frontmatter  # noqa: E402

_clean_git_env = clean_git_env

REPO_ROOT = Path(__file__).resolve().parent.parent
GLOBAL_SKILL_DESC_MAX_BYTES = 8500
LOCAL_ONLY_SKILLS = {"gitea-swarm-ops"}
EXPECTED_SUBMODULES = (
    "architecture-review",
    "formal-verification",
    "hardware-pcb-dev",
    "systems-lang-dev",
    "esp-idf-freertos-dev",
    "zephyr-linux-dev",
    "embedded-debug-re",
    "pstack-essentials",
    "global-skill-router",
)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        env=_clean_git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def parse_gitmodules(text: str) -> dict[str, dict[str, str]]:
    """Parse `.gitmodules` sections into `{section_name: {key: value}}`."""
    entries: dict[str, dict[str, str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m_sec = re.match(r'^\[submodule\s+"([^"]+)"\]$', line)
        if m_sec:
            current = m_sec.group(1)
            entries[current] = {}
            continue
        if current is not None and "=" in line:
            k, v = line.split("=", 1)
            entries[current][k.strip()] = v.strip()
    return entries


def parse_gitignore_whitelist(text: str) -> set[str]:
    """Return top-level whitelisted paths (`!/<name>`) from `.gitignore`."""
    allowed: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("!/") and "/" not in line[2:]:
            allowed.add(line[2:])
    return allowed


def validate_gitmodules_and_gitignore(
    gitmodules_text: str, gitignore_text: str, expected: tuple[str, ...] = EXPECTED_SUBMODULES
) -> list[str]:
    """Check expected submodules, portable relative URLs, branch, and whitelist parity."""
    errors: list[str] = []
    entries = parse_gitmodules(gitmodules_text)
    whitelist = parse_gitignore_whitelist(gitignore_text)

    if set(entries.keys()) != set(expected):
        missing = sorted(set(expected) - set(entries.keys()))
        extra = sorted(set(entries.keys()) - set(expected))
        if missing:
            errors.append(f".gitmodules missing submodules: {missing}")
        if extra:
            errors.append(f".gitmodules unexpected submodules: {extra}")

    for name in expected:
        if name not in whitelist:
            errors.append(f".gitignore missing whitelist entry !/{name}")
        meta = entries.get(name)
        if not meta:
            continue
        want_url = f"../{name}.git"
        if meta.get("path") != name:
            errors.append(f".gitmodules {name} path={meta.get('path')!r}, expected {name!r}")
        if meta.get("url") != want_url:
            errors.append(f".gitmodules {name} url={meta.get('url')!r}, expected {want_url!r}")
        if meta.get("branch") != "main":
            errors.append(f".gitmodules {name} branch={meta.get('branch')!r}, expected 'main'")
    return errors


def _gitlink_sha(root: Path, name: str) -> str:
    proc = _git(root, "ls-files", "--stage", "--", name)
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    parts = proc.stdout.strip().split()
    return parts[1] if len(parts) >= 2 and parts[0] == "160000" else ""


def is_pushed_to_origin_main(sub_dir: Path) -> tuple[bool, str]:
    """Return `(ok, reason)` checking HEAD is an ancestor of refs/remotes/origin/main."""
    head = _git(sub_dir, "rev-parse", "HEAD")
    if head.returncode != 0:
        return False, "missing HEAD"
    ref = _git(sub_dir, "rev-parse", "--verify", "refs/remotes/origin/main")
    if ref.returncode != 0:
        return False, "missing refs/remotes/origin/main"
    anc = _git(sub_dir, "merge-base", "--is-ancestor", "HEAD", "refs/remotes/origin/main")
    if anc.returncode != 0:
        return False, "HEAD is not pushed to origin/main (dangling gitlink risk)"
    return True, head.stdout.strip()[:7]


def cmd_status(root: Path) -> int:
    print(f"{'Submodule':<22} {'HEAD':<9} {'Link':<9} {'Tree':<7} {'Sync'}")
    print("-" * 70)
    for name in EXPECTED_SUBMODULES:
        sub = root / name
        if not sub.is_dir():
            print(f"{name:<22} {'MISSING':<9} {'-':<9} {'-':<7} MISSING")
            continue
        head = _git(sub, "rev-parse", "--short", "HEAD").stdout.strip() or "?"
        link_full = _gitlink_sha(root, name)
        link = link_full[:7] if link_full else "(new)"
        dirty = bool(_git(sub, "status", "--porcelain").stdout.strip())
        tree = "DIRTY" if dirty else "clean"
        ok, sync_msg = is_pushed_to_origin_main(sub)
        sync = "pushed" if ok else sync_msg
        if link_full and link != head:
            sync += " [gitlink!=HEAD]"
        print(f"{name:<22} {head:<9} {link:<9} {tree:<7} {sync}")
    _print_always_on_summary(root)
    return 0


def cmd_install_hooks(root: Path) -> int:
    targets = [root, *(root / name for name in EXPECTED_SUBMODULES)]
    for tgt in targets:
        if not tgt.is_dir():
            print(f"ERROR: missing directory {tgt}", file=sys.stderr)
            return 1
        proc = _git(tgt, "config", "core.hooksPath", ".githooks")
        if proc.returncode != 0:
            print(f"ERROR: failed to set hooksPath in {tgt}: {proc.stderr.strip()}", file=sys.stderr)
            return proc.returncode
        print(f"Configured core.hooksPath=.githooks for {tgt.name}")
    return 0


def summarize_always_on_surface(
    root: Path, expected: tuple[str, ...] = EXPECTED_SUBMODULES
) -> dict[str, int]:
    """Summarize always-on rule bytes, skill description bytes, and local MCP server counts."""
    rules_bytes = 0
    skill_count = 0
    skill_desc_bytes = 0
    agent_count = 0
    ship_disabled_count = 0
    for sub in expected:
        sub_dir = root / sub
        if not sub_dir.is_dir():
            continue
        pj = sub_dir / "plugin.json"
        if pj.is_file():
            try:
                pj_data = json.loads(pj.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pj_data = None
            if isinstance(pj_data, dict) and pj_data.get("disabled") is True:
                ship_disabled_count += 1
        rules_dir = sub_dir / "rules"
        if rules_dir.is_dir():
            for rule_md in sorted(rules_dir.glob("*.md")):
                if rule_md.is_file():
                    rules_bytes += rule_md.stat().st_size
        agents_dir = sub_dir / "agents"
        if agents_dir.is_dir():
            agent_count += sum(1 for a in agents_dir.glob("*.md") if a.is_file())
        for skill_md in sorted(sub_dir.glob("skills/*/SKILL.md")):
            skill_count += 1
            _name, fm_desc, _errs = parse_skill_frontmatter(
                skill_md.read_text(encoding="utf-8", errors="replace")
            )
            if fm_desc:
                skill_desc_bytes += len(fm_desc.encode("utf-8"))

    local_mcp_servers = 0
    for mcp_cfg in sorted(root.glob("*/mcp_config.json")):
        if not mcp_cfg.is_file():
            continue
        try:
            data = json.loads(mcp_cfg.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if isinstance(servers, dict):
            local_mcp_servers += len(servers)

    return {
        "rules_bytes": rules_bytes,
        "skill_count": skill_count,
        "skill_desc_bytes": skill_desc_bytes,
        "agent_count": agent_count,
        "ship_disabled_count": ship_disabled_count,
        "local_mcp_servers": local_mcp_servers,
    }


def _print_always_on_summary(
    root: Path, expected: tuple[str, ...] = EXPECTED_SUBMODULES
) -> None:
    s = summarize_always_on_surface(root, expected=expected)
    print(
        f"Always-On Surface: rules={s['rules_bytes']} B, "
        f"skills={s['skill_count']} ({s['skill_desc_bytes']}/{GLOBAL_SKILL_DESC_MAX_BYTES} B), "
        f"agents={s['agent_count']}, ship_disabled={s['ship_disabled_count']}, "
        f"local_mcp_servers={s['local_mcp_servers']}"
    )


def verify_cross_plugin_integrity(
    root: Path, expected: tuple[str, ...] = EXPECTED_SUBMODULES
) -> list[str]:
    """Verify unique skill names, global description budget, router refs, and KB scripts."""
    errors: list[str] = []
    skills_map: dict[str, str] = {}
    total_desc_bytes = 0

    for sub in expected:
        sub_dir = root / sub
        if not sub_dir.is_dir():
            continue
        for skill_md in sorted(sub_dir.glob("skills/*/SKILL.md")):
            loc = f"{sub}/{skill_md.relative_to(sub_dir).as_posix()}"
            fm_name, fm_desc, _errs = parse_skill_frontmatter(
                skill_md.read_text(encoding="utf-8", errors="replace")
            )
            skill_name = fm_name or skill_md.parent.name
            if skill_name in skills_map:
                errors.append(f"duplicate skill name '{skill_name}': {skills_map[skill_name]} vs {loc}")
            else:
                skills_map[skill_name] = loc
            total_desc_bytes += len((fm_desc or "").encode("utf-8"))

    if total_desc_bytes >= GLOBAL_SKILL_DESC_MAX_BYTES:
        errors.append(
            f"global skill frontmatter descriptions {total_desc_bytes} >= {GLOBAL_SKILL_DESC_MAX_BYTES} B"
        )

    router_py = root / "architecture-review/skills/systems-architecture/scripts/_triage_skill_router.py"
    if router_py.is_file():
        router_text = router_py.read_text(encoding="utf-8", errors="replace")
        for target in sorted(set(re.findall(r'_want\(\s*"([^"]+)"', router_text))):
            if target not in skills_map:
                errors.append(f"_triage_skill_router.py references missing skill '{target}'")

    gsr_md = root / "global-skill-router/rules/AGENTS.md"
    if gsr_md.is_file():
        gsr_text = gsr_md.read_text(encoding="utf-8", errors="replace")
        marker = "## Cross-Plugin Lifecycle Chains"
        if marker in gsr_text:
            tail = gsr_text.split(marker, 1)[1]
            for target in sorted(set(re.findall(r"`([a-z][a-z0-9-]+)`", tail))):
                if target not in skills_map and target not in LOCAL_ONLY_SKILLS:
                    errors.append(
                        f"global-skill-router/rules/AGENTS.md lifecycle chain references missing skill '{target}'"
                    )

    for sub in expected:
        kb_path = root / sub / "kb_providers.json"
        if not kb_path.is_file():
            continue
        try:
            kb_data = json.loads(kb_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{sub}/kb_providers.json unreadable: {exc}")
            continue
        for prov in kb_data.get("providers", []) if isinstance(kb_data, dict) else []:
            if not isinstance(prov, dict):
                continue
            for src in prov.get("sources", []):
                if not isinstance(src, dict) or src.get("kind") != "local_script":
                    continue
                plugin_name = src.get("plugin")
                if plugin_name not in expected:
                    continue
                for script_rel in src.get("scripts", []):
                    if not isinstance(script_rel, str) or not (root / plugin_name / script_rel).is_file():
                        errors.append(
                            f"{sub}/kb_providers.json missing local_script '{plugin_name}/{script_rel}'"
                        )
    return errors


def cmd_verify(
    root: Path,
    offline: bool = False,
    check_gitlink: bool = True,
    skip_child_tests: bool = False,
) -> int:
    errors: list[str] = []
    gm_path = root / ".gitmodules"
    gi_path = root / ".gitignore"
    if not gm_path.is_file():
        errors.append("missing .gitmodules")
    if not gi_path.is_file():
        errors.append("missing .gitignore")
    if gm_path.is_file() and gi_path.is_file():
        errors.extend(
            validate_gitmodules_and_gitignore(
                gm_path.read_text(encoding="utf-8"),
                gi_path.read_text(encoding="utf-8"),
                expected=EXPECTED_SUBMODULES,
            )
        )

    for name in EXPECTED_SUBMODULES:
        sub = root / name
        if not sub.is_dir():
            errors.append(f"missing submodule directory: {name}")
            continue
        dirty = _git(sub, "status", "--porcelain").stdout.strip()
        if dirty:
            errors.append(f"submodule {name} has uncommitted/untracked changes:\n{dirty}")
        if check_gitlink:
            sub_head = _git(sub, "rev-parse", "HEAD").stdout.strip()
            link_sha = _gitlink_sha(root, name)
            if sub_head and link_sha != sub_head:
                errors.append(
                    f"submodule {name}: gitlink ({link_sha[:7] or 'missing'}) != HEAD ({sub_head[:7]}); "
                    "run 'python -B scripts/manage_submodules.py sync-pointers'"
                )
        if not offline:
            ok, msg = is_pushed_to_origin_main(sub)
            if not ok:
                errors.append(f"submodule {name}: {msg}")

    errors.extend(verify_cross_plugin_integrity(root))

    if errors:
        print("SUBMODULE VERIFY FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    if skip_child_tests:
        print(
            f"SUBMODULE TOPOLOGY & PUSH VERIFY PASSED "
            f"({len(EXPECTED_SUBMODULES)}/{len(EXPECTED_SUBMODULES)} submodules clean)"
        )
        _print_always_on_summary(root)
        return 0

    for name in EXPECTED_SUBMODULES:
        sub_verify = root / name / "scripts" / "verify_plugin.py"
        if not sub_verify.is_file():
            print(f"SUBMODULE VERIFY FAILED: missing {sub_verify}", file=sys.stderr)
            return 2
        proc = subprocess.run(
            [sys.executable, "-B", str(sub_verify)],
            cwd=str(root / name),
            env=_clean_git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            print(proc.stdout, end="")
            print(f"SUBMODULE VERIFY FAILED in {name}", file=sys.stderr)
            return proc.returncode
        summary = [ln for ln in proc.stdout.splitlines() if "VERIFY PASSED" in ln]
        print(f"  [OK] {name}: {summary[-1] if summary else 'passed'}")

    print(f"SUBMODULE VERIFY PASSED ({len(EXPECTED_SUBMODULES)}/{len(EXPECTED_SUBMODULES)} submodules clean)")
    _print_always_on_summary(root)
    return 0


def cmd_sync_pointers(root: Path, full: bool = False) -> int:
    rc = cmd_verify(root, offline=False, check_gitlink=False, skip_child_tests=not full)
    if rc != 0:
        return rc
    proc = _git(root, "add", "--", *EXPECTED_SUBMODULES)
    if proc.returncode != 0:
        print(f"ERROR: git add failed: {proc.stderr.strip()}", file=sys.stderr)
        return proc.returncode
    mismatches = []
    for name in EXPECTED_SUBMODULES:
        sub_head = _git(root / name, "rev-parse", "HEAD").stdout.strip()
        link_sha = _gitlink_sha(root, name)
        if not sub_head or link_sha != sub_head:
            mismatches.append(f"{name} (link={link_sha[:7] or 'missing'} != head={sub_head[:7]})")
    if mismatches:
        print(f"ERROR: staged gitlink mismatch: {', '.join(mismatches)}", file=sys.stderr)
        return 2
    print("Staged updated submodule gitlinks for commit.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage Noosak/* plugin Git submodules.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Show submodule HEAD, gitlink, tree cleanliness, and sync")
    sub.add_parser("install-hooks", help="Set core.hooksPath=.githooks on superproject and submodules")
    p_ver = sub.add_parser("verify", help="Fail-closed verify all submodules and their gates")
    p_ver.add_argument("--offline", action="store_true", help="Skip origin/main ancestor check")
    p_sync = sub.add_parser("sync-pointers", help="Verify pushed submodules and stage updated gitlinks")
    p_sync.add_argument("--full", action="store_true", help="Also run every child verify_plugin.py")
    args = parser.parse_args()

    if args.cmd == "status":
        return cmd_status(REPO_ROOT)
    if args.cmd == "install-hooks":
        return cmd_install_hooks(REPO_ROOT)
    if args.cmd == "verify":
        return cmd_verify(REPO_ROOT, offline=args.offline)
    if args.cmd == "sync-pointers":
        return cmd_sync_pointers(REPO_ROOT, full=args.full)
    return 2


if __name__ == "__main__":
    sys.exit(main())
