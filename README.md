# Antigravity Plugins

Portable plugin collection providing:
1. **Declarative routing & MCP index tables** (`config/coarse_routes.toml`, `global-skill-router/kb_providers.json`).
2. **Domain engineering skills & references** (`*/skills/*/SKILL.md`) plus clean-context read-only review (`architecture-review/agents/gate-auditor.md`).
3. **Optional domain helpers/MCP servers** (`formal-verification/scripts/z3_mcp_server.py`, `formal-verification/skills/arch-boundary-audit/scripts/run_tlc.py`).

All compilation, testing, linting, formal proving, and pre-commit gating run inside
each project repository's own native toolchain and git hooks.

## Utility Modes (`scripts/_plugin_verifier.py`, pure stdlib Python)
```sh
python -B scripts/_plugin_verifier.py --superproject .
python -B scripts/_plugin_verifier.py --route --repo <dir> [--query <topic>] [--files a,b] [--json]
python -B scripts/_plugin_verifier.py --sync-status .
```
