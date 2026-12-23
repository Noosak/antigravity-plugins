# Antigravity Plugins

Portable plugin collection providing only:
1. **Declarative routing & MCP index tables** (`config/coarse_routes.toml`, `global-skill-router/kb_providers.json`).
2. **Short on-demand domain pitfall cards** (`*/skills/*/SKILL.md`).
3. **Optional domain MCP servers** (such as `formal-verification/scripts/z3_mcp_server.py`).

All compilation, testing, linting, formal proving, and pre-commit gating run inside
each project repository's own native toolchain and git hooks.

## Verification
```sh
python -B scripts/_plugin_verifier.py --superproject .
```
