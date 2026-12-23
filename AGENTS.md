# Antigravity Plugins Superproject

Applies only inside `Noosak/antigravity-plugins`. Tracks 11 portable `Noosak/*`
Git submodules (`branch = main`); third-party and local plugins stay gitignored.

## Scope: Index + Domain Engineering Assets Only
- **Index tables**: `config/coarse_routes.toml` and `global-skill-router/kb_providers.json`.
- **Domain skills & cross-review**: `*/skills/*/SKILL.md`, `architecture-review/agents/gate-auditor.md`,
  and combined active `rules/AGENTS.md` (`architecture-review` + `global-skill-router`) `<= 3,072` bytes.
- **Parent helper**: pure stdlib `scripts/_plugin_verifier.py` (`< 500 L`) providing
  `--superproject`, `--route`, and `--sync-status`. Zero global static-analysis engines or project hooks.

## Maintenance Discipline
- Keep strict LF (`\n`), zero credentials, and zero hardcoded local paths.
- Commit and `git push origin main` in modified child submodules first before
  updating superproject gitlinks. Verify with `--superproject .` and `--sync-status .`.
