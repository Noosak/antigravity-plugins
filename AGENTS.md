# Antigravity Plugins Superproject

Applies only inside `Noosak/antigravity-plugins`. Tracks 9 portable `Noosak/*`
Git submodules (`branch = main`); third-party and local plugins stay gitignored.

## Scope: Index + Pitfall Cards Only
- **Index tables**: `config/coarse_routes.toml` and `global-skill-router/kb_providers.json`.
- **Short domain pitfall cards**: on-demand `skills/*/SKILL.md` across plugins, plus
  combined active `rules/AGENTS.md` (`architecture-review` + `global-skill-router`)
  strictly `<= 3,072` bytes.
- **No global static-analysis platform or project hooks**: builds, tests, lints,
  formal solvers, and git hooks live strictly inside each project repository's own
  native toolchain.

## Maintenance Discipline
- Keep strict LF (`\n`), zero credentials, and zero hardcoded local paths.
- Verify parent with `python -B scripts/_plugin_verifier.py --superproject .`.
- Commit and `git push origin main` in modified child submodules first before
  updating superproject gitlinks. Never record an unpushed child SHA.
