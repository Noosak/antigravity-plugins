# Contributing

- Keep domain guidance in concise, timeless `skills/*/SKILL.md` pitfall cards with
  valid YAML frontmatter (`name`, `description`) and strict LF (`\n`).
- Keep combined active `rules/AGENTS.md` (`architecture-review` + `global-skill-router`)
  at or below `3,072` bytes.
- Do not add global static-analysis engines, compiled gate binaries, or global
  project-hosting `hooks.json` files to this superproject.
- Verify, commit, and push modified child submodules to `origin/main` before
  updating submodule pointers in the superproject.
