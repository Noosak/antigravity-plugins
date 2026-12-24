# Contributing

- Keep domain guidance in concise, timeless `skills/*/SKILL.md` pitfall cards with
  valid YAML frontmatter (`name`, `description`) and strict LF (`\n`).
- Keep combined active `rules/AGENTS.md` (`architecture-review` + `global-skill-router`)
  at or below `3,072` bytes.
- Do not add global static-analysis engines, compiled gate binaries, or global
  project-hosting `hooks.json` files to this superproject.
- Verify, commit, and push modified child submodules to `origin/main` before
  updating submodule pointers in the superproject.
- **Pitfall admission rule**: Only add an entry to a domain `SKILL.md` when a real
  build, test, hardware, or solver failure catches a non-obvious, cross-project trap
  that the model got wrong on its own (keep to 1-2 lines after human approval; skip
  basic API docs and single-repo quirks).
- **Model-upgrade cleanup**: When upgrading to a stronger primary model, delete
  step-by-step workflow rules the new model already follows without prompting; keep
  timeless hardware, ABI, OS, and toolchain traps.
