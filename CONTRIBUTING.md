# Contributing

- Keep domain guidance in concise, timeless `skills/*/SKILL.md` pitfall cards with
  valid YAML frontmatter (`name`, `description`) and strict LF (`\n`).
- Keep combined active `rules/AGENTS.md` (`architecture-review` + `global-skill-router`)
  at or below `3,072` bytes.
- Do not add global static-analysis engines, compiled gate binaries, or global
  project-hosting `hooks.json` files to this superproject.
- Verify, commit, and push modified child submodules to `origin/main` before
  updating submodule pointers in the superproject.
- **Surprise-gated admission (Write Gate)**: Only add a pitfall to a domain `SKILL.md`
  after a real build/test/hardware/solver failure disproves a confident default assumption
  and the root cause is cross-project (human confirms 1-2 lines; skip repo-local quirks).
- **Generation-change decay (GC)**: On major primary-model upgrades, prune procedural
  step rules that the new model now follows natively (zero surprise), while retaining
  timeless hardware, ABI, OS, and toolchain pitfalls.
