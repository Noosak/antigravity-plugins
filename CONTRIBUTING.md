# Contributing to `antigravity-plugins`

This guide covers parent-level contributions, the Stage 1 foundation pillars,
and the self-maintenance rules that keep `antigravity-plugins` portable.

## Edit Boundary and Sync Workflow

- Run `git fetch origin && git status -sb` before starting work and report whether
  the branch is ahead, behind, or dirty.
- Keep Stage 1 changes inside the superproject parent (`bin/`, `config/`, `tools/`,
  `.gitignore`, and root markdown files) without modifying the 9 child submodules.
- For future child-plugin changes, verify, commit with the `Noosak` noreply identity
  without skipping hooks, and push `origin/main` in the child repository first.
- Update superproject gitlinks only after child commits are pushed so
  `scripts/manage_submodules.py verify` never sees dangling pointers.
- Use relative submodule URLs (`../<name>.git` on `branch = main`) and match every
  submodule entry in the whitelist `.gitignore`.

## Five Stage-1 Foundation Pillars

- **Native CST engine**: Implement static checks in `tools/agy-gate` using
  `tree-sitter` grammars for Rust, C, C++, Python, and Bash.
- **Standard test frameworks**: Run `cargo test`, `cargo nextest`, or
  `CMakePresets.json` with `CTest` alongside declarative `.toml`, `.smt2`, and
  `.tla` gates.
  When touching an ad-hoc wrapper script, retire it into a standard config instead of
  adding more logic.
- **RoPE Δ-hop decay and `.agy.toml`**: Keep `config/coarse_routes.toml` universal
  and capped at 12 rules.
  Put repository-specific routes, local docs, and exemptions inside each target
  repository's `.agy.toml`.
- **Anti-sycophancy checks**: Reject diff patterns that hide defects through lint
  gags, dropped errors, weakened assertions, or shallow single-caller splits.
- **Cognitive locality**: Evaluate per-callable nesting depth, state islands,
  scattered type methods, and deduplicated high-arity functions rather than rigid
  800-line or 1200-line file caps.
  Let `agy-gate focus` size context slices for `Lite`, `Standard`, and `Deep`
  model tiers.

## Self-Maintenance Rules

- **Launcher cache**: Invoke `bin/agy-gate-run` so compiled binaries are cached by
  `.src_hash` on both Windows and POSIX without stale artifacts.
- **Paired canaries**: Every detector or router change must add a positive trigger
  and a benign near-miss control to `config/canaries/core_gates.toml`.
  Keep query syntax valid across all five `config/queries/*.scm` files.
- **Four-way intake valve**: Route new post-mortem lessons into `agy-gate` CST
  rules, declarative configs, `kb_providers.json` pointers, or semantic `SKILL.md`
  guidance.
  Replace weaker prose instead of piling extra clauses onto existing bullets.
- **Plugin SPI roadmap**: Per-plugin `agy_plugin.toml` manifests and
  `agy-gate plugin-audit` checks roll out after Stage 1 lands at the superproject
  root.

## Style and Hygiene

- Keep markdown bullets clear and direct with fewer than 4 clause separators per
  bullet.
- Use strict LF (`\n`, zero `\r`) in all tracked files.
- Avoid project-specific tokens, absolute local user paths, credentials,
  `mcp_config.json`, virtual environments, and build outputs such as `target/` or
  `*.pdb`.
