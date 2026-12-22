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
  `bin/agy-gate-run plugin-sync --check` never sees dangling pointers.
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
- **Machine-native verification records**: Keep gate output as compact machine
  JSON summaries and `stamp.json` receipts instead of prose tables or HTML reports.
- **Four-step anti-sycophancy workflow**: Pair `[PREMISE_FALSIFIED]` premise checks
  with blocking `unresolved_appeasements` stamp gating and `[CO_MUTATED_CONTRACT]`
  co-edit flags.
  Pass sharded `<= 6 KB` context via `--audit-pack --shard <id>`.
- **Declarative `.scm` rules and `.agy.toml`**: Support `scope = "loop_or_hot"`
  rules in `config/queries/*.scm` and tune target repos via `.agy.toml`
  (`hot_paths`, `disable_rules`, and `allow_appeasements`).
- **Cognitive locality**: Evaluate per-callable nesting depth, state islands,
  scattered type methods, and deduplicated high-arity functions rather than rigid
  800-line or 1200-line file caps.
  Let `agy-gate focus` size context slices for `Lite`, `Standard`, and `Deep`
  model tiers.

## Self-Maintenance Rules

- **Launcher cache and prebuilt fallback**: Invoke `bin/agy-gate-run` (or
  `bin/agy-gate-run.cmd` on Windows) so binaries resolve by `.src_hash`.
  Launchers check `$AGY_GATE_PREBUILT_DIR` and `bin/prebuilt/` before calling
  `cargo build --release --locked`.
  Missing both prebuilt and `cargo` exits `2` with `[BLOCKED_MISSING_PREREQ]`.
  Use `self-sync --update-hash` after editing `tools/agy-gate` so `.src_hash`
  advances only after build and install succeed.
- **Paired canaries**: Every detector or router change must add a positive trigger
  and a benign near-miss control to `config/canaries/core_gates.toml`.
  Run `bin/agy-gate-run plugin-verify --superproject` to validate all
  `config/queries/*.scm` captures and paired controls.
- **Transition verifier shim**: Keep `scripts/_plugin_verifier.py` strictly as a
  thin forwarding shim until Stage 2 migrates child `.githooks/pre-commit`.
- **Four-way intake valve**: Route new post-mortem lessons into
  `workspace .agy.toml`, `queries/*.scm` plus paired `canaries/*.toml`,
  `kb_providers.json`, or `SKILL.md` guidance.
  Use `1-In, 1-Out` replacement instead of piling extra clauses onto bullets.
- **Plugin SPI auto-discovery**: Per-plugin `*/agy_plugin.toml` manifests feed
  SPI auto-discovery and `agy-gate plugin-audit` coupling checks after Stage 1
  lands at the superproject root.

## Style and Hygiene

- Keep markdown bullets clear and direct with fewer than 4 clause separators per
  bullet.
- Use strict LF (`\n`, zero `\r`) in all tracked files.
- Avoid project-specific tokens, absolute local user paths, credentials,
  `mcp_config.json`, virtual environments, and build outputs such as `target/` or
  `*.pdb`.
