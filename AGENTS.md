# Antigravity Plugins Superproject Maintenance Rules

These rules apply only inside the `Noosak/antigravity-plugins` superproject root.
They add zero always-on context outside this directory.
The superproject tracks 9 portable `Noosak/*` Git submodules using relative URLs
(`../<name>.git`, `branch = main`).
Third-party Marketplace plugins and machine-local plugins stay ignored by `.gitignore`.

## Parent-Only Boundary and Git Discipline

- Edit files in place without shadow copies or filesystem junctions.
- Run `git fetch origin && git status -sb` before editing or reporting status.
- State local, ahead, behind, and dirty status upfront before making changes.
- Keep Stage 1 changes inside parent directories (`bin/`, `config/`, `tools/`,
  `.gitignore`, and root docs) and leave all 9 child submodules untouched.
- For later child-submodule updates, run triage in its own command before committing
  in that child repository.
- Verify, commit under the `Noosak` noreply identity without skipping hooks, and
  push `origin/main` in each modified child before updating superproject gitlinks.
- Run `./bin/agy-gate-run plugin-sync sync-pointers` (or
  `bin\agy-gate-run.cmd` on Windows) at the root, run triage in a separate
  command, commit cleanly, and push `origin/main`.
- Never record an unpushed child SHA in the superproject.

## Five Stage-1 Foundation Pillars

- **Native CST gate engine**: `tools/agy-gate` is a zero-runtime-dependency Rust
  binary powered by `tree-sitter` for Rust, C, C++, Python, and Bash.
  It parses syntax trees directly instead of relying on fragile regex heuristics.
- **Standard frameworks and declarative gates**: Prefer native test runners such as
  `cargo test`, `cargo nextest`, or `CMakePresets.json` with `CTest` alongside
  declarative `.toml`, `.smt2`, and `.tla` configs.
  Follow the touch-to-retire rule: when modifying an ad-hoc wrapper script, fold
  its checks into a standard config instead of extending the script.
- **RoPE Δ-hop decay and local `.agy.toml`**: Combine coarse extension routing from
  `config/coarse_routes.toml` with repository-local `.agy.toml` overrides.
  Weight context by graph distance, field peers, and lifecycle pairs so plugins
  never hardcode repository-specific paths.
- **Machine-native verification records**: Emit compact machine JSON summaries
  and `stamp.json` receipts instead of prose tables or HTML reports.
- **Four-step mechanical anti-sycophancy loop**: Run `[PREMISE_FALSIFIED]` premise
  checks, block commits on `unresolved_appeasements` in `stamp.json`, and flag
  `[CO_MUTATED_CONTRACT]` edits that loosen tests or formal specs alongside code.
  Feed isolated reviewers sharded `<= 6 KB` output via `--audit-pack --shard <id>`.
- **Declarative `.scm` rules and scoped `.agy.toml`**: Author `scope = "loop_or_hot"`
  rules in `config/queries/*.scm` and `config/triage_rules.toml`.
  Configure repository-local and nested-directory `hot_paths`, `disable_rules`,
  `allow_appeasements`, `[[languages]]`, and `[[contract_grammars]]` in `.agy.toml`.
  Add `[[verifiers]]` entries there for project-scoped verification commands.
- **Cognitive locality and focal projection**: Measure per-callable nesting depth,
  disconnected state islands, scattered type methods, and deduplicated arity
  instead of enforcing mechanical 800-line or 1200-line file-size hard fails.
  Use `agy-gate focus` to emit model-tier slices of 120 lines (`Lite`), 240 lines
  (`Standard`), or 400 lines (`Deep`) matching the active `modelName`.

## Self-Maintenance and Self-Update Lifecycle

- **Immutable launcher cache and prebuilt fallback**: `bin/agy-gate-run` and
  `bin/agy-gate-run.cmd` resolve binaries by `.src_hash` and export `AGY_GATE_ROOT`
  plus `AGY_GATE_CONFIG_DIR`.
  On a cache miss, they check `$AGY_GATE_PREBUILT_DIR` and `bin/prebuilt/` before
  building from source with `cargo`.
  If neither prebuilt nor `cargo` is available, they fail closed with
  `[BLOCKED_MISSING_PREREQ]` and exit `2`.
  Run `self-sync --update-hash` after engine edits so `.src_hash` updates only
  after the release build and binary install succeed.
- **Pre-commit query and canary self-check**: Superproject commits run
  `plugin-verify --superproject` to compile and validate all `config/queries/*.scm`
  captures plus paired positive and benign controls in `config/canaries/core_gates.toml`.
  This keeps 100% recall and zero false positives across engine changes.
- **Transition verifier shim**: `scripts/_plugin_verifier.py` is a thin
  forwarding shim kept strictly until Stage 2 migrates child
  `.githooks/pre-commit` hooks to invoke `agy-gate-run` directly.
- **Four-way post-mortem intake valve**: Route every new lesson to its owning home
  instead of appending clauses to existing bullets.
  1. Put target-specific routes and exemptions into `workspace .agy.toml`.
  2. Put structural checks and paired controls into `queries/*.scm` plus
     `canaries/*.toml`.
  3. Put external spec and errata pointers into `kb_providers.json`.
  4. Put semantic judgment and stop boundaries into `SKILL.md` with
     `1-In, 1-Out` replacement.
- **Plugin SPI auto-discovery and `agy-gate verify`**: Per-plugin `*/agy_plugin.toml`
  manifests declare `coarse_routes`, `query_routes`, `gates`, `rules`, `languages`,
  `contract_grammars`, `kb_providers`, and `verifiers`.
  They may also set `queries_dir`, `canaries_dir`, `lifecycle_pairs`,
  `backend_tokens`, and `compiler_capability_macros`.
  Run `agy-gate verify [<id>|--all] --repo <dir>` to execute plugin or `.agy.toml`
  verifiers under monotonic timeouts.
  `plugin-verify` and `plugin-audit` validate schema versions, custom gate IDs,
  `.scm` queries, and paired canaries across submodules and local plugin folders.
  Stage 1 keeps all 9 child submodules untouched while parent tooling stabilizes.

## Context-Budget and Portability Rules

- Domain plugins must not contain `rules/*.md` files.
  Keep domain guidance inside on-demand `skills/*/SKILL.md` files.
- Keep `architecture-review/rules/AGENTS.md` under 4,500 bytes and
  `global-skill-router/rules/AGENTS.md` under 2,000 bytes.
- Write plain, direct sentences in markdown bullets with fewer than 4 clause
  separators per bullet and keep body lines readable under 360 characters.
- Use strict LF (`\n`, zero `\r`) across all tracked text files.
- Never track `mcp_config.json`, virtual environments, credentials, build caches,
  or machine-local absolute paths.
- Keep zero project-specific tokens outside the `banned_project_tokens` definition
  line in `config/triage_rules.toml`.
