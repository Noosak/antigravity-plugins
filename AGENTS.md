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
- Run `python -B scripts/manage_submodules.py sync-pointers` at the root, run triage
  in a separate command, commit cleanly, and push `origin/main`.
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
- **Four-step mechanical anti-sycophancy loop**: Inspect diffs before commit to
  catch four appeasement patterns: lint gags, error swallows, assertion weakening,
  and shallow splits.
  Fix root causes instead of silencing checks or shrinking assertions.
- **Cognitive locality and focal projection**: Measure per-callable nesting depth,
  disconnected state islands, scattered type methods, and deduplicated arity
  instead of enforcing mechanical 800-line or 1200-line file-size hard fails.
  Use `agy-gate focus` to emit model-tier slices of 120 lines (`Lite`), 240 lines
  (`Standard`), or 400 lines (`Deep`) matching the active `modelName`.

## Self-Maintenance and Self-Update Lifecycle

- **Immutable dual-OS launcher cache**: `bin/agy-gate-run` keys compiled binaries by
  `.src_hash` so Windows and POSIX hosts rebuild automatically when `tools/agy-gate`
  sources change.
- **Pre-commit query and canary self-check**: Superproject commits compile all
  `config/queries/*.scm` files and run paired positive and benign controls in
  `config/canaries/core_gates.toml` to keep 100% recall and zero false positives.
- **Four-way post-mortem intake valve**: Route every new lesson to its owning home
  instead of appending clauses to existing bullets.
  1. Put static syntax and diff checks into `tools/agy-gate` and `.scm` queries.
  2. Put layer ranks, anchors, and proofs into declarative `.toml`, `.smt2`, or `.tla` files.
  3. Put external spec and errata pointers into `global-skill-router/kb_providers.json`.
  4. Put semantic judgment and stop boundaries into on-demand `SKILL.md` files.
- **Plugin SPI roadmap**: Stage 2 introduces per-plugin `agy_plugin.toml` manifests
  paired with `agy-gate plugin-audit` coupling checks.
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
