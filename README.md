# Antigravity Plugins Superproject (`antigravity-plugins`)

This superproject pins 9 portable `Noosak/*` AI coding agent plugins as
relative-URL Git submodules (`../<name>.git`, `branch = main`).
No `plugin.json` lives at this root so runtimes continue discovering each child
plugin bundle independently.

## Managed Submodules

- `architecture-review` (`Noosak/architecture-review`)
- `formal-verification` (`Noosak/formal-verification`)
- `hardware-pcb-dev` (`Noosak/hardware-pcb-dev`)
- `systems-lang-dev` (`Noosak/systems-lang-dev`)
- `esp-idf-freertos-dev` (`Noosak/esp-idf-freertos-dev`)
- `zephyr-linux-dev` (`Noosak/zephyr-linux-dev`)
- `embedded-debug-re` (`Noosak/embedded-debug-re`)
- `pstack-essentials` (`Noosak/pstack-essentials`)
- `global-skill-router` (`Noosak/global-skill-router`)

Third-party Marketplace plugins and machine-local plugins stay excluded by the
whitelist `.gitignore`.

## Stage-1 Foundation Pillars

- **Native `agy-gate` CST engine**: `tools/agy-gate` compiles into a
  zero-runtime-dependency Rust binary using `tree-sitter` for Rust, C, C++, Python,
  and Bash.
- **Declarative gates and native runners**: Pair `cargo test`, `cargo nextest`, or
  `CMakePresets.json` with `CTest` alongside `.toml`, `.smt2`, and `.tla` configs.
  Retire touched ad-hoc wrapper scripts into standard configs.
- **RoPE Δ-hop decay and `.agy.toml`**: `config/coarse_routes.toml` stays
  universal and capped at 12 rules while target repositories supply local routes and
  exemptions in `.agy.toml`.
- **Machine-native verification records**: Gate commands emit compact machine
  JSON summaries and `stamp.json` receipts instead of prose tables or HTML reports.
- **Four-step anti-sycophancy workflow**: Combine `[PREMISE_FALSIFIED]` premise
  checks, blocking `unresolved_appeasements` stamp gating, and
  `[CO_MUTATED_CONTRACT]` co-edit flags.
  Reviewers consume sharded `<= 6 KB` output from `--audit-pack --shard <id>`.
- **Declarative `.scm` rules and `.agy.toml`**: Author `scope = "loop_or_hot"`
  rules in `config/queries/*.scm` with `config/triage_rules.toml`.
  Target repositories override `hot_paths`, `disable_rules`, and
  `allow_appeasements` in `.agy.toml`.
- **Cognitive locality and focal projection**: Focus on nesting depth, state
  islands, scattered methods, and deduplicated arity instead of 800-line file caps.
  `agy-gate focus` projects 120-line, 240-line, or 400-line slices tuned to the
  active model tier.

## Repository Layout

- `bin/agy-gate-run` and `bin/agy-gate-run.cmd`: Dual-OS launchers managing a
  `.src_hash`-keyed binary cache with prebuilt fallback from
  `$AGY_GATE_PREBUILT_DIR` or `bin/prebuilt/`.
  Run `self-sync --update-hash` after modifying `tools/agy-gate`.
  Missing both prebuilt and `cargo` exits `2` with `[BLOCKED_MISSING_PREREQ]`.
- `scripts/_plugin_verifier.py`: Thin transition shim forwarding child
  `verify_plugin.py` calls to `agy-gate plugin-verify` until Stage 2 migrates
  child `.githooks/pre-commit`.
- `config/triage_rules.toml`: Thresholds, 18 canonical gate checklists, compiler
  capability macros, and boilerplate exemptions.
- `config/coarse_routes.toml`: Universal extension, manifest, glob, and topic-tag
  routing table (`<= 12` rules).
- `config/queries/*.scm`: `tree-sitter` structural queries for Rust, C, C++, Python,
  and Bash.
- `config/canaries/core_gates.toml`: Paired positive and benign near-miss controls
  checked during verification.
- `tools/agy-gate/`: Rust source crate exposing `hook`, `triage`, `focus`, `dag`,
  `z3`, `tlc`, `log`, `self-sync`, `plugin-verify`, `plugin-sync`, and
  `plugin-audit`.

## Self-Maintenance Lifecycle

- Run `.scm` query compilation and paired canary checks via
  `plugin-verify --superproject` before committing engine or rule changes.
- Route new lessons through the four-way intake valve: `workspace .agy.toml`,
  `queries/*.scm` plus paired `canaries/*.toml`, `kb_providers.json`, or
  `SKILL.md` with `1-In, 1-Out` replacement.
- Stage 1 keeps all 9 child submodules untouched while parent-level infrastructure
  is verified.
- Per-plugin `*/agy_plugin.toml` manifests feed SPI auto-discovery alongside
  `agy-gate plugin-audit` coupling enforcement.

## Bootstrap on a New Machine

```sh
git clone --recurse-submodules https://github.com/Noosak/antigravity-plugins.git
cd antigravity-plugins
./bin/agy-gate-run plugin-sync --install-hooks
./bin/agy-gate-run plugin-sync --check
```

On Windows, substitute `bin\agy-gate-run.cmd` for `./bin/agy-gate-run`.

## Routine Update Workflow

- Fetch `origin` and inspect `git status -sb` before editing.
- For child-submodule updates, verify, commit, and push `origin/main` in the child
  repository first.
- Return to the superproject root and run:

```sh
./bin/agy-gate-run plugin-verify --superproject
./bin/agy-gate-run plugin-sync --check
./bin/agy-gate-run plugin-sync sync-pointers
git commit -m "chore: bump submodule pointers"
git push origin main
```
