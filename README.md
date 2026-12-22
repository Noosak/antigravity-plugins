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
- **Four-step anti-sycophancy loop**: Diff inspection detects lint gags, error
  swallows, assertion weakening, and shallow splits before commit.
- **Cognitive locality and focal projection**: Focus on nesting depth, state
  islands, scattered methods, and deduplicated arity instead of 800-line file caps.
  `agy-gate focus` projects 120-line, 240-line, or 400-line slices tuned to the
  active model tier.

## Repository Layout

- `bin/agy-gate-run`: Dual-OS launcher managing an immutable `.src_hash`-keyed
  binary cache so builds stay fresh after engine changes.
- `config/triage_rules.toml`: Thresholds, 18 canonical gate checklists, compiler
  capability macros, and boilerplate exemptions.
- `config/coarse_routes.toml`: Universal extension, manifest, glob, and topic-tag
  routing table (`<= 12` rules).
- `config/queries/*.scm`: `tree-sitter` structural queries for Rust, C, C++, Python,
  and Bash.
- `config/canaries/core_gates.toml`: Paired positive and benign near-miss controls
  checked during verification.
- `tools/agy-gate/`: Rust source crate exposing `hook`, `triage`, `focus`, `dag`,
  `z3`, `tlc`, `collect-tlc`, `audit-report`, `log`, `self-sync`, `plugin-verify`,
  `plugin-sync`, and `plugin-audit`.

## Self-Maintenance Lifecycle

- Run `.scm` query compilation and paired canary checks before committing changes to
  parent rules or engine code.
- Route new lessons through the four-way intake valve into `agy-gate`, declarative
  configs, `global-skill-router/kb_providers.json`, or semantic `SKILL.md` guidance.
- Stage 1 keeps all 9 child submodules untouched while parent-level infrastructure
  is verified.
- A follow-up Stage 2 roadmap adds per-plugin `agy_plugin.toml` SPI manifests and
  `agy-gate plugin-audit` coupling enforcement.

## Bootstrap on a New Machine

```sh
git clone --recurse-submodules https://github.com/Noosak/antigravity-plugins.git
cd antigravity-plugins
python -B scripts/manage_submodules.py install-hooks
python -B scripts/manage_submodules.py status
```

## Routine Update Workflow

- Fetch `origin` and inspect `git status -sb` before editing.
- For child-submodule updates, verify, commit, and push `origin/main` in the child
  repository first.
- Return to the superproject root and run:

```sh
python -B scripts/manage_submodules.py verify
python -B scripts/manage_submodules.py sync-pointers
git commit -m "chore: bump submodule pointers"
git push origin main
```
