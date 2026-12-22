# Antigravity Plugins Superproject Maintenance Rules

Directory-scoped rules for `Noosak/antigravity-plugins` (0 B overhead outside
this directory). Manages 9 portable `Noosak/*` Git submodules (`../<name>.git`,
`branch = main`); Marketplace plugins and machine-local plugins (such as
`gitea-ops`) stay excluded by the whitelist `.gitignore`.

## Two-Step Update Discipline

1. **Edit in place**: Never use shadow copies or filesystem junctions.
2. **Fetch first**: Run `git fetch origin && git status -sb` before editing or
   on status checks; report local, ahead, or behind state upfront.
3. **Child first, then superproject**: Inside each modified child submodule,
   run `diff_gate_triage.py --repo "<literal_path>"` in its own command before
   `git -C "<literal_path>" commit` (`PreToolUse` validates stamps before shell
   execution and does not expand `$var` paths). Verify with
   `python -B scripts/verify_plugin.py`, commit as `Noosak` noreply without
   skipping hooks, and `git push origin main` **before** updating the superproject.
4. **Sync gitlinks**: At the superproject root, run
   `python -B scripts/manage_submodules.py sync-pointers` (fast topology, push,
   and cross-plugin check; pass `--full` if needed), then run
   `diff_gate_triage.py --repo "<literal_path>"` in a separate command before
   `git commit` (`.githooks/pre-commit` runs the full 9-submodule
   `scripts/verify_plugin.py` suite once), and `git push origin main`. Never
   record an unpushed child SHA.

## Context-Budget & Portability Iron Law

- Domain plugins (`formal-verification`, `hardware-pcb-dev`, `systems-lang-dev`,
  `esp-idf-freertos-dev`, `zephyr-linux-dev`, `embedded-debug-re`,
  `pstack-essentials`) MUST NOT contain `rules/*.md` (`0 B` always-on tax); put
  domain guidance inside on-demand `skills/*/SKILL.md`.
- Always-on caps: `architecture-review/rules/AGENTS.md < 4,500 B`,
  `global-skill-router/rules/AGENTS.md < 2,000 B`, `< 320` chars/line (prefer
  atomic sub-bullets over compressed telegraph prose).
- All tracked files: `.md < 650` chars/line hard cap (for single-line GFM
  tables/frontmatter) with `< 360` chars/line body prose target (`<= 2`
  invariants/bullet); `.py > 800` lines advisory cohesion signal (`< 1,200`
  lines hard ceiling, aligned with `CG-01`); strict LF (`\n`, zero `\r`); `0`
  `preflight_sanitize.py --check-skill-decoupling` findings. Never track
  `mcp_config.json`, `venvs/`, `.venv/`, or tokens.

## Skill Evolution & Cohesion-First Anti-Drift Rules

- **3-Way Routing**: (a) static/syntax checks -> `diff_gate_triage.py` or
  `_plugin_verifier.py`; (b) external specs, upstream repos & errata ->
  `global-skill-router/kb_providers.json` (zero manual prose copy);
  (c) semantic judgment & stop boundaries -> `SKILL.md`.
- **1-Hop Concept Cohesion**: Hard-cap always-on `<user_rules>` and `<skills>`
  `description:` (`<= 550` chars, `< 8,500 B` global), while keeping each
  `SKILL.md` self-contained around one complete capability; forbid chopping one
  concept into `< 30L` micro-reference `.md` shards (`1` standalone lookup table
  or template <-> `1` reference file).
- **De-Projectization & Paired Canary**: Generalize project post-mortems into
  project-agnostic invariants and pair every detector/router change with `1`
  positive trigger + `1` benign near-miss control (`test_golden_canary.py` must
  stay `100%` recall / `0` false positives).
- **`1-In, 1-Out` Anti-Accretion Compaction**: New post-mortem lessons must
  either become executable script detectors or consolidate/replace lower-signal
  prose clauses rather than stacking `5+` semicolon clauses onto existing
  bullets or checklist cells.
