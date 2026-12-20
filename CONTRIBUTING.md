# Contributing & Submodule Sync Discipline (`antigravity-plugins`)

1. **Edit Child Submodules First**: Make domain changes inside the owning child
   submodule, pass its `scripts/verify_plugin.py`, commit under the `Noosak`
   noreply identity (without skipping hooks), and push `origin/main` **before**
   updating the superproject gitlink.
2. **No Dangling Gitlinks**: `scripts/manage_submodules.py verify` fails closed
   if any submodule is dirty or its `HEAD` is not an ancestor of
   `refs/remotes/origin/main`.
3. **Portable Relative URLs**: Every `.gitmodules` entry uses `../<name>.git`
   and `branch = main`, and must match the whitelist `.gitignore`.
4. **Budgets & Strict LF**: Keep `.md` lines under `600` chars, `.py` files
   under `800` lines, and strict LF (`\n`, zero `\r`) across tracked text files.
5. **Local-Only Separation**: Never track `mcp_config.json`, `venvs/`, `.venv/`,
   tokens, credentials, Marketplace plugins, or machine-local plugins.

## Skill Evolution & Cohesion-First Anti-Drift Rules

1. **3-Way Routing**: Put static checks in `diff_gate_triage.py` /
   `_plugin_verifier.py`, external specs/repos/errata in
   `global-skill-router/kb_providers.json`, and only semantic judgment & stop
   boundaries in `SKILL.md`.
2. **1-Hop Concept Cohesion**: Cap always-on `<skills>` `description:` at
   `<= 550` chars (`< 8,500 B` global); keep each `SKILL.md` self-contained
   without splitting one concept into `< 30L` micro-reference `.md` shards.
3. **De-Projectization & Paired Canary**: Generalize project findings into
   portable invariants and pair each detector/router edit with `1` positive
   trigger + `1` benign control (`test_golden_canary.py`: `100%` recall, `0` FP).
