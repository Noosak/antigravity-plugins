# Antigravity Plugins

Portable plugin collection providing:
1. **Declarative routing & MCP index tables** (`config/coarse_routes.toml`, `global-skill-router/kb_providers.json`).
2. **Domain engineering skills & references** (`*/skills/*/SKILL.md`) plus clean-context read-only review (`architecture-review/agents/gate-auditor.md`).
3. **Optional domain helpers/MCP servers** (`formal-verification/scripts/z3_mcp_server.py`, `formal-verification/skills/arch-boundary-audit/scripts/run_tlc.py`).

All compilation, testing, linting, formal proving, and pre-commit gating run inside
each project repository's own native toolchain and git hooks.

## Utility Modes (`scripts/_plugin_verifier.py`, pure stdlib Python)
```sh
python -B scripts/_plugin_verifier.py --superproject .
python -B scripts/_plugin_verifier.py --route --repo <dir> [--query <topic>] [--files a,b] [--json]
python -B scripts/_plugin_verifier.py --sync-status .
python -B scripts/skill_recall.py --git-diff <repo>
```

Write `<= 4` lines (`<= 220 B`) of frozen invariants to `<artifactDir>/scratch/.task_anchor.md` and `skill_recall_hook.py` re-injects `[Design Anchor]` automatically after compaction or 25-step drift.

## New-Machine Bootstrap Checklist (Machine-Local State, Not Committed)
1. **Toolchain `PATH`**: Ensure `clang` (LLVM) is on user `PATH` so `fw-context` macro extraction (`clang -dM -E`) runs cleanly.
2. **Local Embedding Runtime (Optional, Diff-Only)**: Install LM Studio (`lms`) and download `text-embedding-qwen3-embedding-4b` (fast `<1s` semantic shortlist; `skill_recall_hook.py` only queries it when a repo has an active git/branch diff and falls back to 0-GPU offline lexical otherwise). Mount on demand with `--ttl 300` so GPU VRAM releases when idle:
   ```sh
   lms daemon up && lms server start
   lms load text-embedding-qwen3-embedding-4b --ttl 300 --yes
   ```
3. **Global `~/.fw-context/config.toml`**: Set `analyze_symbols = false`, `embed_profile = "lmstudio"`, `embed_model = "text-embedding-qwen3-embedding-4b"`, and add:
   ```toml
   [llm.profiles.lmstudio]
   provider = "openai_compatible"
   url = "http://127.0.0.1:1234/v1"
   model = "text-embedding-qwen3-embedding-4b"
   embed_context = 40960
   ```
4. **Per-Repo Onboarding (Zero Git Pollution)**: Run once per C/C++ firmware/OS repo:
   ```sh
   python -B systems-lang-dev/scripts/fw_context_sync.py --repo <dir> --setup --cc <compile_commands.json> --include-dirs <src_dirs>
   ```
