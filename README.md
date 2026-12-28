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
python -B scripts/local_map_reduce.py --inputs <dir> --goal "<objective>" [--schema <item-schema.json>] --model <9b-chat-id> [--no-think] --out <out.jsonl>
python -B scripts/local_recall_loop.py --inputs <dir> --goal "<objective>" --sub-queries "<q1|q2>" [--schema <item-schema.json>] --model <9b-chat-id> --embed-model <embed-id> [--escalate-model <id>] [--no-think] --out <out.jsonl>
```

## New-Machine Bootstrap Checklist (Machine-Local State, Not Committed)
1. **Toolchain `PATH`**: Ensure `clang` (LLVM) is on user `PATH` so `fw-context` macro extraction (`clang -dM -E`) runs cleanly.
2. **Local Model Runtime (Optional, On-Demand)**: Install LM Studio (`lms`) and download `text-embedding-qwen3-embedding-4b` (fast `<1s` hook/Phase A embedding) plus `qwen/qwen3.5-9b` (9B non-think default: `enableThinking: false`, `contextOverflowPolicy: "stopAtLimit"`, `temp=0`, `ROCm 2.14.0` on AMD RDNA 2; 4B chat retired; CLI `--no-think` defaults to `False` since LM Studio reads per-model `enableThinking` while OpenAI-compatible servers honoring `chat_template_kwargs` can pass `--no-think`). Both mount on demand with `--ttl 300` so GPU VRAM is released when idle:
   ```sh
   lms daemon up && lms server start
   lms load text-embedding-qwen3-embedding-4b --ttl 300 --yes
   lms load qwen/qwen3.5-9b --ttl 300 --yes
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
