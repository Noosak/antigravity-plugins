#!/usr/bin/env python3
"""3-phase Monotonic-Union local closed-loop recall wrapper over local_map_reduce.py.

Phase A (Embedding): batch stripped section-vs-subquery similarity (1 mount).
Phase B (Primary Map): run local_map_reduce full windows (1 mount).
Phase C (Monotonic Union): focused single-topic Map on every (section, sub_query) >= threshold.
Zero raw Recall Audit spillover into cloud matrices.
"""
from __future__ import annotations

import argparse, json, math, os, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_map_reduce as mr  # noqa: E402

INSTRUCT = "Given an extraction goal, retrieve documentation sections containing matching specifications, limits, or anomalies."
_HEADING_RE = re.compile(r"^#{1,3}\s+")
_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")


def _cos(a: list[float], b: list[float]) -> float:
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(x * x for x in b)) or 1.0
    return sum(x * y for x, y in zip(a, b)) / (na * nb)


def _match_tokens(text: str) -> set[str]:
    low = text.lower()
    toks = set(re.findall(r"[a-z0-9]{2,}", low))
    for run in re.findall(r"[\u4e00-\u9fff]+", low):
        toks.update([run[i : i + 2] for i in range(len(run) - 1)] or [run])
    return toks - {"max", "min", "all"}


def _split_sections(decoded: list[tuple[str, str]], window_chars: int) -> list[dict]:
    sections: list[dict] = []
    for label, text in decoded:
        lines = mr._split_lines(text)
        if not lines:
            continue
        fence_char, fence_len, headings = "", 0, set()
        for idx, ln in enumerate(lines, 1):
            fm = _FENCE_RE.match(ln)
            if fm:
                tok = fm.group(1)
                if not fence_char:
                    fence_char, fence_len = tok[0], len(tok)
                elif tok[0] == fence_char and len(tok) >= fence_len and not ln[fm.end() :].strip():
                    fence_char, fence_len = "", 0
                continue
            if not fence_char and _HEADING_RE.match(ln):
                headings.add(idx)
        groups: list[tuple[int, int]] = []
        if headings:
            start = 1
            for idx in sorted(headings):
                if idx > start:
                    groups.append((start, idx - 1))
                    start = idx
            groups.append((start, len(lines)))
        else:
            groups = [(s, min(s + 19, len(lines))) for s in range(1, len(lines) + 1, 20)]
        for s_line, e_line in groups:
            numbered = [f"L{i}: {lines[i - 1]}\n" for i in range(s_line, e_line + 1)]
            cur = 0
            while cur < len(numbered):
                end, chars = cur, 0
                while end < len(numbered) and chars + len(numbered[end]) <= window_chars:
                    chars += len(numbered[end])
                    end += 1
                if end == cur:
                    raise mr.BlockedError("[BLOCKED_OVERSIZED_LINE]", f"{label}:L{s_line + cur} exceeds window_chars={window_chars}")
                sections.append({"file": label, "start_line": s_line + cur, "end_line": s_line + end - 1, "text": "".join(numbered[cur:end])})
                cur = end
    return sections


def _embed_batches(endpoint: str, embed_model: str, texts: list[str], timeout_s: float) -> list[list[float]]:
    out: list[list[float]] = []
    dim: int | None = None
    for off in range(0, len(texts), 64):
        batch = texts[off : off + 64]
        status, body = mr._http_json(f"{endpoint.rstrip('/')}/embeddings", payload={"model": embed_model, "input": batch}, timeout_s=timeout_s)
        if status != 200:
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", f"POST /embeddings HTTP {status}: {body[:200]}")
        try:
            obj = json.loads(body)
        except ValueError as exc:
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", f"invalid /embeddings JSON: {exc}") from exc
        items = obj.get("data") if isinstance(obj, dict) else None
        if not isinstance(items, list) or len(items) != len(batch):
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", f"embedding count mismatch: expected {len(batch)}")
        if any(not isinstance(it, dict) or not isinstance(it.get("index"), int) or isinstance(it.get("index"), bool) for it in items):
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", "invalid embedding item/index type")
        if {it["index"] for it in items} != set(range(len(batch))):
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", "embedding indices missing or duplicated")
        for it in sorted(items, key=lambda x: x["index"]):
            vec = it.get("embedding")
            if not isinstance(vec, list) or not vec:
                raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", "invalid embedding vector entry")
            if any(not isinstance(x, (int, float)) or isinstance(x, bool) or not math.isfinite(x) for x in vec):
                raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", "non-finite or non-numeric embedding value")
            if dim is None:
                dim = len(vec)
            elif len(vec) != dim:
                raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", f"embedding dimension mismatch: {len(vec)} != {dim}")
            if math.sqrt(sum(x * x for x in vec)) <= 0.0:
                raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", "zero-norm embedding vector")
            out.append(vec)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="3-phase Monotonic-Union local closed-loop recall wrapper")
    for flag, kw in (
        ("--inputs", {"nargs": "+", "required": True}), ("--glob", {"default": ""}), ("--goal", {"required": True}),
        ("--sub-queries", {"required": True}), ("--keys", {"default": ""}), ("--dimensions", {"default": mr.DEFAULT_DIMENSIONS}),
        ("--model", {"default": os.environ.get("LOCAL_MR_MODEL", "")}), ("--escalate-model", {"default": ""}),
        ("--embed-model", {"default": os.environ.get("LOCAL_MR_EMBED_MODEL", "")}), ("--embed-threshold", {"type": float, "default": 0.45}),
        ("--endpoint", {"default": "http://127.0.0.1:1234/v1"}), ("--out", {"required": True}),
        ("--cache-dir", {"default": str(Path.home() / ".cache" / "agy-local-mr")}), ("--window-chars", {"type": int, "default": 5000}),
        ("--window-lines", {"type": int, "default": 0}), ("--overlap-lines", {"type": int, "default": 5}),
        ("--max-tokens", {"type": int, "default": 2048}), ("--timeout", {"type": float, "default": 120.0}),
        ("--max-matrix-kb", {"type": int, "default": 6}), ("--temperature", {"type": float, "default": 0.0}),
        ("--presence-penalty", {"type": float, "default": 0.0}), ("--no-think", {"action": "store_true"}),
    ):
        ap.add_argument(flag, **kw)
    a = ap.parse_args(argv)
    try:
        mr._validate_model_arg(a.model)
        if a.escalate_model:
            mr._validate_model_arg(a.escalate_model)
        if not a.embed_model.strip():
            raise mr.BlockedError("[BLOCKED_EMBED_MODEL_REQUIRED]", "explicit --embed-model (or LOCAL_MR_EMBED_MODEL) is required")
        if "embed" not in a.embed_model.lower():
            raise mr.BlockedError("[BLOCKED_INVALID_EMBED_MODEL]", f"refusing non-embedding model '{a.embed_model}'")
        sub_qs = list(dict.fromkeys(x.strip() for x in a.sub_queries.split("|") if x.strip()))
        if not sub_qs:
            raise mr.BlockedError("[BLOCKED_SUBQUERIES_REQUIRED]", "provide at least one '|'-separated query in --sub-queries")
        if not (math.isfinite(a.embed_threshold) and 0.0 < a.embed_threshold <= 1.0):
            raise mr.BlockedError("[BLOCKED_INVALID_OVERLAP]", "embed_threshold must be finite and in (0, 1]")
        dims, keys = mr._validate_common_args(a)
        files = mr._collect_files(a.inputs, [x.strip() for x in a.glob.split(",") if x.strip()])
        decoded = mr._decode_files(files)
        windows = mr._build_windows(decoded, a.window_chars, a.window_lines, a.overlap_lines)
        sections = _split_sections(decoded, a.window_chars)
        cache_dir = Path(a.cache_dir)
        goal_h, dims_h, keys_h = mr._sha256(a.goal), mr._sha256(",".join(dims)), mr._sha256(",".join(keys))
        req_models = list(dict.fromkeys([a.embed_model, a.model, *([a.escalate_model] if a.escalate_model else [])]))
        relevant_count, raw_records, checked, recovered = 0, [], 0, 0
        with mr._gpu_lock(True, True):
            mr._preflight_models(a.endpoint, req_models, a.timeout)
            q_texts = [f"Instruct: {INSTRUCT}\nQuery: {q}" for q in sub_qs]
            s_texts = [f"{s['file']}\n" + "\n".join(ln.split(": ", 1)[1] if ": " in ln else ln for ln in mr._split_lines(s["text"])) for s in sections]
            vecs = _embed_batches(a.endpoint, a.embed_model, q_texts + s_texts, a.timeout) if sections else []
            q_vecs, s_vecs = vecs[: len(q_texts)], vecs[len(q_texts) :]
            matched_jobs = [(sec, q) for sec, sv in zip(sections, s_vecs) for qv, q in zip(q_vecs, sub_qs) if _cos(qv, sv) >= a.embed_threshold]
            for win in windows:
                ck = [mr.CACHE_SCHEMA_VERSION, a.model, bool(a.no_think), round(a.temperature, 4), round(a.presence_penalty, 4), goal_h, dims_h, keys_h, win["file"], mr._sha256(win["text"])]
                res, _ = mr._cached_map(cache_dir, ck, a.endpoint, a.model, a.goal, dims, keys, win, a.max_tokens, a.timeout, a.no_think, a.temperature, a.presence_penalty)
                if res["relevant"]:
                    relevant_count += 1
                    raw_records.extend({**it, "file": win["file"]} for it in res["items"])
            b_keys = {mr._dedup_key(r) for r in raw_records}
            c_new_keys: set[tuple] = set()
            target_model = a.escalate_model or a.model
            for sec, best_q in matched_jobs:
                checked += 1
                f_goal = f"Extract ALL specs, limits, configs, or anomalies matching: {best_q}"
                q_toks = _match_tokens(best_q)
                c_keys = [k for k in keys if _match_tokens(k) & q_toks]
                ck = ["phase_c", mr.CACHE_SCHEMA_VERSION, target_model, bool(a.no_think), round(a.temperature, 4), round(a.presence_penalty, 4), mr._sha256(f_goal), dims_h, mr._sha256(",".join(c_keys)), sec["file"], mr._sha256(sec["text"])]
                res, _ = mr._cached_map(cache_dir, ck, a.endpoint, target_model, f_goal, dims, c_keys, sec, a.max_tokens, a.timeout, a.no_think, a.temperature, a.presence_penalty)
                if res["relevant"]:
                    relevant_count += 1
                    for it in res["items"]:
                        rec = {**it, "file": sec["file"]}
                        raw_records.append(rec)
                        dk = mr._dedup_key(rec)
                        if dk not in b_keys:
                            c_new_keys.add(dk)
            recovered = len(c_new_keys)
        out_path, raw_path = Path(a.out), Path(f"{a.out}.raw.jsonl")
        md, deduped = mr._reduce_and_render(len(files), len(windows) + checked, relevant_count, raw_records, raw_path.name, a.max_matrix_kb * 1024)
        mr._atomic_write(raw_path, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in deduped))
        mr._atomic_write(out_path, md)
        print(f"[OK] local_recall_loop: files={len(files)} windows={len(windows)} phase_c_checked={checked} phase_c_recovered={recovered} deduped={len(deduped)} out={out_path}")
        return 0
    except mr.BlockedError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
