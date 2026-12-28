#!/usr/bin/env python3
"""3-phase local closed-loop recall wrapper over local_map_reduce.py (pure stdlib).

Phase A (Embedding): batch section-vs-subquery similarity (1 mount).
Phase B (Primary Map): run local_map_reduce windows (1 mount).
Phase C (Local Gap Closure): re-check only high-sim uncovered sections locally (0 cloud spillover).
"""
from __future__ import annotations

import argparse, json, math, os, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_map_reduce as mr  # noqa: E402

INSTRUCT = "Given an extraction goal, retrieve documentation sections containing matching specifications, limits, or anomalies."
_HEADING_RE = re.compile(r"^#{1,3}\s+")


def _cos(a: list[float], b: list[float]) -> float:
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(x * x for x in b)) or 1.0
    return sum(x * y for x, y in zip(a, b)) / (na * nb)


def _preflight_models(endpoint: str, required: list[str], timeout_s: float) -> None:
    status, body = mr._http_json(f"{endpoint.rstrip('/')}/models", payload=None, timeout_s=min(timeout_s, 10.0))
    if status != 200:
        raise mr.BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"GET /models returned HTTP {status}")
    try:
        items = json.loads(body).get("data")
    except (ValueError, AttributeError) as exc:
        raise mr.BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"GET /models invalid JSON: {exc}") from exc
    if not isinstance(items, list):
        raise mr.BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", "GET /models missing 'data' list")
    ids = [str(m["id"]) for m in items if isinstance(m, dict) and m.get("id")]
    missing = [m for m in required if m not in ids]
    if missing:
        raise mr.BlockedError("[BLOCKED_MODEL_NOT_FOUND]", f"missing model(s): {', '.join(missing)} (available: {', '.join(ids) or '<none>'})")


def _split_sections(files: list[tuple[str, Path]], window_chars: int) -> list[dict]:
    sections: list[dict] = []
    for label, fp in files:
        lines = fp.read_text(encoding="utf-8").splitlines()
        if not lines:
            continue
        has_md = any(_HEADING_RE.match(ln) for ln in lines)
        groups: list[tuple[int, int]] = []
        if has_md:
            start = 1
            for idx, ln in enumerate(lines, 1):
                if idx > start and _HEADING_RE.match(ln):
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
    for off in range(0, len(texts), 64):
        batch = texts[off : off + 64]
        status, body = mr._http_json(f"{endpoint.rstrip('/')}/embeddings", payload={"model": embed_model, "input": batch}, timeout_s=timeout_s)
        if status != 200:
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", f"POST /embeddings HTTP {status}: {body[:200]}")
        try:
            items = json.loads(body).get("data")
        except (ValueError, AttributeError) as exc:
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", f"invalid /embeddings JSON: {exc}") from exc
        if not isinstance(items, list) or len(items) != len(batch):
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", f"embedding count mismatch: expected {len(batch)}")
        ordered = sorted(items, key=lambda x: x["index"])
        vecs = [it.get("embedding") for it in ordered]
        if any(not isinstance(v, list) or not v for v in vecs):
            raise mr.BlockedError("[BLOCKED_EMBED_ERROR]", "invalid embedding vector entry")
        out.extend(vecs)
    return out


def _is_covered(raw_records: list[dict], sec: dict) -> bool:
    for r in raw_records:
        if r["file"] == sec["file"]:
            m = mr._LINES_RE.match(r["lines"].strip())
            if m:
                l1, l2 = int(m.group(1)), int(m.group(2) or m.group(1))
                if not (l2 < sec["start_line"] or l1 > sec["end_line"]):
                    return True
    return False


def _cached_map(cache_dir: Path, ckey_parts: list, endpoint: str, model: str, goal: str, dims: list[str], keys: list[str], win: dict, max_tokens: int, timeout_s: float, no_think: bool, temperature: float = 0.0, presence_penalty: float = 0.0) -> dict:
    cpath = cache_dir / f"{mr._sha256(json.dumps(ckey_parts, separators=(',', ':')))}.json"
    if cpath.is_file():
        try:
            return mr._validate_result(json.loads(cpath.read_text(encoding="utf-8")), set(dims), win)
        except (OSError, json.JSONDecodeError, mr.BlockedError):
            pass
    res = mr._call_map(endpoint, model, goal, dims, keys, win, max_tokens, timeout_s, no_think, temperature, presence_penalty)
    mr._atomic_write(cpath, json.dumps(res, ensure_ascii=False) + "\n")
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="3-phase local closed-loop recall wrapper (0 cloud spillover)")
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
        if a.window_chars <= 0 or a.window_lines < 0 or a.max_tokens <= 0 or a.timeout <= 0 or a.max_matrix_kb <= 0 or not (0.0 < a.embed_threshold <= 1.0) or not (0.0 <= a.temperature <= 2.0) or not (-2.0 <= a.presence_penalty <= 2.0):
            raise mr.BlockedError("[BLOCKED_INVALID_OVERLAP]", "window/token/timeout/budget/threshold/sampling arguments invalid")
        dims = list(dict.fromkeys(x.strip() for x in a.dimensions.split(",") if x.strip()))
        if not dims:
            raise mr.BlockedError("[BLOCKED_SCHEMA_VIOLATION]", "empty --dimensions")
        keys = list(dict.fromkeys(x.strip() for x in a.keys.split(",") if x.strip()))
        files = mr._collect_files(a.inputs, [x.strip() for x in a.glob.split(",") if x.strip()])
        windows = mr._build_windows(files, a.window_chars, a.window_lines, a.overlap_lines)
        sections = _split_sections(files, a.window_chars)
        cache_dir = Path(a.cache_dir)
        goal_h, dims_h, keys_h = mr._sha256(a.goal), mr._sha256(",".join(dims)), mr._sha256(",".join(keys))
        req_models = list(dict.fromkeys([a.embed_model, a.model, *([a.escalate_model] if a.escalate_model else [])]))
        relevant_count, raw_records, checked, recovered = 0, [], 0, 0
        with mr._mem_lock():
            _preflight_models(a.endpoint, req_models, a.timeout)
            q_texts = [f"Instruct: {INSTRUCT}\nQuery: {q}" for q in sub_qs]
            s_texts = [f"{s['file']}\n" + "\n".join(ln.split(": ", 1)[1] if ": " in ln else ln for ln in s["text"].splitlines()) for s in sections]
            vecs = _embed_batches(a.endpoint, a.embed_model, q_texts + s_texts, a.timeout) if sections else []
            q_vecs, s_vecs = vecs[: len(q_texts)], vecs[len(q_texts) :]
            for sec, sv in zip(sections, s_vecs):
                best_sim, best_q = max((_cos(qv, sv), q) for qv, q in zip(q_vecs, sub_qs))
                sec["best_sim"], sec["best_q"] = best_sim, best_q
            for win in windows:
                ck = [mr.CACHE_SCHEMA_VERSION, a.model, bool(a.no_think), round(a.temperature, 4), round(a.presence_penalty, 4), goal_h, dims_h, keys_h, mr._sha256(win["text"])]
                res = _cached_map(cache_dir, ck, a.endpoint, a.model, a.goal, dims, keys, win, a.max_tokens, a.timeout, a.no_think, a.temperature, a.presence_penalty)
                if res["relevant"]:
                    relevant_count += 1
                    raw_records.extend({"file": win["file"], **it} for it in res["items"])
            gaps = [sec for sec in sections if sec.get("best_sim", 0.0) >= a.embed_threshold and not _is_covered(raw_records, sec)]
            target_model = a.escalate_model or a.model
            for sec in gaps:
                checked += 1
                f_goal = f"Focused extraction for: {sec['best_q']} (context: {a.goal})"
                ck = ["phase_c", mr.CACHE_SCHEMA_VERSION, target_model, bool(a.no_think), round(a.temperature, 4), round(a.presence_penalty, 4), mr._sha256(f_goal), dims_h, keys_h, mr._sha256(sec["text"])]
                res = _cached_map(cache_dir, ck, a.endpoint, target_model, f_goal, dims, keys, sec, a.max_tokens, a.timeout, a.no_think, a.temperature, a.presence_penalty)
                if res["relevant"]:
                    recovered += len(res["items"])
                    raw_records.extend({"file": sec["file"], **it} for it in res["items"])
        out_path, raw_path = Path(a.out), Path(f"{a.out}.raw.jsonl")
        md, deduped = mr._reduce_and_render(len(files), len(windows), relevant_count, raw_records, raw_path.name, a.max_matrix_kb * 1024)
        mr._atomic_write(raw_path, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in deduped))
        mr._atomic_write(out_path, md)
        print(f"[OK] local_recall_loop: files={len(files)} windows={len(windows)} phase_b={relevant_count} phase_c_checked={checked} phase_c_recovered={recovered} deduped={len(deduped)} out={out_path}")
        return 0
    except mr.BlockedError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
