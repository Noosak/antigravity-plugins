#!/usr/bin/env python3
"""On-demand, fail-fast local 9B Map-Reduce preprocessor (pure stdlib).

Stage 1 (Map): isolated per-window strict json_schema extraction (concurrency=1, temp=0).
Stage 2 (Reduce): deterministic Python conflict/constraint matrix (Primacy/Recency layout).
Zero automatic downgrade: any model, schema, thinking, line, or budget failure exits 2.
"""
from __future__ import annotations

import argparse, contextlib, fnmatch, hashlib, http.client, json, os, re, sys, tempfile, urllib.parse
from collections import defaultdict
from pathlib import Path

CACHE_SCHEMA_VERSION = 2
SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", "target", "build", ".venv", "venvs"})
DEFAULT_DIMENSIONS = "constraint,limit,interface,error,config,other"
SEVERITIES = ("conflict", "hard_limit", "anomaly", "info")
_INVALID_MODEL_RE, _LINES_RE = re.compile(r"(?i)(embed|rerank)"), re.compile(r"^L(\d+)(?:-L(\d+))?$")
LOCK_NAME = "Local\\agy_local_map_reduce_active"

class BlockedError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message

def _sha256(text: str) -> str: return hashlib.sha256(text.encode("utf-8")).hexdigest()
def _norm(text: str) -> str: return re.sub(r"\s+", " ", text.strip().lower())
def _cell(text: str) -> str: return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()
@contextlib.contextmanager
def _mem_lock():
    if os.name == "nt":
        import ctypes
        k = ctypes.windll.kernel32
        k.CreateMutexW.argtypes, k.CreateMutexW.restype = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p], ctypes.c_void_p
        k.WaitForSingleObject.argtypes, k.WaitForSingleObject.restype = [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32
        k.ReleaseMutex.argtypes, k.ReleaseMutex.restype = [ctypes.c_void_p], ctypes.c_int
        k.CloseHandle.argtypes, k.CloseHandle.restype = [ctypes.c_void_p], ctypes.c_int
        h = k.CreateMutexW(None, 0, LOCK_NAME)
        if not h: raise BlockedError("[BLOCKED_LOCK_ERROR]", "CreateMutexW failed")
        owned = False
        try:
            while True:
                rc = k.WaitForSingleObject(h, 500)
                if rc in (0, 0x80): owned = True; break
                if rc != 0x102: raise BlockedError("[BLOCKED_LOCK_ERROR]", f"WaitForSingleObject failed: 0x{rc:x}")
            yield
        finally:
            if owned: k.ReleaseMutex(h)
            k.CloseHandle(h)
    elif sys.platform.startswith("linux"):
        import socket, time
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            while True:
                try: s.bind("\0" + LOCK_NAME.split("\\")[-1]); break
                except OSError: time.sleep(0.2)
            yield
        finally: s.close()
    else: yield

def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh: fh.write(text)
        os.replace(tmp_name, path)
    except Exception: Path(tmp_name).unlink(missing_ok=True); raise

def _http_json(url: str, payload: dict | None = None, timeout_s: float = 120.0) -> tuple[int, str]:
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"invalid endpoint URL: {url}")
    conn = (http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection)(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=timeout_s)
    target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    try:
        if payload is None: conn.request("GET", target)
        else: conn.request("POST", target, body=json.dumps(payload, ensure_ascii=False).encode("utf-8"), headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    except (OSError, http.client.HTTPException, TimeoutError) as exc: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"{url}: {exc}") from exc
    finally: conn.close()

def _validate_model_arg(model: str) -> None:
    if not model.strip(): raise BlockedError("[BLOCKED_MODEL_REQUIRED]", "explicit --model (or LOCAL_MR_MODEL) is required")
    if _INVALID_MODEL_RE.search(model): raise BlockedError("[BLOCKED_INVALID_CHAT_MODEL]", f"refusing embedding/rerank model '{model}'")

def _preflight_model(endpoint: str, model: str, timeout_s: float) -> None:
    status, body = _http_json(f"{endpoint.rstrip('/')}/models", payload=None, timeout_s=min(timeout_s, 10.0))
    if status != 200: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"GET /models returned HTTP {status}")
    try: data = json.loads(body)
    except json.JSONDecodeError as exc: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"GET /models invalid JSON: {exc}") from exc
    items = data.get("data") if isinstance(data, dict) else None
    if not isinstance(items, list): raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", "GET /models missing 'data' list")
    ids = [str(m["id"]) for m in items if isinstance(m, dict) and m.get("id")]
    if model not in ids: raise BlockedError("[BLOCKED_MODEL_NOT_FOUND]", f"'{model}' not in /models (available: {', '.join(ids) or '<none>'})")

def _collect_files(inputs: list[str], patterns: list[str]) -> list[tuple[str, Path]]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in inputs:
        p = Path(raw).resolve()
        if not p.exists():
            raise BlockedError("[BLOCKED_NO_INPUTS]", f"input path does not exist: {raw}")
        targets = [p] if p.is_file() else [(Path(cur) / fn).resolve() for cur, dirs, files in os.walk(p) if not dirs.__setitem__(slice(None), sorted(d for d in dirs if d not in SKIP_DIRS)) for fn in sorted(files)]
        for fp in targets:
            if fp not in seen:
                seen.add(fp)
                found.append(fp)
    if patterns:
        found = [fp for fp in found if any(fnmatch.fnmatch(fp.name, g) or fnmatch.fnmatch(fp.as_posix(), g) for g in patterns)]
    found.sort(key=lambda x: x.as_posix())
    if not found:
        raise BlockedError("[BLOCKED_NO_INPUTS]", "no files matched --inputs/--glob")
    if len(found) == 1:
        return [(found[0].name, found[0])]
    try:
        common = Path(os.path.commonpath([str(fp) for fp in found]))
        return [(fp.relative_to(common.parent if common.is_file() else common).as_posix(), fp) for fp in found]
    except ValueError:
        return [(fp.as_posix(), fp) for fp in found]

def _build_windows(files: list[tuple[str, Path]], window_chars: int, window_lines: int, overlap_lines: int) -> list[dict]:
    if overlap_lines < 0 or (window_lines > 0 and overlap_lines >= window_lines):
        raise BlockedError("[BLOCKED_INVALID_OVERLAP]", f"overlap_lines={overlap_lines} invalid for window_lines={window_lines}")
    decoded, bad = [], []
    for label, fp in files:
        raw = fp.read_bytes()
        if b"\x00" in raw:
            bad.append(f"{label} (NUL byte)")
            continue
        try:
            decoded.append((label, raw.decode("utf-8")))
        except UnicodeDecodeError as exc:
            bad.append(f"{label} (non-UTF-8: {exc.reason})")
    if bad:
        raise BlockedError("[BLOCKED_BINARY_INPUT]", "convert or exclude non-text files: " + ", ".join(bad))
    windows: list[dict] = []
    for label, text in decoded:
        numbered = [f"L{i}: {ln}\n" for i, ln in enumerate(text.splitlines(), 1)]
        for i, nline in enumerate(numbered, 1):
            if len(nline) > window_chars: raise BlockedError("[BLOCKED_OVERSIZED_LINE]", f"{label}:L{i} len={len(nline)} > window_chars={window_chars}")
        start = 0
        while start < len(numbered):
            end, cur_chars = start, 0
            while end < len(numbered) and (window_lines == 0 or end - start < window_lines) and cur_chars + len(numbered[end]) <= window_chars: cur_chars += len(numbered[end]); end += 1
            windows.append({"file": label, "start_line": start + 1, "end_line": end, "text": "".join(numbered[start:end])})
            if end >= len(numbered): break
            if (end - start) - overlap_lines <= 0: raise BlockedError("[BLOCKED_INVALID_OVERLAP]", f"{label}: overlap_lines={overlap_lines} >= window span={end - start}")
            start += (end - start) - overlap_lines
    return windows

def _json_schema(dimensions: list[str]) -> dict:
    item_props = {"lines": {"type": "string", "minLength": 1}, "quote": {"type": "string", "minLength": 1}, "entity": {"type": "string", "minLength": 1}, "constraint": {"type": "string", "minLength": 1}, "value": {"type": "string", "minLength": 1}, "dimension": {"type": "string", "enum": dimensions}, "severity": {"type": "string", "enum": list(SEVERITIES)}}
    item_schema = {"type": "object", "additionalProperties": False, "required": list(item_props), "properties": item_props}
    return {"type": "object", "additionalProperties": False, "required": ["relevant", "items"], "properties": {"relevant": {"type": "boolean"}, "items": {"type": "array", "items": item_schema}}}

def _validate_result(obj: object, dimensions: set[str], win: dict) -> dict:
    ctx = f"{win['file']}:L{win['start_line']}-L{win['end_line']}"
    if not isinstance(obj, dict) or not isinstance(obj.get("relevant"), bool) or not isinstance(obj.get("items"), list):
        raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", f"{ctx}: expected {{relevant: bool, items: list}}")
    relevant, items = obj["relevant"], obj["items"]
    if (not relevant and items) or (relevant and not items):
        raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", f"{ctx}: relevant/items cardinality mismatch")
    for idx, it in enumerate(items):
        if not isinstance(it, dict) or any(not isinstance(it.get(k), str) or not it[k].strip() for k in ("dimension", "entity", "constraint", "value", "severity", "quote", "lines")):
            raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", f"{ctx} item[{idx}]: missing/invalid required string field")
        if it["dimension"] not in dimensions or it["severity"] not in SEVERITIES:
            raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", f"{ctx} item[{idx}]: invalid dimension/severity enum")
        m = _LINES_RE.match(it["lines"].strip())
        l1, l2 = (int(m.group(1)), int(m.group(2) or m.group(1))) if m else (-1, -1)
        if not m or not (win["start_line"] <= l1 <= l2 <= win["end_line"]):
            raise BlockedError("[BLOCKED_HALLUCINATED_LINES]", f"{ctx} item[{idx}]: lines '{it['lines']}' invalid/outside window")
        span = " ".join(ln.split(": ", 1)[1] if ": " in ln else ln for ln in win["text"].splitlines()[l1 - win["start_line"] : l2 - win["start_line"] + 1])
        nq, ns = _norm(it["quote"]), _norm(span)
        toks = re.findall(r"[a-z0-9_.+-]{2,}|[\u4e00-\u9fff]{2,}", nq)
        if nq not in ns and (not toks or sum(1 for t in toks if t in ns) / len(toks) < 0.6):
            raise BlockedError("[BLOCKED_UNGROUNDED_QUOTE]", f"{ctx} item[{idx}]: quote not grounded in {it['lines']}")
    return {"relevant": relevant, "items": items}

def _call_map(endpoint: str, model: str, goal: str, dims: list[str], keys: list[str], win: dict, max_tokens: int, timeout_s: float, no_think: bool = False, temperature: float = 0.0, presence_penalty: float = 0.0) -> dict:
    hint = f"Canonical constraint keys (use ONLY when semantically matching): {', '.join(keys)}\n" if keys else ""
    sys_msg = 'Extract ONLY verbatim-grounded facts matching the goal from the numbered window. Return ONLY strict JSON matching: {"relevant": bool, "items": [{"lines": "L7 or L7-L9", "quote": "<short verbatim excerpt from those lines>", "entity": "<subject>", "constraint": "<key>", "value": "<verbatim value>", "dimension": "<from Dimensions>", "severity": "hard_limit|anomaly|info"}]}. Use a listed canonical key only when it semantically matches; otherwise invent a short snake_case key. Severity: hard_limit for numeric limits/must-rules, anomaly for bugs/errata/jitter/failures, info for descriptive specs. If nothing matches, return {"relevant": false, "items": []}. Be concise in reasoning; decide once and output JSON.'
    user_msg = f"Goal: {goal}\nDimensions: {', '.join(dims)}\n{hint}File: {win['file']} [L{win['start_line']}-L{win['end_line']}]\n{win['text']}"
    payload = {"model": model, "temperature": temperature, "max_tokens": max_tokens, "response_format": {"type": "json_schema", "json_schema": {"name": "map_extract", "strict": True, "schema": _json_schema(dims)}}, "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}]}
    if presence_penalty != 0.0: payload["presence_penalty"] = presence_penalty
    if no_think: payload["chat_template_kwargs"] = {"enable_thinking": False}
    status, body = _http_json(f"{endpoint.rstrip('/')}/chat/completions", payload=payload, timeout_s=timeout_s)
    ctx = f"{win['file']}:L{win['start_line']}-L{win['end_line']}"
    if status in (400, 422):
        try: err = json.loads(body).get("error")
        except (ValueError, AttributeError): err = None
        detail = str(err.get("message") or body) if isinstance(err, dict) else body
        low = detail.lower()
        if (isinstance(err, dict) and err.get("param") == "model") or "failed to load model" in low or "load model" in low:
            raise BlockedError("[BLOCKED_MODEL_LOAD_FAILED]", f"{ctx}: HTTP {status}: {detail[:300]}")
        if any(tok in low for tok in ("response_format", "json_schema", "schema", "grammar")):
            raise BlockedError("[BLOCKED_SCHEMA_UNSUPPORTED]", f"{ctx}: HTTP {status} (rejected json_schema; try another model/8B): {detail[:300]}")
        raise BlockedError("[BLOCKED_ENDPOINT_ERROR]", f"{ctx}: HTTP {status}: {detail[:300]}")
    if status != 200: raise BlockedError("[BLOCKED_ENDPOINT_ERROR]", f"{ctx}: HTTP {status}: {body[:200]}")
    try: resp = json.loads(body)
    except json.JSONDecodeError as exc: raise BlockedError("[BLOCKED_INVALID_JSON]", f"{ctx}: invalid outer JSON: {exc}") from exc
    choices = resp.get("choices") if isinstance(resp, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict): raise BlockedError("[BLOCKED_ENDPOINT_ERROR]", f"{ctx}: response missing choices[0]")
    if choices[0].get("finish_reason") == "length": raise BlockedError("[BLOCKED_OUTPUT_TRUNCATED]", f"{ctx}: finish_reason=length (raise --max-tokens or disable thinking)")
    content = choices[0].get("message", {}).get("content") if isinstance(choices[0].get("message"), dict) else None
    if not isinstance(content, str): raise BlockedError("[BLOCKED_INVALID_JSON]", f"{ctx}: message.content is not a string")
    if "<think>" in content or "</think>" in content: raise BlockedError("[BLOCKED_THINKING_IN_CONTENT]", f"{ctx}: <think> tag leaked into content (disable thinking or switch model)")
    try: parsed = json.loads(content)
    except json.JSONDecodeError as exc: raise BlockedError("[BLOCKED_INVALID_JSON]", f"{ctx}: invalid content JSON: {exc}") from exc
    return _validate_result(parsed, set(dims), win)

def _reduce_and_render(files_count: int, windows_count: int, relevant_count: int, raw_records: list[dict], raw_jsonl_name: str, max_bytes: int) -> tuple[str, list[dict]]:
    dedup = {}
    for rec in raw_records:
        dedup.setdefault((rec["file"], _norm(rec["entity"]), _norm(rec["constraint"]), rec["value"].strip(), rec["lines"].strip()), rec)
    records = sorted(dedup.values(), key=lambda r: (r["dimension"], _norm(r["entity"]), _norm(r["constraint"]), r["value"], r["file"], r["lines"]))
    by_ec: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for rec in records:
        by_ec[(_norm(rec["entity"]), _norm(rec["constraint"]))].append(rec)
    conflict_keys = {k for k, grp in by_ec.items() if len({_norm(r["value"]) for r in grp}) >= 2}
    conflicts = [r for k in sorted(conflict_keys) for r in by_ec[k]]
    non_conflicts = [r for r in records if (_norm(r["entity"]), _norm(r["constraint"])) not in conflict_keys]
    hard_groups: dict[tuple[str, str, str, str], list[dict]] = defaultdict(list)
    for r in non_conflicts:
        if r["severity"] in ("conflict", "hard_limit"):
            hard_groups[(_norm(r["constraint"]), r["dimension"], _norm(r["entity"]), r["value"].strip())].append(r)
    info_rows = [r for r in non_conflicts if r["severity"] == "info"]
    anomaly_rows = [r for r in non_conflicts if r["severity"] == "anomaly"]
    tbl = lambda hdr, rows: ["| " + " | ".join(hdr) + " |", "|" + "|".join(["---"] * len(hdr)) + "|", *rows] if rows else ["_None_"]
    head = ["# Local Map-Reduce Constraint Matrix", f"- Files: {files_count} | Windows: {windows_count} | Relevant: {relevant_count} | Pruned NONE: {windows_count - relevant_count} | Deduped Records: {len(records)} | Exact-Key Conflicts: {len(conflict_keys)}", f"- Grounding (Stage 4): `read_file` top 3-5 cited `file:lines` spans before freezing contracts. Full JSONL: `{raw_jsonl_name}`", ""]
    c_rows = [f"| {_cell(r['entity'])} | {_cell(r['constraint'])} | {_cell(r['value'])} | {_cell(r['dimension'])} | {_cell(r['file'])}:{_cell(r['lines'])} | {_cell(r['quote'])} |" for r in conflicts]
    h_rows = [f"| {_cell(g[0]['dimension'])} | {_cell(g[0]['entity'])} | {_cell(g[0]['constraint'])} | {_cell(g[0]['value'])} | {', '.join(dict.fromkeys(_cell(x['file']) + ':' + _cell(x['lines']) for x in g))} |" for _, g in sorted(hard_groups.items())]
    a_rows = [f"| {_cell(r['dimension'])} | {_cell(r['entity'])} | {_cell(r['constraint'])} | {_cell(r['value'])} | {_cell(r['file'])}:{_cell(r['lines'])} | {_cell(r['quote'])} |" for r in anomaly_rows]
    s1 = ["## 1. Exact-Key Conflicts", *tbl(["Entity", "Constraint", "Value", "Dim", "Source", "Quote"], c_rows), ""]
    s2 = ["## 2. Hard Limits & Constraints", *tbl(["Dim", "Entity", "Constraint", "Value", "Sources"], h_rows), ""]
    s4 = ["## 4. Anomalies & Outliers", *tbl(["Dim", "Entity", "Constraint", "Value", "Source", "Quote"], a_rows)]
    render = lambda s3: "\n".join([*head, *s1, *s2, *s3, *s4]) + "\n"
    if len((mandatory := render(["## 3. Info", "_None_", ""])).encode("utf-8")) > max_bytes:
        raise BlockedError("[BLOCKED_MATRIX_BUDGET]", f"mandatory sections require {len(mandatory.encode('utf-8'))}B > {max_bytes}B (narrow --goal or raise --max-matrix-kb)")
    i_hdr, kept = ["| Dim | Entity | Constraint | Value | Source |", "|---|---|---|---|---|"], []
    for idx, r in enumerate(info_rows):
        row = f"| {_cell(r['dimension'])} | {_cell(r['entity'])} | {_cell(r['constraint'])} | {_cell(r['value'])} | {_cell(r['file'])}:{_cell(r['lines'])} |"
        omitted = len(info_rows) - (idx + 1)
        note = [f"> Omitted info: {omitted}/{len(info_rows)} rows (see `{raw_jsonl_name}`)"] if omitted else []
        if len(render(["## 3. Info", *i_hdr, *kept, row, *note, ""]).encode("utf-8")) > max_bytes:
            break
        kept.append(row)
    omitted = len(info_rows) - len(kept)
    note = [f"> Omitted info: {omitted}/{len(info_rows)} rows (see `{raw_jsonl_name}`)"] if omitted else []
    final_md = render(["## 3. Info", "_None_", ""] if not info_rows else ["## 3. Info", *([*i_hdr, *kept] if kept else []), *note, ""])
    if len(final_md.encode("utf-8")) > max_bytes:
        raise BlockedError("[BLOCKED_MATRIX_BUDGET]", f"rendered matrix {len(final_md.encode('utf-8'))}B > {max_bytes}B")
    return final_md, records

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-fast local 9B Map-Reduce preprocessor")
    for flag, kw in (("--inputs", {"nargs": "+", "required": True}), ("--glob", {"default": ""}), ("--goal", {"required": True}), ("--model", {"default": os.environ.get("LOCAL_MR_MODEL", "")}), ("--endpoint", {"default": "http://127.0.0.1:1234/v1"}), ("--dimensions", {"default": DEFAULT_DIMENSIONS}), ("--keys", {"default": ""}), ("--out", {"required": True}), ("--cache-dir", {"default": str(Path.home() / ".cache" / "agy-local-mr")}), ("--window-chars", {"type": int, "default": 5000}), ("--window-lines", {"type": int, "default": 0}), ("--overlap-lines", {"type": int, "default": 5}), ("--max-tokens", {"type": int, "default": 2048}), ("--timeout", {"type": float, "default": 120.0}), ("--max-matrix-kb", {"type": int, "default": 6}), ("--temperature", {"type": float, "default": 0.0}), ("--presence-penalty", {"type": float, "default": 0.0}), ("--no-think", {"action": "store_true"})):
        ap.add_argument(flag, **kw)
    a = ap.parse_args(argv)
    try:
        _validate_model_arg(a.model)
        if a.window_chars <= 0 or a.window_lines < 0 or a.max_tokens <= 0 or a.timeout <= 0 or a.max_matrix_kb <= 0 or not (0.0 <= a.temperature <= 2.0) or not (-2.0 <= a.presence_penalty <= 2.0):
            raise BlockedError("[BLOCKED_INVALID_OVERLAP]", "window/token/timeout/budget/sampling arguments invalid")
        dims = list(dict.fromkeys(x.strip() for x in a.dimensions.split(",") if x.strip()))
        if not dims: raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", "empty --dimensions")
        keys = list(dict.fromkeys(x.strip() for x in a.keys.split(",") if x.strip()))
        files = _collect_files(a.inputs, [x.strip() for x in a.glob.split(",") if x.strip()])
        windows = _build_windows(files, a.window_chars, a.window_lines, a.overlap_lines)
        cache_dir, goal_h, dims_h, keys_h = Path(a.cache_dir), _sha256(a.goal), _sha256(",".join(dims)), _sha256(",".join(keys))
        preflight_done, relevant_count, raw_records = False, 0, []
        with contextlib.ExitStack() as stack:
            for win in windows:
                cpath = cache_dir / f"{_sha256(json.dumps([CACHE_SCHEMA_VERSION, a.model, bool(a.no_think), round(a.temperature, 4), round(a.presence_penalty, 4), goal_h, dims_h, keys_h, _sha256(win['text'])], separators=(',', ':')))}.json"
                result = None
                if cpath.is_file():
                    try: result = _validate_result(json.loads(cpath.read_text(encoding="utf-8")), set(dims), win)
                    except (OSError, json.JSONDecodeError, BlockedError): result = None
                if result is None:
                    if not preflight_done:
                        stack.enter_context(_mem_lock())
                        _preflight_model(a.endpoint, a.model, a.timeout)
                        preflight_done = True
                    result = _call_map(a.endpoint, a.model, a.goal, dims, keys, win, a.max_tokens, a.timeout, a.no_think, a.temperature, a.presence_penalty)
                    _atomic_write(cpath, json.dumps(result, ensure_ascii=False) + "\n")
                if result["relevant"]:
                    relevant_count += 1
                    raw_records.extend({"file": win["file"], **it} for it in result["items"])
        out_path, raw_path = Path(a.out), Path(f"{a.out}.raw.jsonl")
        md, deduped = _reduce_and_render(len(files), len(windows), relevant_count, raw_records, raw_path.name, a.max_matrix_kb * 1024)
        _atomic_write(raw_path, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in deduped))
        _atomic_write(out_path, md)
        return 0
    except BlockedError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
