#!/usr/bin/env python3
"""On-demand, fail-fast local 9B Map-Reduce preprocessor (pure stdlib).

Stage 1 (Map): isolated per-window strict json_schema extraction (concurrency=1, temp=0).
Stage 2 (Reduce): deterministic Python conflict/constraint matrix (Primacy/Recency layout).
Zero automatic downgrade: any model, schema, thinking, line, or budget failure exits 2.
"""
from __future__ import annotations

import argparse, contextlib, fnmatch, hashlib, http.client, json, math, os, re, sys, tempfile, urllib.parse
from collections import defaultdict
from pathlib import Path

CACHE_SCHEMA_VERSION = 4
SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", "target", "build", ".venv", "venvs"})
DEFAULT_DIMENSIONS = "constraint,limit,interface,error,config,other"
ITEM_KEYS = ("lines", "quote", "entity", "constraint", "value", "dimension", "severity")
SEVERITIES, SEV_RANK = ("hard_limit", "anomaly", "info"), {"hard_limit": 0, "anomaly": 1, "info": 2}
_INVALID_MODEL_RE, _LINES_RE = re.compile(r"(?i)(embed|rerank)"), re.compile(r"^L(\d+)(?:-L(\d+))?$")
LOCK_PATH = Path(tempfile.gettempdir()) / "agy_local_map_reduce.lock"

class BlockedError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message

def _sha256(text: str) -> str: return hashlib.sha256(text.encode("utf-8")).hexdigest()
def _norm(text: str) -> str: return re.sub(r"\s+", " ", text.strip().lower())
def _split_lines(text: str) -> list[str]:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    return (norm[:-1] if norm.endswith("\n") else norm).split("\n") if norm else []
def _cell(text: str) -> str:
    return re.sub(r"(\\+)$", lambda m: m.group(1) * 2, re.sub(r"(\\*)\|", lambda m: m.group(1) * 2 + r"\|", text.replace("\r", " ").replace("\n", " ").strip()))
def _dedup_key(rec: dict) -> tuple[str, str, str, str, str]: return (rec["file"], _norm(rec["entity"]), _norm(rec["constraint"]), _norm(rec["value"]), rec["lines"].strip())
def _cache_key(parts: list) -> str: return f"{_sha256(json.dumps(parts, separators=(',', ':')))}.json"
def _quote_toks(text: str) -> list[str]:
    toks = re.findall(r"[a-z0-9_.+-]{2,}", text)
    for run in re.findall(r"[\u4e00-\u9fff]+", text): toks.extend([run[i : i + 2] for i in range(len(run) - 1)] or [run])
    return toks

@contextlib.contextmanager
def _gpu_lock(exclusive: bool = True, blocking: bool = True):
    try: fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_RDWR, 0o666)
    except OSError as exc: raise BlockedError("[BLOCKED_LOCK_ERROR]", f"open lock failed: {exc}") from exc
    try:
        if os.name == "nt":
            import ctypes, ctypes.wintypes as wt, msvcrt
            class _OV(ctypes.Structure):
                _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t), ("Offset", wt.DWORD), ("OffsetHigh", wt.DWORD), ("hEvent", wt.HANDLE)]
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.LockFileEx.argtypes, k.LockFileEx.restype = [wt.HANDLE, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.POINTER(_OV)], wt.BOOL
            k.UnlockFileEx.argtypes, k.UnlockFileEx.restype = [wt.HANDLE, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.POINTER(_OV)], wt.BOOL
            h, ov, flags = wt.HANDLE(msvcrt.get_osfhandle(fd)), _OV(), (0x2 if exclusive else 0) | (0 if blocking else 0x1)
            if not k.LockFileEx(h, flags, 0, 1, 0, ctypes.byref(ov)):
                err = ctypes.get_last_error()
                if not blocking and err in (33, 997): yield False; return
                raise BlockedError("[BLOCKED_LOCK_ERROR]", f"LockFileEx failed: err={err}")
            try: yield True
            finally: k.UnlockFileEx(h, 0, 1, 0, ctypes.byref(ov))
        else:
            import fcntl
            try: fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                if not blocking: yield False; return
                raise
            except OSError as exc: raise BlockedError("[BLOCKED_LOCK_ERROR]", f"flock failed: {exc}") from exc
            try: yield True
            finally: fcntl.flock(fd, fcntl.LOCK_UN)
    finally: os.close(fd)

def _mem_lock(): return _gpu_lock(True, True)

def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh: fh.write(text)
        os.replace(tmp_name, path)
    except Exception: Path(tmp_name).unlink(missing_ok=True); raise

def _http_json(url: str, payload: dict | None = None, timeout_s: float = 120.0) -> tuple[int, str]:
    u = urllib.parse.urlsplit(url)
    try: port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError as exc: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"invalid endpoint port in {url}: {exc}") from exc
    if u.scheme not in ("http", "https") or not u.hostname: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"invalid endpoint URL: {url}")
    conn = (http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection)(u.hostname, port, timeout=timeout_s)
    target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    try:
        conn.request("GET" if payload is None else "POST", target, body=None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8"), headers={} if payload is None else {"Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    except (OSError, http.client.HTTPException, TimeoutError) as exc: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"{url}: {exc}") from exc
    finally: conn.close()

def _validate_model_arg(model: str) -> None:
    if not model.strip(): raise BlockedError("[BLOCKED_MODEL_REQUIRED]", "explicit --model (or LOCAL_MR_MODEL) is required")
    if _INVALID_MODEL_RE.search(model): raise BlockedError("[BLOCKED_INVALID_CHAT_MODEL]", f"refusing embedding/rerank model '{model}'")

def _validate_common_args(a) -> tuple[list[str], list[str]]:
    ok_nums = math.isfinite(a.timeout) and a.timeout > 0 and math.isfinite(a.temperature) and 0.0 <= a.temperature <= 2.0 and math.isfinite(a.presence_penalty) and -2.0 <= a.presence_penalty <= 2.0
    if not ok_nums or a.window_chars <= 0 or a.window_lines < 0 or a.overlap_lines < 0 or (a.window_lines > 0 and a.overlap_lines >= a.window_lines) or a.max_tokens <= 0 or a.max_matrix_kb <= 0:
        raise BlockedError("[BLOCKED_INVALID_OVERLAP]", "window/token/timeout/budget/sampling arguments invalid")
    dims = list(dict.fromkeys(x.strip() for x in a.dimensions.split(",") if x.strip()))
    if not dims: raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", "empty --dimensions")
    return dims, list(dict.fromkeys(x.strip() for x in a.keys.split(",") if x.strip()))

def _preflight_models(endpoint: str, required: list[str], timeout_s: float) -> None:
    status, body = _http_json(f"{endpoint.rstrip('/')}/models", payload=None, timeout_s=min(timeout_s, 10.0))
    if status != 200: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"GET /models returned HTTP {status}")
    try: data = json.loads(body)
    except json.JSONDecodeError as exc: raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", f"GET /models invalid JSON: {exc}") from exc
    items = data.get("data") if isinstance(data, dict) else None
    if not isinstance(items, list): raise BlockedError("[BLOCKED_ENDPOINT_OFFLINE]", "GET /models missing 'data' list")
    ids = [str(m["id"]) for m in items if isinstance(m, dict) and m.get("id")]
    missing = [m for m in required if m not in ids]
    if missing: raise BlockedError("[BLOCKED_MODEL_NOT_FOUND]", f"missing model(s): {', '.join(missing)} (available: {', '.join(ids) or '<none>'})")

def _collect_files(inputs: list[str], patterns: list[str]) -> list[tuple[str, Path]]:
    found, seen = [], set()
    def _walk_err(exc: OSError) -> None: raise BlockedError("[BLOCKED_NO_INPUTS]", f"cannot walk input dir: {exc}") from exc
    for raw in inputs:
        try:
            p = Path(raw).resolve()
            if not p.exists(): raise BlockedError("[BLOCKED_NO_INPUTS]", f"input path does not exist: {raw}")
            targets = [p] if p.is_file() else [(Path(cur) / fn).resolve() for cur, dirs, files in os.walk(p, onerror=_walk_err) if not dirs.__setitem__(slice(None), sorted(d for d in dirs if d not in SKIP_DIRS)) for fn in sorted(files)]
        except OSError as exc: raise BlockedError("[BLOCKED_NO_INPUTS]", f"cannot access input '{raw}': {exc}") from exc
        for fp in targets:
            if fp not in seen: seen.add(fp); found.append(fp)
    if patterns: found = [fp for fp in found if any(fnmatch.fnmatch(fp.name, g) or fnmatch.fnmatch(fp.as_posix(), g) for g in patterns)]
    found.sort(key=lambda x: x.as_posix())
    if not found: raise BlockedError("[BLOCKED_NO_INPUTS]", "no files matched --inputs/--glob")
    if len(found) == 1: return [(found[0].name, found[0])]
    try:
        common = Path(os.path.commonpath([str(fp) for fp in found]))
        return [(fp.relative_to(common.parent if common.is_file() else common).as_posix(), fp) for fp in found]
    except ValueError: return [(fp.as_posix(), fp) for fp in found]

def _decode_files(files: list[tuple[str, Path]]) -> list[tuple[str, str]]:
    decoded, bad, empty = [], [], []
    for label, fp in files:
        try: raw = fp.read_bytes()
        except OSError as exc: raise BlockedError("[BLOCKED_NO_INPUTS]", f"cannot read '{label}': {exc}") from exc
        if not raw: empty.append(label); continue
        if b"\x00" in raw: bad.append(f"{label} (NUL byte)"); continue
        try: decoded.append((label, raw.decode("utf-8")))
        except UnicodeDecodeError as exc: bad.append(f"{label} (non-UTF-8: {exc.reason})")
    if empty: raise BlockedError("[BLOCKED_EMPTY_INPUT]", "empty input file(s): " + ", ".join(empty))
    if bad: raise BlockedError("[BLOCKED_BINARY_INPUT]", "convert or exclude non-text files: " + ", ".join(bad))
    return decoded

def _build_windows(decoded: list[tuple[str, str]], window_chars: int, window_lines: int, overlap_lines: int) -> list[dict]:
    if overlap_lines < 0 or (window_lines > 0 and overlap_lines >= window_lines): raise BlockedError("[BLOCKED_INVALID_OVERLAP]", f"overlap_lines={overlap_lines} invalid for window_lines={window_lines}")
    windows: list[dict] = []
    for label, text in decoded:
        numbered = [f"L{i}: {ln}\n" for i, ln in enumerate(_split_lines(text), 1)]
        for i, nline in enumerate(numbered, 1):
            if len(nline) > window_chars: raise BlockedError("[BLOCKED_OVERSIZED_LINE]", f"{label}:L{i} len={len(nline)} > window_chars={window_chars}")
        start = 0
        while start < len(numbered):
            end, cur_chars = start, 0
            while end < len(numbered) and (window_lines == 0 or end - start < window_lines) and cur_chars + len(numbered[end]) <= window_chars: cur_chars += len(numbered[end]); end += 1
            windows.append({"file": label, "start_line": start + 1, "end_line": end, "text": "".join(numbered[start:end])})
            if end >= len(numbered): break
            start += max(1, (end - start) - overlap_lines)
    return windows

def _json_schema(dimensions: list[str]) -> dict:
    item_props = {"lines": {"type": "string", "minLength": 1}, "quote": {"type": "string", "minLength": 1}, "entity": {"type": "string", "minLength": 1}, "constraint": {"type": "string", "minLength": 1}, "value": {"type": "string", "minLength": 1}, "dimension": {"type": "string", "enum": dimensions}, "severity": {"type": "string", "enum": list(SEVERITIES)}}
    return {"type": "object", "additionalProperties": False, "required": ["items"], "properties": {"items": {"type": "array", "items": {"type": "object", "additionalProperties": False, "required": list(ITEM_KEYS), "properties": item_props}}}}

def _validate_result(obj: object, dimensions: set[str], win: dict) -> dict:
    ctx = f"{win['file']}:L{win['start_line']}-L{win['end_line']}"
    if not isinstance(obj, dict) or not isinstance(obj.get("items"), list): raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", f"{ctx}: expected {{items: list}}")
    clean, wlines, allowed_keys = [], _split_lines(win["text"]), set(ITEM_KEYS)
    for idx, it in enumerate(obj["items"]):
        if not isinstance(it, dict) or set(it.keys()) != allowed_keys or any(not isinstance(it[k], str) or not it[k].strip() for k in ITEM_KEYS): raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", f"{ctx} item[{idx}]: expected exact 7 non-empty string fields")
        if it["dimension"] not in dimensions or it["severity"] not in SEVERITIES: raise BlockedError("[BLOCKED_SCHEMA_VIOLATION]", f"{ctx} item[{idx}]: invalid dimension/severity enum")
        m = _LINES_RE.match(it["lines"].strip())
        l1, l2 = (int(m.group(1)), int(m.group(2) or m.group(1))) if m else (-1, -1)
        if not m or not (win["start_line"] <= l1 <= l2 <= win["end_line"]): raise BlockedError("[BLOCKED_HALLUCINATED_LINES]", f"{ctx} item[{idx}]: lines '{it['lines']}' invalid/outside window")
        canon = f"L{l1}" if l1 == l2 else f"L{l1}-L{l2}"
        span = " ".join(ln.split(": ", 1)[1] if ": " in ln else ln for ln in wlines[l1 - win["start_line"] : l2 - win["start_line"] + 1])
        nq, ns, toks = _norm(it["quote"]), _norm(span), _quote_toks(_norm(it["quote"]))
        if len(re.sub(r"\s+", "", nq)) < 2 or (nq not in ns and (not toks or sum(1 for t in toks if t in ns) / len(toks) < 0.6)): raise BlockedError("[BLOCKED_UNGROUNDED_QUOTE]", f"{ctx} item[{idx}]: quote not grounded in {canon}")
        for num, unit in re.findall(r"(?<![a-z0-9_.])(\d+(?:\.\d+)?)\s*([a-z%°Ω]+(?:/[a-z]+)?)?", _norm(it["value"])):
            pat = rf"(?<![0-9.]){re.escape(num)}(?:\s*{re.escape(unit)})(?![a-z])" if unit else rf"(?<![0-9.]){re.escape(num)}(?![0-9.])"
            if not re.search(pat, ns): raise BlockedError("[BLOCKED_UNGROUNDED_QUOTE]", f"{ctx} item[{idx}]: value atom '{num}{unit}' not grounded in {canon}")
        clean.append({k: (canon if k == "lines" else it[k]) for k in ITEM_KEYS})
    return {"relevant": bool(clean), "items": clean}

def _call_map(endpoint: str, model: str, goal: str, dims: list[str], keys: list[str], win: dict, max_tokens: int, timeout_s: float, no_think: bool = False, temperature: float = 0.0, presence_penalty: float = 0.0) -> dict:
    hint = f"Canonical constraint keys (use ONLY when semantically matching): {', '.join(keys)}\n" if keys else ""
    sys_msg = 'Extract ALL verbatim-grounded specs, limits, configs, or anomalies matching the goal from the numbered window. Return ONLY strict JSON matching: {"items": [{"lines": "L7 or L7-L9", "quote": "<short verbatim excerpt from those lines>", "entity": "<subject>", "constraint": "<key>", "value": "<verbatim value>", "dimension": "<from Dimensions>", "severity": "hard_limit|anomaly|info"}]}. Use a listed canonical key only when it semantically matches; otherwise invent a short snake_case key. Severity: hard_limit for numeric limits/must-rules, anomaly for bugs/errata/jitter/failures, info for descriptive specs. If nothing matches, return {"items": []}. Be concise in reasoning; decide once and output JSON.'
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
        if (isinstance(err, dict) and err.get("param") == "model") or "failed to load model" in low or "load model" in low: raise BlockedError("[BLOCKED_MODEL_LOAD_FAILED]", f"{ctx}: HTTP {status}: {detail[:300]}")
        if any(tok in low for tok in ("response_format", "json_schema", "schema", "grammar")): raise BlockedError("[BLOCKED_SCHEMA_UNSUPPORTED]", f"{ctx}: HTTP {status} (rejected json_schema; try another model/8B): {detail[:300]}")
        raise BlockedError("[BLOCKED_ENDPOINT_ERROR]", f"{ctx}: HTTP {status}: {detail[:300]}")
    if status != 200: raise BlockedError("[BLOCKED_ENDPOINT_ERROR]", f"{ctx}: HTTP {status}: {body[:200]}")
    try: resp = json.loads(body)
    except json.JSONDecodeError as exc: raise BlockedError("[BLOCKED_INVALID_JSON]", f"{ctx}: invalid outer JSON: {exc}") from exc
    choices = resp.get("choices") if isinstance(resp, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict): raise BlockedError("[BLOCKED_ENDPOINT_ERROR]", f"{ctx}: response missing choices[0]")
    fr = choices[0].get("finish_reason")
    if fr == "length": raise BlockedError("[BLOCKED_OUTPUT_TRUNCATED]", f"{ctx}: finish_reason=length (raise --max-tokens or disable thinking)")
    if fr != "stop": raise BlockedError("[BLOCKED_ENDPOINT_ERROR]", f"{ctx}: unexpected finish_reason={fr!r}")
    content = choices[0].get("message", {}).get("content") if isinstance(choices[0].get("message"), dict) else None
    if not isinstance(content, str): raise BlockedError("[BLOCKED_INVALID_JSON]", f"{ctx}: message.content is not a string")
    try: parsed = json.loads(content)
    except json.JSONDecodeError as exc:
        if "<think>" in content or "</think>" in content: raise BlockedError("[BLOCKED_THINKING_IN_CONTENT]", f"{ctx}: <think> tag leaked into content (disable thinking or switch model)") from exc
        raise BlockedError("[BLOCKED_INVALID_JSON]", f"{ctx}: invalid content JSON: {exc}") from exc
    return _validate_result(parsed, set(dims), win)

def _cached_map(cache_dir: Path, ckey_parts: list, endpoint: str, model: str, goal: str, dims: list[str], keys: list[str], win: dict, max_tokens: int, timeout_s: float, no_think: bool, temperature: float = 0.0, presence_penalty: float = 0.0) -> tuple[dict, bool]:
    cpath = cache_dir / _cache_key(ckey_parts)
    if cpath.is_file():
        try: return _validate_result(json.loads(cpath.read_text(encoding="utf-8")), set(dims), win), True
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, BlockedError): pass
    res = _call_map(endpoint, model, goal, dims, keys, win, max_tokens, timeout_s, no_think, temperature, presence_penalty)
    _atomic_write(cpath, json.dumps(res, ensure_ascii=False) + "\n")
    return res, False

def _reduce_and_render(files_count: int, windows_count: int, relevant_count: int, raw_records: list[dict], raw_jsonl_name: str, max_bytes: int) -> tuple[str, list[dict]]:
    dedup: dict[tuple, dict] = {}
    for rec in raw_records:
        dk = _dedup_key(rec)
        if dk not in dedup or SEV_RANK[rec["severity"]] < SEV_RANK[dedup[dk]["severity"]]: dedup[dk] = rec
    records = sorted(dedup.values(), key=lambda r: (r["dimension"], _norm(r["entity"]), _norm(r["constraint"]), _norm(r["value"]), r["file"], r["lines"]))
    by_ec: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for rec in records: by_ec[(_norm(rec["entity"]), _norm(rec["constraint"]))].append(rec)
    conflict_keys = {k for k, grp in by_ec.items() if len({_norm(r["value"]) for r in grp}) >= 2}
    conflicts = [r for k in sorted(conflict_keys) for r in by_ec[k]]
    non_conflicts = [r for r in records if (_norm(r["entity"]), _norm(r["constraint"])) not in conflict_keys]
    hard_groups: dict[tuple[str, str, str, str], list[dict]] = defaultdict(list)
    for r in non_conflicts:
        if r["severity"] == "hard_limit": hard_groups[(_norm(r["constraint"]), r["dimension"], _norm(r["entity"]), _norm(r["value"]))].append(r)
    info_rows, anomaly_rows = [r for r in non_conflicts if r["severity"] == "info"], [r for r in non_conflicts if r["severity"] == "anomaly"]
    tbl = lambda hdr, rows: ["| " + " | ".join(hdr) + " |", "|" + "|".join(["---"] * len(hdr)) + "|", *rows] if rows else ["_None_"]
    head = ["# Local Map-Reduce Constraint Matrix", f"- Files: {files_count} | Windows: {windows_count} | Relevant: {relevant_count} | Pruned NONE: {windows_count - relevant_count} | Deduped Records: {len(records)} | Exact-Key Conflicts: {len(conflict_keys)}", f"- Grounding (Stage 4): `read_file` top 3-5 cited `file:lines` spans before freezing contracts. Full JSONL: `{raw_jsonl_name}`", ""]
    c_rows = [f"| {_cell(r['entity'])} | {_cell(r['constraint'])} | {_cell(r['value'])} | {_cell(r['dimension'])} | {_cell(r['file'])}:{_cell(r['lines'])} | {_cell(r['quote'])} |" for r in conflicts]
    h_rows = [f"| {_cell(g[0]['dimension'])} | {_cell(g[0]['entity'])} | {_cell(g[0]['constraint'])} | {_cell(g[0]['value'])} | {', '.join(dict.fromkeys(_cell(x['file']) + ':' + _cell(x['lines']) for x in g))} |" for _, g in sorted(hard_groups.items())]
    a_rows = [f"| {_cell(r['dimension'])} | {_cell(r['entity'])} | {_cell(r['constraint'])} | {_cell(r['value'])} | {_cell(r['file'])}:{_cell(r['lines'])} | {_cell(r['quote'])} |" for r in anomaly_rows]
    s1, s2, s4 = ["## 1. Exact-Key Conflicts", *tbl(["Entity", "Constraint", "Value", "Dim", "Source", "Quote"], c_rows), ""], ["## 2. Hard Limits & Constraints", *tbl(["Dim", "Entity", "Constraint", "Value", "Sources"], h_rows), ""], ["## 4. Anomalies & Outliers", *tbl(["Dim", "Entity", "Constraint", "Value", "Source", "Quote"], a_rows)]
    render = lambda s3: "\n".join([*head, *s1, *s2, *s3, *s4]) + "\n"
    empty_s3 = ["## 3. Info", f"> Omitted info: {len(info_rows)}/{len(info_rows)} rows (see `{raw_jsonl_name}`)", ""] if info_rows else ["## 3. Info", "_None_", ""]
    if len(render(empty_s3).encode("utf-8")) > max_bytes: raise BlockedError("[BLOCKED_MATRIX_BUDGET]", f"mandatory sections require {len(render(empty_s3).encode('utf-8'))}B > {max_bytes}B (narrow --goal or raise --max-matrix-kb)")
    i_hdr, kept = ["| Dim | Entity | Constraint | Value | Source |", "|---|---|---|---|---|"], []
    for idx, r in enumerate(info_rows):
        row, omitted = f"| {_cell(r['dimension'])} | {_cell(r['entity'])} | {_cell(r['constraint'])} | {_cell(r['value'])} | {_cell(r['file'])}:{_cell(r['lines'])} |", len(info_rows) - (idx + 1)
        if len(render(["## 3. Info", *i_hdr, *kept, row, *([f"> Omitted info: {omitted}/{len(info_rows)} rows (see `{raw_jsonl_name}`)"] if omitted else []), ""]).encode("utf-8")) > max_bytes: break
        kept.append(row)
    omitted = len(info_rows) - len(kept)
    final_md = render(["## 3. Info", "_None_", ""] if not info_rows else ["## 3. Info", *([*i_hdr, *kept] if kept else []), *([f"> Omitted info: {omitted}/{len(info_rows)} rows (see `{raw_jsonl_name}`)"] if omitted else []), ""])
    if len(final_md.encode("utf-8")) > max_bytes: raise BlockedError("[BLOCKED_MATRIX_BUDGET]", f"rendered matrix {len(final_md.encode('utf-8'))}B > {max_bytes}B")
    return final_md, records

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-fast local 9B Map-Reduce preprocessor")
    for flag, kw in (("--inputs", {"nargs": "+", "required": True}), ("--glob", {"default": ""}), ("--goal", {"required": True}), ("--model", {"default": os.environ.get("LOCAL_MR_MODEL", "")}), ("--endpoint", {"default": "http://127.0.0.1:1234/v1"}), ("--dimensions", {"default": DEFAULT_DIMENSIONS}), ("--keys", {"default": ""}), ("--out", {"required": True}), ("--cache-dir", {"default": str(Path.home() / ".cache" / "agy-local-mr")}), ("--window-chars", {"type": int, "default": 5000}), ("--window-lines", {"type": int, "default": 0}), ("--overlap-lines", {"type": int, "default": 5}), ("--max-tokens", {"type": int, "default": 2048}), ("--timeout", {"type": float, "default": 120.0}), ("--max-matrix-kb", {"type": int, "default": 6}), ("--temperature", {"type": float, "default": 0.0}), ("--presence-penalty", {"type": float, "default": 0.0}), ("--no-think", {"action": "store_true"})):
        ap.add_argument(flag, **kw)
    a = ap.parse_args(argv)
    try:
        _validate_model_arg(a.model)
        dims, keys = _validate_common_args(a)
        files = _collect_files(a.inputs, [x.strip() for x in a.glob.split(",") if x.strip()])
        windows = _build_windows(_decode_files(files), a.window_chars, a.window_lines, a.overlap_lines)
        cache_dir, goal_h, dims_h, keys_h, preflight_done, relevant_count, raw_records = Path(a.cache_dir), _sha256(a.goal), _sha256(",".join(dims)), _sha256(",".join(keys)), False, 0, []
        with contextlib.ExitStack() as stack:
            for win in windows:
                ck = [CACHE_SCHEMA_VERSION, a.model, bool(a.no_think), round(a.temperature, 4), round(a.presence_penalty, 4), goal_h, dims_h, keys_h, win["file"], _sha256(win["text"])]
                cpath, result = cache_dir / _cache_key(ck), None
                if cpath.is_file():
                    try: result = _validate_result(json.loads(cpath.read_text(encoding="utf-8")), set(dims), win)
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError, BlockedError): result = None
                if result is None:
                    if not preflight_done: stack.enter_context(_gpu_lock(True, True)); _preflight_models(a.endpoint, [a.model], a.timeout); preflight_done = True
                    result, _ = _cached_map(cache_dir, ck, a.endpoint, a.model, a.goal, dims, keys, win, a.max_tokens, a.timeout, a.no_think, a.temperature, a.presence_penalty)
                if result["relevant"]: relevant_count += 1; raw_records.extend({**it, "file": win["file"]} for it in result["items"])
        out_path, raw_path = Path(a.out), Path(f"{a.out}.raw.jsonl")
        md, deduped = _reduce_and_render(len(files), len(windows), relevant_count, raw_records, raw_path.name, a.max_matrix_kb * 1024)
        _atomic_write(raw_path, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in deduped))
        _atomic_write(out_path, md)
        return 0
    except BlockedError as exc: print(f"{exc.code}: {exc.message}", file=sys.stderr); return 2

if __name__ == "__main__":
    sys.exit(main())
