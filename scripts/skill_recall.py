#!/usr/bin/env python3
"""Read-only local-embedding Top-K pitfall recall across enabled plugin SKILL.md files.

Anti-babysitter invariants:
- Pure read-only query utility (zero hooks, zero PASS/FAIL gates, zero always-on rule bloat).
- Fail-soft: exits 0 cleanly if local LM Studio embedding server (127.0.0.1:1234) is offline.
- Stores compact binary float32 vectors in `~/.cache/agy-skill-recall/` (never inside Git).
"""

from __future__ import annotations

import argparse
import array
import hashlib
import http.client
import json
import math
import os
import subprocess
import sys
import urllib.parse
from pathlib import Path

PLUGINS_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "agy-skill-recall"
DEFAULT_URL = "http://127.0.0.1:1234/v1/embeddings"
DEFAULT_MODELS_URL = "http://127.0.0.1:1234/v1/models"


def _http_json(url: str, payload: dict | None = None, timeout_s: float = 0.25) -> dict | None:
    u = urllib.parse.urlsplit(url)
    host = u.hostname or "127.0.0.1"
    port = u.port or (443 if u.scheme == "https" else 80)
    path = u.path + (f"?{u.query}" if u.query else "")
    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    try:
        if payload is None:
            conn.request("GET", path)
        else:
            body = json.dumps(payload).encode("utf-8")
            conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None
    finally:
        conn.close()


def detect_embed_model(models_url: str = DEFAULT_MODELS_URL, preferred: str | None = None) -> str | None:
    data = _http_json(models_url, payload=None, timeout_s=0.25)
    if not isinstance(data, dict):
        return None
    ids = [m.get("id", "") for m in data.get("data", []) if isinstance(m, dict) and m.get("id")]
    if preferred and preferred in ids:
        return preferred
    for mid in ids:
        if "qwen" in mid.lower() and "embed" in mid.lower():
            return mid
    for mid in ids:
        if "embed" in mid.lower():
            return mid
    return None


def embed_texts(texts: list[str], model: str, url: str = DEFAULT_URL) -> list[list[float]]:
    data = _http_json(url, payload={"model": model, "input": texts}, timeout_s=60.0)
    if not isinstance(data, dict) or "data" not in data:
        raise RuntimeError(f"Embedding request failed at {url}")
    items = sorted(data["data"], key=lambda x: x["index"])
    return [item["embedding"] for item in items]


def _plugin_disabled(plugin_dir: Path) -> bool:
    pj = plugin_dir / "plugin.json"
    if not pj.is_file():
        return False
    try:
        return bool(json.loads(pj.read_text(encoding="utf-8")).get("disabled", False))
    except Exception:
        return False


def discover_skill_files(plugins_root: Path = PLUGINS_ROOT) -> list[Path]:
    files: list[Path] = []
    for child in sorted(plugins_root.iterdir()):
        if not child.is_dir() or child.name.startswith(".") or _plugin_disabled(child):
            continue
        files.extend(sorted(child.glob("skills/*/SKILL.md")))
    return files


def extract_chunks_from_file(skill_md: Path, plugins_root: Path = PLUGINS_ROOT) -> list[dict]:
    rel = skill_md.relative_to(plugins_root).as_posix()
    parts = rel.split("/")
    prefix = f"{parts[0]}/{parts[2]}" if len(parts) >= 4 else rel
    lines = skill_md.read_text(encoding="utf-8").splitlines()
    chunks: list[dict] = []
    heading, in_fm, buf, start_line = prefix, False, [], 1

    def flush() -> None:
        if not buf:
            return
        text = " ".join(s.strip() for s in buf if s.strip())
        if len(text) >= 25:
            chunks.append({"file": rel, "source": f"{prefix}:L{start_line}", "heading": heading, "text": text})
        buf.clear()

    for idx, ln in enumerate(lines, 1):
        s = ln.strip()
        if idx == 1 and s == "---":
            in_fm = True
            continue
        if in_fm:
            if s == "---":
                in_fm = False
            continue
        if s.startswith("#"):
            flush()
            heading = s.lstrip("# ").strip()
        elif s.startswith(("- ", "* ")) or (len(s) > 2 and s[0].isdigit() and s[1:3] == ". "):
            flush()
            start_line = idx
            buf.append(s)
        elif not s:
            flush()
        else:
            if not buf:
                start_line = idx
            buf.append(s)
    flush()
    return chunks


def _save_cache(cache_dir: Path, model: str, dim: int, hashes: dict[str, str], chunks: list[dict], vecs: list[list[float]]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    bin_path = cache_dir / "index.bin"
    meta_path = cache_dir / "meta.json"
    buf = array.array("f")
    for v in vecs:
        buf.extend(v)
    tmp_bin = bin_path.with_suffix(".bin.tmp")
    tmp_meta = meta_path.with_suffix(".json.tmp")
    tmp_bin.write_bytes(buf.tobytes())
    tmp_meta.write_text(
        json.dumps({"model": model, "dim": dim, "hashes": hashes, "chunks": chunks}, ensure_ascii=False),
        encoding="utf-8",
        newline="\n",
    )
    os.replace(tmp_bin, bin_path)
    os.replace(tmp_meta, meta_path)


def _load_cache(cache_dir: Path) -> tuple[str, int, dict[str, str], list[dict], list[list[float]]] | None:
    bin_path, meta_path = cache_dir / "index.bin", cache_dir / "meta.json"
    if not (bin_path.is_file() and meta_path.is_file()):
        return None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        dim = int(meta.get("dim", 0))
        chunks = meta.get("chunks", [])
        raw_bytes = bin_path.read_bytes()
        if not isinstance(chunks, list) or dim <= 0 or (len(raw_bytes) % 4) != 0:
            return None
        raw = array.array("f")
        raw.frombytes(raw_bytes)
        if len(raw) != len(chunks) * dim:
            return None
        vecs = [list(raw[i * dim : (i + 1) * dim]) for i in range(len(chunks))]
        return meta.get("model", ""), dim, meta.get("hashes", {}), chunks, vecs
    except Exception:
        return None


def sync_index(
    plugins_root: Path,
    cache_dir: Path,
    model: str,
    embed_url: str = DEFAULT_URL,
) -> tuple[list[dict], list[list[float]], int]:
    """Incrementally embed only new/changed SKILL.md files. Returns (chunks, vecs, embedded_count)."""
    files = discover_skill_files(plugins_root)
    cur_hashes = {
        f.relative_to(plugins_root).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
        for f in files
    }
    cached = _load_cache(cache_dir)
    old_by_file: dict[str, list[tuple[dict, list[float]]]] = {}
    old_hashes: dict[str, str] = {}
    dim = 0
    if cached and cached[0] == model:
        _, dim, old_hashes, old_chunks, old_vecs = cached
        for c, v in zip(old_chunks, old_vecs):
            old_by_file.setdefault(c["file"], []).append((c, v))

    chunks: list[dict] = []
    vecs: list[list[float]] = []
    to_embed: list[tuple[int, str]] = []
    for f in files:
        rel = f.relative_to(plugins_root).as_posix()
        if old_hashes.get(rel) == cur_hashes[rel] and rel in old_by_file:
            for c, v in old_by_file[rel]:
                chunks.append(c)
                vecs.append(v)
        else:
            for c in extract_chunks_from_file(f, plugins_root):
                idx = len(chunks)
                chunks.append(c)
                vecs.append([])
                to_embed.append((idx, f"[{c['source']} | {c['heading']}] {c['text']}"))

    if to_embed:
        bs = 16
        for i in range(0, len(to_embed), bs):
            batch = to_embed[i : i + bs]
            embs = embed_texts([t for _, t in batch], model=model, url=embed_url)
            if len(embs) != len(batch):
                raise RuntimeError(f"Embedding count mismatch: got {len(embs)} for {len(batch)} inputs")
            for (idx, _), v in zip(batch, embs):
                if dim == 0:
                    dim = len(v)
                elif len(v) != dim:
                    raise RuntimeError(f"Embedding dim mismatch: got {len(v)}, expected {dim}")
                vecs[idx] = v
    if to_embed or set(old_hashes) != set(cur_hashes):
        _save_cache(cache_dir, model, dim, cur_hashes, chunks, vecs)
    return chunks, vecs, len(to_embed)


def rank_top_k(query_vec: list[float], chunks: list[dict], vecs: list[list[float]], top_k: int, min_score: float) -> list[tuple[float, dict]]:
    qn = math.sqrt(sum(x * x for x in query_vec))
    if qn == 0.0:
        return []
    scored: list[tuple[float, dict]] = []
    for c, v in zip(chunks, vecs):
        vn = math.sqrt(sum(x * x for x in v))
        if vn == 0.0:
            continue
        sc = sum(a * b for a, b in zip(query_vec, v)) / (qn * vn)
        if sc >= min_score:
            scored.append((sc, c))
    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[:top_k]


def filter_diff_text(diff_text: str, max_chars: int = 3000) -> str:
    kept: list[str] = []
    pending_file: str | None = None
    pending_hunk: str | None = None
    for ln in diff_text.splitlines():
        if ln.startswith("diff --git "):
            pending_file = ln
            pending_hunk = None
        elif ln.startswith("@@ "):
            pending_hunk = ln
        elif ln.startswith(("+", "-")) and not ln.startswith(("+++", "---")):
            body = ln[1:].strip()
            if not body or body.startswith(("#include", "//", "/*", "*/", "* ", "# ")):
                continue
            if pending_file:
                kept.append(pending_file)
                pending_file = None
            if pending_hunk:
                kept.append(pending_hunk)
                pending_hunk = None
            kept.append(ln)
    return "\n".join(kept)[:max_chars]


def read_git_diff_query(repo: Path, max_chars: int = 3000) -> str:
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    parts: list[str] = []
    for args in (["diff", "--unified=0"], ["diff", "--cached", "--unified=0"]):
        r = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, env=clean_env,
        )
        if r.returncode == 0 and r.stdout:
            filtered = filter_diff_text(r.stdout, max_chars=max_chars)
            if filtered:
                parts.append(filtered)
    return "\n".join(parts)[:max_chars]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only Top-K skill pitfall recall via local embeddings")
    ap.add_argument("--query", default="", help="Query text or code snippet")
    ap.add_argument("--git-diff", type=Path, default=None, help="Extract query from unstaged+staged git diff of repo")
    ap.add_argument("--top-k", type=int, default=3, help="Max results (default 3)")
    ap.add_argument("--min-score", type=float, default=0.52, help="Minimum cosine similarity (default 0.52)")
    ap.add_argument("--model", default=None, help="Preferred local embedding model ID")
    ap.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR, help="Binary vector cache directory")
    ap.add_argument("--build-only", action="store_true", help="Refresh vector cache without running a query")
    a = ap.parse_args(argv)

    model = detect_embed_model(preferred=a.model)
    if not model:
        print(
            "[NOTICE] Local LM Studio embedding server (127.0.0.1:1234) is not running — "
            "skill pitfall recall skipped. Start headless when needed: lms daemon up && lms server start"
        )
        return 0

    chunks, vecs, newly = sync_index(PLUGINS_ROOT, a.cache_dir, model)
    if a.build_only:
        print(f"[OK] Skill recall index ready: {len(chunks)} chunks ({newly} newly embedded) | model={model}")
        return 0

    q = a.query.strip()
    if not q and a.git_diff:
        q = read_git_diff_query(a.git_diff.resolve())
    if not q:
        print("[SKIP] Empty query/diff; nothing to recall")
        return 0

    qv = embed_texts([q], model=model)[0]
    hits = rank_top_k(qv, chunks, vecs, top_k=a.top_k, min_score=a.min_score)
    if not hits:
        print(f"[NO_HIT] No skill pitfalls >= {a.min_score:.2f} for query")
        return 0
    for rank, (sc, c) in enumerate(hits, 1):
        print(f"#{rank} [{sc:.4f}] {c['source']} ({c['heading']})\n  {c['text']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
