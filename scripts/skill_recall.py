#!/usr/bin/env python3
"""Read-only local-embedding Top-K pitfall recall across enabled plugin SKILL.md files.

Anti-babysitter invariants:
- Pure read-only query utility (zero PASS/FAIL gates, zero always-on rule bloat).
- Fail-soft: exits 0 cleanly if local LM Studio embedding server (127.0.0.1:1234) is offline.
- Stores compact binary float32 vectors in `~/.cache/agy-skill-recall/` (never inside Git).
"""

from __future__ import annotations

import argparse, array, fnmatch, hashlib, http.client, json, math, os, re, subprocess, sys, tomllib, urllib.parse
from collections import Counter
from pathlib import Path

PLUGINS_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "agy-skill-recall"
DEFAULT_URL = "http://127.0.0.1:1234/v1/embeddings"
DEFAULT_MODELS_URL = "http://127.0.0.1:1234/v1/models"
CACHE_SCHEMA_VERSION = 2
DEFAULT_MIN_SCORE = 0.48
DEFAULT_OFFLINE_MIN_SCORE = 0.28
DEFAULT_MAX_PER_SKILL = 1
DEFAULT_QUERY_INSTRUCT = "Given a code diff or engineering query, retrieve the most relevant engineering pitfall, invariant, or protocol rule."
STOP_WORDS = frozenset("fix add check run get set make update use using the and for with that this from into when then than only must never always avoid code file files test tests not are was has have can all any new via per also more some each both such does should would could before after without".split())


def _http_json(url: str, payload: dict | None = None, timeout_s: float = 0.25) -> dict | None:
    u, conn = urllib.parse.urlsplit(url), None
    try:
        conn = (http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection)(u.hostname or "127.0.0.1", u.port or (443 if u.scheme == "https" else 80), timeout=timeout_s)
        target = (u.path or "/") + (f"?{u.query}" if u.query else "")
        if payload is None: conn.request("GET", target)
        else: conn.request("POST", target, body=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        return json.loads(resp.read().decode("utf-8", errors="replace")) if resp.status == 200 else None
    except Exception:
        return None
    finally:
        if conn is not None: conn.close()


def detect_embed_model(models_url: str = DEFAULT_MODELS_URL, preferred: str | None = None) -> str | None:
    data = _http_json(models_url, payload=None, timeout_s=0.25)
    if not isinstance(data, dict):
        return None
    ids = [m.get("id", "") for m in data.get("data", []) if isinstance(m, dict) and m.get("id")]
    if preferred and preferred in ids:
        return preferred
    for mid in ids:
        if "qwen" in mid.lower() and "embed" in mid.lower(): return mid
    return next((mid for mid in ids if "embed" in mid.lower()), None)


def embed_texts(texts: list[str], model: str, url: str = DEFAULT_URL, timeout_s: float = 60.0) -> list[list[float]]:
    data = _http_json(url, payload={"model": model, "input": texts}, timeout_s=timeout_s)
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


def load_recall_config(plugins_root: Path = PLUGINS_ROOT) -> dict:
    cfg: dict = {"exclude_plugins": set(), "exclude_skills": set(), "min_score": DEFAULT_MIN_SCORE, "offline_min_score": DEFAULT_OFFLINE_MIN_SCORE, "max_per_skill": DEFAULT_MAX_PER_SKILL, "ecosystem_gates": {}}
    toml_path = plugins_root / "config" / "coarse_routes.toml"
    try: raw = tomllib.loads(toml_path.read_text(encoding="utf-8")).get("recall", {}) if toml_path.is_file() else {}
    except Exception: raw = {}
    if isinstance(raw, dict):
        for k in ("exclude_plugins", "exclude_skills"):
            if isinstance(raw.get(k), list): cfg[k] = {str(x) for x in raw[k] if isinstance(x, str)}
        for k in ("min_score", "offline_min_score"):
            if isinstance(raw.get(k), (int, float)): cfg[k] = float(raw[k])
        if isinstance(raw.get("max_per_skill"), int): cfg["max_per_skill"] = max(0, int(raw["max_per_skill"]))
        if isinstance(raw.get("ecosystem_gates"), dict): cfg["ecosystem_gates"] = {str(sk): {str(v).lower() for v in vs if isinstance(v, str)} for sk, vs in raw["ecosystem_gates"].items() if isinstance(vs, list)}
    return cfg


def detect_repo_fingerprints(repo: Path, plugins_root: Path = PLUGINS_ROOT) -> set[str]:
    toml_path = plugins_root / "config" / "coarse_routes.toml"
    if not toml_path.is_file() or not repo.is_dir(): return set()
    try: fps_cfg = tomllib.loads(toml_path.read_text(encoding="utf-8")).get("repo_fingerprints", [])
    except Exception: return set()
    skip = {".git", "target", "build", ".build", "managed_components", "node_modules", "venvs", ".venv", "__pycache__", ".cargo", ".fw-context"}
    shallow: list[str] = []
    for cur, dirs, files in os.walk(repo):
        rel = Path(cur).relative_to(repo)
        dirs[:] = [] if (0 if str(rel) == "." else len(rel.parts)) >= 3 else [d for d in sorted(dirs) if d not in skip]
        for fn in sorted(files):
            shallow.append((rel / fn).as_posix() if str(rel) != "." else fn)
            if len(shallow) >= 4096: break
        if len(shallow) >= 4096: break
    shallow_names = {p.rsplit("/", 1)[-1] for p in shallow}
    hits: set[str] = set()
    for fp in fps_cfg:
        if any(f in shallow_names for f in fp.get("files", [])) or any(fnmatch.fnmatch(p, g[3:] if g.startswith("**/") else g) for g in fp.get("globs", []) for p in shallow):
            hits.add(fp["id"])
    return hits


def format_query_for_model(query: str, model: str, instruct: str | None = None) -> str:
    if instruct == "":
        return query
    m_low = model.lower()
    if instruct or ("qwen" in m_low and "embed" in m_low):
        prefix = instruct if instruct else DEFAULT_QUERY_INSTRUCT
        return f"Instruct: {prefix}\nQuery: {query}"
    return query


def discover_skill_files(plugins_root: Path = PLUGINS_ROOT, exclude_plugins: set[str] | None = None, exclude_skills: set[str] | None = None) -> list[Path]:
    cfg = load_recall_config(plugins_root) if (exclude_plugins is None or exclude_skills is None) else {}
    ex_p = cfg["exclude_plugins"] if exclude_plugins is None else exclude_plugins
    ex_s = cfg["exclude_skills"] if exclude_skills is None else exclude_skills
    files: list[Path] = []
    for child in sorted(plugins_root.iterdir()):
        if not child.is_dir() or child.name.startswith(".") or child.name in ex_p or _plugin_disabled(child): continue
        files.extend(p for p in sorted(child.glob("skills/*/SKILL.md")) if p.parent.name not in ex_s)
    return files


def extract_chunks_from_file(skill_md: Path, plugins_root: Path = PLUGINS_ROOT) -> list[dict]:
    rel = skill_md.relative_to(plugins_root).as_posix()
    parts = rel.split("/")
    prefix = f"{parts[0]}/{parts[2]}" if len(parts) >= 4 else rel
    lines = skill_md.read_text(encoding="utf-8").splitlines()
    chunks: list[dict] = []
    heading, in_fm, in_fence, buf, start_line = prefix, False, False, [], 1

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
            in_fm = True; continue
        if in_fm:
            if s == "---": in_fm = False
            continue
        if s.startswith(("```", "~~~")):
            flush(); in_fence = not in_fence; continue
        if in_fence:
            continue
        if s.startswith("#"):
            flush(); heading = s.lstrip("# ").strip()
        elif s.startswith(("- ", "* ")) or (len(s) > 2 and s[0].isdigit() and s[1:3] == ". "):
            flush(); start_line = idx; buf.append(s)
        elif not s:
            flush()
        else:
            if not buf: start_line = idx
            buf.append(s)
    flush()
    return chunks


def _save_cache(cache_dir: Path, model: str, dim: int, hashes: dict[str, str], chunks: list[dict], vecs: list[list[float]]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    bin_path, meta_path = cache_dir / "index.bin", cache_dir / "meta.json"
    buf = array.array("f")
    for v in vecs: buf.extend(v)
    tmp_bin, tmp_meta = bin_path.with_suffix(".bin.tmp"), meta_path.with_suffix(".json.tmp")
    tmp_bin.write_bytes(buf.tobytes())
    tmp_meta.write_text(json.dumps({"schema": CACHE_SCHEMA_VERSION, "model": model, "dim": dim, "hashes": hashes, "chunks": chunks}, ensure_ascii=False), encoding="utf-8", newline="\n")
    os.replace(tmp_bin, bin_path)
    os.replace(tmp_meta, meta_path)


def _load_cache(cache_dir: Path) -> tuple[str, int, dict[str, str], list[dict], list[list[float]]] | None:
    bin_path, meta_path = cache_dir / "index.bin", cache_dir / "meta.json"
    if not (bin_path.is_file() and meta_path.is_file()): return None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        dim, chunks, raw_bytes = int(meta.get("dim", 0)), meta.get("chunks", []), bin_path.read_bytes()
        if meta.get("schema") != CACHE_SCHEMA_VERSION or not isinstance(chunks, list) or dim <= 0 or (len(raw_bytes) % 4) != 0: return None
        raw = array.array("f")
        raw.frombytes(raw_bytes)
        if len(raw) != len(chunks) * dim: return None
        return meta.get("model", ""), dim, meta.get("hashes", {}), chunks, [list(raw[i * dim : (i + 1) * dim]) for i in range(len(chunks))]
    except Exception:
        return None


def sync_index(
    plugins_root: Path, cache_dir: Path, model: str, embed_url: str = DEFAULT_URL,
    exclude_plugins: set[str] | None = None, exclude_skills: set[str] | None = None,
) -> tuple[list[dict], list[list[float]], int]:
    """Incrementally embed only new/changed SKILL.md files. Returns (chunks, vecs, embedded_count)."""
    files = discover_skill_files(plugins_root, exclude_plugins=exclude_plugins, exclude_skills=exclude_skills)
    cur_hashes = {f.relative_to(plugins_root).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}
    cached, old_by_file, old_hashes, dim = _load_cache(cache_dir), {}, {}, 0
    if cached and cached[0] == model:
        _, dim, old_hashes, old_chunks, old_vecs = cached
        for c, v in zip(old_chunks, old_vecs): old_by_file.setdefault(c["file"], []).append((c, v))
    chunks, vecs, to_embed = [], [], []
    for f in files:
        rel = f.relative_to(plugins_root).as_posix()
        if old_hashes.get(rel) == cur_hashes[rel] and rel in old_by_file:
            for c, v in old_by_file[rel]: chunks.append(c); vecs.append(v)
        else:
            for c in extract_chunks_from_file(f, plugins_root):
                to_embed.append((len(chunks), f"[{c['source'].split(':L', 1)[0]} | {c['heading']}] {c['text']}"))
                chunks.append(c); vecs.append([])

    for i in range(0, len(to_embed), 16):
        batch = to_embed[i : i + 16]
        embs = embed_texts([t for _, t in batch], model=model, url=embed_url)
        if len(embs) != len(batch): raise RuntimeError(f"Embedding count mismatch: got {len(embs)} for {len(batch)} inputs")
        for (idx, _), v in zip(batch, embs):
            if dim == 0: dim = len(v)
            elif len(v) != dim: raise RuntimeError(f"Embedding dim mismatch: got {len(v)}, expected {dim}")
            vecs[idx] = v
    if to_embed or set(old_hashes) != set(cur_hashes):
        _save_cache(cache_dir, model, dim, cur_hashes, chunks, vecs)
    return chunks, vecs, len(to_embed)


def _tokenize(text: str) -> set[str]:
    toks = {t for t in re.findall(r"[a-z0-9_]{2,}", text.lower()) if t not in STOP_WORDS}
    for run in re.findall(r"[\u4e00-\u9fff]{2,}", text):
        toks.update(run[i : i + 2] for i in range(len(run) - 1))
    return toks


def _idf_stats(chunks: list[dict]) -> tuple[list[set[str]], Counter[str], float, float, float]:
    df: Counter[str] = Counter()
    chunk_toks: list[set[str]] = []
    for c in chunks:
        ct = _tokenize(f"{c.get('heading', '')} {c.get('text', '')}")
        chunk_toks.append(ct)
        for t in ct:
            df[t] += 1
    idf_ref = max(0.5, math.log((len(chunks) + 1) / 2.0))
    return chunk_toks, df, idf_ref, min(2.5, 0.55 * idf_ref), min(14.0, max(1.0, 2.4 * idf_ref))


def _gate_allows(c: dict, allowed_signals: set[str] | None, ecosystem_gates: dict[str, set[str]] | None) -> bool:
    if allowed_signals is None or not ecosystem_gates:
        return True
    gate = ecosystem_gates.get(c["source"].split(":L", 1)[0].split("/", 1)[-1])
    return not gate or bool(allowed_signals & gate)


def _select_diverse(scored: list[tuple[float, dict]], top_k: int, max_per_skill: int) -> list[tuple[float, dict]]:
    scored.sort(key=lambda x: x[0], reverse=True)
    if max_per_skill <= 0:
        return scored[:top_k]
    selected: list[tuple[float, dict]] = []
    seen: Counter[str] = Counter()
    for item in scored:
        sk = item[1]["source"].split(":L", 1)[0]
        if seen[sk] < max_per_skill:
            seen[sk] += 1; selected.append(item)
            if len(selected) >= top_k: break
    return selected


def load_chunks_offline(plugins_root: Path = PLUGINS_ROOT, cache_dir: Path = DEFAULT_CACHE_DIR, exclude_plugins: set[str] | None = None, exclude_skills: set[str] | None = None) -> list[dict]:
    ex_s = load_recall_config(plugins_root)["exclude_skills"] if exclude_skills is None else exclude_skills
    files = discover_skill_files(plugins_root, exclude_plugins, ex_s)
    meta_path = cache_dir / "meta.json"
    if exclude_plugins is None and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            cur_h = {f.relative_to(plugins_root).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}
            if meta.get("schema") == CACHE_SCHEMA_VERSION and isinstance(meta.get("chunks"), list) and all(meta.get("hashes", {}).get(k) == v for k, v in cur_h.items()):
                return [c for c in meta["chunks"] if c["file"] in cur_h]
        except Exception:
            pass
    return [c for f in files for c in extract_chunks_from_file(f, plugins_root)]


def rank_lexical_only(
    chunks: list[dict], query_text: str, top_k: int = 3, min_score: float = 0.18,
    max_per_skill: int = DEFAULT_MAX_PER_SKILL, allowed_signals: set[str] | None = None,
    ecosystem_gates: dict[str, set[str]] | None = None,
) -> list[tuple[float, dict]]:
    q_toks = _tokenize(query_text)
    if not q_toks or not chunks:
        return []
    chunk_toks, df, _, idf_floor, idf_scale = _idf_stats(chunks)
    n_docs = len(chunks)
    scored: list[tuple[float, dict]] = []
    for idx, c in enumerate(chunks):
        if not _gate_allows(c, allowed_signals, ecosystem_gates): continue
        rare_vals = [idf for t in (q_toks & chunk_toks[idx]) if (idf := math.log((n_docs + 1) / (df[t] + 1))) >= idf_floor]
        if len(rare_vals) >= 2 and (sc := 1.0 - math.exp(-sum(rare_vals) / idf_scale)) >= min_score:
            scored.append((sc, c))
    return _select_diverse(scored, top_k, max_per_skill)


def rank_top_k(
    query_vec: list[float], chunks: list[dict], vecs: list[list[float]], top_k: int, min_score: float,
    query_text: str = "", max_per_skill: int = DEFAULT_MAX_PER_SKILL,
    allowed_signals: set[str] | None = None, ecosystem_gates: dict[str, set[str]] | None = None,
) -> list[tuple[float, dict]]:
    qn = math.sqrt(sum(x * x for x in query_vec))
    if qn == 0.0:
        return []
    q_toks = _tokenize(query_text) if query_text else set()
    chunk_toks, df, _, idf_floor, idf_scale = _idf_stats(chunks) if q_toks else ([], Counter(), 1.0, 2.5, 14.0)
    n_docs, sem_floor, scored = len(chunks), min_score - 0.04, []
    for idx, (c, v) in enumerate(zip(chunks, vecs)):
        if not _gate_allows(c, allowed_signals, ecosystem_gates): continue
        vn = math.sqrt(sum(x * x for x in v))
        if vn == 0.0: continue
        sem = sum(a * b for a, b in zip(query_vec, v)) / (qn * vn)
        if sem < sem_floor: continue
        bonus = 0.0
        if q_toks:
            rare_idf = sum(idf for t in (q_toks & chunk_toks[idx]) if (idf := math.log((n_docs + 1) / (df[t] + 1))) >= idf_floor)
            if rare_idf > 0.0:
                bonus = 0.14 * (1.0 - math.exp(-rare_idf / idf_scale))
        if (sc := sem + bonus) >= min_score:
            scored.append((sc, c))
    return _select_diverse(scored, top_k, max_per_skill)


def _parse_filtered_diff(diff_text: str) -> list[tuple[str, list[str]]]:
    files, cur_file, cur_lines, pending_hunk = [], None, [], None
    for ln in diff_text.splitlines():
        if ln.startswith("diff --git "):
            if cur_file and cur_lines: files.append((cur_file, cur_lines))
            parts = ln.split(" b/", 1)
            cur_file, cur_lines, pending_hunk = (parts[1].strip() if len(parts) == 2 else ln), [], None
        elif ln.startswith("@@ "): pending_hunk = ln
        elif ln.startswith(("+", "-")) and not ln.startswith(("+++", "---")):
            body = ln[1:].strip()
            if not body or body.startswith(("#include", "//", "/*", "*/", "* ", "# ")): continue
            if pending_hunk: cur_lines.append(pending_hunk); pending_hunk = None
            cur_lines.append(ln)
    if cur_file and cur_lines: files.append((cur_file, cur_lines))
    files.sort(key=lambda x: (1 if ("/tests/" in x[0] or x[0].startswith("tests/") or "test_" in x[0]) else 0, x[0]))
    return files


def extract_diff_extensions(diff_text: str) -> set[str]:
    return {Path(f).suffix.lower() for f, _ in _parse_filtered_diff(diff_text) if Path(f).suffix}


def filter_diff_text(diff_text: str, max_chars: int = 3000) -> str:
    files = _parse_filtered_diff(diff_text)
    if not files:
        return ""
    header = "Files: " + ", ".join(f for f, _ in files[:12])
    per_file = max(220, max(400, max_chars - len(header) - 2) // len(files))
    parts, used = [header], len(header)
    for fname, flines in files:
        if used >= max_chars or (take := min(per_file, max_chars - used)) < 60:
            break
        block = f"diff --git a/{fname} b/{fname}\n" + "\n".join(flines)
        parts.append(block[:take])
        used += min(len(block), take) + 1
    return "\n".join(parts)[:max_chars]


def _git_run(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try: return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, env=clean_env, timeout=2.0)
    except (OSError, subprocess.TimeoutExpired): return subprocess.CompletedProcess(args, 127, "", "")


def _current_branch(repo: Path) -> str | None:
    dot_git = repo / ".git"
    try:
        if dot_git.is_file():
            raw = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if raw.startswith("gitdir:"):
                gd = Path(raw.split(":", 1)[1].strip())
                dot_git = gd if gd.is_absolute() else (repo / gd).resolve()
        if (head := dot_git / "HEAD").is_file():
            txt = head.read_text(encoding="utf-8", errors="replace").strip()
            return txt[16:] if txt.startswith("ref: refs/heads/") else None
    except OSError:
        pass
    br = _git_run(repo, ["symbolic-ref", "--short", "-q", "HEAD"])
    return br.stdout.strip() if br.returncode == 0 else None


def _branch_base_sha(repo: Path) -> str | None:
    if (_current_branch(repo) or "") in ("", "main", "master"): return None
    best: str | None = None
    for pair in (("main", "origin/main"), ("master", "origin/master")):
        for cand in pair:
            mb = _git_run(repo, ["merge-base", "HEAD", cand])
            sha = mb.stdout.strip()
            if mb.returncode != 0 or not sha or sha == best: continue
            if best is None or _git_run(repo, ["merge-base", "--is-ancestor", best, sha]).returncode == 0:
                best = sha
        if best is not None:
            break
    return best


def read_git_diff_raw(repo: Path) -> str:
    if (base := _branch_base_sha(repo)):
        r = _git_run(repo, ["diff", "--unified=0", "--ignore-submodules=all", base])
        return r.stdout if r.returncode == 0 else ""
    r = _git_run(repo, ["diff", "--unified=0", "--ignore-submodules=all", "HEAD"])
    if r.returncode == 0:
        return r.stdout
    r_init = _git_run(repo, ["diff", "--cached", "--unified=0", "--ignore-submodules=all"])
    return r_init.stdout if r_init.returncode == 0 else ""


def read_git_diff_query(repo: Path, max_chars: int = 3000) -> str:
    raw = read_git_diff_raw(repo)
    return filter_diff_text(raw, max_chars=max_chars) if raw else ""


def _unit_vec(vec: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in vec))
    return [x / n for x in vec] if n > 0.0 else vec


def main(argv: list[str] | None = None) -> int:
    cfg = load_recall_config(PLUGINS_ROOT)
    ap = argparse.ArgumentParser(description="Read-only Top-K skill pitfall recall via local embeddings")
    ap.add_argument("--query", default="", help="Query text or code snippet")
    ap.add_argument("--git-diff", type=Path, default=None, help="Extract query from branch merge-base (or unstaged+staged) git diff of repo")
    ap.add_argument("--repo", type=Path, default=None, help="Repo root for ecosystem gating (defaults to --git-diff)")
    ap.add_argument("--top-k", type=int, default=3, help="Max results (default 3)")
    ap.add_argument("--min-score", type=float, default=cfg["min_score"], help="Minimum cosine+bonus score")
    ap.add_argument("--max-per-skill", type=int, default=cfg["max_per_skill"], help="Max hits per skill (0=unlimited)")
    ap.add_argument("--instruct", default=None, help="Override query instruction prefix (empty string disables)")
    ap.add_argument("--no-exclude", action="store_true", help="Include excluded plugins from coarse_routes.toml")
    ap.add_argument("--no-ecosystem-gate", action="store_true", help="Disable ecosystem gating on repo/diff queries")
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

    chunks, vecs, newly = sync_index(PLUGINS_ROOT, a.cache_dir, model, exclude_plugins=set() if a.no_exclude else None)
    if a.build_only:
        print(f"[OK] Skill recall index ready: {len(chunks)} chunks ({newly} newly embedded) | model={model}")
        return 0

    q = a.query.strip()
    diff_raw = read_git_diff_raw(a.git_diff.resolve()) if a.git_diff else ""
    diff_q = filter_diff_text(diff_raw, max_chars=3000) if diff_raw else ""
    if not q and not diff_q:
        print("[SKIP] Empty query/diff; nothing to recall")
        return 0

    if q and diff_q:
        vq, vd = embed_texts([format_query_for_model(q, model, a.instruct), format_query_for_model(diff_q, model, a.instruct)], model=model)
        qv = [0.72 * x + 0.28 * y for x, y in zip(_unit_vec(vq), _unit_vec(vd))]
        lex_q = q
    elif diff_q:
        qv = embed_texts([format_query_for_model(diff_q, model, a.instruct)], model=model)[0]
        lex_q = diff_q
    else:
        qv = embed_texts([format_query_for_model(q, model, a.instruct)], model=model)[0]
        lex_q = q

    repo_target = a.repo.resolve() if a.repo else (a.git_diff.resolve() if a.git_diff else None)
    allowed = None if (a.no_ecosystem_gate or repo_target is None) else (
        detect_repo_fingerprints(repo_target, PLUGINS_ROOT) | extract_diff_extensions(diff_raw) | _tokenize(q)
    )
    hits = rank_top_k(
        qv, chunks, vecs, top_k=a.top_k, min_score=a.min_score, query_text=lex_q, max_per_skill=a.max_per_skill,
        allowed_signals=allowed, ecosystem_gates=cfg["ecosystem_gates"],
    )
    if not hits:
        print(f"[NO_HIT] No skill pitfalls >= {a.min_score:.2f} for query")
        return 0
    for rank, (sc, c) in enumerate(hits, 1):
        print(f"#{rank} [{sc:.4f}] {c['source']} ({c['heading']})\n  {c['text']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
