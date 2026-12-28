#!/usr/bin/env python3
"""Non-blocking, fail-open PreInvocation hook for automatic skill pitfall recall."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

MAX_MSG_BYTES = 500
DRIFT_STEP_INTERVAL = 25
SKILL_DEDUP_STEPS = 18
MAX_CONVS = 32
MAX_CHILD_REPOS = 6
EMBED_TIMEOUT_S = 0.8


def _state_path(payload: dict) -> Path:
    art = str(payload.get("artifactDirectoryPath") or "").strip()
    if art:
        return Path(art) / "scratch" / ".recall_hook_state.json"
    return Path.home() / ".cache" / "agy-skill-recall" / "hook_state.json"


def _load_state(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_state(path: Path, state: dict, active_conv: str) -> None:
    if active_conv in state:
        entry = state.pop(active_conv)
        state[active_conv] = entry
    while len(state) > MAX_CONVS:
        oldest = next(iter(state))
        del state[oldest]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def _discover_repos(cwd: Path) -> list[Path]:
    if not cwd.is_dir():
        return []
    if (cwd / ".git").exists():
        return [cwd]
    repos: list[Path] = []
    try:
        for child in sorted(cwd.iterdir()):
            if child.is_dir() and not child.name.startswith(".") and (child / ".git").exists():
                repos.append(child)
                if len(repos) >= MAX_CHILD_REPOS:
                    break
    except OSError:
        return []
    return repos


def _has_tracked_diff(repo: Path) -> bool:
    import subprocess
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    r = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, env=clean_env,
    )
    return r.returncode == 0 and bool(r.stdout.strip())


def _resolve_skill_paths(plugins_root: Path) -> dict[str, tuple[str, Path]]:
    found: dict[str, tuple[str, Path]] = {}
    if not plugins_root.is_dir():
        return found
    for child in sorted(plugins_root.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        pj = child / "plugin.json"
        if pj.is_file():
            try:
                if json.loads(pj.read_text(encoding="utf-8")).get("disabled", False):
                    continue
            except Exception:
                pass
        for smd in sorted(child.glob("skills/*/SKILL.md")):
            found.setdefault(smd.parent.name, (f"{child.name}/{smd.parent.name}", smd))
    return found


def _match_design_core(user_q: str, design_core_cfg: dict[str, set[str]], plugins_root: Path) -> list[tuple[str, str, Path]]:
    if not user_q or not design_core_cfg:
        return []
    import re
    q_low = user_q.lower()
    ascii_toks = set(re.findall(r"[a-z0-9_]{2,}", q_low))
    skill_paths = _resolve_skill_paths(plugins_root)
    ranked: list[tuple[int, str, str, Path]] = []
    for skill_name, signals in design_core_cfg.items():
        if skill_name not in skill_paths:
            continue
        hits = sum(1 for s in signals if (s in ascii_toks if s.isascii() else s in q_low))
        if hits >= 2:
            skill_id, smd = skill_paths[skill_name]
            ranked.append((hits, skill_name, skill_id, smd))
    ranked.sort(key=lambda x: (-x[0], x[1]))
    return [(sid, sname, path) for _, sname, sid, path in ranked[:2]]


def _format_design_core(cards: list[tuple[str, str, Path]], max_bytes: int = MAX_MSG_BYTES) -> str:
    header = "[Design Core] Read full blueprint before designing:\n"
    lines: list[str] = []
    used = len(header.encode("utf-8"))
    for skill_id, _, path in cards:
        line = f"- {skill_id}: {path.as_posix()}\n"
        lb = len(line.encode("utf-8"))
        if used + lb > max_bytes:
            break
        lines.append(line)
        used += lb
    return (header + "".join(lines)).rstrip() if lines else ""


def _format_message(mode: str, hits: list[tuple[float, dict]], max_bytes: int = MAX_MSG_BYTES, max_items: int = 3) -> str:
    header = f"[Skill Recall | {mode}]\n"
    lines: list[str] = []
    budget = max_bytes - len(header.encode("utf-8"))
    for _, c in hits[:max_items]:
        heading = " ".join(str(c.get("heading") or "").split())[:36]
        text = " ".join(str(c.get("text") or "").split())
        prefix = f"- {c['source']} ({heading}): "
        rem = budget - len(prefix.encode("utf-8")) - 1
        if rem < 16:
            break
        if len(text.encode("utf-8")) <= rem:
            snip = text
        else:
            limit = rem - 3
            snip = text[: min(len(text), limit)]
            while snip and len(snip.encode("utf-8")) > limit:
                snip = snip[:-1]
            # Backtrack to word boundary if cut landed inside an ASCII word
            if len(snip) < len(text) and text[len(snip)].isascii() and text[len(snip)].isalnum():
                sp = snip.rfind(" ")
                if sp >= 16 and (len(snip) - sp) <= 24:
                    snip = snip[:sp]
            snip = snip.rstrip(" ,;:(-") + "..."
        line = f"{prefix}{snip}\n"
        lines.append(line)
        budget -= len(line.encode("utf-8"))
    return (header + "".join(lines)).rstrip() if lines else ""


def _run_recall(payload: dict, user_q: str, compacted: bool, skills: dict[str, int], step: int) -> tuple[str, list[str]]:
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import skill_recall as sr  # lazy import: skipped on fast-exit turns

    cfg = sr.load_recall_config(sr.PLUGINS_ROOT)
    raw_cwd = str(payload.get("cwd") or "").strip()
    if not raw_cwd:
        wps = payload.get("workspacePaths") or []
        raw_cwd = str(wps[0]) if wps else ""
    repos = _discover_repos(Path(raw_cwd)) if raw_cwd else []

    dirty_diffs: list[str] = []
    dirty_repos: list[Path] = []
    for r in repos:
        if not _has_tracked_diff(r):
            continue
        d = sr.read_git_diff_raw(r)
        if d:
            dirty_diffs.append(d)
            dirty_repos.append(r)
    diff_raw = "\n".join(dirty_diffs)
    diff_q = sr.filter_diff_text(diff_raw, max_chars=3000) if diff_raw else ""
    if not user_q and not diff_q:
        return "", []

    # Track 1: design-core card-level bilingual blueprint routing (works identically online & offline)
    matched_cards = _match_design_core(user_q, cfg["design_core"], sr.PLUGINS_ROOT) if user_q else []
    fresh_cards = [
        card for card in matched_cards
        if compacted or card[0] not in skills or (step - skills[card[0]]) >= SKILL_DEDUP_STEPS
    ]
    if matched_cards and not diff_q:
        if not fresh_cards:
            return "", []
        dc_msg = _format_design_core(fresh_cards)
        if dc_msg:
            emitted_dc = [sk for sk, _, _ in fresh_cards][: len(dc_msg.splitlines()) - 1]
            return dc_msg, emitted_dc
        return "", []

    dc_block = _format_design_core(fresh_cards[:1]) if fresh_cards else ""
    dc_ids = {sk for sk, _, _ in fresh_cards[:1]} if dc_block else set()

    fp_repos = dirty_repos if dirty_repos else repos
    fps: set[str] = set()
    for r in fp_repos:
        fps |= sr.detect_repo_fingerprints(r, sr.PLUGINS_ROOT)
    allowed = (fps | sr.extract_diff_extensions(diff_raw) | sr._tokenize(user_q)) if repos else None

    hits: list[tuple[float, dict]] = []
    mode = "OFFLINE-LEXICAL"
    force_offline = os.environ.get("SKILL_RECALL_FORCE_OFFLINE") == "1"
    if not force_offline:
        with _try_shared_gpu_lock() as got_lock:
            if got_lock:
                model = sr.detect_embed_model()
                cached = sr._load_cache(sr.DEFAULT_CACHE_DIR) if model else None
                if model and cached and cached[0] == model:
                    try:
                        _, _, _, chunks, vecs = cached
                        if user_q and diff_q:
                            vq, vd = sr.embed_texts(
                                [sr.format_query_for_model(user_q, model), sr.format_query_for_model(diff_q, model)],
                                model=model, timeout_s=EMBED_TIMEOUT_S,
                            )
                            qv = [0.72 * x + 0.28 * y for x, y in zip(sr._unit_vec(vq), sr._unit_vec(vd))]
                            lex_q = user_q
                        elif diff_q:
                            qv = sr.embed_texts([sr.format_query_for_model(diff_q, model)], model=model, timeout_s=EMBED_TIMEOUT_S)[0]
                            lex_q = diff_q.splitlines()[0]
                        else:
                            qv = sr.embed_texts([sr.format_query_for_model(user_q, model)], model=model, timeout_s=EMBED_TIMEOUT_S)[0]
                            lex_q = user_q
                        sem_min = cfg["min_score"] if diff_q else cfg["text_only_min_score"]
                        hits = sr.rank_top_k(
                            qv, chunks, vecs, top_k=6, min_score=sem_min, query_text=lex_q,
                            max_per_skill=1, allowed_signals=allowed, ecosystem_gates=cfg["ecosystem_gates"],
                        )
                        mode = "SEMANTIC"
                    except Exception:
                        hits = []
                        mode = "OFFLINE-LEXICAL"

    if mode != "SEMANTIC":
        chunks = sr.load_chunks_offline(sr.PLUGINS_ROOT, sr.DEFAULT_CACHE_DIR)
        lex_in = user_q if user_q else (diff_q.splitlines()[0] if diff_q else "")
        hits = sr.rank_lexical_only(
            chunks, lex_in, top_k=6, min_score=cfg["offline_min_score"], max_per_skill=1,
            allowed_signals=allowed, ecosystem_gates=cfg["ecosystem_gates"],
        )

    max_pitfalls = 2 if dc_block else 3
    fresh: list[tuple[float, dict]] = []
    for item in hits:
        sk = item[1]["source"].split(":L", 1)[0]
        if (not diff_q and sk.split("/", 1)[-1] in cfg["design_core"]) or sk in dc_ids or (not compacted and sk in skills and (step - skills[sk]) < SKILL_DEDUP_STEPS):
            continue
        fresh.append(item)
        if len(fresh) >= max_pitfalls:
            break
    if not dc_block and not fresh:
        return "", []
    if dc_block and not fresh:
        return dc_block, list(dc_ids)
    rem_bytes = (MAX_MSG_BYTES - len(dc_block.encode("utf-8")) - 1) if dc_block else MAX_MSG_BYTES
    pit_msg = _format_message(mode, fresh, max_bytes=rem_bytes, max_items=max_pitfalls)
    emitted_ids = list(dc_ids) + [c["source"].split(":L", 1)[0] for _, c in fresh][: max(0, len(pit_msg.splitlines()) - 1)]
    msg = f"{dc_block}\n{pit_msg}" if (dc_block and pit_msg) else (dc_block or pit_msg)
    return msg, emitted_ids


def _try_shared_gpu_lock():
    import contextlib, tempfile

    @contextlib.contextmanager
    def _cm():
        fd, locked = None, False
        try:
            lock_path = Path(tempfile.gettempdir()) / (f"agy_local_map_reduce_{os.getuid()}.lock" if hasattr(os, "getuid") else "agy_local_map_reduce.lock")
            try:
                fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except OSError:
                yield False
                return
            if os.name == "nt":
                import ctypes, ctypes.wintypes as wt, msvcrt
                class _OV(ctypes.Structure):
                    _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t), ("Offset", wt.DWORD), ("OffsetHigh", wt.DWORD), ("hEvent", wt.HANDLE)]
                k = ctypes.WinDLL("kernel32", use_last_error=True)
                k.LockFileEx.argtypes, k.LockFileEx.restype = [wt.HANDLE, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.POINTER(_OV)], wt.BOOL
                k.UnlockFileEx.argtypes, k.UnlockFileEx.restype = [wt.HANDLE, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.POINTER(_OV)], wt.BOOL
                h, ov = wt.HANDLE(msvcrt.get_osfhandle(fd)), _OV()
                if not k.LockFileEx(h, 0x1, 0, 1, 0, ctypes.byref(ov)):
                    yield False
                    return
                locked = True
                try:
                    yield True
                finally:
                    if locked:
                        k.UnlockFileEx(h, 0, 1, 0, ctypes.byref(ov))
            else:
                import fcntl
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except OSError:
                    yield False
                    return
                locked = True
                try:
                    yield True
                finally:
                    if locked:
                        fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            if fd is not None:
                os.close(fd)

    return _cm()


def _mr_lock_active() -> bool:
    try:
        with _try_shared_gpu_lock() as ok:
            return not ok
    except Exception:
        return False


def process_payload(payload: dict) -> dict:
    conv_id = str(payload.get("conversationId") or "default")
    step = int(payload.get("initialNumSteps") or 0)
    inv = int(payload.get("invocationNum") or 0)
    user_q = str(payload.get("lastUserInput") or "").strip()

    sp = _state_path(payload)
    state = _load_state(sp)
    entry = state.get(conv_id) if isinstance(state.get(conv_id), dict) else {}
    last_step = int(entry.get("last_step", -1))
    skills = dict(entry.get("skills")) if isinstance(entry.get("skills"), dict) else {}

    compacted = last_step >= 0 and step < last_step
    drift_due = last_step >= 0 and (step - last_step) >= DRIFT_STEP_INTERVAL
    new_turn = inv == 0 and len(user_q) >= 8 and not user_q.startswith("/")
    if not (compacted or drift_due or new_turn):
        return {}
    if compacted:
        skills = {}

    msg, emitted = _run_recall(payload, user_q, compacted, skills, step)
    if compacted or emitted:
        for sk in emitted:
            skills[sk] = step
        state[conv_id] = {"last_step": step, "skills": skills}
        _save_state(sp, state, conv_id)
    if not msg:
        return {}
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        out = process_payload(payload) if isinstance(payload, dict) else {}
        sys.stdout.write(json.dumps(out, ensure_ascii=False))
        return 0
    except Exception:
        sys.stdout.write("{}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
