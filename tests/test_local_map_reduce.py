#!/usr/bin/env python3
"""CPU-offline unit tests for the pure mechanical scripts/local_map_reduce.py."""

from __future__ import annotations

import http.client
import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

PLUGINS_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGINS_ROOT / "scripts"))

import local_map_reduce as mr  # noqa: E402
import skill_recall as sr  # noqa: E402
import skill_recall_hook as hook  # noqa: E402


class _MockLLM:
    def __init__(self, models: list[str], handler_fn):
        self.models = models
        self.handler_fn = handler_fn
        self.lock = threading.Lock()
        self.in_flight = 0
        self.max_in_flight = 0
        self.posts: list[dict] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/v1/models":
                    body = json.dumps({"data": [{"id": m} for m in parent.models]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                if self.path != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                with parent.lock:
                    parent.in_flight += 1
                    parent.max_in_flight = max(parent.max_in_flight, parent.in_flight)
                    idx = len(parent.posts)
                    parent.posts.append(payload)
                try:
                    status, raw_body = parent.handler_fn(idx, payload)
                finally:
                    with parent.lock:
                        parent.in_flight -= 1
                data = raw_body.encode("utf-8") if isinstance(raw_body, str) else json.dumps(raw_body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}/v1"

    def __enter__(self) -> "_MockLLM":
        self.thread.start()
        return self

    def __exit__(self, *args) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _chat_ok(obj: dict, finish_reason: str = "stop") -> tuple[int, dict]:
    return 200, {"choices": [{"finish_reason": finish_reason, "message": {"content": json.dumps(obj)}}]}


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = mr.main(args)
    return rc, out.getvalue(), err.getvalue()


class TestLocalMapReduce(unittest.TestCase):
    def test_script_budgets_and_lf(self) -> None:
        mr_raw = (PLUGINS_ROOT / "scripts" / "local_map_reduce.py").read_bytes()
        sr_raw = (PLUGINS_ROOT / "scripts" / "skill_recall.py").read_bytes()
        self.assertNotIn(b"\r", mr_raw)
        self.assertNotIn(b"\r", sr_raw)
        self.assertLess(len(mr_raw.decode("utf-8").splitlines()), 300)
        self.assertLess(len(sr_raw.decode("utf-8").splitlines()), 500)
        self.assertNotIn("zero hooks", sr_raw.decode("utf-8"))

    def test_model_input_and_schema_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f = td / "a.md"
            f.write_text("alpha\n", encoding="utf-8")
            out = td / "out.jsonl"
            with mock.patch.dict("os.environ", {"LOCAL_MR_MODEL": ""}, clear=False):
                rc, _, err = _run_cli(["--inputs", str(f), "--goal", "g", "--out", str(out), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_MODEL_REQUIRED]", err)
            for bad in ("text-embedding-qwen3-8b", "bge-reranker-large"):
                rc, _, err = _run_cli(["--inputs", str(f), "--goal", "g", "--model", bad, "--out", str(out), "--cache-dir", str(td / "c")])
                self.assertEqual(rc, 2)
                self.assertIn("[BLOCKED_INVALID_CHAT_MODEL]", err)

            # Empty / binary / oversized / invalid overlap / invalid schema
            empty_f = td / "empty.md"
            empty_f.write_bytes(b"")
            rc, _, err = _run_cli(["--inputs", str(empty_f), "--goal", "g", "--model", "q9", "--out", str(out), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_EMPTY_INPUT]", err)

            nul_f = td / "bin.txt"
            nul_f.write_bytes(b"abc\x00def")
            rc, _, err = _run_cli(["--inputs", str(nul_f), "--goal", "g", "--model", "q9", "--out", str(out), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_BINARY_INPUT]", err)

            for name, bad_schema in (
                ("no_lines", {"type": "object", "required": ["x"], "properties": {"x": {"type": "string"}}}),
                ("bad_lines_type", {"type": "object", "required": ["lines"], "properties": {"lines": {"type": "integer"}}}),
                ("reserved_file", {"type": "object", "required": ["lines"], "properties": {"lines": {"type": "string"}, "file": {"type": "string"}}}),
                ("reserved_source", {"type": "object", "required": ["lines"], "properties": {"lines": {"type": "string"}, "source": {"type": "string"}}}),
                ("req_missing_prop", {"type": "object", "required": ["lines", "ghost"], "properties": {"lines": {"type": "string"}}}),
            ):
                sp = td / f"{name}.json"
                sp.write_text(json.dumps(bad_schema), encoding="utf-8")
                with self.subTest(schema=name), self.assertRaises(mr.BlockedError) as cm:
                    mr._load_item_schema(str(sp))
                self.assertEqual(cm.exception.code, "[BLOCKED_SCHEMA_VIOLATION]")

            # Wrapper schema accepted cleanly
            wrap_p = td / "wrap.json"
            wrap_p.write_text(json.dumps({"type": "object", "properties": {"items": {"type": "array", "items": {"type": "object", "required": ["lines", "tok"], "properties": {"lines": {"type": "string"}, "tok": {"type": "string"}}}}}}), encoding="utf-8")
            wire, allowed, req, sh = mr._load_item_schema(str(wrap_p))
            self.assertEqual(allowed, {"lines", "tok"})
            self.assertEqual(req, {"lines", "tok"})
            self.assertEqual(wire["required"], ["items"])
            self.assertFalse(wire["properties"]["items"]["items"]["additionalProperties"])
            self.assertEqual(len(sh), 64)
            self.assertIn('"tok"', mr._default_system(wire))

            # Bare item schema that itself defines a nested 'items' array field must NOT be unwrapped
            nested_p = td / "nested_items.json"
            nested_p.write_text(json.dumps({"type": "object", "required": ["lines", "items"], "properties": {"lines": {"type": "string"}, "items": {"type": "array", "items": {"type": "object", "properties": {"part": {"type": "string"}}}}}}), encoding="utf-8")
            _, n_allowed, n_req, _ = mr._load_item_schema(str(nested_p))
            self.assertEqual(n_allowed, {"lines", "items"})
            self.assertEqual(n_req, {"lines", "items"})

            with _MockLLM(["qwen3.5-9b"], lambda i, p: _chat_ok({"items": []})) as srv:
                rc, _, err = _run_cli(["--inputs", str(f), "--goal", "g", "--model", "missing-model", "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_MODEL_NOT_FOUND]", err)

    def test_stage1_fail_fast_and_verbatim_source_backfill(self) -> None:
        cases = [
            ("http400", lambda i, p: (400, {"error": "json_schema unsupported"}), "[BLOCKED_SCHEMA_UNSUPPORTED]"),
            ("loadfail", lambda i, p: (400, {"error": {"message": 'Failed to load model "x".', "param": "model"}}), "[BLOCKED_MODEL_LOAD_FAILED]"),
            ("http400other", lambda i, p: (400, {"error": {"message": "context length exceeded"}}), "[BLOCKED_ENDPOINT_ERROR]"),
            ("badjson", lambda i, p: (200, "not-json"), "[BLOCKED_INVALID_JSON]"),
            ("truncated", lambda i, p: _chat_ok({"items": []}, finish_reason="length"), "[BLOCKED_OUTPUT_TRUNCATED]"),
            ("badfinish", lambda i, p: _chat_ok({"items": []}, finish_reason="content_filter"), "[BLOCKED_ENDPOINT_ERROR]"),
            ("think", lambda i, p: (200, {"choices": [{"finish_reason": "stop", "message": {"content": "<think>hmm</think>{}"}}]}), "[BLOCKED_THINKING_IN_CONTENT]"),
            ("badlines", lambda i, p: _chat_ok({"items": [{"lines": "L99", "quote": "q", "summary": "s"}]}), "[BLOCKED_HALLUCINATED_LINES]"),
            ("hijack_file", lambda i, p: _chat_ok({"items": [{"lines": "L1", "quote": "q", "summary": "s", "file": "evil.md"}]}), "[BLOCKED_SCHEMA_VIOLATION]"),
            ("hijack_source", lambda i, p: _chat_ok({"items": [{"lines": "L1", "quote": "q", "summary": "s", "source": "fake"}]}), "[BLOCKED_SCHEMA_VIOLATION]"),
            ("empty_req", lambda i, p: _chat_ok({"items": [{"lines": "L1", "quote": "   ", "summary": "s"}]}), "[BLOCKED_SCHEMA_VIOLATION]"),
        ]
        for name, fn, expected in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                td = Path(tmp)
                f = td / "doc.md"
                f.write_text("line1\nline2\n", encoding="utf-8")
                out = td / "out.jsonl"
                with _MockLLM(["qwen3.5-9b"], fn) as srv:
                    rc, _, err = _run_cli(["--inputs", str(f), "--goal", "g", "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(td / "c")])
                self.assertEqual(rc, 2)
                self.assertIn(expected, err)
                self.assertFalse(out.exists())
                self.assertEqual(srv.max_in_flight, 1)

        # Positive resilience: pin 14., 1,000 ms, 四层板 -> 4 layers, literal <think> in JSON, BOM, \x0c, custom schema
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f = td / "mixed.md"
            f.write_bytes("\ufeffplace 100nF close to pin 14.\ntimeout 1,000 ms\x0ckeep\n四层板叠层\nliteral <think> tag\n".encode("utf-8"))
            sp = td / "custom.json"
            sp.write_text(json.dumps({"type": "object", "required": ["lines", "note"], "properties": {"lines": {"type": "string"}, "note": {"type": "string"}}}), encoding="utf-8")
            out = td / "out.jsonl"
            items = [
                {"lines": "L1-L1", "note": "100nF at pin 14"},
                {"lines": "L2", "note": "timeout 1000 ms"},
                {"lines": "L3", "note": "4 layers"},
                {"lines": "L4", "note": "<think>"},
            ]
            with _MockLLM(["qwen3.5-9b"], lambda i, p: _chat_ok({"items": items})) as srv:
                rc, stdout, err = _run_cli([
                    "--inputs", str(f), "--goal", "extract", "--schema", str(sp), "--system", "Custom sys prompt",
                    "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(td / "c"),
                ])
                self.assertEqual(rc, 0, err)
                self.assertEqual(srv.posts[0]["messages"][0]["content"], "Custom sys prompt")
            self.assertIn("records=4", stdout)
            rows = [json.loads(ln) for ln in out.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([(r["lines"], r["file"]) for r in rows], [("L1", "mixed.md"), ("L2", "mixed.md"), ("L3", "mixed.md"), ("L4", "mixed.md")])
            self.assertEqual(rows[0]["source"], "place 100nF close to pin 14.")
            self.assertEqual(rows[1]["source"], "timeout 1,000 ms\x0ckeep")
            self.assertEqual(rows[2]["source"], "四层板叠层")
            self.assertEqual(rows[3]["source"], "literal <think> tag")

    def test_overlap_dedup_cache_isolation_and_corrupt_heal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            d1, d2 = td / "d1.md", td / "d2.md"
            d1.write_text("VDD 3.3V\n", encoding="utf-8")
            d2.write_text("VDD 3.3V\n", encoding="utf-8")
            cdir, out = td / "c", td / "out.jsonl"
            sp = td / "s2.json"
            sp.write_text(json.dumps({"type": "object", "required": ["lines", "k"], "properties": {"lines": {"type": "string"}, "k": {"type": "string"}}}), encoding="utf-8")
            with _MockLLM(["qwen3.5-9b", "other-9b"], lambda i, p: _chat_ok({"items": []})) as srv:
                rc, _, err = _run_cli(["--inputs", str(d1), str(d2), "--goal", "g", "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 2)  # distinct 'file' in cache key
                cf = next(cdir.glob("*.json"))
                cf.write_bytes(b"\xff\xfe\x00bad")
                rc, _, err = _run_cli(["--inputs", str(d1), str(d2), "--goal", "g", "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 3)  # corrupt UTF-8 healed
                # Schema, temperature, model, no-think isolate cache keys
                rc, _, err = _run_cli(["--inputs", str(d1), "--goal", "g", "--schema", str(sp), "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 4)
                rc, _, err = _run_cli(["--inputs", str(d1), "--goal", "g", "--model", "qwen3.5-9b", "--no-think", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 5)
                self.assertEqual(srv.posts[-1].get("chat_template_kwargs"), {"enable_thinking": False})
                rc, _, err = _run_cli(["--inputs", str(d1), "--goal", "g", "--model", "qwen3.5-9b", "--temperature", "0.5", "--presence-penalty", "0.2", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 6)
                self.assertEqual((srv.posts[-1]["temperature"], srv.posts[-1]["presence_penalty"]), (0.5, 0.2))
                rc, _, err = _run_cli(["--inputs", str(d1), "--goal", "g", "--model", "other-9b", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 7)

            # Long lines with default overlap_lines=5 advance >= 1 without false error
            wins = mr._build_windows([("long.md", "a" * 40 + "\n" + "b" * 40 + "\n")], window_chars=50, window_lines=0, overlap_lines=5)
            self.assertEqual([(w["start_line"], w["end_line"]) for w in wins], [(1, 1), (2, 2)])

    def test_atomic_write_cleanup_and_http_guards(self) -> None:
        with self.assertRaises(mr.BlockedError) as cm_port:
            mr._http_json("http://127.0.0.1:notaport/v1/models", timeout_s=1.0)
        self.assertEqual(cm_port.exception.code, "[BLOCKED_ENDPOINT_OFFLINE]")
        self.assertIsNone(sr._http_json("http://127.0.0.1:notaport/v1/models", timeout_s=0.1))
        fake_resp = mock.Mock(status=200)
        fake_resp.read.return_value = b'{"data": []}'
        fake_conn = mock.Mock()
        fake_conn.getresponse.return_value = fake_resp
        with mock.patch.object(http.client, "HTTPSConnection", return_value=fake_conn) as mock_https:
            self.assertEqual(mr._http_json("https://example.local/v1/models", timeout_s=5.0)[0], 200)
            self.assertEqual(sr._http_json("https://example.local/v1/models", timeout_s=5.0), {"data": []})
            self.assertEqual(mock_https.call_count, 2)
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out_dir = td / "is_a_dir"
            out_dir.mkdir()
            with self.assertRaises(mr.BlockedError) as cm_wr:
                mr._atomic_write(out_dir, "hello")
            self.assertEqual(cm_wr.exception.code, "[BLOCKED_OUTPUT_WRITE]")
            self.assertEqual(list(td.glob("*.tmp")), [])
            target = td / "kb.txt"
            with mock.patch("os.replace", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    mr._atomic_write(target, "data")
            self.assertEqual(list(td.glob("*.tmp")), [])

    def test_lock_shared_exclusive_and_force_kill_recovery(self) -> None:
        sdir = str(PLUGINS_ROOT / "scripts")
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            r1_in, r2_in, go, c_in, d_in = td / "r1.in", td / "r2.in", td / "go", td / "c.in", td / "d.in"

            def spawn(mode: bool, marker: Path, wait_go: bool) -> subprocess.Popen:
                wait_stmt = f"end = time.monotonic() + 5.0\n    while time.monotonic() < end and not Path({str(go)!r}).exists(): time.sleep(0.02)" if wait_go else "time.sleep(60.0)"
                code = (
                    f"import sys, time\nfrom pathlib import Path\nsys.path.insert(0, {sdir!r})\nimport local_map_reduce as mr\n"
                    f"with mr._gpu_lock({mode!r}, True):\n"
                    f"    Path({str(marker)!r}).write_text('1', encoding='utf-8')\n"
                    f"    {wait_stmt}\n"
                )
                return subprocess.Popen([sys.executable, "-B", "-c", code])

            r1, r2, pc, pd = spawn(False, r1_in, True), spawn(False, r2_in, True), None, None
            try:
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl and not (r1_in.exists() and r2_in.exists()): time.sleep(0.02)
                self.assertTrue(r1_in.exists() and r2_in.exists())
                self.assertFalse(hook._mr_lock_active())
                with mr._gpu_lock(True, False) as got_ex:
                    self.assertFalse(got_ex)
                go.write_text("1", encoding="utf-8")
                self.assertEqual(r1.wait(timeout=5), 0)
                self.assertEqual(r2.wait(timeout=5), 0)
                self.assertFalse(hook._mr_lock_active())

                # Force-kill exclusive holder wakes blocked waiter
                pc = spawn(True, c_in, False)
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl and not c_in.exists(): time.sleep(0.02)
                self.assertTrue(c_in.exists())
                self.assertTrue(hook._mr_lock_active())
                pd = spawn(True, d_in, True)
                time.sleep(0.15)
                self.assertFalse(d_in.exists())
                pc.kill()
                pc.wait(timeout=5)
                self.assertEqual(pd.wait(timeout=5), 0)
                self.assertTrue(d_in.exists())
                self.assertTrue(mr.LOCK_PATH.exists())
            finally:
                go.write_text("1", encoding="utf-8")
                for p in (r1, r2, pc, pd):
                    if p is not None and p.poll() is None: p.kill(); p.wait(timeout=3)

    def test_collect_files_skips_build_and_tool_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            keep = td / "docs" / "spec.md"
            keep.parent.mkdir(parents=True)
            keep.write_text("ok\n", encoding="utf-8")
            for skip in (".build", "managed_components", ".fw-context"):
                sf = td / skip / "noise.md"
                sf.parent.mkdir(parents=True)
                sf.write_text("skip\n", encoding="utf-8")
            found = [lbl for lbl, _ in mr._collect_files([str(td)], ["*.md"])]
            self.assertEqual(found, ["spec.md"])


if __name__ == "__main__":
    unittest.main()
