#!/usr/bin/env python3
"""Plumbing-only CPU-offline unit tests for scripts/local_map_reduce.py."""

from __future__ import annotations

import http.client
import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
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
        self.get_models = 0
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/v1/models":
                    with parent.lock:
                        parent.get_models += 1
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


def _run_cli(args: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stderr(buf):
        rc = mr.main(args)
    return rc, buf.getvalue()


class TestLocalMapReduce(unittest.TestCase):
    def test_script_budgets_and_lf(self) -> None:
        mr_path = PLUGINS_ROOT / "scripts" / "local_map_reduce.py"
        sr_path = PLUGINS_ROOT / "scripts" / "skill_recall.py"
        mr_raw = mr_path.read_bytes()
        sr_raw = sr_path.read_bytes()
        self.assertNotIn(b"\r", mr_raw)
        self.assertNotIn(b"\r", sr_raw)
        self.assertLess(len(mr_raw.decode("utf-8").splitlines()), 300)
        self.assertLess(len(sr_raw.decode("utf-8").splitlines()), 500)
        self.assertNotIn("zero hooks", sr_raw.decode("utf-8"))

    def test_model_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f = td / "a.md"
            f.write_text("alpha\n", encoding="utf-8")
            out = td / "out.md"
            with mock.patch.dict("os.environ", {"LOCAL_MR_MODEL": ""}, clear=False):
                rc, err = _run_cli(["--inputs", str(f), "--goal", "g", "--out", str(out), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_MODEL_REQUIRED]", err)
            for bad in ("text-embedding-qwen3-8b", "bge-reranker-large"):
                rc, err = _run_cli(["--inputs", str(f), "--goal", "g", "--model", bad, "--out", str(out), "--cache-dir", str(td / "c")])
                self.assertEqual(rc, 2)
                self.assertIn("[BLOCKED_INVALID_CHAT_MODEL]", err)
            with _MockLLM(["qwen3-4b", "qwen3-8b"], lambda i, p: _chat_ok({"items": []})) as srv:
                rc, err = _run_cli([
                    "--inputs", str(f), "--goal", "g", "--model", "missing-model",
                    "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(td / "c"),
                ])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_MODEL_NOT_FOUND]", err)
            self.assertIn("qwen3-4b", err)
            self.assertIn("qwen3-8b", err)
            self.assertFalse(out.exists())

    def test_input_and_window_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out = td / "out.md"
            nul_f = td / "bin.txt"
            nul_f.write_bytes(b"abc\x00def")
            utf_f = td / "bad.txt"
            utf_f.write_bytes(b"\xff\xfe\x80")
            rc, err = _run_cli(["--inputs", str(nul_f), str(utf_f), "--goal", "g", "--model", "qwen3-4b", "--out", str(out), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_BINARY_INPUT]", err)
            self.assertIn("bin.txt", err)
            self.assertIn("bad.txt", err)

            long_f = td / "long.txt"
            long_f.write_text("x" * 120 + "\n", encoding="utf-8")
            rc, err = _run_cli([
                "--inputs", str(long_f), "--goal", "g", "--model", "qwen3-4b",
                "--window-chars", "80", "--out", str(out), "--cache-dir", str(td / "c"),
            ])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_OVERSIZED_LINE]", err)

            tiny_f = td / "tiny.txt"
            tiny_f.write_text("a\nb\nc\n", encoding="utf-8")
            for extra in (["--overlap-lines", "-1"], ["--window-lines", "5", "--overlap-lines", "5"]):
                rc, err = _run_cli(["--inputs", str(tiny_f), "--goal", "g", "--model", "qwen3-4b", *extra, "--out", str(out), "--cache-dir", str(td / "c")])
                self.assertEqual(rc, 2)
                self.assertIn("[BLOCKED_INVALID_OVERLAP]", err)

            with _MockLLM(["qwen3-4b"], lambda i, p: _chat_ok({"items": []})) as srv:
                rc, err = _run_cli([
                    "--inputs", str(tiny_f), "--goal", "g", "--model", "qwen3-4b",
                    "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(td / "c"),
                ])
            self.assertEqual(rc, 0, err)
            self.assertTrue(out.is_file())

    def test_stage1_fail_fast_variants_and_request_contract(self) -> None:
        cases = [
            ("http400", lambda i, p: (400, {"error": "json_schema unsupported"}), "[BLOCKED_SCHEMA_UNSUPPORTED]"),
            ("loadfail", lambda i, p: (400, {"error": {"message": 'Failed to load model "gemma-4".', "param": "model"}}), "[BLOCKED_MODEL_LOAD_FAILED]"),
            ("http400other", lambda i, p: (400, {"error": {"message": "context length exceeded"}}), "[BLOCKED_ENDPOINT_ERROR]"),
            ("badjson", lambda i, p: (200, "not-json"), "[BLOCKED_INVALID_JSON]"),
            ("truncated", lambda i, p: _chat_ok({"items": []}, finish_reason="length"), "[BLOCKED_OUTPUT_TRUNCATED]"),
            ("think", lambda i, p: (200, {"choices": [{"finish_reason": "stop", "message": {"content": "<think>hmm</think>{}"}}]}), "[BLOCKED_THINKING_IN_CONTENT]"),
            ("badfinish", lambda i, p: _chat_ok({"items": []}, finish_reason="content_filter"), "[BLOCKED_ENDPOINT_ERROR]"),
            ("badlines", lambda i, p: _chat_ok({"items": [{"dimension": "limit", "entity": "VDD", "constraint": "max", "value": "3.3V", "severity": "hard_limit", "quote": "q", "lines": "L99"}]}), "[BLOCKED_HALLUCINATED_LINES]"),
            ("extrakey", lambda i, p: _chat_ok({"items": [{"dimension": "limit", "entity": "VDD", "constraint": "max", "value": "line1", "severity": "hard_limit", "quote": "line1", "lines": "L1", "file": "evil.md"}]}), "[BLOCKED_SCHEMA_VIOLATION]"),
            ("ungrounded", lambda i, p: _chat_ok({"items": [{"dimension": "limit", "entity": "VDD", "constraint": "max", "value": "3.3V", "severity": "hard_limit", "quote": "L1", "lines": "L1"}]}), "[BLOCKED_UNGROUNDED_QUOTE]"),
            ("fakequote", lambda i, p: _chat_ok({"items": [{"dimension": "limit", "entity": "VDD", "constraint": "max", "value": "3.3V", "severity": "hard_limit", "quote": "fabricated voltage claim", "lines": "L1"}]}), "[BLOCKED_UNGROUNDED_QUOTE]"),
        ]
        for name, fn, expected in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                td = Path(tmp)
                f = td / "doc.md"
                f.write_text("line1\nline2\n", encoding="utf-8")
                out = td / "report.md"
                with _MockLLM(["qwen3-4b"], fn) as srv:
                    rc, err = _run_cli([
                        "--inputs", str(f), "--goal", "limits", "--model", "qwen3-4b",
                        "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(td / "c"),
                    ])
                    self.assertEqual(rc, 2)
                    self.assertIn(expected, err)
                    self.assertFalse(out.exists())
                    self.assertEqual(srv.max_in_flight, 1)
                    self.assertEqual(len(srv.posts), 1)
                    req = srv.posts[0]
                    self.assertEqual(req["temperature"], 0)
                    self.assertNotIn("presence_penalty", req)
                    self.assertEqual(req["response_format"]["type"], "json_schema")
                    self.assertTrue(req["response_format"]["json_schema"]["strict"])
                    top_schema = req["response_format"]["json_schema"]["schema"]
                    self.assertEqual(top_schema["required"], ["items"])
                    self.assertNotIn("relevant", top_schema["properties"])
                    item_req = top_schema["properties"]["items"]["items"]["required"]
                    self.assertEqual(item_req, ["lines", "quote", "entity", "constraint", "value", "dimension", "severity"])
                    self.assertNotIn("conflict", top_schema["properties"]["items"]["items"]["properties"]["severity"]["enum"])
                    self.assertTrue(req["messages"][0]["content"].startswith("Extract ALL"))
                    self.assertNotIn("relevant", req["messages"][0]["content"])
                    self.assertNotIn("L<n>|L<a>-L<b>", req["messages"][0]["content"])
                    self.assertNotIn("<=120ch", req["messages"][0]["content"])
                    for field in ("lines", "quote", "entity", "constraint", "value", "dimension", "severity"):
                        self.assertIn(field, req["messages"][0]["content"])

    def test_overlap_dedup_reduce_layout_and_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            docs = td / "docs"
            docs.mkdir()
            doc_a = docs / "a.md"
            doc_b = docs / "b.md"
            doc_c = docs / "c.md"
            a_lines = [f"row{i}" for i in range(1, 13)]
            a_lines[1] = "spike 5ns " + "z" * 480
            a_lines[5] = "max 3.6V"
            a_lines[10] = "32B"
            doc_a.write_text("\n".join(a_lines) + "\n", encoding="utf-8")
            doc_b.write_text("max 3.3V\ninfo note q\n", encoding="utf-8")
            doc_c.write_text("irrelevant\n", encoding="utf-8")

            def handler(idx: int, payload: dict):
                txt = payload["messages"][1]["content"]
                if "File: a.md [L1-L8]" in txt:
                    return _chat_ok({"items": [
                        {"dimension": "limit", "entity": "VDD", "constraint": "max_v", "value": "3.6V", "severity": "hard_limit", "quote": "max 3.6V", "lines": "L6"},
                        {"dimension": "other", "entity": "CLK", "constraint": "jitter", "value": "5ns", "severity": "anomaly", "quote": "spike 5ns " + "z" * 480, "lines": "L2"},
                    ]})
                if "File: a.md" in txt:
                    return _chat_ok({"items": [
                        {"dimension": "limit", "entity": "VDD", "constraint": "max_v", "value": "3.6V", "severity": "hard_limit", "quote": "max 3.6V", "lines": "L6"},
                        {"dimension": "constraint", "entity": "DMA", "constraint": "align", "value": "32B", "severity": "hard_limit", "quote": "32B", "lines": "L11"},
                    ]})
                if "File: b.md" in txt:
                    return _chat_ok({"items": [
                        {"dimension": "limit", "entity": "vdd", "constraint": "MAX_V", "value": "3.3V", "severity": "hard_limit", "quote": "max 3.3V", "lines": "L1"},
                        *[{"dimension": "config", "entity": f"P{k}", "constraint": "opt", "value": f"val_{chr(97 + (k % 26)) * 12}", "severity": "info", "quote": "info note", "lines": "L2"} for k in range(25)],
                    ]})
                return _chat_ok({"items": []})

            # Fix synthetic numeric grounding for P0..P24 before validating
            out = td / "out" / "matrix.md"
            with _MockLLM(["qwen3-8b"], handler) as srv:
                rc, err = _run_cli([
                    "--inputs", str(docs), "--glob", "*.md", "--goal", "extract limits",
                    "--model", "qwen3-8b", "--endpoint", srv.endpoint,
                    "--window-lines", "8", "--overlap-lines", "4",
                    "--max-matrix-kb", "2", "--out", str(out), "--cache-dir", str(td / "c"),
                ])
                self.assertEqual(rc, 0, err)
                self.assertEqual(srv.max_in_flight, 1)
            md = out.read_text(encoding="utf-8")
            self.assertLessEqual(len(md.encode("utf-8")), 2048)
            self.assertIn("Pruned NONE: 1", md)
            self.assertIn("Exact-Key Conflicts: 1", md)
            self.assertIn("Omitted info:", md)
            p_conf = md.index("## 1. Exact-Key Conflicts")
            p_hard = md.index("## 2. Hard Limits & Constraints")
            p_info = md.index("## 3. Info")
            p_anom = md.index("## 4. Anomalies & Outliers")
            self.assertTrue(p_conf < p_hard < p_info < p_anom)
            self.assertIn("DMA", md[p_hard:p_info])
            self.assertIn("CLK", md[p_anom:])
            raw_rows = [json.loads(ln) for ln in Path(f"{out}.raw.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(sum(1 for r in raw_rows if r["file"] == "a.md" and r["lines"] == "L6"), 1)
            self.assertEqual(len(raw_rows), 29)

            out_tiny = td / "out" / "tiny_matrix.md"
            rc, err = _run_cli([
                "--inputs", str(docs), "--glob", "*.md", "--goal", "extract limits",
                "--model", "qwen3-8b", "--endpoint", "http://127.0.0.1:1/v1", "--max-matrix-kb", "1",
                "--window-lines", "8", "--overlap-lines", "4",
                "--out", str(out_tiny), "--cache-dir", str(td / "c"),
            ])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_MATRIX_BUDGET]", err)
            self.assertFalse(out_tiny.exists())

    def test_sampling_flags_and_constraint_adjacent_sort(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f = td / "doc.md"
            f.write_text("io rail 3.3V\ncn rail 3.45V\nother 12ns\n", encoding="utf-8")
            cdir = td / "c"
            out = td / "out.md"
            items = [
                {"lines": "L1", "quote": "io rail 3.3V", "entity": "VDD_IO", "constraint": "max_voltage", "value": "3.3V", "dimension": "limit", "severity": "hard_limit"},
                {"lines": "L2", "quote": "cn rail 3.45V", "entity": "数字IO供电", "constraint": "max_voltage", "value": "3.45V", "dimension": "config", "severity": "hard_limit"},
                {"lines": "L3", "quote": "other 12ns", "entity": "PLL", "constraint": "aaa_jitter", "value": "12ns", "dimension": "other", "severity": "hard_limit"},
            ]
            with _MockLLM(["qwen3.5-4b"], lambda i, p: _chat_ok({"items": items})) as srv:
                rc, err = _run_cli([
                    "--inputs", str(f), "--goal", "g", "--model", "qwen3.5-4b",
                    "--temperature", "0.6", "--presence-penalty", "0.5",
                    "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(cdir),
                ])
                self.assertEqual(rc, 0, err)
                self.assertEqual(srv.posts[0]["temperature"], 0.6)
                self.assertEqual(srv.posts[0]["presence_penalty"], 0.5)
                rc, err = _run_cli([
                    "--inputs", str(f), "--goal", "g", "--model", "qwen3.5-4b",
                    "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(cdir),
                ])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 2)
                self.assertEqual(srv.posts[1]["temperature"], 0.0)
                self.assertNotIn("presence_penalty", srv.posts[1])
            md = out.read_text(encoding="utf-8")
            p_hard = md.index("## 2. Hard Limits & Constraints")
            p_info = md.index("## 3. Info")
            hard_body = md[p_hard:p_info]
            self.assertLess(hard_body.index("aaa_jitter"), hard_body.index("数字IO供电"))
            self.assertLess(hard_body.index("数字IO供电"), hard_body.index("VDD_IO"))

    def test_breakpoint_resume_and_model_cache_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f = td / "multi.md"
            f.write_text("\n".join(f"ln{i}" for i in range(1, 10)) + "\n", encoding="utf-8")
            cdir = td / "cache"
            out = td / "out.md"

            def fail_second(idx: int, payload: dict):
                if idx == 1:
                    return 500, {"error": "boom"}
                return _chat_ok({"items": []})

            with _MockLLM(["qwen3-4b", "qwen3-8b"], fail_second) as srv1:
                rc, err = _run_cli([
                    "--inputs", str(f), "--goal", "g", "--model", "qwen3-4b",
                    "--endpoint", srv1.endpoint, "--window-lines", "6", "--overlap-lines", "2",
                    "--out", str(out), "--cache-dir", str(cdir),
                ])
                self.assertEqual(rc, 2)
                self.assertIn("[BLOCKED_ENDPOINT_ERROR]", err)
                self.assertEqual(len(srv1.posts), 2)
                self.assertFalse(out.exists())

            with _MockLLM(["qwen3-4b", "qwen3-8b"], lambda i, p: _chat_ok({"items": []})) as srv2:
                rc, err = _run_cli([
                    "--inputs", str(f), "--goal", "g", "--model", "qwen3-4b",
                    "--endpoint", srv2.endpoint, "--window-lines", "6", "--overlap-lines", "2",
                    "--out", str(out), "--cache-dir", str(cdir),
                ])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv2.posts), 1)
                self.assertTrue(out.is_file())

            with _MockLLM(["qwen3-4b", "qwen3-8b"], lambda i, p: _chat_ok({"items": []})) as srv3:
                rc, err = _run_cli([
                    "--inputs", str(f), "--goal", "g", "--model", "qwen3-8b",
                    "--endpoint", srv3.endpoint, "--window-lines", "6", "--overlap-lines", "2",
                    "--out", str(out), "--cache-dir", str(cdir),
                ])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv3.posts), 2)

    def test_mem_lock_and_no_think_flag(self) -> None:
        self.assertFalse(hook._mr_lock_active())
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cdir = td / "cache"
            cdir.mkdir()
            with mr._mem_lock():
                self.assertTrue(hook._mr_lock_active())
                self.assertEqual(list(cdir.iterdir()), [])
            self.assertFalse(hook._mr_lock_active())
            f = td / "doc.md"
            f.write_text("alpha\n", encoding="utf-8")
            out = td / "out.md"
            with _MockLLM(["qwen3.5-4b"], lambda i, p: _chat_ok({"items": []})) as srv:
                rc, err = _run_cli(["--inputs", str(f), "--goal", "g", "--model", "qwen3.5-4b", "--no-think", "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(cdir)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(srv.posts[0].get("chat_template_kwargs"), {"enable_thinking": False})
                rc, err = _run_cli(["--inputs", str(f), "--goal", "g", "--model", "qwen3.5-4b", "--endpoint", srv.endpoint, "--out", str(out), "--cache-dir", str(cdir)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 2)
                self.assertNotIn("chat_template_kwargs", srv.posts[1])
            self.assertFalse(hook._mr_lock_active())

    def test_multiprocess_serialization_and_force_kill_recovery(self) -> None:
        import subprocess, time
        sdir = str(PLUGINS_ROOT / "scripts")
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "events.log"
            def spawn(tag: str, hold_s: float) -> subprocess.Popen:
                code = (
                    f"import sys, time\nsys.path.insert(0, {sdir!r})\nimport local_map_reduce as mr\n"
                    f"p = {str(log)!r}\n"
                    f"with mr._mem_lock():\n"
                    f"    open(p, 'a', encoding='utf-8').write(f'{tag}_IN:{{time.monotonic():.6f}}\\n')\n"
                    f"    time.sleep({hold_s})\n"
                    f"    open(p, 'a', encoding='utf-8').write(f'{tag}_OUT:{{time.monotonic():.6f}}\\n')\n"
                )
                return subprocess.Popen([sys.executable, "-B", "-c", code])
            def wait_for(needle: str, timeout_s: float = 5.0) -> None:
                deadline = time.monotonic() + timeout_s
                while time.monotonic() < deadline:
                    if log.is_file() and needle in log.read_text(encoding="utf-8"):
                        return
                    time.sleep(0.02)
                self.fail(f"timed out waiting for {needle}")
            pa = spawn("A", 0.6)
            pb = pc = pd = pe = None
            try:
                wait_for("A_IN:")
                self.assertTrue(hook._mr_lock_active())
                pb = spawn("B", 0.05)
                self.assertEqual(pa.wait(timeout=5), 0)
                self.assertEqual(pb.wait(timeout=5), 0)
                ev = {k: float(v) for ln in log.read_text(encoding="utf-8").splitlines() for k, v in [ln.split(":", 1)]}
                self.assertGreaterEqual(ev["B_IN"], ev["A_OUT"])
                self.assertFalse(hook._mr_lock_active())

                pc = spawn("C", 60.0)
                wait_for("C_IN:")
                pd = spawn("D", 0.05)
                time.sleep(0.15)
                self.assertIsNone(pd.poll())
                pc.kill()
                pc.wait(timeout=5)
                self.assertEqual(pd.wait(timeout=5), 0)
                self.assertIn("D_IN:", log.read_text(encoding="utf-8"))
                self.assertFalse(hook._mr_lock_active())

                pe = spawn("E", 60.0)
                wait_for("E_IN:")
                self.assertTrue(hook._mr_lock_active())
                pe.kill()
                pe.wait(timeout=5)
                self.assertFalse(hook._mr_lock_active())
            finally:
                for p in (pa, pb, pc, pd, pe):
                    if p is not None and p.poll() is None:
                        p.kill()
                        p.wait(timeout=3)

    def test_https_dispatch(self) -> None:
        fake_resp = mock.Mock(status=200)
        fake_resp.read.return_value = b'{"data": []}'
        fake_conn = mock.Mock()
        fake_conn.getresponse.return_value = fake_resp
        with mock.patch.object(http.client, "HTTPSConnection", return_value=fake_conn) as mock_https:
            status, body = mr._http_json("https://example.local/v1/models", payload=None, timeout_s=5.0)
            self.assertEqual(status, 200)
            self.assertEqual(body, '{"data": []}')
            self.assertEqual(mock_https.call_count, 1)
            data = sr._http_json("https://example.local/v1/models", payload=None, timeout_s=5.0)
            self.assertEqual(data, {"data": []})
            self.assertEqual(mock_https.call_count, 2)

    def test_validate_result_derives_relevant(self) -> None:
        win = {"file": "a.md", "start_line": 1, "end_line": 2, "text": "L1: VDD 3.3V\nL2: note\n"}
        empty = mr._validate_result({"items": []}, {"limit"}, win)
        self.assertIs(empty["relevant"], False)
        self.assertEqual(empty["items"], [])
        non_empty = mr._validate_result({"items": [{"lines": "L1", "quote": "VDD 3.3V", "entity": "VDD", "constraint": "max_v", "value": "3.3V", "dimension": "limit", "severity": "hard_limit"}]}, {"limit"}, win)
        self.assertIs(non_empty["relevant"], True)
        self.assertEqual(len(non_empty["items"]), 1)

    def test_e1_shared_exclusive_lock_matrix(self) -> None:
        import subprocess, time
        sdir = str(PLUGINS_ROOT / "scripts")
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            r1_in, r2_in, go = td / "r1.in", td / "r2.in", td / "go"
            def spawn_sh(marker: Path) -> subprocess.Popen:
                code = (
                    f"import sys, time\nfrom pathlib import Path\nsys.path.insert(0, {sdir!r})\nimport local_map_reduce as mr\n"
                    f"with mr._gpu_lock(False, True):\n"
                    f"    Path({str(marker)!r}).write_text('1', encoding='utf-8')\n"
                    f"    end = time.monotonic() + 5.0\n"
                    f"    while time.monotonic() < end and not Path({str(go)!r}).exists(): time.sleep(0.02)\n"
                )
                return subprocess.Popen([sys.executable, "-B", "-c", code])
            r1, r2 = spawn_sh(r1_in), spawn_sh(r2_in)
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not (r1_in.exists() and r2_in.exists()):
                    time.sleep(0.02)
                self.assertTrue(r1_in.exists() and r2_in.exists())
                with mr._gpu_lock(True, False) as got_ex:
                    self.assertFalse(got_ex)
                go.write_text("1", encoding="utf-8")
                self.assertEqual(r1.wait(timeout=5), 0)
                self.assertEqual(r2.wait(timeout=5), 0)
                with mr._gpu_lock(True, False) as got_ex2:
                    self.assertTrue(got_ex2)
            finally:
                go.write_text("1", encoding="utf-8")
                for p in (r1, r2):
                    if p.poll() is None: p.kill(); p.wait(timeout=3)

    def test_e2_cache_file_key_and_corrupt_utf8_heal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            d1, d2 = td / "d1.md", td / "d2.md"
            d1.write_text("VDD 3.3V\n", encoding="utf-8")
            d2.write_text("VDD 3.3V\n", encoding="utf-8")
            cdir, out = td / "c", td / "out.md"
            with _MockLLM(["qwen3.5-9b"], lambda i, p: _chat_ok({"items": []})) as srv:
                rc, err = _run_cli(["--inputs", str(d1), str(d2), "--goal", "g", "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 2)
                cf = next(cdir.glob("*.json"))
                cf.write_bytes(b"\xff\xfe\x00bad")
                rc, err = _run_cli(["--inputs", str(d1), str(d2), "--goal", "g", "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--cache-dir", str(cdir), "--out", str(out)])
                self.assertEqual(rc, 0, err)
                self.assertEqual(len(srv.posts), 3)

    def test_e3_grounding_and_severity_merge(self) -> None:
        win = {"file": "a.md", "start_line": 1, "end_line": 3, "text": "L1: alpha VDD 3.6V\nL2: | 数字IO供电 | 上限 3.45V |\nL3: Analog supply VDDA decoupling: place 100nF close to pin 14.\n"}
        for bad in (
            {"lines": "L1", "quote": "a", "entity": "VDD", "constraint": "max_v", "value": "3.6V", "dimension": "limit", "severity": "hard_limit"},
            {"lines": "L1", "quote": "fabricated claim", "entity": "VDD", "constraint": "max_v", "value": "3.6V", "dimension": "limit", "severity": "hard_limit"},
            {"lines": "L1", "quote": "alpha VDD 3.6V", "entity": "VDD", "constraint": "max_v", "value": "3.6V", "dimension": "limit", "severity": "hard_limit", "file": "spoof.md"},
            {"lines": "L1", "quote": "alpha VDD 9.9V", "entity": "VDD", "constraint": "max_v", "value": "9.9V", "dimension": "limit", "severity": "hard_limit"},
            {"lines": "L1", "quote": "alpha VDD", "entity": "VDD", "constraint": "max_v", "value": "99.9V FAKE", "dimension": "limit", "severity": "hard_limit"},
            {"lines": "L3", "quote": "place 100nF close to pin 14", "entity": "VDDA", "constraint": "cap", "value": "10nF", "dimension": "limit", "severity": "hard_limit"},
        ):
            with self.assertRaises(mr.BlockedError):
                mr._validate_result({"items": [bad]}, {"limit"}, win)
        comma_win = {"file": "c.md", "start_line": 1, "end_line": 1, "text": "L1: timeout is 1,000 ms\n"}
        self.assertTrue(mr._validate_result({"items": [{"lines": "L1", "quote": "timeout is 1,000 ms", "entity": "T", "constraint": "max_ms", "value": "1000 ms", "dimension": "limit", "severity": "hard_limit"}]}, {"limit"}, comma_win)["relevant"])
        pin_ok = mr._validate_result({"items": [{"lines": "L3", "quote": "Analog supply VDDA decoupling: place 100nF close to pin 14.", "entity": "VDDA", "constraint": "decoupling_capacitor", "value": "100nF at pin 14", "dimension": "limit", "severity": "info"}]}, {"limit"}, win)
        self.assertTrue(pin_ok["relevant"])
        cn_ok = mr._validate_result({"items": [{"lines": "L2", "quote": "数字供电3.45V", "entity": "供电", "constraint": "max_v", "value": "3.45V", "dimension": "limit", "severity": "hard_limit"}]}, {"limit"}, win)
        self.assertTrue(cn_ok["relevant"])
        uni_ok = mr._validate_result({"items": [{"lines": "L1", "quote": "α alpha VDD 3.6V!", "entity": "VDD", "constraint": "max_v", "value": "3.6V", "dimension": "limit", "severity": "hard_limit"}]}, {"limit"}, win)
        self.assertTrue(uni_ok["relevant"])
        md, deduped = mr._reduce_and_render(1, 2, 2, [
            {"file": "a.md", "lines": "L1", "quote": "VDD 3.6V", "entity": "VDD", "constraint": "max_v", "value": "3.6V", "dimension": "limit", "severity": "info"},
            {"file": "a.md", "lines": "L1", "quote": "VDD 3.6V", "entity": "vdd", "constraint": "MAX_V", "value": " 3.6v ", "dimension": "limit", "severity": "hard_limit"},
        ], "r.jsonl", 6144)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["severity"], "hard_limit")
        self.assertIn("## 2. Hard Limits & Constraints", md)
        self.assertNotIn("max_v | 3.6V | a.md", md.split("## 3. Info")[1])

    def test_seal_edge_cases(self) -> None:
        self.assertEqual(mr._split_lines("a\x0cb\nc\n"), ["a\x0cb", "c"])
        self.assertEqual(mr._cell("a|b\\|c\\"), r"a\|b\\\|c\\")
        wins = mr._build_windows([("long.md", "a" * 40 + "\n" + "b" * 40 + "\n")], window_chars=50, window_lines=0, overlap_lines=5)
        self.assertEqual([(w["start_line"], w["end_line"]) for w in wins], [(1, 1), (2, 2)])
        with self.assertRaises(mr.BlockedError) as cm_port:
            mr._http_json("http://127.0.0.1:notaport/v1/models", timeout_s=1.0)
        self.assertEqual(cm_port.exception.code, "[BLOCKED_ENDPOINT_OFFLINE]")
        self.assertIsNone(sr._http_json("http://127.0.0.1:notaport/v1/models", timeout_s=0.1))
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out_dir = td / "is_a_dir"
            out_dir.mkdir()
            with self.assertRaises(mr.BlockedError) as cm_wr:
                mr._atomic_write(out_dir, "hello")
            self.assertEqual(cm_wr.exception.code, "[BLOCKED_OUTPUT_WRITE]")
            bom_f = td / "bom_utf.md"
            bom_f.write_bytes(b"\xef\xbb\xbf# Title\nbody\n")
            self.assertEqual(mr._decode_files([("bom_utf.md", bom_f)])[0][1], "# Title\nbody\n")
            empty_f = td / "empty.md"
            empty_f.write_bytes(b"")
            rc, err = _run_cli(["--inputs", str(empty_f), "--goal", "g", "--model", "qwen3.5-9b", "--out", str(td / "o.md"), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_EMPTY_INPUT]", err)
            good_f = td / "think_doc.md"
            good_f.write_text("literal <think> tag\n", encoding="utf-8")
            rc, err = _run_cli(["--inputs", str(good_f), "--goal", "g", "--model", "qwen3.5-9b", "--temperature", "nan", "--out", str(td / "o.md"), "--cache-dir", str(td / "c")])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_INVALID_OVERLAP]", err)
            with _MockLLM(["qwen3.5-9b"], lambda i, p: _chat_ok({"items": [{"lines": "L1", "quote": "literal <think> tag", "entity": "doc", "constraint": "tag", "value": "<think>", "dimension": "other", "severity": "info"}]})) as srv:
                rc, err = _run_cli(["--inputs", str(good_f), "--goal", "g", "--model", "qwen3.5-9b", "--endpoint", srv.endpoint, "--out", str(td / "o.md"), "--cache-dir", str(td / "c")])
                self.assertEqual(rc, 0, err)
        # Budget cliff check when kept == []
        infos = [{"file": "a.md", "lines": "L1", "quote": "info", "entity": f"E{i}", "constraint": "c", "value": "x" * 20, "dimension": "config", "severity": "info"} for i in range(5)]
        base_md, _ = mr._reduce_and_render(1, 1, 1, infos, "r.jsonl", 6144)
        base_empty = base_md.split("## 3. Info")[0] + "## 3. Info\n> Omitted info: 5/5 rows (see `r.jsonl`)\n\n## 4. Anomalies & Outliers\n_None_\n"
        md_cliff, _ = mr._reduce_and_render(1, 1, 1, infos, "r.jsonl", len(base_empty.encode("utf-8")))
        self.assertLessEqual(len(md_cliff.encode("utf-8")), len(base_empty.encode("utf-8")))
        self.assertIn("Omitted info: 5/5", md_cliff)


if __name__ == "__main__":
    unittest.main()
