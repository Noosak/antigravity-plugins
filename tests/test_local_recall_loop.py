#!/usr/bin/env python3
"""CPU-offline unit tests for the pure mechanical scripts/local_recall_loop.py."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

PLUGINS_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGINS_ROOT / "scripts"))

import local_recall_loop as loop  # noqa: E402
import skill_recall_hook as hook  # noqa: E402


class _MockServer:
    def __init__(self, models: list[str], embed_fn, chat_fn):
        self.models = models
        self.embed_fn = embed_fn
        self.chat_fn = chat_fn
        self.events: list[tuple[str, str, bool]] = []
        self.chat_payloads: list[dict] = []
        self.embed_inputs: list[str] = []
        self.lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _reply(self, code: int, obj: dict) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/v1/models":
                    with parent.lock:
                        parent.events.append(("models", "", hook._mr_lock_active()))
                    self._reply(200, {"data": [{"id": m} for m in parent.models]})
                    return
                self._reply(404, {"error": "not found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                locked = hook._mr_lock_active()
                if self.path == "/v1/embeddings":
                    with parent.lock:
                        parent.events.append(("embed", payload["model"], locked))
                        parent.embed_inputs.extend(payload["input"])
                    self._reply(200, {"data": [{"index": i, "embedding": v} for i, v in enumerate(parent.embed_fn(payload["input"]))]})
                    return
                if self.path == "/v1/chat/completions":
                    with parent.lock:
                        parent.events.append(("chat", payload["model"], locked))
                        parent.chat_payloads.append(payload)
                    self._reply(200, {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(parent.chat_fn(payload))}}]})
                    return
                self._reply(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}/v1"

    def __enter__(self) -> "_MockServer":
        self.thread.start()
        return self

    def __exit__(self, *args) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _run(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = loop.main(args)
    return rc, out.getvalue(), err.getvalue()


class TestLocalRecallLoop(unittest.TestCase):
    def test_budget_and_lf(self) -> None:
        raw = (PLUGINS_ROOT / "scripts" / "local_recall_loop.py").read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertLess(len(raw.decode("utf-8").splitlines()), 200)

    def test_guardrails_before_embeddings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f = td / "a.md"
            f.write_text("## S\nhello\n", encoding="utf-8")
            base = ["--inputs", str(f), "--goal", "g", "--model", "qwen3.5-9b", "--out", str(td / "out.jsonl"), "--cache-dir", str(td / "c")]
            rc, _, err = _run([*base, "--sub-queries", "q1"])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_EMBED_MODEL_REQUIRED]", err)
            rc, _, err = _run([*base, "--sub-queries", "q1", "--embed-model", "qwen3.5-9b"])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_INVALID_EMBED_MODEL]", err)
            rc, _, err = _run([*base, "--sub-queries", " | ", "--embed-model", "qwen3-embed-4b"])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_SUBQUERIES_REQUIRED]", err)
            with _MockServer(["qwen3-embed-4b", "qwen3.5-9b"], lambda xs: [[1.0, 0.0]] * len(xs), lambda p: {"items": []}) as srv:
                rc, _, err = _run([*base, "--sub-queries", "q1", "--embed-model", "qwen3-embed-4b", "--escalate-model", "missing-9b", "--endpoint", srv.endpoint])
                self.assertEqual(rc, 2)
                self.assertIn("[BLOCKED_MODEL_NOT_FOUND]", err)
                self.assertEqual([e[0] for e in srv.events], ["models"])

    def test_monotonic_union_custom_schema_and_verbatim_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            doc = td / "spec.md"
            doc.write_text(
                "## Stackup\nUSB 90 ohm\n四层板叠层 1.6mm\n"
                "## Rail\nVDD 3.3V\n"
                "## Lunch\nsoup and rice\n",
                encoding="utf-8",
            )
            sp = td / "schema.json"
            sp.write_text(json.dumps({"type": "object", "required": ["lines", "val"], "properties": {"lines": {"type": "string"}, "val": {"type": "string"}}}), encoding="utf-8")

            def embed_fn(texts: list[str]) -> list[list[float]]:
                out = []
                for t in texts:
                    if t == f"Instruct: {loop.INSTRUCT}\nQuery: voltage":
                        out.append([1.0, 0.0, 0.0])
                    elif t == f"Instruct: {loop.INSTRUCT}\nQuery: stackup":
                        out.append([0.0, 1.0, 0.0])
                    elif "四层板叠层" in t:
                        out.append([0.0, 0.47, 0.882666])
                    elif "VDD 3.3V" in t:
                        out.append([0.85, 0.0, 0.526783])
                    else:
                        out.append([0.26, 0.20, 0.944669])
                return out

            def chat_fn(payload: dict) -> dict:
                txt = payload["messages"][1]["content"]
                if "Extract ALL items" in txt and "四层板叠层" in txt:
                    return {"items": [{"lines": "L3", "val": "4 layers 1.6mm"}]}
                if "Extract ALL items" in txt and "VDD 3.3V" in txt:
                    return {"items": [{"lines": "L5", "val": "3.3V"}]}
                return {"items": [{"lines": "L2", "val": "90 ohm"}]}

            out_p = td / "out.jsonl"
            with _MockServer(["qwen3-embed-4b", "qwen3.5-9b"], embed_fn, chat_fn) as srv:
                rc, stdout, err = _run([
                    "--inputs", str(doc), "--goal", "extract", "--sub-queries", "voltage|stackup",
                    "--schema", str(sp), "--model", "qwen3.5-9b", "--embed-model", "qwen3-embed-4b",
                    "--endpoint", srv.endpoint, "--out", str(out_p), "--cache-dir", str(td / "c"),
                ])
                self.assertEqual(rc, 0, err)
                self.assertTrue(all(ev[2] for ev in srv.events), srv.events)
                self.assertEqual([(e[0], e[1]) for e in srv.events], [
                    ("models", ""),
                    ("embed", "qwen3-embed-4b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                ])
                self.assertTrue(all("soup and rice" not in p["messages"][1]["content"] for p in srv.chat_payloads[1:]))
            self.assertFalse(hook._mr_lock_active())
            self.assertIn("phase_c_checked=2 phase_c_recovered=2 records=3", stdout)
            rows = [json.loads(ln) for ln in out_p.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([(r["lines"], r["val"], r["source"]) for r in rows], [
                ("L2", "90 ohm", "USB 90 ohm"),
                ("L3", "4 layers 1.6mm", "四层板叠层 1.6mm"),
                ("L5", "3.3V", "VDD 3.3V"),
            ])

    def test_overlapping_non_md_chunking_fences_and_embed_validation(self) -> None:
        md_txt = "## Sec A\nline\x0cmore\n```python\n# not a heading\nx = 1\n```\n~~~\n## also not heading\n~~~\n## Sec B\ntail\n"
        self.assertEqual([(s["start_line"], s["end_line"]) for s in loop._split_sections([("f.md", md_txt)], 5000, 5)], [(1, 9), (10, 11)])
        raw_log = "# generated comment\n" + "\n".join(f"R{i},10k" for i in range(1, 45)) + "\n"
        self.assertEqual([(s["start_line"], s["end_line"]) for s in loop._split_sections([("bom.csv", raw_log)], 5000, 5)], [(1, 20), (16, 35), (31, 45)])
        self.assertEqual([(s["start_line"], s["end_line"]) for s in loop._split_sections([("raw.log", raw_log)], 5000, 0)], [(1, 20), (21, 40), (41, 45)])
        for bad_data in (
            [{"index": 0, "embedding": [1.0, 0.0]}, {"index": 0, "embedding": [1.0, 0.0]}],
            [{"index": 0, "embedding": [1.0, 0.0]}, {"index": 1, "embedding": [1.0]}],
            [{"index": 0, "embedding": [float("nan"), 0.0]}, {"index": 1, "embedding": [1.0, 0.0]}],
            [{"index": 0, "embedding": [0.0, 0.0]}, {"index": 1, "embedding": [1.0, 0.0]}],
        ):
            with mock.patch.object(loop.mr, "_http_json", return_value=(200, json.dumps({"data": bad_data}))):
                with self.assertRaises(loop.mr.BlockedError) as cm:
                    loop._embed_batches("http://127.0.0.1:1/v1", "emb", ["a", "b"], 5.0)
                self.assertEqual(cm.exception.code, "[BLOCKED_EMBED_ERROR]")


if __name__ == "__main__":
    unittest.main()
