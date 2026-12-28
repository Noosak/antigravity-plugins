#!/usr/bin/env python3
"""CPU-offline unit tests for scripts/local_recall_loop.py."""
from __future__ import annotations

import io
import json
import re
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
        p = PLUGINS_ROOT / "scripts" / "local_recall_loop.py"
        raw = p.read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertLess(len(raw.decode("utf-8").splitlines()), 200)

    def test_guardrails_before_embeddings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            f = td / "a.md"
            f.write_text("## S\nhello\n", encoding="utf-8")
            base = ["--inputs", str(f), "--goal", "g", "--model", "qwen3.5-4b", "--out", str(td / "out.md"), "--cache-dir", str(td / "c")]
            rc, _, err = _run([*base, "--sub-queries", "q1"])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_EMBED_MODEL_REQUIRED]", err)
            rc, _, err = _run([*base, "--sub-queries", "q1", "--embed-model", "qwen3.5-4b"])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_INVALID_EMBED_MODEL]", err)
            rc, _, err = _run([*base, "--sub-queries", " | ", "--embed-model", "qwen3-embed-4b"])
            self.assertEqual(rc, 2)
            self.assertIn("[BLOCKED_SUBQUERIES_REQUIRED]", err)
            with _MockServer(["qwen3-embed-4b", "qwen3.5-4b"], lambda xs: [[1.0, 0.0]] * len(xs), lambda p: {"items": []}) as srv:
                rc, _, err = _run([*base, "--sub-queries", "q1", "--embed-model", "qwen3-embed-4b", "--escalate-model", "missing-9b", "--endpoint", srv.endpoint])
                self.assertEqual(rc, 2)
                self.assertIn("[BLOCKED_MODEL_NOT_FOUND]", err)
                self.assertEqual([e[0] for e in srv.events], ["models"])

    def test_three_phase_order_lock_and_zero_cloud_spillover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            doc = td / "spec.md"
            doc.write_text(
                "## Voltage\nVDD 3.3V\n"
                "## Stackup\n4-layer FR4 1.6mm\n"
                "## Noise\nmentions stackup in passing\n"
                "## Lunch\nsoup and rice\n",
                encoding="utf-8",
            )

            def embed_fn(texts: list[str]) -> list[list[float]]:
                out = []
                for t in texts:
                    if t.startswith("Instruct:"):
                        out.append([1.0, 0.0])
                    elif "VDD 3.3V" in t:
                        out.append([0.98, 0.2])
                    elif "4-layer FR4" in t:
                        out.append([0.95, 0.31])
                    elif "mentions stackup" in t:
                        out.append([0.80, 0.60])
                    else:
                        out.append([0.05, 0.99])
                return out

            def chat_fn(payload: dict) -> dict:
                txt = payload["messages"][1]["content"]
                if payload["model"] == "qwen3.5-4b":
                    return {"items": [{"dimension": "limit", "entity": "VDD", "constraint": "max_v", "value": "3.3V", "severity": "hard_limit", "quote": "VDD 3.3V", "lines": "L2"}]}
                if "4-layer FR4" in txt:
                    return {"items": [{"dimension": "config", "entity": "PCB", "constraint": "stackup", "value": "4-layer 1.6mm", "severity": "hard_limit", "quote": "4-layer FR4 1.6mm", "lines": "L4"}]}
                return {"items": []}

            out_p = td / "report.md"
            with _MockServer(["qwen3-embed-4b", "qwen3.5-4b", "qwen3.5-9b"], embed_fn, chat_fn) as srv:
                rc, stdout, err = _run([
                    "--inputs", str(doc), "--goal", "extract limits", "--sub-queries", "voltage|stackup",
                    "--model", "qwen3.5-4b", "--escalate-model", "qwen3.5-9b",
                    "--embed-model", "qwen3-embed-4b", "--embed-threshold", "0.55",
                    "--temperature", "0.6", "--presence-penalty", "0.5",
                    "--endpoint", srv.endpoint, "--out", str(out_p), "--cache-dir", str(td / "c"),
                ])
                self.assertEqual(rc, 0, err)
                self.assertTrue(all(p["temperature"] == 0.6 and p["presence_penalty"] == 0.5 for p in srv.chat_payloads))
                self.assertTrue(all(ev[2] for ev in srv.events), srv.events)
                seq = [(ev[0], ev[1]) for ev in srv.events]
                self.assertEqual(seq, [
                    ("models", ""),
                    ("embed", "qwen3-embed-4b"),
                    ("chat", "qwen3.5-4b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                ])
                sec_embeds = [t for t in srv.embed_inputs if not t.startswith("Instruct:")]
                self.assertTrue(sec_embeds)
                self.assertTrue(all(re.search(r"(?m)^L\d+: ", t) is None for t in sec_embeds), sec_embeds)
                self.assertTrue(all("soup and rice" not in p["messages"][1]["content"] for p in srv.chat_payloads[1:]))
            self.assertFalse(hook._mr_lock_active())
            self.assertIn("phase_c_checked=6 phase_c_recovered=1", stdout)
            md = out_p.read_text(encoding="utf-8")
            self.assertIn("VDD", md)
            self.assertIn("4-layer 1.6mm", md)
            self.assertNotIn("Recall Audit", md)
            self.assertNotIn("mentions stackup", md)

    def test_single_tier_9b_default_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            doc = td / "spec.md"
            doc.write_text(
                "## Stackup\nUSB 90 ohm\n4-layer FR4 1.6mm\n"
                "## Rail\nVDD 3.3V\n"
                "## Lunch\nsoup and rice\n",
                encoding="utf-8",
            )

            def embed_fn(texts: list[str]) -> list[list[float]]:
                out = []
                for t in texts:
                    if t == f"Instruct: {loop.INSTRUCT}\nQuery: voltage":
                        out.append([1.0, 0.0, 0.0])
                    elif t == f"Instruct: {loop.INSTRUCT}\nQuery: stackup":
                        out.append([0.0, 1.0, 0.0])
                    elif t == "max voltage":
                        out.append([0.9, 0.0, 0.43589])
                    elif t == "dma alignment":
                        out.append([0.0, 0.0, 1.0])
                    elif "4-layer FR4" in t:
                        out.append([0.0, 0.47, 0.882666])
                    elif "VDD 3.3V" in t:
                        out.append([0.85, 0.0, 0.526783])
                    else:
                        out.append([0.26, 0.20, 0.944669])
                return out

            def chat_fn(payload: dict) -> dict:
                txt = payload["messages"][1]["content"]
                if "Extract ALL specs" in txt and "4-layer FR4" in txt:
                    return {"items": [{"dimension": "config", "entity": "PCB", "constraint": "stackup", "value": "4-layer 1.6mm", "severity": "info", "quote": "4-layer FR4 1.6mm", "lines": "L3"}]}
                if "Extract ALL specs" in txt and "VDD 3.3V" in txt:
                    return {"items": [{"dimension": "limit", "entity": "VDD", "constraint": "max_voltage", "value": "3.3V", "severity": "hard_limit", "quote": "VDD 3.3V", "lines": "L5"}]}
                return {"items": [{"dimension": "config", "entity": "USB", "constraint": "impedance", "value": "90 ohm", "severity": "info", "quote": "USB 90 ohm", "lines": "L2"}]}

            out_p = td / "report_9b.md"
            with _MockServer(["qwen3-embed-4b", "qwen3.5-9b"], embed_fn, chat_fn) as srv:
                rc, stdout, err = _run([
                    "--inputs", str(doc), "--goal", "extract limits", "--sub-queries", "voltage|stackup",
                    "--keys", "max_voltage,dma_alignment",
                    "--model", "qwen3.5-9b", "--embed-model", "qwen3-embed-4b",
                    "--endpoint", srv.endpoint, "--out", str(out_p), "--cache-dir", str(td / "c"),
                ])
                self.assertEqual(rc, 0, err)
                self.assertEqual([(e[0], e[1]) for e in srv.events], [
                    ("models", ""),
                    ("embed", "qwen3-embed-4b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                    ("chat", "qwen3.5-9b"),
                ])
                stack_prompt = srv.chat_payloads[1]["messages"][1]["content"]
                self.assertNotIn("(context:", stack_prompt)
                self.assertNotIn("Canonical constraint keys", stack_prompt)
                volt_prompt = srv.chat_payloads[2]["messages"][1]["content"]
                self.assertNotIn("(context:", volt_prompt)
                self.assertIn("Canonical constraint keys (use ONLY when semantically matching): max_voltage", volt_prompt)
                self.assertNotIn("dma_alignment", volt_prompt)
                self.assertTrue(all("soup and rice" not in p["messages"][1]["content"] for p in srv.chat_payloads[1:]))
                sec_embeds = [t for t in srv.embed_inputs if not t.startswith("Instruct:")]
                self.assertTrue(all(re.search(r"(?m)^L\d+: ", t) is None for t in sec_embeds), sec_embeds)
            self.assertIn("phase_c_checked=2 phase_c_recovered=2", stdout)
            md = out_p.read_text(encoding="utf-8")
            self.assertIn("USB", md)
            self.assertIn("4-layer 1.6mm", md)
            self.assertNotIn("Recall Audit", md)

    def test_plain_text_20_line_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "raw.log"
            fp.write_text("\n".join(f"log line {i}" for i in range(1, 46)) + "\n", encoding="utf-8")
            secs = loop._split_sections([(fp.name, fp.read_text(encoding="utf-8"))], window_chars=5000)
            self.assertEqual([(s["start_line"], s["end_line"]) for s in secs], [(1, 20), (21, 40), (41, 45)])

    def test_fences_formfeed_ckeys_embed_validation_and_header(self) -> None:
        md_txt = "## Sec A\nline\x0cmore\n```python\n# not a heading\nx = 1\n```\n~~~\n## also not heading\n~~~\n## Sec B\ntail\n"
        secs = loop._split_sections([("f.md", md_txt)], window_chars=5000)
        self.assertEqual([(s["start_line"], s["end_line"]) for s in secs], [(1, 9), (10, 11)])
        csv_txt = "# generated by KiCad\n" + "\n".join(f"R{i},10k" for i in range(1, 45)) + "\n"
        csv_secs = loop._split_sections([("bom.csv", csv_txt)], window_chars=5000)
        self.assertEqual([(s["start_line"], s["end_line"]) for s in csv_secs], [(1, 20), (21, 40), (41, 45)])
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
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            doc = td / "hdr.md"
            doc.write_text("## 供电\nVDD 3.3V\n", encoding="utf-8")
            out_p = td / "hdr_out.md"
            def emb_fn(texts: list[str]) -> list[list[float]]:
                out = []
                for t in texts:
                    if t == f"Instruct: {loop.INSTRUCT}\nQuery: 供电上限" or "VDD 3.3V" in t:
                        out.append([0.95, 0.0, 0.31225])
                    elif t == "max voltage":
                        out.append([0.9, 0.0, 0.43589])
                    else:
                        out.append([0.0, 0.0, 1.0])
                return out
            def chat_fn(payload: dict) -> dict:
                if "Extract ALL specs" in payload["messages"][1]["content"]:
                    return {"items": [{"lines": "L2", "quote": "VDD 3.3V", "entity": "VDD", "constraint": "max_voltage", "value": "3.3V", "dimension": "limit", "severity": "hard_limit"}]}
                return {"items": []}
            with _MockServer(["qwen3-embed-4b", "qwen3.5-9b"], emb_fn, chat_fn) as srv:
                rc, stdout, err = _run(["--inputs", str(doc), "--goal", "g", "--sub-queries", "供电上限", "--keys", "max_voltage,dma_alignment", "--model", "qwen3.5-9b", "--embed-model", "qwen3-embed-4b", "--endpoint", srv.endpoint, "--out", str(out_p), "--cache-dir", str(td / "c")])
                self.assertEqual(rc, 0, err)
                c_prompt = srv.chat_payloads[1]["messages"][1]["content"]
                self.assertIn("Canonical constraint keys (use ONLY when semantically matching): max_voltage", c_prompt)
                self.assertNotIn("dma_alignment", c_prompt)
            md = out_p.read_text(encoding="utf-8")
            self.assertIn("Windows: 2 | Relevant: 1 | Pruned NONE: 1", md)
            self.assertIn("phase_c_checked=1 phase_c_recovered=1", stdout)


if __name__ == "__main__":
    unittest.main()
