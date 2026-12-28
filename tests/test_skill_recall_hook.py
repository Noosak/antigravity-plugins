#!/usr/bin/env python3
"""Offline unit tests for `scripts/skill_recall_hook.py`."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import local_map_reduce as mr  # noqa: E402
import skill_recall as sr  # noqa: E402
import skill_recall_hook as hook  # noqa: E402


def _sample_chunks() -> list[dict]:
    return [
        {"file": "p/skills/debug-probe-protocols/SKILL.md", "source": "p/debug-probe-protocols:L18", "heading": "JTAG-DP W1C", "text": "Clear JTAG-DP STICKYERR via DP.CTRL/STAT W1C 0x32, distinct from SW-DP ABORT 0x1E."},
        {"file": "f/skills/smt-proof-z3/SKILL.md", "source": "f/smt-proof-z3:L17", "heading": "Alias Projection", "text": "Check narrowed-width alias projections for 64-bit software addresses targeting 32-bit hardware."},
        {"file": "s/skills/simulation-testing/SKILL.md", "source": "s/simulation-testing:L37", "heading": "External Samples", "text": "Pair synthetic unit tests with realistic external payloads, raw OS error codes, and full opcode validators."},
        {"file": "a/skills/common/SKILL.md", "source": "a/common:L1", "heading": "General", "text": "General engineering checklist note about error checks and state transitions."},
    ]


class TestSkillRecallHook(unittest.TestCase):
    def test_fast_exit_skips_skill_recall_on_followup_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "scratch" / ".recall_hook_state.json"
            sp.parent.mkdir(parents=True)
            sp.write_text(json.dumps({"c1": {"last_step": 0, "skills": {}}}), encoding="utf-8")
            payload = {"conversationId": "c1", "artifactDirectoryPath": td, "invocationNum": 1, "initialNumSteps": 5, "lastUserInput": "Fix JTAG-DP STICKYERR"}
            with mock.patch.object(hook, "_run_recall", side_effect=AssertionError("must fast-exit")):
                self.assertEqual(hook.process_payload(payload), {})

    def test_short_and_slash_inputs_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for txt in ("确定", "ok", "/compact", "/plan design"):
                p = {"conversationId": "c2", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": txt}
                with mock.patch.object(hook, "_run_recall", side_effect=AssertionError("must skip")):
                    self.assertEqual(hook.process_payload(p), {}, txt)

    def test_trigger_a_valid_protojson_and_byte_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            chunks = _sample_chunks()
            p = {"conversationId": "c3", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Fix JTAG-DP STICKYERR and ADIv6 SELECT1"}
            with (
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=chunks),
            ):
                out = hook.process_payload(p)
            self.assertEqual(list(out.keys()), ["injectSteps"])
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(msg.encode("utf-8")), 500)
            self.assertIn("[Skill Recall | OFFLINE-LEXICAL]", msg)
            self.assertIn("p/debug-probe-protocols:L18", msg)

    def test_18_step_dedup_suppresses_then_allows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            chunks = _sample_chunks()
            base = {"conversationId": "c4", "artifactDirectoryPath": td, "invocationNum": 0, "lastUserInput": "Fix JTAG-DP STICKYERR W1C 0x32"}
            with (
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=chunks),
            ):
                out1 = hook.process_payload({**base, "initialNumSteps": 0})
                self.assertIn("injectSteps", out1)
                out2 = hook.process_payload({**base, "initialNumSteps": 5})
                self.assertEqual(out2, {})
                out3 = hook.process_payload({**base, "initialNumSteps": 25})
                self.assertIn("injectSteps", out3)

    def test_trigger_b_drift_refresh_on_followup_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "scratch" / ".recall_hook_state.json"
            sp.parent.mkdir(parents=True)
            sp.write_text(json.dumps({"c5": {"last_step": 5, "skills": {"p/debug-probe-protocols": 5}}}), encoding="utf-8")
            p = {"conversationId": "c5", "artifactDirectoryPath": td, "invocationNum": 4, "initialNumSteps": 30, "lastUserInput": "Fix JTAG-DP STICKYERR W1C 0x32"}
            with (
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload(p)
            self.assertIn("p/debug-probe-protocols:L18", out["injectSteps"][0]["systemMessage"]["systemMessage"])

    def test_trigger_c_compaction_resets_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "scratch" / ".recall_hook_state.json"
            sp.parent.mkdir(parents=True)
            sp.write_text(json.dumps({"c6": {"last_step": 30, "skills": {"p/debug-probe-protocols": 29}}}), encoding="utf-8")
            p = {"conversationId": "c6", "artifactDirectoryPath": td, "invocationNum": 1, "initialNumSteps": 2, "lastUserInput": "Fix JTAG-DP STICKYERR W1C 0x32"}
            with (
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload(p)
            self.assertIn("p/debug-probe-protocols:L18", out["injectSteps"][0]["systemMessage"]["systemMessage"])
            saved = json.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(saved["c6"]["last_step"], 2)

    def test_offline_lexical_fallback_when_server_down(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = {"conversationId": "c7", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "narrowed-width alias projections 64-bit 32-bit"}
            with (
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload(p)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("OFFLINE-LEXICAL", msg)
            self.assertIn("f/smt-proof-z3:L17", msg)

    def test_multirepo_workspace_discovers_dirty_child_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            child = ws / "subrepo"
            (child / ".git").mkdir(parents=True)
            (child / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            repos = hook._discover_repos(ws)
            self.assertEqual(repos, [child])
            p = {"conversationId": "c8", "artifactDirectoryPath": td, "cwd": str(ws), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": ""}
            fake_diff = "diff --git a/src/lib.rs b/src/lib.rs\n@@ -1 +1 @@\n+// x\n+let tok = 1;\n"
            captured: dict = {}

            def spy_lex(chunks, qtext, **kw):
                captured["allowed"] = kw.get("allowed_signals")
                captured["qtext"] = qtext
                return []

            with (
                mock.patch.object(hook, "_has_tracked_diff", return_value=True),
                mock.patch.object(sr, "read_git_diff_raw", return_value=fake_diff),
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
                mock.patch.object(sr, "rank_lexical_only", side_effect=spy_lex),
            ):
                # Trigger via drift so empty user_q runs diff path
                sp = Path(td) / "scratch" / ".recall_hook_state.json"
                sp.parent.mkdir(parents=True)
                sp.write_text(json.dumps({"c8": {"last_step": 0, "skills": {}}}), encoding="utf-8")
                hook.process_payload({**p, "initialNumSteps": 26})
            self.assertIn("rust-crate", captured["allowed"])
            self.assertIn(".rs", captured["allowed"])
            self.assertIn("src/lib.rs", captured["qtext"])

    def test_malformed_stdin_fails_open(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", io.StringIO("{not-json")),
            mock.patch.object(sys, "stdout", buf),
        ):
            rc = hook.main()
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue(), "{}")

    def test_format_message_truncates_on_word_boundary(self) -> None:
        long_text = "Identify what to review across modules and contracts Optional (large diffs and long sessions documentation)"
        msg = hook._format_message("SEMANTIC", [(0.7, {"source": "a/core:L1", "heading": "H", "text": long_text * 5})])
        self.assertLessEqual(len(msg.encode("utf-8")), hook.MAX_MSG_BYTES)
        self.assertTrue(msg.endswith("..."), msg)
        body = msg.splitlines()[1]
        self.assertNotRegex(body, r" [A-Za-z]\.\.\.$")

    def test_text_only_uses_stricter_min_score(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            seen: dict = {}
            fake_cache = ("mock-m", 2, {}, _sample_chunks(), [[1.0, 0.0]] * 4)

            def spy_rank(qv, ch, vc, **kw):
                seen["min_score"] = kw.get("min_score")
                return []

            p = {"conversationId": "c9", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "General architecture question here"}
            with (
                mock.patch.object(sr, "detect_embed_model", return_value="mock-m"),
                mock.patch.object(sr, "_load_cache", return_value=fake_cache),
                mock.patch.object(sr, "embed_texts", return_value=[[1.0, 0.0]]),
                mock.patch.object(sr, "rank_top_k", side_effect=spy_rank),
            ):
                hook.process_payload(p)
            self.assertEqual(seen["min_score"], 0.52)

    def test_multirepo_clean_keeps_all_child_repo_fingerprints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            for name in ("a_repo", "b_repo", "c_repo"):
                (ws / name / ".git").mkdir(parents=True)
            (ws / "c_repo" / "sdkconfig").write_text("", encoding="utf-8")
            seen: dict = {}

            def spy_lex(chunks, qtext, **kw):
                seen["allowed"] = kw.get("allowed_signals")
                return []

            p = {"conversationId": "c10", "artifactDirectoryPath": td, "cwd": str(ws), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Inspect peripheral interrupt"}
            with (
                mock.patch.object(hook, "_has_tracked_diff", return_value=False),
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
                mock.patch.object(sr, "rank_lexical_only", side_effect=spy_lex),
            ):
                hook.process_payload(p)
            self.assertIn("esp-idf", seen["allowed"])

    def test_design_core_matches_cjk_3char_and_requires_two_signals(self) -> None:
        cfg = sr.load_recall_config(sr.PLUGINS_ROOT)["design_core"]
        m_sys = hook._match_design_core("设计一个新的多核异步消息队列与优雅停机释放机制，避免ABA和死锁", cfg, sr.PLUGINS_ROOT)
        self.assertEqual([s for _, s, _ in m_sys], ["systems-architecture", "formal-verification"])
        m_hw = hook._match_design_core("设计一块四层STM32加USB电源树和高速差分阻抗PCB布局约束", cfg, sr.PLUGINS_ROOT)
        self.assertEqual([s for _, s, _ in m_hw], ["hardware-architecture"])
        self.assertEqual(hook._match_design_core("那么 涉及到工程设计呢？", cfg, sr.PLUGINS_ROOT), [])
        self.assertEqual(hook._match_design_core("我的意思是 这个git本身就是知识路由 和一些工程设计的精炼核心文件", cfg, sr.PLUGINS_ROOT), [])

    def test_design_core_ascii_exact_word_blocks_substring_bleed(self) -> None:
        cfg = {"formal-verification": {"aba", "deadlock"}}
        self.assertEqual(hook._match_design_core("Update database schema migration", cfg, sr.PLUGINS_ROOT), [])

    def test_design_core_short_circuits_without_calling_embed_on_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = {
                "conversationId": "dc1", "artifactDirectoryPath": td,
                "invocationNum": 0, "initialNumSteps": 0,
                "lastUserInput": "设计一个新的多核异步消息队列与优雅停机释放机制，避免ABA和死锁",
            }
            with (
                mock.patch.object(sr, "detect_embed_model", side_effect=AssertionError("must not touch GPU/LM Studio")),
                mock.patch.object(sr, "embed_texts", side_effect=AssertionError("must not touch GPU/LM Studio")),
            ):
                out = hook.process_payload(p)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(msg.encode("utf-8")), 500)
            self.assertIn("[Design Core] Read full blueprint before designing:", msg)
            self.assertIn("systems-architecture/SKILL.md", msg)

    def test_design_core_dedup_and_compaction_retrigger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = {
                "conversationId": "dc2", "artifactDirectoryPath": td, "invocationNum": 0,
                "lastUserInput": "设计一块四层STM32加USB电源树和高速差分阻抗PCB布局约束",
            }
            with mock.patch.object(sr, "detect_embed_model", side_effect=AssertionError("no GPU")):
                out1 = hook.process_payload({**base, "initialNumSteps": 10})
                self.assertIn("[Design Core]", out1["injectSteps"][0]["systemMessage"]["systemMessage"])
                out2 = hook.process_payload({**base, "initialNumSteps": 15})
                self.assertEqual(out2, {})
                out3 = hook.process_payload({**base, "initialNumSteps": 2})  # compaction reset (2 < 10)
                self.assertIn("[Design Core]", out3["injectSteps"][0]["systemMessage"]["systemMessage"])

    def test_mr_lock_forces_offline_lexical(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = {"conversationId": "c_mr_lock", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Clear JTAG-DP STICKYERR W1C 0x32"}
            with (
                mr._mem_lock(),
                mock.patch.object(sr, "detect_embed_model", side_effect=AssertionError("must not call LM Studio while map-reduce lock is held")),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload(p)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("OFFLINE-LEXICAL", msg)
            self.assertIn("debug-probe-protocols:L18", msg)

    def test_hook_holds_shared_lock_across_http_and_allows_concurrent_hooks(self) -> None:
        import threading
        chunks = _sample_chunks()
        vecs = [[1.0, 0.0], [0.0, 1.0], [0.2, 0.8], [0.1, 0.9]]
        entered = threading.Event()
        release = threading.Event()
        observed_ex_during_http: list[bool] = []
        observed_sh_during_http: list[bool] = []

        def fake_embed(texts, model, timeout_s):
            with mr._gpu_lock(True, False) as got_ex:
                observed_ex_during_http.append(got_ex)
            with hook._try_shared_gpu_lock() as got_sh:
                observed_sh_during_http.append(got_sh)
            entered.set()
            release.wait(timeout=3.0)
            return [[1.0, 0.0] for _ in texts]

        with tempfile.TemporaryDirectory() as td:
            p1 = {"conversationId": "sh1", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Clear JTAG-DP STICKYERR W1C 0x32"}
            p2 = {"conversationId": "sh2", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Clear JTAG-DP STICKYERR W1C 0x32"}
            res: list[dict] = []
            with (
                mock.patch.object(sr, "detect_embed_model", return_value="mock-embed"),
                mock.patch.object(sr, "_load_cache", return_value=("mock-embed", 2, 1, chunks, vecs)),
                mock.patch.object(sr, "embed_texts", side_effect=fake_embed),
                mock.patch.object(sr, "load_chunks_offline", return_value=chunks),
            ):
                t1 = threading.Thread(target=lambda: res.append(hook.process_payload(p1)))
                t1.start()
                self.assertTrue(entered.wait(timeout=3.0))
                self.assertEqual(observed_ex_during_http, [False])
                self.assertEqual(observed_sh_during_http, [True])
                # Second hook can acquire shared lock simultaneously while first is in HTTP!
                with hook._try_shared_gpu_lock() as got_sh2:
                    self.assertTrue(got_sh2)
                release.set()
                t1.join(timeout=3.0)
                with mr._gpu_lock(True, False) as got_ex_after:
                    self.assertTrue(got_ex_after)
                out2 = hook.process_payload(p2)
            self.assertIn("SEMANTIC", res[0]["injectSteps"][0]["systemMessage"]["systemMessage"])
            self.assertIn("SEMANTIC", out2["injectSteps"][0]["systemMessage"]["systemMessage"])

    def test_chinese_design_prompt_triggers_design_core(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = {
                "conversationId": "c_zh_dc",
                "artifactDirectoryPath": td,
                "invocationNum": 0,
                "initialNumSteps": 0,
                "lastUserInput": "设计一个新的 WDAP 跨核状态机与内存池协议",
            }
            out = hook.process_payload(p)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[Design Core]", msg)
            self.assertIn("systems-architecture", msg)


if __name__ == "__main__":
    unittest.main()
