#!/usr/bin/env python3
"""Offline unit tests for `scripts/skill_recall_hook.py`."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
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
                out2b = hook.process_payload({**base, "initialNumSteps": 25})
                self.assertEqual(out2b, {})
                out3 = hook.process_payload({**base, "initialNumSteps": 36})
                self.assertIn("injectSteps", out3)

    def test_trigger_b_drift_refresh_on_followup_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "scratch" / ".recall_hook_state.json"
            sp.parent.mkdir(parents=True)
            sp.write_text(json.dumps({"c5": {"last_step": 15, "skills": {"p/debug-probe-protocols": 0}}}), encoding="utf-8")
            p = {"conversationId": "c5", "artifactDirectoryPath": td, "invocationNum": 4, "initialNumSteps": 41, "lastUserInput": "Fix JTAG-DP STICKYERR W1C 0x32"}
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
            self.assertEqual(repos, [child.resolve()])
            p = {"conversationId": "c8", "artifactDirectoryPath": td, "cwd": str(ws), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": ""}
            fake_diff = "diff --git a/src/lib.rs b/src/lib.rs\n@@ -1 +1 @@\n+// x\n+let tok = 1;\n"
            captured: dict = {}

            def spy_lex(chunks, qtext, **kw):
                captured["allowed"] = kw.get("allowed_signals")
                captured["qtext"] = qtext
                return []

            with (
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

    def test_clean_repo_never_calls_gpu_embed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "clean_repo"
            (repo / ".git").mkdir(parents=True)
            p = {"conversationId": "c9", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "General architecture question here"}
            with (
                mock.patch.object(sr, "read_git_diff_raw", return_value=""),
                mock.patch.object(sr, "detect_embed_model", side_effect=AssertionError("clean repo must never wake GPU")),
                mock.patch.object(sr, "embed_texts", side_effect=AssertionError("clean repo must never wake GPU")),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload(p)
            self.assertEqual(out, {})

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
                mock.patch.object(sr, "read_git_diff_raw", return_value=""),
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
                mock.patch.object(sr, "rank_lexical_only", side_effect=spy_lex),
            ):
                hook.process_payload(p)
            self.assertIn("esp-idf", seen["allowed"])

    def test_design_anchor_injected_on_compaction_and_drift_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            anchor = Path(td) / "scratch" / ".task_anchor.md"
            anchor.parent.mkdir(parents=True)
            anchor.write_text(
                "Problem: fix USB bulk STALL recovery without dropping ZLP\n"
                "Ruled-Out: polling sleep loop; global mutex\n"
                "Active Pivot: drain pending TX URBs before endpoint reset\n",
                encoding="utf-8",
            )
            with (
                mock.patch.object(sr, "detect_embed_model", side_effect=AssertionError("no GPU on clean repo")),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                # Turn 0 (clean start, no skill hits): no anchor yet, records initial step baseline
                out0 = hook.process_payload({"conversationId": "da1", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "General planning discussion here"})
                self.assertEqual(out0, {})
                # Turn 1 (step=12, no hits): advances max_step without triggering anchor
                out1 = hook.process_payload({"conversationId": "da1", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 12, "lastUserInput": "Another general discussion turn"})
                self.assertEqual(out1, {})
                # Compaction (step=2 < max_step=12), even on short reply: injects [Design Anchor]
                out_c = hook.process_payload({"conversationId": "da1", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 2, "lastUserInput": "继续"})
                msg_c = out_c["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertLessEqual(len(msg_c.encode("utf-8")), hook.MAX_MSG_BYTES)
                self.assertIn("[Design Anchor]", msg_c)
                self.assertIn("Active Pivot: drain pending TX URBs", msg_c)
                # Drift (step=28, 28 - 2 >= 25) with lexical hit: combines anchor + pitfall within 500 B
                out_d = hook.process_payload({"conversationId": "da1", "artifactDirectoryPath": td, "invocationNum": 3, "initialNumSteps": 28, "lastUserInput": "Clear JTAG-DP STICKYERR W1C 0x32"})
                msg_d = out_d["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertLessEqual(len(msg_d.encode("utf-8")), hook.MAX_MSG_BYTES)
                self.assertIn("[Design Anchor]", msg_d)
                self.assertIn("[Skill Recall | OFFLINE-LEXICAL]", msg_d)
                self.assertIn("p/debug-probe-protocols:L18", msg_d)

    def test_branch_commits_trigger_diff_recall_even_with_clean_working_tree(self) -> None:
        def git(repo: Path, *args: str) -> None:
            r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"git {args} failed: {r.stderr}")

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            git(repo, "init", "-b", "main")
            git(repo, "config", "user.email", "t@example.com")
            git(repo, "config", "user.name", "T")
            (repo / "probe.c").write_text("int clear_err(void) { return 0; }\n", encoding="utf-8")
            git(repo, "add", "probe.c")
            git(repo, "commit", "-m", "init")
            git(repo, "switch", "-c", "feat/jtag-w1c")
            (repo / "probe.c").write_text("int clear_err(void) { return 0x32; }\n", encoding="utf-8")
            git(repo, "add", "probe.c")
            git(repo, "commit", "-m", "w1c stickyerr")

            chunks = _sample_chunks()
            vecs = [[1.0, 0.0], [0.0, 1.0], [0.2, 0.8], [0.1, 0.9]]
            p = {"conversationId": "br1", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Check JTAG-DP STICKYERR clear path"}
            real_base_sha = sr._branch_base_sha
            with (
                mock.patch.object(sr, "_branch_base_sha", wraps=real_base_sha) as spy_base,
                mock.patch.object(sr, "detect_embed_model", return_value="mock-embed"),
                mock.patch.object(sr, "_load_cache", return_value=("mock-embed", 2, {}, chunks, vecs)),
                mock.patch.object(sr, "embed_texts", return_value=[[1.0, 0.0], [1.0, 0.0]]),
            ):
                out = hook.process_payload(p)
            self.assertEqual(spy_base.call_count, 1)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[Skill Recall | SEMANTIC]", msg)
            self.assertIn("p/debug-probe-protocols:L18", msg)

    def test_protocol_debug_query_not_hijacked_by_systems_architecture(self) -> None:
        chunks = _sample_chunks() + [
            {"file": "a/skills/systems-architecture/SKILL.md", "source": "a/systems-architecture:L10", "heading": "Boundary", "text": "系统架构分层、模块状态机与边界设计规则。"},
            {"file": "p/skills/usb-protocol-debug/SKILL.md", "source": "p/usb-protocol-debug:L22", "heading": "USB 驱动复位中断丢包", "text": "排查 USB 驱动复位中断丢包问题时先核对端点状态与 ZLP 边界。"},
        ]
        with tempfile.TemporaryDirectory() as td:
            p = {"conversationId": "noh1", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "排查 USB 驱动复位中断丢包问题"}
            with (
                mock.patch.object(sr, "detect_embed_model", side_effect=AssertionError("no GPU on clean repo")),
                mock.patch.object(sr, "load_chunks_offline", return_value=chunks),
            ):
                out = hook.process_payload(p)
            self.assertIn("injectSteps", out)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[Skill Recall | OFFLINE-LEXICAL]", msg)
            self.assertIn("p/usb-protocol-debug:L22", msg)
            self.assertNotIn("[Design Core]", msg)
            self.assertNotIn("systems-architecture", msg)

    def test_single_turn_compaction_and_short_reply_preserves_diff_recall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            anchor = Path(td) / "scratch" / ".task_anchor.md"
            anchor.parent.mkdir(parents=True)
            anchor.write_text("Problem: preserve diff focus on short replies\n", encoding="utf-8")
            repo = Path(td) / "repo"
            (repo / ".git").mkdir(parents=True)
            fake_diff = "diff --git a/src/probe.c b/src/probe.c\n@@ -1 +1 @@\n+write_dp_ctrl(0x32);\n"
            chunks = _sample_chunks()
            vecs = [[1.0, 0.0], [0.0, 1.0], [0.2, 0.8], [0.1, 0.9]]
            seen_embeds: list[list[str]] = []

            def spy_embed(texts, model, timeout_s):
                seen_embeds.append(list(texts))
                return [[1.0, 0.0] for _ in texts]

            # Turn 0 initializes last_step=0, max_step=0
            with (
                mock.patch.object(sr, "read_git_diff_raw", return_value=""),
                mock.patch.object(sr, "load_chunks_offline", return_value=chunks),
            ):
                hook.process_payload({"conversationId": "sc1", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "General setup discussion here"})
            # Single-turn follow-up inv=5, step=18 must fast-exit without _run_recall, yet advance max_step to 18
            with mock.patch.object(hook, "_run_recall", side_effect=AssertionError("must fast-exit")):
                self.assertEqual(hook.process_payload({"conversationId": "sc1", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 5, "initialNumSteps": 18, "lastUserInput": "General setup discussion here"}), {})
            # Compaction to step=2 with short reply "继续" and active branch diff:
            # must trigger [Design Anchor] AND embed ONLY diff_q (not short noise "继续")
            with (
                mock.patch.object(sr, "read_git_diff_raw", return_value=fake_diff),
                mock.patch.object(sr, "detect_embed_model", return_value="mock-embed"),
                mock.patch.object(sr, "_load_cache", return_value=("mock-embed", 2, {}, chunks, vecs)),
                mock.patch.object(sr, "embed_texts", side_effect=spy_embed),
            ):
                out = hook.process_payload({"conversationId": "sc1", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 0, "initialNumSteps": 2, "lastUserInput": "继续"})
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("[Design Anchor]", msg)
            self.assertIn("[Skill Recall | SEMANTIC]", msg)
            self.assertEqual(len(seen_embeds), 1)
            self.assertEqual(len(seen_embeds[0]), 1)
            self.assertIn("src/probe.c", seen_embeds[0][0])
            self.assertNotIn("继续", seen_embeds[0][0])

    def test_force_offline_env_skips_gpu_even_with_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / ".git").mkdir(parents=True)
            fake_diff = "diff --git a/probe.c b/probe.c\n@@ -1 +1 @@\n+write_dp_ctrl(0x32);\n"
            p = {"conversationId": "c_force_off", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Clear JTAG-DP STICKYERR W1C 0x32"}
            with (
                mock.patch.dict(os.environ, {"SKILL_RECALL_FORCE_OFFLINE": "1"}),
                mock.patch.object(sr, "read_git_diff_raw", return_value=fake_diff),
                mock.patch.object(sr, "detect_embed_model", side_effect=AssertionError("must not call LM Studio when forced offline")),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload(p)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("OFFLINE-LEXICAL", msg)
            self.assertIn("debug-probe-protocols:L18", msg)

    def test_bilingual_long_anchor_keeps_all_four_lines_and_semantic_filters_stale_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            anchor = Path(td) / "scratch" / ".task_anchor.md"
            anchor.parent.mkdir(parents=True)
            anchor.write_text(
                "# Active Anchor\n"
                "  #42 Owner: 唯一权威目标总线状态模块与底层驱动接口所有权收敛边界说明\n"
                "- Delete: 删除冗余影子布尔位与跨层事后对账同步函数及遗留兼容垫片\n"
                "- Converge: 电平触发停机排空释放不变量并对称恢复共享外设引脚\n"
                "- Falsify: cargo test -p wdap-core teardown_drain_gate\n",
                encoding="utf-8",
            )
            block = hook._load_design_anchor({"artifactDirectoryPath": td})
            self.assertLessEqual(len(block.encode("utf-8")), 340)
            for tag in ("#42 Owner:", "Delete:", "Converge:", "Falsify:"):
                self.assertIn(tag, block, block)

            repo = Path(td) / "repo"
            (repo / ".git").mkdir(parents=True)
            fake_diff = "diff --git a/src/probe.c b/src/probe.c\n@@ -1 +1 @@\n+write_dp_ctrl(0x32);\n"
            stale_chunks = [{"file": "architecture-review/skills/blast-radius/SKILL.md", "source": "architecture-review/blast-radius:L1", "heading": "Excluded", "text": "stale excluded blast radius chunk"}]
            stale_hashes = {"architecture-review/skills/blast-radius/SKILL.md": "deadbeef"}
            with (
                mock.patch.object(sr, "read_git_diff_raw", return_value=fake_diff),
                mock.patch.object(sr, "detect_embed_model", return_value="mock-embed"),
                mock.patch.object(sr, "_load_cache", return_value=("mock-embed", 2, stale_hashes, stale_chunks, [[1.0, 0.0]])),
                mock.patch.object(sr, "embed_texts", side_effect=AssertionError("stale semantic cache must fall back without embedding")),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload({"conversationId": "c_stale_sem", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 0, "initialNumSteps": 0, "lastUserInput": "Clear JTAG-DP STICKYERR W1C 0x32"})
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("OFFLINE-LEXICAL", msg)
            self.assertNotIn("blast-radius", msg)

    def test_four_line_anchor_not_truncated_at_line_2_and_drift_merges_diff_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            anchor = Path(td) / "scratch" / ".task_anchor.md"
            anchor.parent.mkdir(parents=True)
            anchor.write_text(
                "# Task Anchor\n"
                "- Owner: single authoritative module owning transport state\n"
                "- Delete: remove shadow boolean flags and sync helpers\n"
                "- Converge: level-triggered drain before release invariant\n"
                "- Falsify: real-seam fail-before test and native gate\n",
                encoding="utf-8",
            )
            sp = Path(td) / "scratch" / ".recall_hook_state.json"
            sp.write_text(json.dumps({"c_4l": {"last_step": 30, "max_step": 30, "skills": {}}}), encoding="utf-8")
            with (
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
            ):
                out = hook.process_payload({"conversationId": "c_4l", "artifactDirectoryPath": td, "invocationNum": 0, "initialNumSteps": 2, "lastUserInput": "继续"})
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(msg.encode("utf-8")), hook.MAX_MSG_BYTES)
            self.assertIn("Converge:", msg)
            self.assertIn("Falsify:", msg)

            repo = Path(td) / "repo"
            (repo / ".git").mkdir(parents=True)
            fake_diff = "diff --git a/src/bus.c b/src/bus.c\n@@ -1 +1 @@\n+invoke_special_hunk_symbol();\n"
            seen: dict = {}

            def spy_lex(chunks, qtext, **kw):
                seen["qtext"] = qtext
                return []

            sp.write_text(json.dumps({"c_dr": {"last_step": 0, "max_step": 25, "skills": {}}}), encoding="utf-8")
            with (
                mock.patch.object(sr, "read_git_diff_raw", return_value=fake_diff),
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=_sample_chunks()),
                mock.patch.object(sr, "rank_lexical_only", side_effect=spy_lex),
            ):
                hook.process_payload({"conversationId": "c_dr", "artifactDirectoryPath": td, "cwd": str(repo), "invocationNum": 3, "initialNumSteps": 26, "lastUserInput": "Investigate bus transition issue"})
            self.assertIn("invoke_special_hunk_symbol", seen.get("qtext", ""))

    def test_discover_repos_walks_up_from_subdirectory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "host"
            sub = repo / "wireless-cmsis-dap" / "cli" / "src"
            (repo / ".git").mkdir(parents=True)
            sub.mkdir(parents=True)
            self.assertEqual(hook._discover_repos(sub), [repo.resolve()])

    def test_long_first_anchor_line_does_not_starve_remaining_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            anchor = Path(td) / "scratch" / ".task_anchor.md"
            anchor.parent.mkdir(parents=True)
            anchor.write_text(
                "- **Owner & Slice**: `wdap-core` (`window::{channel, channel::control, source_control}`) + workspace caller `wdap-host` (`session::client::exchange`).\n"
                "- **Contract**: `SlotState::Abandoned` is exclusively for wire-numbered slots (`slot.protocol_seq().is_some()`); unsequenced slots retire cleanly.\n"
                "- **Budgets / Boundaries**: Confined strictly to isolated host repository slice; zero edits to primary workspace or lower transport layers.\n"
                "- **Verification**: Fail-before real-seam tests (`wdap-core` channel & single-slot) + full host gate matrix and gate-auditor review.\n",
                encoding="utf-8",
            )
            block = hook._load_design_anchor({"artifactDirectoryPath": td})
            self.assertLessEqual(len(block.encode("utf-8")), 340)
            body_lines = block.splitlines()[1:]
            self.assertEqual(len(body_lines), 4, block)
            for ln in body_lines:
                self.assertGreaterEqual(len(ln.encode("utf-8")), 68, f"line starved: {ln!r}")
                self.assertFalse(ln.endswith("(`wd..."), ln)

    def test_consecutive_drift_rotates_deduped_skill_and_skips_narrow_stub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            anchor = Path(td) / "scratch" / ".task_anchor.md"
            anchor.parent.mkdir(parents=True)
            anchor.write_text(
                "- **Owner & Slice**: `wdap-core` (`window::{channel, channel::control, source_control}`) + workspace caller `wdap-host` (`session::client::exchange`).\n"
                "- **Contract**: `SlotState::Abandoned` is exclusively for wire-numbered slots (`slot.protocol_seq().is_some()`); unsequenced slots retire cleanly.\n"
                "- **Budgets / Boundaries**: Confined strictly to isolated host repository slice; zero edits to primary workspace or lower transport layers.\n"
                "- **Verification**: Fail-before real-seam tests (`wdap-core` channel & single-slot) + full host gate matrix and gate-auditor review.\n",
                encoding="utf-8",
            )
            chunks = _sample_chunks() + [
                {
                    "file": "p/skills/swd-jtag-recovery/SKILL.md",
                    "source": "p/swd-jtag-recovery:L9",
                    "heading": "Recovery",
                    "text": "Verify JTAG-DP STICKYERR W1C 0x32 status clear before retrying AP transfer.",
                }
            ]
            sp = Path(td) / "scratch" / ".recall_hook_state.json"
            sp.write_text(json.dumps({"c_rot": {"last_step": 0, "max_step": 0, "skills": {}}}), encoding="utf-8")
            q = "Clear JTAG-DP STICKYERR DP.CTRL/STAT W1C 0x32"
            with (
                mock.patch.object(sr, "detect_embed_model", return_value=None),
                mock.patch.object(sr, "load_chunks_offline", return_value=chunks),
            ):
                out_d1 = hook.process_payload({"conversationId": "c_rot", "artifactDirectoryPath": td, "invocationNum": 2, "initialNumSteps": 26, "lastUserInput": q})
                msg1 = out_d1["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertIn("[Design Anchor]", msg1)
                self.assertIn("p/debug-probe-protocols:L18", msg1)
                self.assertNotIn("p/swd-jtag-recovery:L9", msg1)
                out_d2 = hook.process_payload({"conversationId": "c_rot", "artifactDirectoryPath": td, "invocationNum": 5, "initialNumSteps": 51, "lastUserInput": q})
                msg2 = out_d2["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertIn("[Design Anchor]", msg2)
                self.assertIn("p/swd-jtag-recovery:L9", msg2)
                self.assertNotIn("p/debug-probe-protocols:L18", msg2)

            c_long = _sample_chunks()[0]
            self.assertEqual(hook._format_message("OFFLINE-LEXICAL", [(0.8, c_long)], max_bytes=33 + 45 + 28), "")
            c_short = {**c_long, "text": "Use W1C 0x32 on JTAG-DP."}
            short_msg = hook._format_message("OFFLINE-LEXICAL", [(0.8, c_short)], max_bytes=33 + 45 + 28)
            self.assertIn("Use W1C 0x32 on JTAG-DP.", short_msg)


if __name__ == "__main__":
    unittest.main()
