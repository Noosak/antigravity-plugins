#!/usr/bin/env python3
"""Offline unit tests for `scripts/skill_recall.py`."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import skill_recall as sr  # noqa: E402


class TestSkillRecall(unittest.TestCase):
    def test_discover_skips_disabled_plugins_and_extracts_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            en = root / "esp-idf" / "skills" / "esp-idf-dev"
            en.mkdir(parents=True)
            (root / "esp-idf" / "plugin.json").write_text(json.dumps({"name": "esp-idf", "disabled": False}), encoding="utf-8")
            (en / "SKILL.md").write_text(
                "---\nname: esp-idf-dev\n---\n# Guide\n## IRAM\n- Enable CONFIG_RMT_RX_ISR_CACHE_SAFE=y for RMT RX during flash writes.\n",
                encoding="utf-8",
            )
            dis = root / "rea-re" / "skills" / "re"
            dis.mkdir(parents=True)
            (root / "rea-re" / "plugin.json").write_text(json.dumps({"name": "rea-re", "disabled": True}), encoding="utf-8")
            (dis / "SKILL.md").write_text("# Disabled\n- Should never be indexed by skill_recall.\n", encoding="utf-8")

            files = sr.discover_skill_files(root)
            self.assertEqual(len(files), 1)
            chunks = sr.extract_chunks_from_file(files[0], root)
            self.assertEqual(len(chunks), 1)
            self.assertIn("CONFIG_RMT_RX_ISR_CACHE_SAFE", chunks[0]["text"])
            self.assertEqual(chunks[0]["heading"], "IRAM")

    def test_binary_cache_roundtrip_corrupt_recovery_and_cutoff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            chunks = [
                {"file": "a/SKILL.md", "source": "a/s:L1", "heading": "H", "text": "exact match chunk text"},
                {"file": "b/SKILL.md", "source": "b/s:L2", "heading": "H", "text": "orthogonal unrelated chunk"},
            ]
            vecs = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0]]
            sr._save_cache(cache, "mock-emb", 3, {"a/SKILL.md": "h1", "b/SKILL.md": "h2"}, chunks, vecs)
            loaded = sr._load_cache(cache)
            self.assertIsNotNone(loaded)
            model, dim, hashes, c2, v2 = loaded  # type: ignore[misc]
            self.assertEqual((model, dim, len(c2), len(hashes)), ("mock-emb", 3, 2, 2))
            hits = sr.rank_top_k([1.0, 0.0, 0.0], c2, v2, top_k=3, min_score=0.52)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0][1]["source"], "a/s:L1")

            # Corrupt meta.json or non-4B-aligned index.bin must return None (never crash)
            (cache / "index.bin").write_bytes(b"\x01\x02\x03")
            self.assertIsNone(sr._load_cache(cache))
            (cache / "meta.json").write_text("{corrupt", encoding="utf-8")
            self.assertIsNone(sr._load_cache(cache))

    def test_sync_index_incremental_and_dim_mismatch_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "plugins"
            cache = Path(td) / "cache"
            sdir = root / "p1" / "skills" / "s1"
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text("# S1\n- First concrete pitfall line longer than 25 chars.\n", encoding="utf-8")
            with mock.patch.object(sr, "embed_texts", return_value=[[1.0, 0.0]]):
                chunks, vecs, newly = sr.sync_index(root, cache, "mock-emb")
                self.assertEqual((len(chunks), len(vecs), newly), (1, 1, 1))
            # Unchanged file -> 0 newly embedded
            with mock.patch.object(sr, "embed_texts", side_effect=AssertionError("should not re-embed")):
                chunks2, vecs2, newly2 = sr.sync_index(root, cache, "mock-emb")
                self.assertEqual((len(chunks2), len(vecs2), newly2), (1, 1, 0))
            # Dimension mismatch must raise RuntimeError
            (sdir / "SKILL.md").write_text("# S1\n- Modified concrete pitfall line longer than 25 chars.\n", encoding="utf-8")
            with mock.patch.object(sr, "embed_texts", return_value=[[1.0, 0.0, 0.0]]):
                with self.assertRaises(RuntimeError):
                    sr.sync_index(root, cache, "mock-emb")

    def test_filter_diff_text_preserves_pointer_deref_and_drops_noise_only_hunks(self) -> None:
        diff = (
            "diff --git a/only_inc.c b/only_inc.c\n"
            "@@ -1,2 +1,3 @@\n"
            "+#include <stdint.h>\n"
            "+// comment only\n"
            "diff --git a/real.c b/real.c\n"
            "@@ -10,2 +10,3 @@ void f(int *ptr)\n"
            "+*ptr = 42;\n"
            "+ * comment bullet\n"
        )
        out = sr.filter_diff_text(diff)
        self.assertNotIn("only_inc.c", out)
        self.assertIn("real.c", out)
        self.assertIn("+*ptr = 42;", out)
        self.assertNotIn("comment bullet", out)

    def test_main_fails_soft_when_server_offline(self) -> None:
        with mock.patch.object(sr, "detect_embed_model", return_value=None):
            rc = sr.main(["--query", "RMT RX flash cache"])
            self.assertEqual(rc, 0)

    def test_fenced_code_blocks_excluded_from_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "p1" / "skills" / "s1"
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text(
                "---\nname: s1\n---\n# Guide\n"
                "- Real engineering pitfall before code block.\n"
                "```bash\n# inside fence must be skipped completely\necho should_not_appear_in_chunks\n```\n"
                "~~~\nraw tilde fence payload must also be ignored\n~~~\n"
                "- Real engineering pitfall after code blocks.\n",
                encoding="utf-8",
            )
            chunks = sr.extract_chunks_from_file(sdir / "SKILL.md", root)
            self.assertEqual(len(chunks), 2)
            joined = "\n".join(c["text"] for c in chunks)
            self.assertNotIn("```", joined)
            self.assertNotIn("should_not_appear_in_chunks", joined)
            self.assertNotIn("tilde fence", joined)

    def test_sync_index_strips_line_numbers_and_rejects_old_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "plugins"
            cache = Path(td) / "cache"
            sdir = root / "p1" / "skills" / "s1"
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text("# S1\n- Concrete pitfall line longer than 25 chars.\n", encoding="utf-8")
            seen_inputs: list[str] = []

            def fake_embed(texts, model, url=sr.DEFAULT_URL):
                seen_inputs.extend(texts)
                return [[1.0, 0.0] for _ in texts]

            with mock.patch.object(sr, "embed_texts", side_effect=fake_embed):
                sr.sync_index(root, cache, "mock-emb")
            self.assertEqual(len(seen_inputs), 1)
            self.assertTrue(seen_inputs[0].startswith("[p1/s1 | S1] "), seen_inputs[0])
            self.assertNotIn(":L", seen_inputs[0])

            # Downgrade schema in meta.json -> _load_cache must reject it
            meta_path = cache / "meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            del meta["schema"]
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            self.assertIsNone(sr._load_cache(cache))

    def test_format_query_for_model(self) -> None:
        q = "DMA cache invalidate before arm"
        inst = sr.format_query_for_model(q, "text-embedding-qwen3-embedding-4b")
        self.assertTrue(inst.startswith("Instruct: ") and inst.endswith(f"\nQuery: {q}"))
        self.assertEqual(sr.format_query_for_model(q, "text-embedding-qwen3-embedding-4b", instruct=""), q)
        self.assertEqual(sr.format_query_for_model(q, "nomic-embed-text"), q)

    def test_rank_top_k_additive_bonus_and_diversity_cap(self) -> None:
        chunks = [
            {"file": "p/s1/SKILL.md", "source": "p/s1:L1", "heading": "H1", "text": "generic note one"},
            {"file": "p/s1/SKILL.md", "source": "p/s1:L2", "heading": "H1", "text": "generic note two"},
            {"file": "p/s2/SKILL.md", "source": "p/s2:L5", "heading": "H2", "text": "special qf_bv alias projection"},
        ]
        vecs = [[0.90, 0.435], [0.89, 0.455], [0.88, 0.475]]
        qv = [1.0, 0.0]
        # Additive bonus boosts p/s2 (rare terms) above p/s1 without penalizing sem
        hits = sr.rank_top_k(qv, chunks, vecs, top_k=3, min_score=0.48, query_text="qf_bv alias projection", max_per_skill=1)
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0][1]["source"], "p/s2:L5")
        self.assertGreater(hits[0][0], 0.88)
        self.assertEqual(hits[1][1]["source"], "p/s1:L1")
        # Unlimited diversity returns all 3
        hits_all = sr.rank_top_k(qv, chunks, vecs, top_k=3, min_score=0.48, query_text="", max_per_skill=0)
        self.assertEqual(len(hits_all), 3)

    def test_discover_respects_coarse_routes_recall_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config").mkdir()
            (root / "config" / "coarse_routes.toml").write_text(
                '[recall]\nexclude_plugins = ["noisy-docs"]\nmin_score = 0.46\nmax_per_skill = 2\n',
                encoding="utf-8",
            )
            for name in ("core-eng", "noisy-docs"):
                d = root / name / "skills" / name
                d.mkdir(parents=True)
                (d / "SKILL.md").write_text("# H\n- Valid skill pitfall entry text.\n", encoding="utf-8")
            files = sr.discover_skill_files(root)
            self.assertEqual([f.parts[-4] for f in files], ["core-eng"])
            cfg = sr.load_recall_config(root)
            self.assertEqual(cfg["min_score"], 0.46)
            self.assertEqual(cfg["max_per_skill"], 2)

    def test_filter_diff_text_balanced_multi_file_and_prod_priority(self) -> None:
        huge_test = "\n".join(f"+assert_eq!(x_{i}, {i});" for i in range(250))
        diff = (
            "diff --git a/tests/huge_test.rs b/tests/huge_test.rs\n@@ -1 +1,250 @@\n"
            + huge_test
            + "\ndiff --git a/formal/Spec.tla b/formal/Spec.tla\n@@ -10,2 +10,3 @@\n"
            "+NoReleaseWhileCoreRunning == pc /= \"running\"\n"
        )
        out = sr.filter_diff_text(diff, max_chars=1200)
        self.assertTrue(out.startswith("Files: formal/Spec.tla, tests/huge_test.rs"), out[:100])
        self.assertIn("NoReleaseWhileCoreRunning", out)
        self.assertEqual(sr.extract_diff_extensions(diff), {".rs", ".tla"})

    def test_rank_top_k_ecosystem_gating(self) -> None:
        chunks = [
            {"file": "esp/skills/esp-idf-dev/SKILL.md", "source": "esp/esp-idf-dev:L1", "heading": "H", "text": "iram dma"},
            {"file": "arch/skills/blast-radius/SKILL.md", "source": "arch/blast-radius:L2", "heading": "H", "text": "teardown drain"},
        ]
        vecs = [[0.99, 0.14], [0.90, 0.43]]
        gates = {"esp-idf-dev": {"esp-idf", "iram"}}
        hits_rs = sr.rank_top_k([1.0, 0.0], chunks, vecs, top_k=3, min_score=0.48, allowed_signals={"rust-crate", ".rs"}, ecosystem_gates=gates)
        self.assertEqual([c["source"] for _, c in hits_rs], ["arch/blast-radius:L2"])
        hits_esp = sr.rank_top_k([1.0, 0.0], chunks, vecs, top_k=3, min_score=0.48, allowed_signals={"esp-idf"}, ecosystem_gates=gates)
        self.assertEqual([c["source"] for _, c in hits_esp], ["esp/esp-idf-dev:L1", "arch/blast-radius:L2"])
        hits_un = sr.rank_top_k([1.0, 0.0], chunks, vecs, top_k=3, min_score=0.48, allowed_signals=None, ecosystem_gates=gates)
        self.assertEqual(len(hits_un), 2)

    def test_rank_top_k_rare_idf_overpowers_common_noise(self) -> None:
        chunks = [
            {"file": "a/skills/common/SKILL.md", "source": "a/common:L1", "heading": "H", "text": "common noise error check"},
            {"file": "b/skills/common2/SKILL.md", "source": "b/common2:L1", "heading": "H", "text": "common noise error guard"},
            {"file": "c/skills/common3/SKILL.md", "source": "c/common3:L1", "heading": "H", "text": "common noise error state"},
            {"file": "d/skills/target/SKILL.md", "source": "d/target:L5", "heading": "H", "text": "fixture drift elf opcode validator"},
        ]
        vecs = [[0.92, 0.39], [0.90, 0.43], [0.89, 0.45], [0.86, 0.51]]
        hits = sr.rank_top_k(
            [1.0, 0.0], chunks, vecs, top_k=3, min_score=0.48,
            query_text="common noise fixture drift elf opcode validator", max_per_skill=1,
        )
        self.assertEqual(hits[0][1]["source"], "d/target:L5")

    def test_main_dual_query_and_git_diff_query_dominance(self) -> None:
        chunks = [
            {"file": "a/skills/s_query/SKILL.md", "source": "a/s_query:L1", "heading": "H", "text": "atomicity folding fence"},
            {"file": "b/skills/s_diff/SKILL.md", "source": "b/s_diff:L1", "heading": "H", "text": "unrelated noise var"},
        ]
        vecs = [[1.0, 0.0], [0.0, 1.0]]
        captured_inputs: list[str] = []
        captured_rank: dict = {}

        def fake_embed(texts, model, url=sr.DEFAULT_URL):
            captured_inputs.extend(texts)
            return [[1.0, 0.0], [0.0, 1.0]]

        real_rank = sr.rank_top_k

        def spy_rank(qv, ch, vc, **kw):
            captured_rank["qv"] = qv
            captured_rank["query_text"] = kw.get("query_text")
            return real_rank(qv, ch, vc, **kw)

        fake_diff = "diff --git a/src/lib.rs b/src/lib.rs\n@@ -1 +1 @@\n+let unrelated_noise_var = 1;\n"
        with (
            mock.patch.object(sr, "detect_embed_model", return_value="text-embedding-qwen3-embedding-4b"),
            mock.patch.object(sr, "sync_index", return_value=(chunks, vecs, 0)),
            mock.patch.object(sr, "read_git_diff_raw", return_value=fake_diff),
            mock.patch.object(sr, "detect_repo_fingerprints", return_value={"rust-crate"}),
            mock.patch.object(sr, "embed_texts", side_effect=fake_embed),
            mock.patch.object(sr, "rank_top_k", side_effect=spy_rank),
        ):
            rc = sr.main(["--query", "atomicity folding fence", "--git-diff", "."])
        self.assertEqual(rc, 0)
        self.assertEqual(len(captured_inputs), 2)
        self.assertAlmostEqual(captured_rank["qv"][0], 0.72, places=3)
        self.assertAlmostEqual(captured_rank["qv"][1], 0.28, places=3)
        self.assertEqual(captured_rank["query_text"], "atomicity folding fence")

    def test_discover_excludes_workflow_skills_and_tokenize_filters_stopwords_keeps_cjk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "config").mkdir()
            (root / "config" / "coarse_routes.toml").write_text(
                '[recall]\nexclude_skills = ["workflow-only"]\noffline_min_score = 0.31\n',
                encoding="utf-8",
            )
            for sname in ("core-card", "workflow-only"):
                d = root / "p1" / "skills" / sname
                d.mkdir(parents=True)
                (d / "SKILL.md").write_text("# H\n- Valid skill pitfall entry text.\n", encoding="utf-8")
            files = sr.discover_skill_files(root)
            self.assertEqual([f.parent.name for f in files], ["core-card"])
            cfg = sr.load_recall_config(root)
            self.assertEqual(cfg["exclude_skills"], {"workflow-only"})
            self.assertEqual(cfg["offline_min_score"], 0.31)
        toks = sr._tokenize("Fix and update 前端设计 tokens")
        self.assertNotIn("fix", toks)
        self.assertNotIn("and", toks)
        self.assertNotIn("update", toks)
        self.assertTrue({"前端", "端设", "设计", "tokens"}.issubset(toks), toks)

    def test_branch_merge_base_diff_survives_commits(self) -> None:
        def git(repo: Path, *args: str) -> None:
            r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"git {args} failed: {r.stderr}")

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo"
            repo.mkdir()
            git(repo, "init", "-b", "main")
            git(repo, "config", "user.email", "test@example.com")
            git(repo, "config", "user.name", "Test")
            # Unborn HEAD with newly staged file must fall back to --cached
            (repo / "base.rs").write_text("fn a() -> u32 { 1 }\n", encoding="utf-8")
            git(repo, "add", "base.rs")
            self.assertIn("base.rs", sr.read_git_diff_raw(repo))

            git(repo, "commit", "-m", "init")
            self.assertEqual(sr.read_git_diff_raw(repo), "")

            # On main: staged + unstaged edits to same file captured in single diff without duplicate headers
            (repo / "base.rs").write_text("fn a() -> u32 { 10 }\n", encoding="utf-8")
            git(repo, "add", "base.rs")
            (repo / "base.rs").write_text("fn a() -> u32 { 11 }\n", encoding="utf-8")
            main_raw = sr.read_git_diff_raw(repo)
            self.assertEqual(main_raw.count("diff --git a/base.rs b/base.rs"), 1)
            self.assertIn("fn a() -> u32 { 11 }", main_raw)
            git(repo, "reset", "--hard", "HEAD")

            git(repo, "switch", "-c", "feat/branch-recall")
            self.assertEqual(sr.read_git_diff_raw(repo), "")
            (repo / "base.rs").write_text("fn a() -> u32 { 2 }\n", encoding="utf-8")
            git(repo, "add", "base.rs")
            git(repo, "commit", "-m", "small commit on branch")
            # Working tree is clean, but branch has cumulative diff against main merge-base
            raw = sr.read_git_diff_raw(repo)
            self.assertIn("base.rs", raw)
            self.assertIn("fn a() -> u32 { 2 }", raw)

            # Advance main independently: merge-base must isolate branch diff from unrelated main commits
            git(repo, "switch", "main")
            self.assertEqual(sr.read_git_diff_raw(repo), "")
            (repo / "unrelated_main.rs").write_text("fn m() {}\n", encoding="utf-8")
            git(repo, "add", "unrelated_main.rs")
            git(repo, "commit", "-m", "advance main")
            git(repo, "switch", "feat/branch-recall")
            (repo / "staged_new.rs").write_text("fn s() {}\n", encoding="utf-8")
            git(repo, "add", "staged_new.rs")
            raw2 = sr.read_git_diff_raw(repo)
            self.assertIn("base.rs", raw2)
            self.assertIn("staged_new.rs", raw2)
            self.assertNotIn("unrelated_main.rs", raw2)

            # Stale local main behind origin/main: branch cut from origin/main must use closer origin/main merge-base
            git(repo, "reset", "--hard", "HEAD")
            git(repo, "checkout", "-B", "feat/from-origin", "main")
            (repo / "origin_ahead.rs").write_text("fn o() {}\n", encoding="utf-8")
            git(repo, "add", "origin_ahead.rs")
            git(repo, "commit", "-m", "origin ahead commit")
            origin_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
            git(repo, "update-ref", "refs/remotes/origin/main", origin_sha)
            (repo / "branch_only.rs").write_text("fn b() {}\n", encoding="utf-8")
            git(repo, "add", "branch_only.rs")
            git(repo, "commit", "-m", "branch only commit")
            raw3 = sr.read_git_diff_raw(repo)
            self.assertIn("branch_only.rs", raw3)
            self.assertNotIn("origin_ahead.rs", raw3)

    def test_detect_repo_fingerprints_nested_manifests_and_skip_build_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "host" / "nested").mkdir(parents=True)
            (root / "host" / "nested" / "Cargo.toml").write_text('[workspace]\n', encoding="utf-8")
            (root / "host" / ".build" / "fake").mkdir(parents=True)
            (root / "host" / ".build" / "fake" / "sdkconfig").write_text("", encoding="utf-8")
            (root / "term" / "a" / "b" / "c").mkdir(parents=True)
            (root / "term" / "a" / "b" / "c" / "sdkconfig.defaults").write_text("", encoding="utf-8")
            fps_host = sr.detect_repo_fingerprints(root / "host", sr.PLUGINS_ROOT)
            self.assertIn("rust-crate", fps_host)
            self.assertNotIn("esp-idf", fps_host)
            fps_term = sr.detect_repo_fingerprints(root / "term", sr.PLUGINS_ROOT)
            self.assertIn("esp-idf", fps_term)
            # Parity check: _plugin_verifier --route must match nested manifests identically
            r = subprocess.run([sys.executable, "-B", str(SCRIPTS_DIR / "_plugin_verifier.py"), "--route", "--repo", str(root / "host"), "--json"], capture_output=True, text=True, check=True)
            data = json.loads(r.stdout)
            self.assertIn("rust-crate", data["fingerprints"])
            self.assertNotIn("esp-idf", data["fingerprints"])

    def test_offline_cache_invalidates_on_skill_file_edit_and_diff_uses_hunk_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "plugins"
            cache = Path(td) / "cache"
            sdir = root / "p1" / "skills" / "s1"
            sdir.mkdir(parents=True)
            smd = sdir / "SKILL.md"
            smd.write_text("# S1\n- Original pitfall line longer than 25 chars.\n", encoding="utf-8")
            with mock.patch.object(sr, "embed_texts", return_value=[[1.0, 0.0]]):
                sr.sync_index(root, cache, "mock-emb")
            smd.write_text("# S1\n- Updated fresh_unique_token_xyz pitfall text.\n", encoding="utf-8")
            chunks = sr.load_chunks_offline(root, cache)
            self.assertTrue(any("fresh_unique_token_xyz" in c["text"] for c in chunks), chunks)

        captured_q: dict = {}
        fake_diff = "diff --git a/src/foo.c b/src/foo.c\n@@ -1 +1 @@\n+call_gdma_reset_helper();\n"

        def spy_rank(qv, ch, vc, **kw):
            captured_q["query_text"] = kw.get("query_text")
            return []

        with (
            mock.patch.object(sr, "detect_embed_model", return_value="mock-emb"),
            mock.patch.object(sr, "sync_index", return_value=([{"file": "a", "source": "a:L1", "heading": "H", "text": "x"}], [[1.0]], 0)),
            mock.patch.object(sr, "read_git_diff_raw", return_value=fake_diff),
            mock.patch.object(sr, "detect_repo_fingerprints", return_value={"c-cpp-cmake"}),
            mock.patch.object(sr, "embed_texts", return_value=[[1.0]]),
            mock.patch.object(sr, "rank_top_k", side_effect=spy_rank),
        ):
            rc = sr.main(["--git-diff", "."])
        self.assertEqual(rc, 0)
        self.assertIn("call_gdma_reset_helper", captured_q["query_text"])

    def test_diff_wrapper_tokens_do_not_hijack_lexical_recall(self) -> None:
        cfg = sr.load_recall_config(sr.PLUGINS_ROOT)
        self.assertIn("local-retrieval-engineering", cfg["exclude_skills"])
        self.assertIn("kicad-pareto-layout", cfg["ecosystem_gates"])
        self.assertIn("circuit-as-code-review", cfg["ecosystem_gates"])
        chunks = [
            {"file": "a/skills/local-retrieval-engineering/SKILL.md", "source": "a/local-retrieval-engineering:L20", "heading": "Diff", "text": "Filter git diff query tokens before ranking."},
            {"file": "h/skills/kicad-pareto-layout/SKILL.md", "source": "h/kicad-pareto-layout:L52", "heading": "Layout", "text": "Keep 10 mm diff pair spacing on layout."},
            {"file": "e/skills/esp-idf-dev/SKILL.md", "source": "e/esp-idf-dev:L26", "heading": "GDMA", "text": "Verify gdma_reset channel rx placement in iram."},
            {"file": "c/skills/other/SKILL.md", "source": "c/other:L1", "heading": "Misc", "text": "Unrelated filler text for idf baseline."},
        ]
        diff_q = sr.filter_diff_text("diff --git a/src/dma.c b/src/dma.c\n@@ -10,4 +10,5 @@ static void arm_rx(int chan)\n+gdma_reset(chan);\n")
        self.assertNotIn("diff --git", diff_q)
        self.assertNotIn("@@ -10,4", diff_q)
        hits = sr.rank_lexical_only(chunks, diff_q, top_k=3, min_score=0.28, allowed_signals={"c-cpp-cmake", ".c"}, ecosystem_gates=cfg["ecosystem_gates"])
        sources = [c["source"] for _, c in hits]
        self.assertNotIn("a/local-retrieval-engineering:L20", sources)
        self.assertNotIn("h/kicad-pareto-layout:L52", sources)

    def test_tla_cfg_route_matches_formal_and_rejects_generic_cfg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for rel, expect_tla in (
                ("formal/Spec.cfg", True),
                ("sub/formal/nested/Spec.cfg", True),
                ("x/Foo_Buggy.cfg", True),
                ("openocd.cfg", False),
                ("setup.cfg", False),
            ):
                r = subprocess.run(
                    [sys.executable, "-B", str(SCRIPTS_DIR / "_plugin_verifier.py"), "--route", "--repo", str(repo), "--files", rel, "--json"],
                    capture_output=True, text=True, check=True,
                )
                skills = [s["name"] for s in json.loads(r.stdout).get("skills", [])]
                if expect_tla:
                    self.assertIn("protocol-model-checking", skills, (rel, skills))
                else:
                    self.assertNotIn("protocol-model-checking", skills, (rel, skills))

    def test_no_exclude_uses_isolated_cache_subdir(self) -> None:
        seen_dirs: list[Path] = []

        def spy_sync(root, cache_dir, model, **kw):
            seen_dirs.append(cache_dir)
            return ([], [], 0)

        with (
            mock.patch.object(sr, "detect_embed_model", return_value="mock-emb"),
            mock.patch.object(sr, "sync_index", side_effect=spy_sync),
        ):
            self.assertEqual(sr.main(["--build-only"]), 0)
            self.assertEqual(sr.main(["--no-exclude", "--build-only"]), 0)
        self.assertEqual(seen_dirs, [sr.DEFAULT_CACHE_DIR, sr.DEFAULT_CACHE_DIR / "all"])

    def test_script_budgets_and_lf(self) -> None:
        for name, limit in (("skill_recall.py", 500), ("skill_recall_hook.py", 350)):
            raw = (SCRIPTS_DIR / name).read_bytes()
            self.assertNotIn(b"\r", raw, f"{name} must use LF")
            self.assertLess(len(raw.splitlines()), limit, f"{name} exceeded {limit} lines")


if __name__ == "__main__":
    unittest.main()
