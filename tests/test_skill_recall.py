#!/usr/bin/env python3
"""Offline unit tests for `scripts/skill_recall.py`."""

from __future__ import annotations

import json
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


if __name__ == "__main__":
    unittest.main()
