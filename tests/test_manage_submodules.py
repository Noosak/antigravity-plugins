#!/usr/bin/env python3
"""Unit tests for superproject submodule management script."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import manage_submodules  # noqa: E402
import _plugin_verifier  # noqa: E402


class ManageSubmodulesTest(unittest.TestCase):
    def test_validate_gitmodules_and_gitignore_parity(self) -> None:
        expected = ("alpha", "beta")
        good_gm = (
            '[submodule "alpha"]\n\tpath = alpha\n\turl = ../alpha.git\n\tbranch = main\n'
            '[submodule "beta"]\n\tpath = beta\n\turl = ../beta.git\n\tbranch = main\n'
        )
        good_gi = "/*\n!/.gitignore\n!/alpha\n!/beta\n"
        self.assertEqual(manage_submodules.validate_gitmodules_and_gitignore(good_gm, good_gi, expected), [])

        bad_gm = (
            '[submodule "alpha"]\n\tpath = alpha\n\turl = https://example.com/alpha.git\n\tbranch = dev\n'
        )
        bad_gi = "/*\n!/alpha\n"
        errs = manage_submodules.validate_gitmodules_and_gitignore(bad_gm, bad_gi, expected)
        joined = "\n".join(errs)
        self.assertIn("missing submodules: ['beta']", joined)
        self.assertIn("missing whitelist entry !/beta", joined)
        self.assertIn("expected '../alpha.git'", joined)
        self.assertIn("expected 'main'", joined)

    def test_is_pushed_to_origin_main_detects_dangling_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bare = Path(tmp) / "remote.git"
            work = Path(tmp) / "work"
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "init", "-b", "main", str(work)], check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(work), "config", "user.email", "t@example.com"], check=True)
            (work / "a.txt").write_text("1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "a.txt"], check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "c1"], check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(bare)], check=True)
            subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "main"], check=True, stderr=subprocess.PIPE)

            ok, _ = manage_submodules.is_pushed_to_origin_main(work)
            self.assertTrue(ok)

            (work / "a.txt").write_text("2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "a.txt"], check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "c2"], check=True, stdout=subprocess.PIPE)
            ok2, msg2 = manage_submodules.is_pushed_to_origin_main(work)
            self.assertFalse(ok2)
            self.assertIn("dangling", msg2)

    def test_clean_git_env_strips_hook_overrides(self) -> None:
        from unittest import mock

        injected = {
            "GIT_INDEX_FILE": "/tmp/parent_index",
            "GIT_DIR": "/tmp/parent.git",
            "GIT_WORK_TREE": "/tmp/parent",
            "PATH": "/usr/bin",
        }
        with mock.patch.dict("os.environ", injected, clear=True):
            cleaned = manage_submodules._clean_git_env()
        self.assertEqual(cleaned, {"PATH": "/usr/bin"})

    def test_plugin_verifier_enforces_rules_placement_and_budgets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp)
            for name in ("README.md", "CONTRIBUTING.md", "LICENSE"):
                (plugin / name).write_text("ok\n", encoding="utf-8", newline="\n")
            (plugin / "plugin.json").write_text('{"name": "demo"}\n', encoding="utf-8", newline="\n")
            (plugin / ".githooks").mkdir()
            (plugin / ".githooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")
            (plugin / "rules").mkdir()
            (plugin / "rules" / "AGENTS.md").write_text("# Rules\nCompact policy.\n", encoding="utf-8", newline="\n")

            errs_disallowed = _plugin_verifier.check_repo(plugin, allow_rules_agents_md=False)
            self.assertTrue(any("must not contain always-on rules" in e for e in errs_disallowed), errs_disallowed)
            self.assertEqual(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=True, rules_max_bytes=100), [])
            errs_over = _plugin_verifier.check_repo(plugin, allow_rules_agents_md=True, rules_max_bytes=10)
            self.assertTrue(any("rules/AGENTS.md size" in e for e in errs_over), errs_over)

    def test_plugin_verifier_validates_kb_providers_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp)
            for name in ("README.md", "CONTRIBUTING.md", "LICENSE"):
                (plugin / name).write_text("ok\n", encoding="utf-8", newline="\n")
            (plugin / "plugin.json").write_text('{"name": "demo"}\n', encoding="utf-8", newline="\n")
            (plugin / ".githooks").mkdir()
            (plugin / ".githooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")

            good_kb = (
                '{"schema_version": 1, "registry": "demo", "providers": ['
                '{"id": "p1", "title": "T1", "unanchored_stop": "[BLOCKED_SPEC_UNANCHORED]", '
                '"sources": [{"kind": "mcp_repo", "targets": ["org/repo"]}]}]}\n'
            )
            (plugin / "kb_providers.json").write_text(good_kb, encoding="utf-8", newline="\n")
            self.assertEqual(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=False), [])

            bad_kb = (
                '{"schema_version": 2, "registry": "", "providers": ['
                '{"id": "p1", "title": "T1", "unanchored_stop": "STOP", '
                '"sources": [{"kind": "unknown_kind"}]}, '
                '{"id": "p1", "title": "", "unanchored_stop": "[BLOCKED_SPEC_UNANCHORED]", '
                '"sources": []}]}\n'
            )
            (plugin / "kb_providers.json").write_text(bad_kb, encoding="utf-8", newline="\n")
            errs = "\n".join(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=False))
            self.assertIn("schema_version must be 1", errs)
            self.assertIn("registry must be a non-empty string", errs)
            self.assertIn("duplicate provider id: p1", errs)
            self.assertIn("unanchored_stop must be one of", errs)
            self.assertIn("kind must be in", errs)
            self.assertIn("sources must be a non-empty list", errs)


if __name__ == "__main__":
    unittest.main()
