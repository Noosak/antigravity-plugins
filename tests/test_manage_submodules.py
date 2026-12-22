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
            git_env = _plugin_verifier.clean_git_env()
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "init", "-b", "main", str(work)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(work), "config", "user.email", "t@example.com"], env=git_env, check=True)
            (work / "a.txt").write_text("1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "a.txt"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "c1"], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(bare)], env=git_env, check=True)
            subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "main"], env=git_env, check=True, stderr=subprocess.PIPE)

            ok, _ = manage_submodules.is_pushed_to_origin_main(work)
            self.assertTrue(ok)

            (work / "a.txt").write_text("2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "a.txt"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "c2"], env=git_env, check=True, stdout=subprocess.PIPE)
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

    def test_plugin_verifier_cohesion_links_and_frontmatter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp)
            for name in ("README.md", "CONTRIBUTING.md", "LICENSE"):
                (plugin / name).write_text("ok\n", encoding="utf-8", newline="\n")
            (plugin / "plugin.json").write_text('{"name": "demo"}\n', encoding="utf-8", newline="\n")
            (plugin / ".githooks").mkdir()
            (plugin / ".githooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")

            skill_dir = plugin / "skills" / "demo-skill"
            ref_dir = skill_dir / "references"
            ref_dir.mkdir(parents=True)
            (ref_dir / "template.tsv").write_text("col1\tcol2\n", encoding="utf-8", newline="\n")
            (ref_dir / "frag.md").write_text("# Tiny\nshort\n", encoding="utf-8", newline="\n")
            long_desc = "x" * 560
            (skill_dir / "SKILL.md").write_text(
                f"---\nname: wrong-name\ndescription: \"{long_desc}\"\n---\n\n"
                "See [missing](./references/nope.md) and `<plugin>/scripts/missing.py`.\n\n"
                "## Boundary & Stop Conditions\n- [OUT_OF_BOUNDARY]\n",
                encoding="utf-8",
                newline="\n",
            )

            errs = "\n".join(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=False))
            self.assertIn("frontmatter name 'wrong-name' != directory 'demo-skill'", errs)
            self.assertIn("frontmatter description too long", errs)
            self.assertIn("broken internal link './references/nope.md'", errs)
            self.assertIn("broken internal link 'scripts/missing.py'", errs)
            self.assertIn("micro-fragment reference markdown", errs)
            self.assertNotIn("template.tsv", errs)

    def test_verify_cross_plugin_integrity_and_gitlink_mismatch(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("alpha", "beta", "architecture-review", "global-skill-router"):
                (root / name).mkdir(parents=True)

            alpha_skill = root / "alpha" / "skills" / "shared"
            beta_skill = root / "beta" / "skills" / "shared"
            alpha_skill.mkdir(parents=True)
            beta_skill.mkdir(parents=True)
            fm = "---\nname: shared\ndescription: \"ok\"\n---\n"
            (alpha_skill / "SKILL.md").write_text(fm, encoding="utf-8", newline="\n")
            (beta_skill / "SKILL.md").write_text(fm, encoding="utf-8", newline="\n")

            router = root / "architecture-review" / "skills" / "systems-architecture" / "scripts"
            router.mkdir(parents=True)
            (router / "_triage_skill_router.py").write_text(
                '_want("shared", "x")\n_want("ghost-skill", "x")\n',
                encoding="utf-8",
                newline="\n",
            )
            gsr_rules = root / "global-skill-router" / "rules"
            gsr_rules.mkdir(parents=True)
            (gsr_rules / "AGENTS.md").write_text(
                "## Cross-Plugin Lifecycle Chains\n- `shared` -> `missing-chain` -> `gitea-swarm-ops`\n",
                encoding="utf-8",
                newline="\n",
            )
            (root / "global-skill-router" / "kb_providers.json").write_text(
                '{"schema_version": 1, "registry": "gsr", "providers": [{"id": "p", "title": "P", '
                '"unanchored_stop": "[BLOCKED_SPEC_UNANCHORED]", "sources": ['
                '{"kind": "local_script", "plugin": "alpha", "scripts": ["scripts/nope.py"]}]}]}\n',
                encoding="utf-8",
                newline="\n",
            )

            errs = "\n".join(
                manage_submodules.verify_cross_plugin_integrity(
                    root, expected=("alpha", "beta", "architecture-review", "global-skill-router")
                )
            )
            self.assertIn("duplicate skill name 'shared'", errs)
            self.assertIn("_triage_skill_router.py references missing skill 'ghost-skill'", errs)
            self.assertIn("lifecycle chain references missing skill 'missing-chain'", errs)
            self.assertNotIn("gitea-swarm-ops", errs)
            self.assertIn("missing local_script 'alpha/scripts/nope.py'", errs)

            # Verify cmd_verify catches gitlink != HEAD.
            bare = root / "sub_remote.git"
            super_dir = root / "super"
            sub_dir = super_dir / "alpha"
            git_env = _plugin_verifier.clean_git_env()
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "init", "-b", "main", str(super_dir)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(super_dir), "config", "user.name", "Test"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(super_dir), "config", "user.email", "t@example.com"], env=git_env, check=True)
            subprocess.run(["git", "init", "-b", "main", str(sub_dir)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(sub_dir), "config", "user.name", "Test"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sub_dir), "config", "user.email", "t@example.com"], env=git_env, check=True)
            (sub_dir / "f.txt").write_text("1\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(sub_dir), "add", "f.txt"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sub_dir), "commit", "-m", "c1"], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(super_dir), "add", "alpha"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(super_dir), "commit", "-m", "link1"], env=git_env, check=True, stdout=subprocess.PIPE)
            (sub_dir / "f.txt").write_text("2\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(sub_dir), "add", "f.txt"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sub_dir), "commit", "-m", "c2"], env=git_env, check=True, stdout=subprocess.PIPE)
            (super_dir / ".gitmodules").write_text(
                '[submodule "alpha"]\n\tpath = alpha\n\turl = ../alpha.git\n\tbranch = main\n',
                encoding="utf-8",
                newline="\n",
            )
            (super_dir / ".gitignore").write_text("/*\n!/.gitignore\n!/alpha\n", encoding="utf-8", newline="\n")
            import io
            from contextlib import redirect_stderr

            buf = io.StringIO()
            with mock.patch.object(manage_submodules, "EXPECTED_SUBMODULES", ("alpha",)):
                with redirect_stderr(buf):
                    rc = manage_submodules.cmd_verify(super_dir, offline=True, check_gitlink=True)
            self.assertEqual(rc, 2)
            self.assertIn("gitlink", buf.getvalue())
            self.assertIn("!= HEAD", buf.getvalue())

    def test_multiline_yaml_block_description_enforced_and_counted(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp) / "alpha"
            for name in ("README.md", "CONTRIBUTING.md", "LICENSE"):
                (plugin.mkdir(parents=True, exist_ok=True))
                (plugin / name).write_text("ok\n", encoding="utf-8", newline="\n")
            (plugin / "plugin.json").write_text('{"name": "alpha"}\n', encoding="utf-8", newline="\n")
            (plugin / ".githooks").mkdir()
            (plugin / ".githooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")

            skill_dir = plugin / "skills" / "folded-skill"
            skill_dir.mkdir(parents=True)
            over_block = "\n".join(f"  {'a' * 190}" for _ in range(3))
            (skill_dir / "SKILL.md").write_text(
                f"---\nname: folded-skill\ndescription: >-\n{over_block}\n---\n\n"
                "## Boundary & Stop Conditions\n- [OUT_OF_BOUNDARY]\n",
                encoding="utf-8",
                newline="\n",
            )
            errs_over = _plugin_verifier.check_repo(plugin, allow_rules_agents_md=False)
            self.assertTrue(
                any("frontmatter description too long" in e for e in errs_over),
                errs_over,
            )

            # Valid folded description (300 chars) counts full folded bytes, not '>-' (2 bytes).
            ok_block = "\n".join(f"  {'b' * 99}" for _ in range(3))
            (skill_dir / "SKILL.md").write_text(
                f"---\nname: folded-skill\ndescription: >-\n{ok_block}\n---\n\n"
                "## Boundary & Stop Conditions\n- [OUT_OF_BOUNDARY]\n",
                encoding="utf-8",
                newline="\n",
            )
            self.assertEqual(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=False), [])

            summary = manage_submodules.summarize_always_on_surface(Path(tmp), expected=("alpha",))
            self.assertEqual(summary["skill_count"], 1)
            self.assertEqual(summary["skill_desc_bytes"], 299)  # 99*3 + 2 spaces

            with mock.patch.object(manage_submodules, "GLOBAL_SKILL_DESC_MAX_BYTES", 200):
                errs_global = manage_submodules.verify_cross_plugin_integrity(
                    Path(tmp), expected=("alpha",)
                )
            self.assertTrue(
                any("299 >= 200 B" in e for e in errs_global),
                errs_global,
            )

    def test_plugin_verifier_validates_agents_markdown_and_surface_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp) / "alpha"
            plugin.mkdir(parents=True)
            for name in ("README.md", "CONTRIBUTING.md", "LICENSE"):
                (plugin / name).write_text("ok\n", encoding="utf-8", newline="\n")
            (plugin / "plugin.json").write_text(
                '{"name": "alpha", "disabled": true}\n', encoding="utf-8", newline="\n"
            )
            (plugin / ".githooks").mkdir()
            (plugin / ".githooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")
            agents_dir = plugin / "agents"
            agents_dir.mkdir()
            (agents_dir / "gate-auditor.md").write_text(
                "---\n"
                "name: gate-auditor\n"
                "description: Clean-context read-only auditor.\n"
                "subagent: true\n"
                "mainAgent: false\n"
                "tools: [read_file]\n"
                "---\n\nAudit strictly.\n",
                encoding="utf-8",
                newline="\n",
            )
            self.assertEqual(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=False), [])

            summary = manage_submodules.summarize_always_on_surface(Path(tmp), expected=("alpha",))
            self.assertEqual(summary["agent_count"], 1)
            self.assertEqual(summary["ship_disabled_count"], 1)

            (agents_dir / "bad.md").write_text(
                "---\nname: wrong\ndescription: broken\n---\n\nBody.\n",
                encoding="utf-8",
                newline="\n",
            )
            errs = "\n".join(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=False))
            self.assertIn("frontmatter name 'wrong' != file stem 'bad'", errs)
            self.assertIn("missing 'subagent: true'", errs)
            self.assertIn("missing 'mainAgent: false'", errs)
            self.assertIn("missing explicit 'tools:'", errs)

    def test_recalibrated_budgets_and_prose_advisory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp) / "beta"
            plugin.mkdir(parents=True)
            for name in ("README.md", "CONTRIBUTING.md", "LICENSE"):
                (plugin / name).write_text("ok\n", encoding="utf-8", newline="\n")
            (plugin / "plugin.json").write_text('{"name": "beta"}\n', encoding="utf-8", newline="\n")
            (plugin / ".githooks").mkdir()
            (plugin / ".githooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")

            # 850-line .py passes (< 1200 hard cap); 1205-line .py fails.
            mod = plugin / "tool.py"
            mod.write_text("# line\n" * 850, encoding="utf-8", newline="\n")
            self.assertEqual(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=False), [])
            mod.write_text("# line\n" * 1205, encoding="utf-8", newline="\n")
            errs_py = _plugin_verifier.check_repo(plugin, allow_rules_agents_md=False)
            self.assertTrue(any("1205 >= 1200 lines" in e for e in errs_py), errs_py)
            mod.unlink()

            # rules/AGENTS.md: default cap 4500 B and max line 320 chars.
            rules_dir = plugin / "rules"
            rules_dir.mkdir()
            ag = rules_dir / "AGENTS.md"
            ag.write_text(("a" * 200 + "\n") * 19 + "ok\n", encoding="utf-8", newline="\n")  # 3822 B
            self.assertEqual(_plugin_verifier.check_repo(plugin, allow_rules_agents_md=True), [])
            ag.write_text(("b" * 200 + "\n") * 23, encoding="utf-8", newline="\n")  # 4623 B
            errs_sz = _plugin_verifier.check_repo(plugin, allow_rules_agents_md=True)
            self.assertTrue(any("rules/AGENTS.md size" in e for e in errs_sz), errs_sz)
            ag.write_text("c" * 325 + "\n", encoding="utf-8", newline="\n")
            errs_ln = _plugin_verifier.check_repo(plugin, allow_rules_agents_md=True)
            self.assertTrue(any("max line 325 >= 320 chars" in e for e in errs_ln), errs_ln)

        md = (
            "---\n"
            f"description: {'d' * 400}\n"
            "---\n"
            "\n"
            "```text\n"
            f"{'x' * 420}\n"
            "```\n"
            f"| h | {'t' * 420} |\n"
            f"{'p' * 370}\n"
            "~~~\n"
            f"{'y' * 410}\n"
            "~~~\n"
            f"- {'q' * 365}\n"
        )
        self.assertEqual(_plugin_verifier.find_long_prose_lines(md), [(9, 370), (13, 367)])

    def test_cmd_sync_pointers_fast_topology_and_full_verify_contract(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "super"
            bare = Path(tmp) / "alpha.git"
            sub = root / "alpha"
            git_env = _plugin_verifier.clean_git_env()
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "init", "-b", "main", str(root)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@example.com"], env=git_env, check=True)
            subprocess.run(["git", "init", "-b", "main", str(sub)], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(sub), "config", "user.name", "Test"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sub), "config", "user.email", "t@example.com"], env=git_env, check=True)
            (sub / "scripts").mkdir(parents=True)
            (sub / "scripts" / "verify_plugin.py").write_text("print('VERIFY PASSED')\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(sub), "add", "-A"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sub), "commit", "-m", "c1"], env=git_env, check=True, stdout=subprocess.PIPE)
            subprocess.run(["git", "-C", str(sub), "remote", "add", "origin", str(bare)], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sub), "push", "-u", "origin", "main"], env=git_env, check=True, stderr=subprocess.PIPE)
            (root / ".gitmodules").write_text(
                '[submodule "alpha"]\n\tpath = alpha\n\turl = ../alpha.git\n\tbranch = main\n',
                encoding="utf-8", newline="\n",
            )
            (root / ".gitignore").write_text("/*\n!/.gitignore\n!/.gitmodules\n!/alpha\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(root), "add", ".gitmodules", ".gitignore", "alpha"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], env=git_env, check=True, stdout=subprocess.PIPE)

            # Fast sync-pointers skips child verify_plugin.py subprocess calls.
            with mock.patch.object(manage_submodules, "EXPECTED_SUBMODULES", ("alpha",)), \
                 mock.patch.object(manage_submodules, "verify_cross_plugin_integrity", return_value=[]), \
                 mock.patch.object(manage_submodules.subprocess, "run", wraps=subprocess.run) as wrap_fast:
                self.assertEqual(manage_submodules.cmd_sync_pointers(root), 0)
                self.assertFalse(any("verify_plugin.py" in " ".join(map(str, c.args[0])) for c in wrap_fast.call_args_list))

            # Unpushed commit still fails closed even in fast mode.
            (sub / "unpushed.txt").write_text("x\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(sub), "add", "unpushed.txt"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(sub), "commit", "-m", "c2"], env=git_env, check=True, stdout=subprocess.PIPE)
            with mock.patch.object(manage_submodules, "EXPECTED_SUBMODULES", ("alpha",)), \
                 mock.patch.object(manage_submodules, "verify_cross_plugin_integrity", return_value=[]):
                self.assertEqual(manage_submodules.cmd_sync_pointers(root), 2)

            # Dirty tree fails closed in fast mode.
            (sub / "dirty.txt").write_text("d\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(sub), "push", "origin", "main"], env=git_env, check=True, stderr=subprocess.PIPE)
            with mock.patch.object(manage_submodules, "EXPECTED_SUBMODULES", ("alpha",)), \
                 mock.patch.object(manage_submodules, "verify_cross_plugin_integrity", return_value=[]):
                self.assertEqual(manage_submodules.cmd_sync_pointers(root), 2)
            (sub / "dirty.txt").unlink()

            # Full cmd_verify (skip_child_tests=False) executes child verify_plugin.py.
            with mock.patch.object(manage_submodules, "EXPECTED_SUBMODULES", ("alpha",)), \
                 mock.patch.object(manage_submodules, "verify_cross_plugin_integrity", return_value=[]), \
                 mock.patch.object(manage_submodules.subprocess, "run", wraps=subprocess.run) as wrap_run:
                self.assertEqual(manage_submodules.cmd_verify(root, offline=False, check_gitlink=False, skip_child_tests=False), 0)
                self.assertTrue(any("verify_plugin.py" in " ".join(map(str, c.args[0])) for c in wrap_run.call_args_list))


if __name__ == "__main__":
    unittest.main()
