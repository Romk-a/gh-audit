"""Offline agent integration tests. Install requirements-mcp.txt to enable the SDK round trip."""
import asyncio
import importlib.util
import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import gh_agent
import gh_analysis
import gh_tools
import gh_audit as core
from test_gh_audit import make_tar_gz

CLI = Path(__file__).with_name("gh_audit.py").resolve()


# Independent snapshot of public tool names. Update only for intentional API changes.
EXPECTED_COMPACT = frozenset("""
audit_project check_updates get_assets get_audit_history get_audit_report get_capabilities
get_changed_files get_commits get_diffs get_file_content get_findings get_review_summary
list_projects search_files verify_release_bundle
""".split())
EXPECTED_FULL = EXPECTED_COMPACT | frozenset("""
audit_dependencies compare_releases compare_versions export_review export_sarif
get_argument_changes get_asset_hashes get_behavior_history get_behavior_summary
get_changed_functions get_contributors get_external_review get_external_reviews get_file_diff
get_file_lines get_file_ranges get_network_inventory get_project_overview get_review_coverage
get_review_issues get_review_notes get_security_overview get_source_files get_source_tree
get_supply_chain_summary get_test_changes get_trust_assessment record_source_review
save_review_notes sync_review_issues verify_release
""".split())
MANAGEMENT = {"add_project", "set_track", "remove_project"}
APPROVAL = {"approve_project", "trust_authors"}


class AgentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg = Path(tmp.name) / "projects.json"
        self.entry = core.ProjectEntry("owner/demo", audited_tag="v1", audited_sha="1"*40, notes="private")
        core.save_projects(self.cfg, [self.entry])
        self.client = Mock(spec=core.GitHubClient)
        self.client.get_repo_info.return_value = {"full_name": "owner/demo"}
        self.client.resolve_ref_sha.side_effect = lambda repo, tag: tag[1]*40
        self.client.api_base = "https://api.github.com"
        self.old = make_tar_gz({"old/a": b"old", "old/b": b"same", "old/c": b"old"})
        self.new = make_tar_gz({"new/a": b"new", "new/b": b"same", "new/.github/workflows/build.yml": b"ci"})
        self.client.download_bytes.return_value = self.new
        self.assets = [{"name": "new.tgz", "size": len(self.new), "id": 2}]
        self.client.get_latest_target.return_value = {"sha": "2"*40, "tag": "v2", "assets": self.assets}
        self.client.compare.return_value = {"status": "ahead", "commits": [], "files": [
            {"filename": "a.py", "status": "modified", "patch": "@@ -1 +1 @@\n+print(123)"},
            {"filename": "bin.exe", "status": "added"}]}
        self.agent = gh_agent.Agent(self.cfg, self.client)
        self.original = self.cfg.read_bytes()
        self.summary = self.agent.check_updates()["items"][0]
        self.key = self.summary["audit_id"]

    def tearDown(self):
        self.assertEqual(self.cfg.read_bytes(), self.original)

    def test_documentation_line_overview(self):
        table = "| Name | " + "описание " * 80 + "|"
        code = table + " eval(value) |"
        data = table + " ![image](data:image/png;base64,AAAA) |"
        patch = "@@ -0,0 +1,7 @@\n" + "".join("+" + line + "\n" for line in [table] * 5 + [code, data])
        self.client.compare.return_value["files"] = [
            {"filename": "README.ru.md", "status": "modified", "patch": patch}]
        item = self.agent.check_updates(only_actionable=True, include_overview=True)["items"][0]
        rows = [row for row in item["overview"]["findings"] if row["category"] == "long-obfuscated-line"]
        self.assertEqual(len(rows), 6)
        self.assertIn("suppressed", rows[-1]["message"])
        kinds = {row["line_kind"]: row for row in rows[:-1]}
        self.assertEqual(set(kinds), {"markdown-table", "code-like", "encoded-data"})
        self.assertEqual(kinds["code-like"]["line_num"], 6)
        self.assertEqual(kinds["encoded-data"]["line_length"], len(data))
        for row in rows[:-1]:
            self.assertEqual(row["severity"], "INFO")
            self.assertNotIn("snippet", row)
        saved = self.agent.get_findings(item["audit_id"])["items"]
        evidence = next(row for row in saved if row.get("line_kind") == "code-like")
        self.assertTrue(evidence["snippet"])
        self.assertIn("Very long line", evidence["message"])

    def test_documentation_line_kinds(self):
        prose = "Подробное описание настройки. " * 25
        for kind, line in [
            ("prose", prose),
            ("markdown-table", "| name | " + prose + "|"),
            ("markdown-link", "[" + prose + "](https://example.org)"),
            ("badge", "![CI](https://img.shields.io/badge/ci-green) " * 16),
            ("html-markup", "<div>" + prose + "</div>"),
            ("code-like", "[link](" + prose + "javascript:alert(1))"),
            ("encoded-data", "![CI](https://img.shields.io/" + "ABCD" * 160 + ")"),
            ("unknown", "?" * 601),
        ]:
            with self.subTest(kind=kind):
                findings, *_ = core.analyze_baseline_files([("docs/setup.md", "  " + line)])
                hit = next(f for f in findings if f.category == "long-obfuscated-line")
                self.assertEqual(hit.line_kind, kind)
                self.assertEqual(hit.line_length, len(line.strip()))
                self.assertEqual(core.Finding(**hit.to_dict()), hit)
        findings, *_ = core.analyze_baseline_files([("README.md", "?" * 600), ("app.py", "?" * 601)])
        hits = [f for f in findings if f.category == "long-obfuscated-line"]
        self.assertEqual([(f.file, f.severity) for f in hits], [("app.py", "HIGH")])
        self.assertNotIn("line_kind", hits[0].to_dict())
        self.assertNotIn("line_length", hits[0].to_dict())

    def test_persistent_history_and_pagination(self):
        self.assertEqual(self.summary["status"], "UPDATE")
        self.assertNotIn("private", str(self.agent.list_projects()))
        second = gh_agent.Agent(self.cfg, self.client)
        next_key = second.audit_project("owner/demo")["audit_id"]
        self.assertNotEqual(next_key, self.key)
        self.assertEqual(second.get_review_summary(self.key), self.summary)
        self.assertEqual(second.get_audit_history("owner/demo", limit=1)["next_offset"], 1)
        self.assertEqual(second.get_audit_history("owner/demo", offset=1)["items"], [self.summary])
        self.assertEqual(second.get_changed_files(self.key)["total"], 2)
        self.assertEqual(second.get_commits(self.key)["total"], 0)
        self.assertEqual(second.get_file_diff(self.key, "a.py", 0, 2)["items"], "@@")
        self.assertEqual(second.get_findings(self.key, path="missing")["items"], [])
        self.client.get_file_text.return_value = "hello"
        self.assertEqual(second.get_file_content(self.key, "a.py", "base")["items"], "hello")
        self.client.get_file_text.assert_called_once_with("owner/demo", "a.py", "1"*40)
        self.assertEqual(self.agent.db.path.stat().st_mode & 0o077, 0)
        os.chmod(self.agent.db.path, 0o644)
        self.assertEqual(second.audit_project("Owner/Demo")["repo"], "owner/demo")
        self.assertEqual(second.get_audit_history("OWNER/DEMO")["total"], 3)
        self.assertEqual(self.agent.db.path.stat().st_mode & 0o077, 0)
        sym_cfg = self.cfg.parent / "sym_projects.json"
        sym_cfg.write_text("[]")
        (self.cfg.parent / "sym_projects.json.gh-audit.sqlite3").symlink_to(self.agent.db.path)
        with self.assertRaisesRegex(ValueError, "symlink"):
            gh_agent.Agent(sym_cfg, self.client).db.connect()
        for func, args in [(second.audit_project, ("other/repo",)), (second.get_file_diff, (self.key, "bin.exe")),
                           (second.get_file_content, (self.key, "../projects.json")),
                           (second.get_commits, (self.key, -1)), (second.get_review_summary, ("missing",)),
                           (second.get_contributors, (self.key, True))]:
            with self.assertRaises(ValueError):
                func(*args)

    def test_assets_and_archive_diff(self):
        old = [{"name": "old.tgz", "size": len(self.old), "id": 1}]
        self.client.get_json.side_effect = lambda path: {"assets": old if path.endswith("v1") else self.assets}
        self.client.download_bytes.side_effect = lambda url, **kwargs: self.old if url.endswith("/1") else self.new
        self.client.get_tree_items.return_value = [{"path": "a", "sha": core.git_blob_sha1(b"new")}]
        self.assertEqual(self.agent.get_assets(self.key, "base")["items"][0]["id"], 1)
        diff = self.agent.compare_releases(self.key, "old.tgz", "new.tgz")
        self.assertEqual(diff["counts"], {"added": 1, "modified": 1, "removed": 1})
        self.assertEqual(diff["items"][0]["path"], ".github/workflows/build.yml")
        self.assertTrue(diff["items"][0]["build"])
        self.assertEqual(self.agent.verify_release(self.key, "new.tgz")["findings"][0]["category"], "archive-drift")
        self.client.download_bytes.reset_mock()
        with unittest.mock.patch("shutil.which", return_value=None):
            both = self.agent.verify_release(self.key, "new.tgz", attestation=True)
        self.assertTrue(both["attestation_requested"])
        self.assertEqual(self.client.download_bytes.call_count, 1)
        big_bin = {"name": "app.apk", "size": 60 * 1024 * 1024, "id": 9}
        self.assets.append(big_bin)
        big_agent = gh_agent.Agent(self.cfg, self.client)
        big_key = big_agent.audit_project("owner/demo")["audit_id"]
        with unittest.mock.patch("shutil.which", return_value=None):
            att_res = big_agent.verify_release(big_key, "app.apk", attestation=True)
        self.assertFalse(att_res["archive_requested"])
        self.assertEqual(att_res["findings"][0]["category"], "attestation-skipped")
        self.assets.pop()
        self.assets[0]["id"] = 3
        with self.assertRaisesRegex(ValueError, "changed"):
            self.agent.verify_release(self.key, "new.tgz")

    def test_contributors_real_git(self):
        repo = self.cfg.parent / "repo"
        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), "-c", "user.name=Builder",
                                            "-c", "user.email=b@example.org", *args], text=True).strip()
        repo.mkdir()
        git("init", "-q")
        git("commit", "--allow-empty", "-qm", "empty initial")
        for i in range(10):
            target = "gradle-wrapper.properties" if i % 2 else "setup.cfg"
            (repo / target).write_text(str(i))
            git("add", target)
            git("commit", "-qm", "build change")
        git("commit", "--allow-empty", "-qm", "empty release tag")
        cache = core.LocalGitCache(self.cfg.parent / "cache")
        cache.ensure_repo(self.entry.repo, remote_url=str(repo))
        result = gh_analysis.contributors(cache, self.entry.repo, git("rev-parse", "HEAD"), 12)
        self.assertFalse(result["truncated"])
        self.assertEqual(result["sampled"], 12)
        self.assertEqual(result["contributors"][0]["commits"], 12)
        self.assertEqual(result["contributors"][0]["build_commits"], 10)
        self.assertEqual(result["contributors"][0]["build_only"], 10)
        self.assertEqual(result["contributors"][0]["signal"], "high")

    def test_relative_signals_and_small_samples(self):
        cache = Mock()
        records = []
        for author, builds in enumerate([0, 1, 2, 3, 10, 1]):
            for n in range(10 if author != 5 else 1):
                path = "build.rs" if n < builds else "src/lib.rs"
                records.append(f"\0{'a'*40}\0user{author}\0\n{path}\0")
        cache._run_git.return_value = "".join(records)
        data = gh_analysis.contributors(cache, self.entry.repo, "2"*40, 100)
        self.assertEqual(data["mode"], "relative")
        self.assertEqual(data["contributors"][0]["signal"], "high")
        self.assertEqual(data["contributors"][-1]["signal"], "insufficient")

    def test_corrupt_archive_and_changed_digest(self):
        self.client.download_bytes.return_value = self.new
        metadata = dict(self.assets[0], browser_download_url="unused", digest="sha256:" + "0"*64)
        with self.assertRaisesRegex(core.GitHubError, "digest"):
            core.download_checked_asset(self.client, metadata)
        duplicate = make_tar_gz({"pkg/name": b"1", "./pkg/name": b"2"})
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            gh_analysis.compare_archives(duplicate, "dup.tar.gz", self.new, "new.tgz")

    def test_error_saved_without_review_id(self):
        self.client.get_latest_target.side_effect = core.GitHubError("offline")
        summary = self.agent.audit_project(self.entry.repo)
        self.assertEqual(summary["status"], "ERROR")
        self.assertIsNone(summary["review_id"])
        self.assertEqual(self.agent.get_audit_history(self.entry.repo)["items"][0]["error"], "offline")

    def test_ok_versions_same_commit_different_tag(self):
        self.client.get_latest_target.return_value = {"sha": "1"*40, "tag": "v2", "assets": []}
        result = self.agent.check_updates(only_actionable=True)
        self.assertEqual(result["ok_versions"], {
            "owner/demo": {"track": "releases", "audited_sha": "1"*40,
                           "audited_tag": "v1", "latest_tag": "v2"},
        })
        self.assertEqual(result["items"], [])
        self.assertNotIn("ok_versions", self.agent.check_updates())

    def test_ok_versions_branch_without_audited_tag(self):
        cfg = self.cfg.parent / "branch.json"
        entry = core.ProjectEntry("owner/demo", track="branch:main", audited_sha="1"*40)
        core.save_projects(cfg, [entry])
        self.client.get_latest_target.return_value = {"sha": "1"*40, "tag": "main", "assets": []}
        result = gh_agent.Agent(cfg, self.client).check_updates(only_actionable=True)
        self.assertEqual(result["ok_versions"], {
            "owner/demo": {"track": "branch:main", "audited_sha": "1"*40},
        })

    def test_overview_batch_diffs_compaction_and_lockfile_summary(self):
        cfg2 = self.cfg.parent / "token_efficient.json"
        up_entry = core.ProjectEntry("owner/update", audited_tag="v1", audited_sha="1"*40, trusted_authors=["alice"])
        ok_entry = core.ProjectEntry("owner/clean", audited_tag="v1", audited_sha="1"*40, trusted_authors=["bob"])
        core.save_projects(cfg2, [up_entry, ok_entry])
        client = Mock(spec=core.GitHubClient)
        client.api_base = "https://api.github.com"
        client.get_repo_info.side_effect = lambda r: {"full_name": r}
        client.resolve_ref_sha.return_value = "1"*40
        client.get_latest_target.side_effect = lambda e: (
            {"sha": "1"*40, "tag": "v1", "assets": []}
            if e.repo == "owner/clean"
            else {"sha": "2"*40, "tag": "v2", "assets": []}
        )
        long_patch = (
            "@@ -10,9 +10,10 @@ def run():\n"
            " line10\n line11\n line12\n"
            "-old_call()\n"
            "+url = 'https://c2.example/hook'\n"
            "+ip = '198.51.100.7'\n"
            " line14\n line15\n line16\n line17\n line18\n"
            "+tail = 1\n"
        )
        lock_patch = (
            "@@ -1,2 +1,6 @@\n"
            '+  "node_modules/evil": {\n'
            '+    "resolved": "https://evil.example/evil-1.0.0.tgz",\n'
            '+    "integrity": "sha512-' + ("a" * 200) + '"\n'
            "+  }\n"
        )
        client.compare.return_value = {
            "status": "ahead",
            "commits": [
                {
                    "sha": "2"*40,
                    "author": {"login": "alice"},
                    "commit": {"message": "trusted commit", "author": {"name": "Alice"}, "verification": {"verified": True}},
                },
                {
                    "sha": "3"*40,
                    "author": {"login": "mallory"},
                    "commit": {"message": "outsider commit", "author": {"name": "Mallory"}, "verification": {"verified": False}},
                },
            ],
            "files": [
                {"filename": "Makefile", "status": "modified", "additions": 1, "deletions": 0, "patch": "@@ -1 +1,2 @@\n all:\n+\t@echo ok"},
                {"filename": "src/core.py", "status": "modified", "additions": 3, "deletions": 1, "patch": long_patch},
                {"filename": "package-lock.json", "status": "modified", "additions": 4, "deletions": 0, "patch": lock_patch},
                {"filename": "README.md", "status": "modified", "additions": 50, "deletions": 0, "patch": "@@ -1 +1,2 @@\n+# Docs only"},
                {"filename": "tests/test_core.py", "status": "modified", "additions": 20, "deletions": 0, "patch": "@@ -1 +1,2 @@\n+assert True"},
                {"filename": "payload.bin", "status": "added"},
            ],
        }
        ag = gh_agent.Agent(cfg2, client)
        res = ag.check_updates(limit=10, only_actionable=True, include_overview=True)
        self.assertEqual(res["ok_count"], 1)
        self.assertEqual(res["ok_repos"], ["owner/clean"])
        self.assertEqual(
            res["ok_versions"],
            {"owner/clean": {"track": "releases", "audited_tag": "v1", "audited_sha": "1"*40}},
        )
        # OK repos are NOT persisted to SQLite when only_actionable=True
        self.assertEqual(ag.get_audit_history("owner/clean")["total"], 0)
        self.assertEqual(len(res["items"]), 1)

        item = res["items"][0]
        aid = item["audit_id"]
        self.assertTrue(item["has_trusted_authors"])
        self.assertIn("https://c2.example/hook", item["added_urls"])
        self.assertIn("198.51.100.7", item["added_ips"])
        ov = item["overview"]
        self.assertEqual([c["trusted"] for c in ov["commits"]], [True, False])
        kinds_by_file = {f["filename"]: f["kind"] for f in ov["changed_files"]}
        self.assertEqual(
            kinds_by_file,
            {
                "Makefile": "build",
                "src/core.py": "code",
                "package-lock.json": "lockfile",
                "README.md": "doc",
                "tests/test_core.py": "test",
                "payload.bin": "code",
            },
        )
        # Saved review summary with include_overview=True matches offline without calling GitHub
        client.reset_mock()
        offline = ag.get_review_summary(aid, include_overview=True)
        client.get_latest_target.assert_not_called()
        self.assertEqual(offline["overview"], ov)

        # Default get_diffs pulls build+code+lockfile (summarized!) and skips doc, test, and no-patch binary
        batch = ag.get_diffs(aid, context_lines=1)
        inc_names = [f["filename"] for f in batch["included_files"]]
        self.assertEqual(set(inc_names), {"Makefile", "src/core.py", "package-lock.json"})
        skip_reasons = {f["filename"]: f["reason"] for f in batch["skipped_files"]}
        self.assertEqual(
            skip_reasons,
            {"README.md": "filtered_kind", "tests/test_core.py": "filtered_kind", "payload.bin": "no_patch"},
        )
        self.assertIn("[lockfile summary for package-lock.json:", batch["items"])
        self.assertNotIn("sha512-" + ("a" * 50), batch["items"])
        self.assertNotIn("line10", batch["items"])
        self.assertNotIn("line16", batch["items"])

        # Exact line numbers in iter_added_lines must remain identical under context_lines=1 and context_lines=0
        for ctx in (0, 1, 2, 3):
            compacted = gh_agent.compact_patch(long_patch, ctx)
            self.assertEqual(core.iter_added_lines(compacted), core.iter_added_lines(long_patch))

        # Explicit paths fetch doc/test on demand
        doc_only = ag.get_diffs(aid, paths=["README.md"], context_lines=0)
        self.assertEqual([f["filename"] for f in doc_only["included_files"]], ["README.md"])
        self.assertIn("+# Docs only", doc_only["items"])

    def test_cli_json(self):
        cmd = [sys.executable, str(CLI), "-c", str(self.cfg), "agent"]
        out = subprocess.check_output(cmd + ["get_review_summary", json.dumps({"audit_id": self.key})])
        self.assertEqual(json.loads(out), self.summary)
        rejected = subprocess.run(cmd + ["approve"], capture_output=True)
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("error", json.loads(rejected.stdout))

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP SDK")
    def test_stdio(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def run():
            params = StdioServerParameters(command=sys.executable, args=[str(CLI), "-c", str(self.cfg), "mcp"])
            async with stdio_client(params) as streams, ClientSession(*streams) as session:
                await session.initialize()
                names = {t.name for t in (await session.list_tools()).tools}
                self.assertEqual(names, EXPECTED_FULL)
                self.assertNotIn("approve", names)
                reply = await session.call_tool("get_review_summary", {"audit_id": self.key})
                self.assertFalse(reply.isError, reply.content)
                self.assertEqual(reply.structuredContent, self.summary)
                diff = await session.call_tool("get_file_diff", {"audit_id": self.key, "path": "a.py"})
                self.assertIn("print(123)", diff.structuredContent["items"])
                batch = await session.call_tool("get_diffs", {"audit_id": self.key, "context_lines": 1})
                self.assertFalse(batch.isError, batch.content)
                self.assertIn("print(123)", batch.structuredContent["items"])
                caps = await session.call_tool("get_capabilities", {})
                self.assertEqual(set(caps.structuredContent["tools"]), names)
                self.assertEqual(caps.structuredContent["transport"], "mcp")
                self.assertEqual(caps.structuredContent["api_version"], 3)
                for name in ("get_behavior_history", "get_argument_changes", "get_asset_hashes",
                             "get_trust_assessment", "get_external_reviews", "export_sarif", "export_review",
                             "get_test_changes", "get_behavior_summary", "get_source_tree",
                             "get_project_overview", "get_review_coverage", "get_security_overview",
                             "get_network_inventory", "get_supply_chain_summary", "get_audit_report"):
                    result = await session.call_tool(name, {"audit_id": self.key})
                    self.assertFalse(result.isError, result.content)
                saved = await session.call_tool("save_review_notes", {
                    "audit_id": self.key, "verdict": "hold", "tested_scenarios": [], "limitations": ["static"],
                    "findings": [{"title": "review", "severity": "MEDIUM"}]})
                self.assertFalse(saved.isError, saved.content)
                for name in ("get_review_issues", "get_review_notes"):
                    read = await session.call_tool(name, {"repo": self.entry.repo})
                    self.assertEqual(read.structuredContent["total"], 1)
                err = await session.call_tool("audit_project", {"repo": "untracked/repo"})
                self.assertTrue(err.isError)
        asyncio.run(asyncio.wait_for(run(), timeout=20))

    def test_tool_contract_without_sdk(self):
        self.assertCountEqual(gh_agent.TOOLS, EXPECTED_FULL)
        self.assertCountEqual(gh_tools.COMPACT, EXPECTED_COMPACT)
        for name in EXPECTED_FULL:
            with self.subTest(tool=name):
                params = set(inspect.signature(getattr(gh_agent.Agent, name)).parameters) - {"self"}
                self.assertEqual(set(gh_tools.describe(name, params, strict=True)), params)

    def test_documented_page_limits(self):
        self.client.get_file_text.return_value = "print(123)\n"
        for method, args, maximum in (
            (self.agent.get_review_notes, (self.entry.repo,), 20),
            (self.agent.get_changed_functions, (self.key, "a.py"), 50),
            (self.agent.get_changed_files, (self.key,), 100),
            (self.agent.get_diffs, (self.key,), 24000),
        ):
            with self.subTest(tool=method.__name__):
                description = gh_tools.describe(method.__name__, ["limit"], strict=True)["limit"]
                self.assertIn(f"1–{maximum}.", description)
                method(*args, limit=maximum)
                with self.assertRaisesRegex(ValueError, "limit"):
                    method(*args, limit=maximum + 1)

    def test_missing_metadata(self):
        with patch.dict(gh_tools.COMMON):
            del gh_tools.COMMON["repo"]
            for value in (None, "  "):
                if value is not None:
                    gh_tools.COMMON["repo"] = value
                with self.assertRaisesRegex(ValueError, r"audit_project\.repo"):
                    gh_tools.describe("audit_project", ["repo"], strict=True)
                with self.assertLogs("gh_tools", level="WARNING") as logs:
                    descriptions = gh_tools.describe("audit_project", ["repo", "local_git"])
                self.assertIn("audit_project.repo", logs.output[0])
                self.assertEqual(set(descriptions), {"local_git"})
                self.assertIn("repo", gh_tools.describe("add_project", ["repo"], strict=True))

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP SDK")
    def test_missing_description_preserves_mcp_input(self):
        server = gh_agent.server(self.agent)
        with patch.dict(gh_tools.COMMON), self.assertLogs("gh_tools", level="WARNING"):
            del gh_tools.COMMON["repo"]
            tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
        self.assertEqual(set(tools), EXPECTED_FULL)
        schema = tools["audit_project"].inputSchema
        self.assertIn("repo", schema["required"])
        self.assertEqual(schema["properties"]["repo"]["type"], "string")
        self.assertTrue(schema["properties"]["local_git"]["description"])

    def test_tool_discovery_help(self):
        help_data = json.loads(subprocess.check_output([sys.executable, CLI, "-c", self.cfg, "agent", "help"]))
        self.assertEqual(set(help_data), EXPECTED_FULL)
        self.assertEqual({name for name, row in help_data.items() if row["compact"]}, EXPECTED_COMPACT)
        self.assertIn("character", help_data["get_file_diff"]["parameters"]["offset"])
        self.assertIn("item", help_data["get_findings"]["parameters"]["offset"])
        self.assertIn("OSV", help_data["audit_dependencies"]["parameters"]["query_osv"])
        bad = subprocess.run([sys.executable, CLI, "mcp", "--profile", "unknown"], capture_output=True)
        self.assertEqual(bad.returncode, 2)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP SDK")
    def test_compact_stdio(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def run():
            params = StdioServerParameters(command=sys.executable,
                                           args=[str(CLI), "-c", str(self.cfg), "mcp", "--profile", "compact"])
            async with stdio_client(params) as streams, ClientSession(*streams) as session:
                await session.initialize()
                tools = {t.name: t for t in (await session.list_tools()).tools}
                self.assertEqual(set(tools), EXPECTED_COMPACT)
                caps = (await session.call_tool("get_capabilities", {})).structuredContent
                self.assertEqual(caps["tool_profile"], "compact")
                self.assertEqual(set(caps["tools"]), set(tools))
                self.assertTrue({"audit_project", "get_assets", "verify_release_bundle"} <= tools.keys())
                self.assertFalse({"approve_project", "add_project", "save_review_notes"} & tools.keys())
                patch = await session.call_tool("get_diffs", {"audit_id": self.key, "paths": ["a.py"]})
                self.assertIn("print(123)", patch.structuredContent["items"])
                hidden = await session.call_tool("save_review_notes", {
                    "audit_id": self.key, "verdict": "hold", "tested_scenarios": [], "limitations": [], "findings": []})
                self.assertTrue(hidden.isError)
                self.assertEqual(self.agent.get_review_notes(self.entry.repo)["total"], 0)
                self.assertIn("next_cursor", tools["get_diffs"].inputSchema["properties"]["cursor"]["description"])

        asyncio.run(asyncio.wait_for(run(), timeout=20))

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP SDK")
    def test_schema_metadata_and_profile_isolation(self):
        from mcp.shared.memory import create_connected_server_and_client_session as connect

        async def run():
            full = gh_agent.server(self.agent, approval=True, management=True)
            small = gh_agent.server(self.agent, profile="compact", management=True)
            for server, profile, expected in [
                (full, "full", EXPECTED_FULL | MANAGEMENT | APPROVAL),
                (small, "compact", EXPECTED_COMPACT | MANAGEMENT),
            ]:
                async with connect(server) as session:
                    tools = (await session.list_tools()).tools
                    self.assertCountEqual([tool.name for tool in tools], expected)
                    names = {t.name for t in tools}
                    self.assertIn("add_project", names)
                    self.assertEqual("approve_project" in names, server is full)
                    caps = (await session.call_tool("get_capabilities", {})).structuredContent
                    self.assertEqual(caps["tool_profile"], profile)
                    self.assertEqual(set(caps["tools"]), names)
                    for tool in tools:
                        self.assertTrue(tool.description)
                        properties = tool.inputSchema["properties"]
                        descriptions = gh_tools.describe(tool.name, properties, strict=True)
                        for key, schema in properties.items():
                            self.assertEqual(schema.get("description"), descriptions[key], (tool.name, key))
            self.assertEqual(self.agent.get_capabilities()["transport"], "cli")
            self.assertEqual(self.agent.get_capabilities()["tool_profile"], "full")
        asyncio.run(asyncio.wait_for(run(), timeout=20))
