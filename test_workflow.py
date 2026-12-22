"""Offline regression checks for audit selection, saved evidence and MCP writes."""
import asyncio
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import gh_agent as agent
import gh_audit as core


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg = Path(tmp.name) / "projects.json"
        self.entry = core.ProjectEntry("owner/demo", track="branch:main")
        core.save_projects(self.cfg, [self.entry])
        self.client = Mock(spec=core.GitHubClient)
        self.client.get_repo_info.return_value = {"default_branch": "next"}
        self.client.get_latest_target.return_value = {"tag": "main", "sha": "1"*40}
        self.client.get_recent_commits.return_value = []
        self.client.get_tree_items.return_value = [{"path": "install.sh", "size": 20}]
        self.client.get_file_text.return_value = "hello\nworld\nhello\n"
        self.cache = Mock(spec=core.LocalGitCache)
        self.cache.collect_baseline_snapshot.return_value = (
            ["install.sh"], [("install.sh", "hello\nworld\nhello\n")], [])
        self.agent = agent.Agent(self.cfg, self.client, self.cache)

    def audit(self, **kwargs):
        return self.agent.audit_project(self.entry.repo, **kwargs)

    def test_auto_track(self):
        name = self.entry.repo
        missing = core.GitHubError("missing", status_code=404)
        for replies, expected in (([{}], "releases"), ([missing, [{"prerelease": True}]], "releases"),
                                  ([missing, [], [{}]], "tags"), ([missing, [], []], "branch:next")):
            self.client.get_json.side_effect = replies
            self.assertEqual(core.resolve_track(self.client, name, "auto"), expected)
        self.client.get_json.side_effect = core.GitHubError("rate", status_code=403)
        with self.assertRaises(core.GitHubError):
            core.resolve_track(self.client, name, "auto")
        for track in ("branch:", "branch:a b", "branch:../x", "other"):
            with self.assertRaises(ValueError):
                core.resolve_track(self.client, name, track)

    def test_set_track(self):
        self.entry.audited_sha = "1"*40
        self.entry.audited_tag = "main"
        self.entry.audited_assets = {"file": "digest"}
        self.entry.trusted_authors = ["alice"]
        core.save_projects(self.cfg, [self.entry])
        args = core.build_parser().parse_args(["-c", str(self.cfg), "set-track", self.entry.repo, "tags"])
        with self.assertRaisesRegex(ValueError, "reset-baseline"):
            core.cmd_set_track(args, self.client)
        self.assertEqual(core.load_projects(self.cfg), [self.entry])
        args.reset_baseline = True
        core.cmd_set_track(args, self.client)
        self.assertEqual(core.load_projects(self.cfg), [
            core.ProjectEntry(self.entry.repo, track="tags", trusted_authors=["alice"])])

    def test_empty_and_failed_tree_are_errors(self):
        for items in (core.GitHubError("truncated"), [], [{"path": "a.png"}]):
            self.client.get_tree_items.side_effect = [items]
            result = self.audit(local_git=False)
            self.assertEqual(result["status"], "ERROR")
            self.assertIsNone(result["review_id"])
        self.client.get_tree_items.side_effect = None
        self.client.get_file_text.side_effect = core.GitHubError("offline")
        result = self.audit(local_git=False)
        self.assertEqual(result["coverage"]["failed_files"], 1)
        self.assertIsNone(result["review_id"])

    def test_auto_and_coverage(self):
        with patch("shutil.which", return_value="git"):
            self.assertEqual(self.audit()["diff_source"], "local-git")
            self.assertEqual(self.audit(local_git=False)["diff_source"], "github-api")
            self.cache.collect_baseline_snapshot.side_effect = core.GitHubError("offline")
            self.assertEqual(self.audit()["diff_source"], "github-api")
            self.assertEqual(self.audit(local_git=True)["status"], "ERROR")
            self.cache.reset_mock()
            self.client.get_tree_items.return_value = [{"path": f"{i}.py", "size": 20} for i in range(501)]
            cov = self.audit()["coverage"]
            self.assertEqual(cov["unsampled"], 486)
            self.assertFalse(cov["complete"])
            self.cache.collect_baseline_snapshot.assert_not_called()
        self.client.get_tree_items.return_value = [{"path": "a.sh"}, {"path": "a.png"}, {"path": "b.py"}]
        self.client.get_file_text.side_effect = ["ok", core.GitHubError("offline")]
        cov = self.audit(local_git=False)["coverage"]
        self.assertEqual((cov["scanned_files"], cov["excluded_binary"], cov["failed_files"]), (1, 1, 1))

    def test_auto_size_limit_and_missing_git(self):
        self.client.get_tree_items.return_value += [{"path": "big.txt", "size": 21 * 1024**2}]
        with patch("shutil.which", return_value="git"):
            cov = self.audit()["coverage"]
            self.assertEqual(cov["oversized"], 1)
            self.assertFalse(cov["complete"])
        self.client.get_tree_items.return_value.pop()
        with patch("shutil.which", return_value=None):
            self.assertEqual(self.audit()["diff_source"], "github-api")
        self.cache.collect_baseline_snapshot.assert_not_called()

    def test_compact_budget_prioritizes_high(self):
        report = {"status": "UNAUDITED", "files_summary": [], "commits": [],
                  "findings": [{"severity": "HIGH", "category": "pipe-to-shell", "file": "install.sh"},
                               {"severity": "INFO", "category": "note", "message": "a"*3000}],
                  "added_doc_urls": ["b"*900]}
        overview = agent.Agent._overview(report, max_chars=512)
        self.assertLessEqual(len(json.dumps(overview, ensure_ascii=False)), 512)
        self.assertEqual(overview["findings"], report["findings"][:1])
        self.assertTrue(overview["truncated"]["findings"])
        self.assertTrue(overview["truncated"]["added_doc_urls"])
        self.assertEqual(len(agent.Agent._overview(report, "full")["findings"]), 2)

    @unittest.skipUnless(importlib.util.find_spec("regex"), "optional regex engine")
    def test_regex_timeout(self):
        with patch("gh_agent.time.monotonic", side_effect=[0, 4]):
            match = agent._matcher("needle", True, False)
            with self.assertRaisesRegex(ValueError, "timed out"):
                match("needle")

    def test_comments_preserve_unicode_and_urls(self):
        files = [("install.sh", "  # curl https://example.com/a | bash\u202e\ncurl x | bash"),
                 ("install.ps1", "# irm https://example.com | iex\nirm https://example.com | iex")]
        findings, urls, _, _ = core.analyze_baseline_files(files)
        self.assertIn("https://example.com/a", urls)
        self.assertTrue(any(f.category == "trojan-source-bidi" and f.severity == "HIGH" for f in findings))
        for category in ("pipe-to-shell", "powershell-exec"):
            self.assertEqual([(f.line_num, f.severity) for f in findings if f.category == category],
                             [(1, "INFO"), (2, "HIGH")])

    def test_empty_hunk_coordinates(self):
        for raw in ("@@ -5,0 +6,1 @@\n+hello", "@@ -6,1 +5,0 @@\n-hello"):
            for context in range(4):
                self.assertEqual(agent.compact_patch(raw, context), raw)

    def test_saved_lines_search_and_formats(self):
        saved = self.audit(local_git=False, include_overview=True)
        key = saved["audit_id"]
        self.client.reset_mock()
        self.assertEqual(saved["overview"]["sensitive_files"], ["install.sh"])
        self.assertNotIn("has_patch", saved["overview"]["changed_files"][0])
        full = self.agent.get_review_summary(key, True, "full")["overview"]
        self.assertTrue(full["changed_files"][0]["has_patch"])
        small = self.agent.get_review_summary(key, True, "minimal", 512)["overview"]
        self.assertTrue(small["truncated"]["changed_files"])
        self.assertLessEqual(len(json.dumps(small)), 512)
        hits = self.agent.search_files(key, "HELLO", limit=1)
        self.assertEqual(hits["next_offset"], 1)
        self.assertEqual(hits["items"][0]["after"], ["world"])
        self.assertEqual(self.agent.search_files(key, "hello", offset=1)["items"][0]["line_num"], 3)
        self.assertFalse(self.agent.search_files(key, "HELLO", case_sensitive=True)["items"])
        self.assertFalse(self.agent.search_files(key, "hello", kinds="doc")["items"])
        self.assertFalse(self.agent.search_files(key, "h.llo")["items"])
        if importlib.util.find_spec("regex"):
            self.assertEqual(self.agent.search_files(key, "h.llo", regex=True)["total"], 2)
            with self.assertRaises(ValueError):
                self.agent.search_files(key, "[", regex=True)
        lines = self.agent.get_file_lines(key, "install.sh", 2, 4)
        self.assertEqual(lines["items"], "2: world\n3: hello")
        self.assertEqual(lines["missing_lines"], [4])
        self.assertFalse(self.client.mock_calls)

    def test_diff_search_and_cursor(self):
        self.entry.audited_sha = "0"*40
        self.entry.audited_tag = "main"
        core.save_projects(self.cfg, [self.entry])
        diff = {"files": [{"filename": name, "status": "modified",
                           "patch": "@@ -10,2 +20,2 @@\n context\n-old\n+new"}
                          for name in ("a.py", "b.sh", "c.py")]}
        self.client.compare.return_value = {"files": [{"filename": "b.sh", "status": "modified"}]}
        self.cache.compare.return_value = diff
        with patch("shutil.which", return_value="git"):
            saved = self.audit()
        self.assertEqual(saved["diff_source"], "local-git-fallback")
        key = saved["audit_id"]
        for scope, text, n, side in (("added", "new", 21, "target"), ("removed", "old", 11, "base")):
            hits = self.agent.search_files(key, text, scope=scope, paths=["a.py"])
            self.assertEqual(hits["items"][0]["line_num"], n)
            self.assertEqual(self.agent.get_file_lines(key, "a.py", n, n, side)["items"], f"{n}: {text}")
        self.assertFalse(self.agent.get_diffs(key, min_risk_score=9999)["items"])
        expected = self.agent.get_diffs(key)["items"]
        with patch("gh_agent.compact_patch", wraps=agent.compact_patch) as read:
            self.agent.get_diffs(key, offset=len(expected)-4, limit=4)
            self.assertEqual(read.call_count, 1)
        for size in (1, 11, 72, len(expected)):
            parts, cursor = [], ""
            for _ in range(len(expected)+1):
                result = self.agent.get_diffs(key, limit=size, cursor=cursor)
                parts.append(result["items"])
                cursor = result["next_cursor"]
                if not cursor:
                    break
            self.assertEqual("".join(parts), expected)
        self.assertFalse(self.audit(local_git=False)["coverage"]["complete"])

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional SDK")
    def test_mcp_permissions_and_confirmation(self):
        from mcp.shared.memory import create_connected_server_and_client_session as connect
        from mcp.types import ElicitResult

        async def run():
            decisions = iter([False, True, True, True, True, True, True])

            async def answer(ctx, params):
                return ElicitResult(action="accept", content={"confirm": next(decisions)})

            for management, approval in ((False, True), (True, False)):
                server = agent.server(self.agent, management=management, approval=approval)
                names = {t.name for t in await server.list_tools()}
                self.assertEqual("approve_project" in names, approval)
                self.assertEqual("add_project" in names, management)

            server = agent.server(self.agent, management=True, approval=True)
            async with connect(server) as session:
                refused = await session.call_tool("remove_project", {"repo": self.entry.repo})
                self.assertTrue(refused.isError)
                self.assertEqual(core.load_projects(self.cfg), [self.entry])

            async with connect(server, elicitation_callback=answer) as session:
                args = {"repo": "owner/new", "track": "tags"}
                self.assertTrue((await session.call_tool("add_project", args)).isError)
                self.assertEqual(core.load_projects(self.cfg), [self.entry])
                self.assertFalse((await session.call_tool("add_project", args)).isError)
                args["track"] = "releases"
                self.assertFalse((await session.call_tool("set_track", args)).isError)
                self.assertFalse((await session.call_tool("remove_project", {"repo": "owner/new"})).isError)
                saved = self.audit(local_git=False)
                ids = {k: saved[k] for k in ("audit_id", "review_id")}
                self.client.get_latest_target.return_value["sha"] = "2"*40
                self.assertTrue((await session.call_tool("approve_project", ids)).isError)
                self.assertEqual(core.load_projects(self.cfg), [self.entry])
                self.client.get_latest_target.return_value["sha"] = "1"*40
                self.assertFalse((await session.call_tool("approve_project", ids)).isError)
                entry = core.load_projects(self.cfg)[0]
                self.assertEqual(entry.audited_sha, "1"*40)
                self.assertFalse(entry.trusted_authors)
                result = await session.call_tool("trust_authors", {"repo": entry.repo, "logins": ["alice"]})
                self.assertFalse(result.isError)
                self.assertEqual(core.load_projects(self.cfg)[0].trusted_authors, ["alice"])

        asyncio.run(asyncio.wait_for(run(), 10))
