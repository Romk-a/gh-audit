"""Public API fixtures. No network, credentials or user configuration needed."""
import base64
import inspect
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import gh_agent
import gh_audit as core
import gh_evidence
from test_gh_audit import make_tar_gz


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.repo = "forge.example/team/demo"
        self.client = core.GitHubClient("fixture-token")

    def test_forgejo_repo_helpers(self):
        self.assertEqual(core.normalize_repo_name(f"https://{self.repo}/src/branch/main/CHANGELOG.md"), self.repo)
        self.assertEqual(core.normalize_repo_name(f"{self.repo}.git"), self.repo)
        self.assertEqual(core.parse_repo_target(self.repo), ("forge.example", "team/demo", False))
        self.assertFalse(core.is_github_repo(self.repo))
        self.assertTrue(core.is_github_repo("acme/demo"))
        self.assertEqual(core.repo_remote_url(self.repo), f"https://{self.repo}.git")
        self.assertEqual(core.repo_compare_url(self.repo, "aaa", "bbb"), f"https://{self.repo}/compare/aaa...bbb")
        with self.assertRaises(ValueError):
            core.normalize_repo_name(f"https://user:pass@{self.repo}")

    def test_forgejo_client_routing(self):
        url, is_gh = self.client._resolve_request_url(f"/repos/{self.repo}/tags?per_page=30")
        self.assertFalse(is_gh)
        self.assertEqual(url, "https://forge.example/api/v1/repos/team/demo/tags?limit=30")
        self.assertNotIn("Authorization", self.client._headers(is_github=False))
        self.assertIn("Authorization", self.client._headers(is_github=True))

    def test_exact_tag_or_error(self):
        ref = dict(ref="refs/tags/v10", object=dict(type="commit", sha="1"*40))
        with patch.object(self.client, "get_json", return_value=[ref]) as get:
            with self.assertRaises(core.GitHubError):
                self.client.resolve_ref_sha(self.repo, "v1")
            get.assert_called_once()
            ref["ref"] = "refs/tags/v1"
            self.assertEqual(self.client.resolve_ref_sha(self.repo, "v1"), "1"*40)

    def test_annotated_tag_and_cycle(self):
        tag = dict(type="tag", sha="2"*40)
        ref = dict(ref="refs/tags/a+b", object=tag)
        for obj in [tag, dict(type="commit", sha="3"*40)]:
            with patch.object(self.client, "get_json", side_effect=[[ref], dict(object=obj)]):
                if obj == tag:
                    with self.assertRaises(core.GitHubError):
                        self.client.resolve_ref_sha(self.repo, "a+b")
                else:
                    self.assertEqual(self.client.resolve_ref_sha(self.repo, "a+b"), "3"*40)

    def test_branch_does_not_resolve_same_named_tag(self):
        with patch.object(self.client, "get_json", return_value=dict(name="main", commit={"id":"4"*40})) as get:
            latest = self.client.get_latest_target(core.ProjectEntry(self.repo, track="branch:main"))
            get.assert_called_once_with(f"/repos/{self.repo}/branches/main")
            self.assertEqual(latest["sha"], "4"*40)
            self.assertTrue(latest["html_url"].endswith("/src/branch/main"))

    def test_api_only_and_missing_compare(self):
        client = Mock(spec=core.GitHubClient)
        client.get_repo_info.return_value = {}
        client.get_latest_target.return_value = dict(tag="main", sha="2"*40, assets=[])
        entry = core.ProjectEntry(self.repo, track="branch:main", audited_tag="main", audited_sha="1"*40)
        for mode, binary, payload in [(False, "git", {}), ("auto", None, {"files":[]})]:
            cache = Mock()
            client.compare.return_value = payload
            with patch("shutil.which", return_value=binary):
                report = core.audit_project(client, entry, local_git=mode, git_cache=cache)
            cache.compare.assert_not_called()
            self.assertEqual(report["diff_source"], "forgejo-api")
            self.assertFalse(report["coverage"]["complete"])
            self.assertEqual(report["status"], "UPDATE" if payload else "ERROR")

    def test_wrong_asset_host_is_not_contacted(self):
        asset = dict(id=1, name="demo", size=1, browser_download_url="https://elsewhere.example/demo")
        with patch.object(self.client, "download_bytes") as download:
            row, = core.observe_assets(self.client, self.repo, [asset])
            self.assertIn("hash_error", row)
            download.assert_not_called()

    def test_all_agent_tools(self):
        for host in ("forgejo.example", "gitea.example:3000"):
            with self.subTest(host=host), tempfile.TemporaryDirectory() as root:
                self.exercise_tools(host, Path(root))

    def exercise_tools(self, host, root):
        repo = host + "/team/demo"
        url = f"https://{host}/team/demo/releases/download/"
        api = f"https://{host}/api/v1/repos/team/demo"
        data = make_tar_gz({"demo/a.py": b"x=2\n"})
        def release(v):
            return dict(tag_name="v"+v, assets=[dict(name="app.tgz", id=int(v), size=len(data),
                browser_download_url=url+"v"+v+"/app.tgz")])

        def request(req, timeout):
            self.assertIsNone(req.get_header("Authorization"))
            address = req.full_url
            if address.startswith(url):
                return io.BytesIO(data)
            self.assertTrue(address.startswith(api), address)
            path = address[len(api):]
            if path.startswith("/git/refs/tags/v"):
                v = path[-1]
                row = dict(ref="refs/tags/v"+v, object=dict(type="commit", sha=v*40))
                body = [row] if host.startswith("forgejo") else row
            elif path.startswith("/releases/tags/"):
                body = release(path[-1])
            elif path.startswith("/git/trees/"):
                body = {"tree":[dict(path="a.py", type="blob", size=4)]}
            elif path.startswith("/contents/a.py?ref="):
                body = dict(encoding="base64", content=base64.b64encode(b"x=2\n").decode())
            else:
                body = {"":{"full_name":"team/demo"}, "/releases/latest":release("2"),
                        "/issues/1":{"number":1,"state":"open"}}[path]
            response = io.BytesIO(json.dumps(body).encode())
            response.headers = {}
            return response

        cfg = root/"projects.json"
        core.save_projects(cfg, [core.ProjectEntry(repo, audited_tag="v1", audited_sha="1"*40)])
        cache = core.LocalGitCache(root/"cache")
        agent = gh_agent.Agent(cfg, self.client, cache)
        diff = dict(status="ahead", commits=[], files=[dict(filename="a.py", status="modified",
                    patch="@@ -1 +1 @@\n-x=1\n+x=2", additions=1, deletions=1)])
        with patch("urllib.request.urlopen", side_effect=request), patch.object(cache, "compare", return_value=diff), \
                patch.object(cache, "ensure_repo", return_value=root), patch.object(cache, "_run_git", return_value=""):
            previous = agent.check_updates()["items"][0]["audit_id"]
            summary = agent.audit_project(repo)
            self.assertEqual(summary["status"], "UPDATE")
            key = summary["audit_id"]
            document = agent.export_review(key)
            gh_evidence.import_review(agent, key, document)
            agent.save_review_notes(key, "review", [dict(title="fixture", severity="INFO", github_issue="1")], [], [])
            args = dict(audit_id=key, repo=repo, path="a.py", paths=["a.py"], start_line=1, end_line=1,
                        ranges=[dict(path="a.py", start_line=1, end_line=1)], pattern="x", note="fixture",
                        checksum=document["checksum"], previous_ids=[previous], asset="app.tgz",
                        base_asset="app.tgz", target_asset="app.tgz")
            called = {"audit_project", "check_updates", "export_review", "save_review_notes"}
            for name in sorted(set(agent.tools)-called):
                with self.subTest(tool=name):
                    fn = getattr(agent, name)
                    kwargs = {k:args[k] for k,p in inspect.signature(fn).parameters.items()
                              if p.default is inspect.Parameter.empty}
                    result = fn(**kwargs)
                    self.assertIsInstance(result, dict)
                    if name == "verify_release_bundle":
                        self.assertEqual(result["coverage"]["digest_checked"], 1)
                    if name == "compare_versions":
                        self.assertNotIn("error", result["items"][0])
                    called.add(name)
            self.assertEqual(len(called), 46)
