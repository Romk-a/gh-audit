"""Public entry points, offline demo and report fixtures."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import gh_audit as core
import gh_launch
from scripts.action import run


class DistributionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.client = Mock(spec=core.GitHubClient)
        self.client.get_repo_info.return_value = {"full_name":"example/app"}
        self.client.get_json.return_value = {}
        self.client.get_latest_target.return_value = {"tag":"v1","sha":"1"*40,"assets":[]}
        self.client.get_recent_commits.return_value = []
        self.client.get_tree_items.return_value = [{"path":"app.py","size":4}]
        self.client.get_file_text.return_value = "x=1\n"

    def test_demo_runs_without_token_or_config(self):
        with patch.object(core,"resolve_github_token",side_effect=AssertionError), \
                patch.object(core,"load_projects",side_effect=AssertionError), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gh_launch.main(["demo","--json"]),0)
        data = json.loads(out.getvalue())
        self.assertTrue(data["synthetic"])
        self.assertEqual(data["same_tag"]["status"],"TAMPERED_TAG")
        self.assertEqual(data["findings"][0]["category"],"security-check-removed")

    def test_package_config_and_one_off(self):
        config = self.root/"config.json"
        with patch.dict(os.environ,GH_AUDIT_CONFIG=str(config)), patch.object(core,"resolve_github_token",return_value=None), \
                patch.object(core,"GitHubClient",return_value=self.client), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gh_launch.main(["check","example/app","--api-only","--json"]),0)
            self.assertEqual(json.loads(out.getvalue())[0]["status"],"UNAUDITED")
            self.assertFalse(config.exists())
            self.assertEqual(gh_launch.main(["init"]),0)
            self.assertTrue(config.exists())
            self.assertEqual(gh_launch.main(["-c",str(self.root/"alt.json"),"init"]),0)
            self.assertTrue((self.root/"alt.json").exists())

    def test_action_outputs(self):
        for fmt, expected in (("sarif","runs"), ("json","payload")):
            path,status = run(self.client,"example/app",fmt,self.root)
            self.assertEqual(status,"UNAUDITED")
            self.assertIn(expected,json.loads(path.read_text()))
            self.assertEqual(list(path.parent.iterdir()),[path])
        with self.assertRaises(ValueError):
            run(self.client,"example/app","../report",self.root)

    def test_distribution_metadata(self):
        root = Path(__file__).parent
        server = json.loads((root/"server.json").read_text())
        # GitHub OIDC authenticates the case-sensitive owner namespace.
        self.assertEqual(server["name"], "io.github.Romk-a/gh-audit")
        self.assertIn("mcp-name: "+server["name"],(root/"README.md").read_text())
        self.assertEqual(server["packages"][0]["identifier"],"gh-audit-mcp")
        self.assertEqual(server["packages"][0]["version"],server["version"])
