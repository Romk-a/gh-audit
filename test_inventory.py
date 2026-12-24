"""Offline regression fixtures for the shared CLI and MCP tools."""
import base64
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import gh_agent
import gh_audit as core
import gh_bundle
import gh_dependencies as deps
import gh_inventory
import gh_rebuild
import gh_watch


class InventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.config = self.directory/"projects.json"
        self.repo = "owner/project"
        core.save_projects(self.config, [core.ProjectEntry(self.repo)])
        self.client = Mock(spec=core.GitHubClient)
        self.client.api_base = "https://api.github.com"
        self.agent = gh_agent.Agent(self.config, self.client, core.LocalGitCache(self.directory))
        self.raw = {'main.rs': 'const ENDPOINT: &str = "https://host.test/api?q=private";\nclient.post(ENDPOINT)\n.bearer_auth(access_token);',
                    'package.json':'{"scripts":{"install":"run"}}',
                    '.github/workflows/test.yml':'- uses: x/y@v2\n- uses: x/z@'+'a'*40,
                    'keys.rs':'args(["add-generic-password",\n"-A"]);'}
        self.report = dict(repo=self.repo,status="UNAUDITED", latest_sha="1"*40, latest_tag="v1", track="releases",
                           files_summary=[dict(filename=p,kind=core.classify_file_kind(p),has_patch=True) for p in self.raw],
                           commits=[],assets=[],findings=[])
        self.key = self.agent.db.save(self.report,self.raw)["audit_id"]

    def test_rebuild_separator(self):
        for separator in ([], ["--"]):
            args = gh_rebuild.parse_args(["id", "pkg", "out", *separator, "make", "all", "--", "file"])
            self.assertEqual(args.command, ["make", "all", "--", "file"])
        with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as exc:
            gh_rebuild.parse_args(["id", "pkg", "out", "--"])
        self.assertEqual(exc.exception.code, 2)

    def test_payload_cleanup(self):
        for suffix, payload_name in (("rpm", ".payload.cpio"), ("AppImage", ".payload.squashfs")):
            package = self.directory / ("test." + suffix)
            package.write_bytes(bytes(16) + b"hsqsdata")
            neighbor = self.directory / payload_name
            neighbor.write_bytes(b"keep")
            for invalid in (False, True):
                with self.subTest(suffix=suffix, invalid=invalid):
                    seen = []
                    def listing(payload):
                        seen.append(payload)
                        self.assertEqual(payload.read_bytes(), b"hsqsdata")
                        yield "../escape" if invalid else "tool", 1, lambda: b"x"

                    with patch.object(gh_bundle, "bounded", return_value=b"hsqsdata"), \
                            patch.object(gh_bundle, "seven_zip", listing):
                        if invalid:
                            with self.assertRaises(ValueError):
                                gh_bundle.inspect(package, False)
                        else:
                            gh_bundle.inspect(package, False)
                    self.assertEqual(neighbor.read_bytes(), b"keep")
                    self.assertNotEqual(seen[0].parent, self.directory)
                    self.assertFalse(seen[0].parent.exists())

    def test_seven_zip_loaders_bind_each_member(self):
        def read(args, limit):
            if args[1] == "l":
                return b"Path = first\nSize = 1\n\nPath = next\nSize = 2"
            return args[-1], limit

        with patch.object(gh_bundle, "bounded", read):
            items = list(gh_bundle.seven_zip(self.directory / "fixture"))
            self.assertEqual([load() for _, _, load in items], [("first", 1), ("next", 2)])

    def test_go_sum_partial_and_empty(self):
        self.client.get_tree_items.return_value = [{"path": "go.sum"}]
        self.client.get_file_text.return_value = (
            "first v1.2.3 h1:one\nbad row\n\nsecond v2.0.0/go.mod h1:two\ninvalid row here")
        result = self.agent.audit_dependencies(self.key)
        self.assertEqual([p["name"] for p in result["items"]], ["first", "second"])
        self.assertEqual(result["errors"][0]["lines"], [2, 5])
        self.assertTrue(result["coverage"]["partial"])
        self.client.get_file_text.return_value = "   \n"
        empty = self.agent.audit_dependencies(self.key, refresh=True)
        self.assertEqual(empty["errors"], [])
        self.assertEqual(empty["total"], 0)

    def test_batch_and_marks(self):
        a = self.agent
        self.assertEqual(len(a.get_source_files(self.key, list(self.raw))["items"]),4)
        self.assertEqual(a.get_review_coverage(self.key)["source_review_coverage"]["reviewed"],0)
        a.record_source_review(self.key, ["main.rs"], "Reviewed requests")
        again = gh_agent.Agent(self.config,self.client)
        self.assertEqual(again.get_source_tree(self.key,remaining=True)["total"],3)
        with self.assertRaises(ValueError):
            a.record_source_review(self.key, ["not-in-snapshot"], "oops")
        with self.assertRaises(ValueError):
            a.get_source_files(self.key, ["x"]*13)
        next_key = a.db.save(self.report,self.raw)["audit_id"]
        self.assertEqual(a.get_source_tree(next_key,remaining=True)["total"],4)
        a.record_source_review(self.key, ["main.rs"], "revisit", False)
        self.assertEqual(a.get_source_tree(self.key,remaining=True)["total"],4)

    def test_inventory(self):
        result = self.agent.get_audit_report(self.key)
        self.assertIs(type(result["authors"]), dict)
        rows = result["network"]["items"]
        self.assertNotIn("private", str(rows))
        self.assertTrue(any(r["host"]=="host.test" and r["method"]=="POST" and r["auth_hint"] for r in rows))
        self.assertEqual([r["pinned"] for r in result["supply_chain"]["items"] if "pinned" in r],[False,True])
        self.assertEqual(result["security"]["alerts"][0]["category"],"keychain-unrestricted")
        self.assertEqual(result["verdict"],"REVIEW")

    def test_delta(self):
        raw = '@@ -1 +1 @@\n-visit("http://old.test")\n+visit("https://new.test")'
        key = self.agent.db.save(dict(self.report, status="UPDATE"), {"main.rs":raw})["audit_id"]
        inventory = self.agent.get_network_inventory(key)
        self.assertEqual(inventory["added_only"], ["new.test"])
        self.assertEqual(inventory["removed_only"], ["old.test"])

    def test_sensitive_hints(self):
        rows = list(gh_inventory.inventory("main.rs", "let data = refresh_token;\nwrite_atomic(data);", True, "security"))
        self.assertTrue(any(r.get("source_line")==1 and r["line"]==2 for r in rows))
        self.assertNotIn("refresh_token", str(rows))

    def test_new_acl_flag_in_context(self):
        def scan(patch):
            hits = core.analyze_compare_payload({"files":[{"filename":"key.rs", "patch":patch}]})[0]
            return [f.line_num for f in hits if f.category=="keychain-unrestricted"]
        self.assertEqual(scan('@@ -1 +1,2 @@\n "add-generic-password",\n+"-A"'),[2])
        self.assertFalse(scan('@@ -1,2 +1,3 @@\n "add-generic-password",\n "-A",\n+"value"'))
        self.assertFalse(scan('@@ -1 +1 @@\n+// security add-generic-password -A'))

    def test_incomplete_base(self):
        key = self.agent.db.save(dict(self.report,audited_sha="2"*40),self.raw)["audit_id"]
        self.client.get_tree_items.side_effect = [core.GitHubError("missing"), [{"path":"go.sum"}]]
        self.client.get_file_text.return_value = "example.com/pkg v1.2.3 h1:hash"
        data = self.agent.audit_dependencies(key)
        self.assertTrue(data["coverage"]["partial"])
        self.assertEqual(data["items"][0]["changes"],["base-unknown"])
        with self.assertRaises(ValueError):
            self.agent.audit_dependencies(key, query_osv="false")

    def test_scanner(self):
        files = [("a.css",".a { color: red } "*50),("src/locales/en.json",'"Install": "a"'),
                 ("keys.rs",self.raw["keys.rs"]),("b.js","eval("+"x"*650)]
        hits = core.analyze_baseline_files(files)[0]
        self.assertTrue(any(f.category=="keychain-unrestricted" and f.severity=="HIGH" for f in hits))
        self.assertTrue(any(f.file=="b.js" and f.severity=="HIGH" for f in hits))
        self.assertFalse(any(f.file in ("a.css","src/locales/en.json") and f.severity=="HIGH" for f in hits))

    def test_link_does_not_close(self):
        finding = dict(title="Review",severity="HIGH",github_issue="25")
        self.agent.save_review_notes(self.key,"REVIEW",[finding],[],[])
        self.client.get_json.return_value = dict(number=25,state="closed")
        result = self.agent.sync_review_issues(self.repo)
        self.assertTrue(result["items"][0]["recheck_required"])
        self.assertEqual(self.agent.get_audit_report(self.key)["issues"][0]["status"],"open")
        with self.assertRaises(ValueError):
            self.agent.save_review_notes(self.key,"bad",[dict(finding,github_issue="../2")],[],[])

    def test_parsers(self):
        cases = {"go.sum":"example.com/pkg v1.2.3 h1:hello",
                 "pnpm-lock.yaml":"packages:\n  '@scope/pkg@1.2.3':\n    resolution: {integrity: sha512-test}",
                 "yarn.lock":'pkg@^1.0:\n  version "1.2.3"\n  integrity sha512-hi',
                 "package-lock.json":'{"packages":{"node_modules/pkg":{"version":"1.2.3"}}}'}
        if importlib.util.find_spec("tomllib") or importlib.util.find_spec("tomli"):
            cases.update({"Cargo.lock":'[[package]]\nname="pkg"\nversion="1.2.3"\nsource="registry+https://test/"',
                          "uv.lock":'[[package]]\nname="pkg"\nversion="1.2.3"\nsource={ registry="https://test/" }'})
        for name,text in cases.items():
            with self.subTest(name=name):
                self.assertEqual(list(deps.parse(name,text))[0]["version"],"1.2.3")

    def test_dependencies(self):
        key = self.agent.db.save(dict(self.report,audited_sha="2"*40),self.raw)["audit_id"]
        self.client.get_tree_items.return_value = [{"path":"go.sum"}]
        self.client.get_file_text.side_effect = lambda repo,p,sha: "example.com/pkg v1.2.3 h1:"+sha
        with patch("urllib.request.urlopen") as req:
            result = self.agent.audit_dependencies(key)
            req.assert_not_called()
            self.assertEqual(result["items"][0]["changes"],["integrity"])
            req.return_value.__enter__.return_value.read.return_value = b'{"results":[{"vulns":[{"id":"GHSA-abc"}]}]}'
            data = self.agent.audit_dependencies(key,query_osv=True)
            self.assertEqual(data["coverage"]["affected"],1)
            self.assertEqual(self.agent.get_review_coverage(key)["dependency_coverage"]["osv_checked"],1)

    def test_bundle(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf,"w") as archive:
            archive.writestr("tool", b"#!/bin/sh\nexit 0")
        blob = buf.getvalue()
        assets = [dict(name=f"asset{i}.zip", id=i, size=len(blob), digest="sha256:"+hashlib.sha256(blob).hexdigest())
                  for i in [1,2]]
        self.client.resolve_ref_sha.return_value = self.report["latest_sha"]
        self.client.get_json.return_value = {"assets":assets}
        self.client.download_bytes.return_value = blob
        key = self.agent.db.save(dict(self.report,assets=assets),self.raw)["audit_id"]
        result = self.agent.verify_release_bundle(key,verify_signatures=False,verify_attestations=False)
        self.assertTrue(result["comparisons"][0]["identical"])
        self.assertEqual(result["coverage"]["digest_checked"],2)
        self.client.download_bytes.return_value = blob[::-1]
        failed = self.agent.verify_release_bundle(key,verify_signatures=False,verify_attestations=False)
        self.assertEqual(failed["coverage"]["digest_checked"],0)
        self.client.resolve_ref_sha.return_value = "0"*40
        with self.assertRaises(ValueError):
            self.agent.verify_release_bundle(key)

    def test_offline_bundle(self):
        digest = hashlib.sha256(b"abc").hexdigest()
        assets = [dict(name="pkg.bin", id=1, size=3, digest="sha256:"+digest)]
        key = self.agent.db.save(dict(self.report,assets=assets),self.raw)["audit_id"]
        path = self.directory/"pkg.bin"
        path.write_bytes(b"abc")
        data = gh_bundle.offline(self.agent,key,self.directory)
        self.assertFalse(data["tag_rechecked"])
        self.assertEqual(data["coverage"]["digest_checked"],1)
        self.client.download_bytes.assert_not_called()
        path.write_bytes(b"xyz")
        self.assertEqual(gh_bundle.offline(self.agent,key,self.directory)["coverage"]["digest_checked"],0)

    @unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("7z"), "SquashFS tools")
    def test_appimage_payload(self):
        src = self.directory/"payload"
        src.mkdir()
        (src/"AppRun").write_bytes(b"#!/bin/sh\nexit 0")
        fs = self.directory/"fs"
        subprocess.run(["mksquashfs", str(src), str(fs), "-noappend", "-processors", "1"],
                       stdout=subprocess.DEVNULL, check=True)
        app = self.directory/"test.AppImage"
        app.write_bytes(b"\x7fELF" + bytes(60) + fs.read_bytes())
        result, files = gh_bundle.inspect(app,False)
        self.assertEqual(result["entries"],1)
        self.assertEqual(files["AppRun"][0],"script")

    def test_unavailable_osv(self):
        self.client.get_tree_items.return_value = [{"path":"go.sum"}]
        self.client.get_file_text.return_value = "example.com/pkg v1.2.3 h1:hash"
        with patch("urllib.request.urlopen",side_effect=TimeoutError):
            data = self.agent.audit_dependencies(self.key,query_osv=True)
        self.assertTrue(data["coverage"]["partial"])
        self.assertIsNone(data["coverage"]["affected"])

    def test_unsafe_archive(self):
        path = self.directory/"broken.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("../escape","bad")
        with self.assertRaises(ValueError):
            gh_bundle.inspect(path,False)
        self.assertFalse((self.directory.parent/"escape").exists())

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional cryptography")
    def test_minisign(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        enc = lambda b: base64.b64encode(b).decode()
        pub = "untrusted comment: key\n"+enc(b"Ed12345678"+key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        data = b"fixture"
        sig = key.sign(hashlib.blake2b(data).digest())
        meta = b"file:example"
        packet = "untrusted comment: test\n"+enc(b"ED12345678"+sig)+"\ntrusted comment: file:example\n"+enc(key.sign(sig+meta))
        self.assertEqual(gh_bundle.check_signature(pub,packet,data,"example"),"verified")
        self.assertEqual(gh_bundle.check_signature(pub,packet,data,"other"),"filename-mismatch")
        self.assertEqual(gh_bundle.check_signature(pub,packet,b"changed","example"),"invalid")

    @unittest.skipUnless(os.environ.get("GH_AUDIT_TEST_BWRAP")=="1","opt-in Linux sandbox smoke test")
    def test_isolation(self):
        repo = self.agent.cache.repo_dir(self.repo)
        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
        repo.mkdir()
        git("init", "--quiet")
        (repo/"message").write_bytes(b"abc")
        git("add", "message")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        digest = hashlib.sha256(b"abc").hexdigest()
        assets = [dict(name="pkg", id=1, size=3, digest="sha256:"+digest)]
        key = self.agent.db.save(dict(self.report, assets=assets, latest_sha=git("rev-parse","HEAD")), self.raw)["audit_id"]
        command = ["sh", "-ec", 'test ! -e /home && test -z "$USER" && cp message output']
        data = gh_rebuild.rebuild(self.agent, key, "pkg", "output", command, 10)
        self.assertEqual(data["builds"], [digest, digest])
        self.assertTrue(self.agent.get_audit_report(key)["rebuilds"]["pkg"]["both_match_release"])
        recipe = dict(repo=self.repo, asset="pkg", command=command, output="output", timeout=10)
        with patch.object(self.agent.cache, "ensure_repo", return_value=repo):
            result, = gh_watch.run_recipes(self.agent, key, [recipe])
        self.assertEqual(result["outcome"], "match")
        self.assertEqual(result["expected"], "sha256:"+digest)
