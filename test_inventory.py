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

    @unittest.skipUnless(importlib.util.find_spec("tomllib") or importlib.util.find_spec("tomli"), "TOML")
    def test_gradle_inventory(self):
        key = self.agent.db.save(dict(self.report, audited_sha="2"*40), self.raw)["audit_id"]
        old = {"build.gradle": "implementation 'a:b:1'\nimplementation 'x:y:1'\n"}
        new = {"gradle/libs.versions.toml": """
[versions]
v = "2"
[libraries]
example-api = {group="x", name="y", version.ref="v"}
lib = "a:b:1"
[bundles]
both = ["lib", "example-api"]
""",
               "app/build.gradle.kts": """dependencies {
    implementation(libs.example.api)
    testImplementation(libs.bundles.both)
    // implementation("bad:comment:1")
    /* implementation("bad:block:1") */
    implementation("org.example:actual:2.1")
}
""",
               "app/gradle.lockfile": "# lock\nx:y:2=debugCompileClasspath,releaseRuntimeClasspath\nempty=test\n"}
        self.client.get_tree_items.side_effect = lambda repo, sha: [
            dict(path=p) for p in (new if sha == "1"*40 else old)]
        self.client.get_file_text.side_effect = lambda repo, p, sha: (new if sha == "1"*40 else old)[p]
        with patch("urllib.request.urlopen") as network:
            result = self.agent.audit_dependencies(key)
            network.assert_not_called()
        self.assertEqual(result["coverage"]["gradle_declared"], 3)
        self.assertEqual(result["coverage"]["gradle_locked"], 1)
        self.assertTrue(result["coverage"]["partial"])
        self.assertEqual(result["coverage"]["lockfiles"], 1)
        declared = {p["name"]:p for p in result["items"] if p["evidence"] == "declared"}
        self.assertEqual(declared["x:y"]["previous_versions"], ["1"])
        self.assertEqual(len(declared["x:y"]["usages"]), 2)
        self.assertEqual(declared["a:b"]["changes"], ["declaration-path"])
        self.assertEqual(core.classify_file_kind("gradle/libs.versions.toml"), "build")
        self.assertEqual(core.classify_file_kind("app/gradle.lockfile"), "lockfile")
        self.assertIn("x:y:2", core.summarize_lockfile_patch("gradle.lockfile", "@@ -0,0 +1 @@\n+x:y:2=a"))

    def test_gradle_dynamic_and_malformed(self):
        self.client.get_tree_items.return_value = [{"path":"app/build.gradle"}, {"path":"gradle.lockfile"}]
        self.client.get_file_text.side_effect = lambda repo, path, sha: (
            'implementation("abc:def:1.+")\nimplementation(libs.missing)\n' if path.endswith(".gradle")
            else "bad line\norg.good:library:1.0=compileClasspath\n")
        result = self.agent.audit_dependencies(self.key)
        self.assertTrue(result["coverage"]["partial"])
        self.assertEqual(len(result["errors"]), 3)
        self.assertEqual([r["name"] for r in result["items"]], ["org.good:library"])
        self.assertEqual(core.classify_file_kind("gradle/dependency-locks/runtime.lockfile"), "lockfile")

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

    def test_local_signature_headers(self):
        cache = core.LocalGitCache(self.directory)
        rows = [("a", "N"), ("b", "N"), ("c", "N"), ("d", "G"), ("e", "B"), ("f", "N")]
        log = "".join(f"{sha*40}\0Name\0email\0{flag}\0subject\0" for sha, flag in rows)
        raw = (f"commit {'a'*40}\ngpgsig -----BEGIN SSH SIGNATURE-----\n data\n\n    msg\0"
               f"commit {'b'*40}\ngpgsig-sha256 -----BEGIN PGP SIGNATURE-----\n\n    msg\0"
               f"commit {'c'*40}\nmergetag x\n gpgsig nested\n\ngpgsig in message\0")
        with patch.object(cache, "_run_git", side_effect=[log, raw]):
            commits = cache._local_commits(self.directory, "a..b")
        states = [core._origin(cm, set())["signature_status"] for cm in commits]
        self.assertEqual(states, ["unverified", "unverified", "unsigned", "verified", "invalid", "unverified"])
        self.assertEqual(core._origin(commits[0], set())["verification_reason"], "signature_present")

    def test_android_sdk_defaults_and_precedence(self):
        home = self.directory
        for platform, relative in [("linux", "Android/Sdk"), ("darwin", "Library/Android/sdk"),
                                   ("win32", "custom/Android/Sdk")]:
            with self.subTest(platform=platform), patch.object(gh_bundle.sys, "platform", platform), \
                    patch.object(Path, "home", return_value=home), \
                    patch.dict(os.environ, {"LOCALAPPDATA": str(home/"custom")}, clear=True):
                self.assertEqual(list(gh_bundle.android_sdk_roots()), [home/relative])
        sdk = home / "Android" / "Sdk"
        for version in ("9.0.0", "36.0.1", "37.0.0-rc1"):
            (sdk/"build-tools"/version).mkdir(parents=True)
        explicit = home/"explicit"
        (explicit/"build-tools"/"34.0.0").mkdir(parents=True)
        with patch.object(gh_bundle.sys, "platform", "linux"), patch.object(Path, "home", return_value=home), \
                patch.dict(os.environ, {}, clear=True), patch.object(shutil, "which", side_effect=lambda p: p if Path(p).is_absolute() else None):
            self.assertEqual(gh_bundle.android_tool("aapt"), str(sdk/"build-tools"/"36.0.1"/"aapt"))
            os.environ["ANDROID_HOME"] = str(explicit)
            self.assertEqual(gh_bundle.android_tool("aapt"), str(explicit/"build-tools"/"34.0.0"/"aapt"))
            with patch.object(shutil, "which", return_value="from-path"):
                self.assertEqual(gh_bundle.android_tool("aapt"), "from-path")

    def test_apk_without_optional_tools(self):
        with patch.object(gh_bundle, "android_tool", return_value=None), \
                patch.object(importlib.util, "find_spec", return_value=None):
            broken = gh_bundle.apk_metadata(self.directory/"absent.apk")
            self.assertTrue(broken["apk_files_error"])
            self.assertEqual(broken["apk_signature"], "tool-unavailable")
            self.assertEqual(broken["apk_manifest"], "tool-unavailable")
            self.assertFalse(gh_bundle.android_capabilities()["pyaxmlparser"])

    @unittest.skipUnless(importlib.util.find_spec("pyaxmlparser"), "optional Android parser")
    def test_apk_binary_manifest_without_sdk(self):
        # aapt2 link, API 36. Requests INTERNET and defines (but never requests) a PRIVATE permission.
        import zlib
        raw = zlib.decompress(base64.b64decode(
            b"eJyVUstKw0AUPdP0kT60Vbqo6NKFCCboQsSdShcFKaIibksftmjakFRwWVy5cOVn+A1+i7+i506nbYgN6gwnMzn33j"
            b"P33hkLNmppQGELrymgjMW4jexLxAHRJ3zimfggqgrYIc6JCfFGvBOfxDr10hiiBQ9d+q6hjRH3PgZ4IHOFDu5xw12A"
            b"kNyIvsDGH7zO+O2QWWinsI9DrjkyQ9oCegy4ApsxxqGyaHn8C+eKDhpo4hp1XHKtcwfsstoxp49juJwhM+sz1qNiyI"
            b"i47jRvl7zPjF1auvRzf2Rka4Uh/3raY0yuQmuAO6p08aSr8nX1jq7ToxWo/erj4IL5N9itE12L9MOnZ5v5tBgpnSos"
            b"rV/URa3FbHr6HA+neNR30Eno/n9imvObKtMj1HXvJWQyUTaqXC0oFWSUCgmoCk+Tdwp8cfDJIiv3Tv4lwsvIybvkzJ"
            b"i3m43YbbZ6exarz5D7gGUZe2H6rznbcKVYrOxXIlzF5HEUy2PV5KEiecjIGH1ZrVhds7hlesUEvbzRyyfoFRN46ZNK"
            b"6Os3dGW/dA=="
        ))
        path = self.directory/"fixture.apk"
        with patch.object(gh_bundle, "android_tool", return_value=None):
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("AndroidManifest.xml", raw)
            meta = gh_bundle.apk_metadata(path)
            self.assertEqual(meta["apk_manifest_source"], "pyaxmlparser")
            self.assertEqual(meta["package"], "org.example.demo")
            self.assertEqual(meta["permissions"], ["android.permission.INTERNET"])
            self.assertEqual(meta["apk_signature"], "tool-unavailable")
            for bad in (b"broken", b"x" * (4 * gh_bundle.MIB + 1)):
                with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("AndroidManifest.xml", bad)
                self.assertEqual(gh_bundle.apk_metadata(path)["apk_manifest"], "error")

    def test_apk_compare_and_bundle(self):
        def apk(data):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", data)
            return buf.getvalue()

        old, new = apk(b"old"), apk(b"new")
        base = dict(id=1, name="old.apk", size=len(old))
        target = dict(id=2, name="new.APK", size=len(new), digest="sha256:"+hashlib.sha256(new).hexdigest())
        report = dict(self.report, audited_tag="v0", audited_sha="0"*40, assets=[target], base_assets={})
        key = self.agent.db.save(report, self.raw)["audit_id"]
        self.client.resolve_ref_sha.side_effect = lambda repo, tag: tag[1]*40
        self.client.get_json.side_effect = lambda url: {"assets": [base if url.endswith("v0") else target]}
        self.client.download_bytes.side_effect = lambda url, **kw: old if url.endswith("/1") else new

        def parse(args, limit):
            previous = args[-1].endswith("base.apk")
            if args[0] == "apksigner":
                digest = ("a" if previous else "b") * 64
                return f"Number of signers: 1\nSigner #1 certificate SHA-256 digest: {digest}\n".encode()
            permission = "READ" if previous else "WRITE"
            return f"package: org.app\nuses-permission: name='{permission}'\npermission: org.app.TEST\n".encode()

        with patch.object(gh_bundle, "android_tool", side_effect=lambda name: name), \
                patch.object(gh_bundle, "bounded", side_effect=parse):
            result = self.agent.compare_releases(key, "old.apk", "new.APK")
            self.assertEqual(result["items"][0]["path"], "classes.dex")
            diff = result["apk"]
            self.assertIs(diff["same_signers"], False)
            trust = self.agent.get_trust_assessment(key)
            self.assertFalse(trust["criteria"]["apk_signer_continuity"])
            self.assertEqual(trust["decision"], "BLOCK")
            self.assertIs(diff["same_package"], True)
            self.assertEqual(diff["permissions_added"], ["WRITE"])
            self.assertEqual(diff["permissions_removed"], ["READ"])
            (self.directory/"new.APK").write_bytes(new)
            bundle = gh_bundle.offline(self.agent, key, self.directory)
            self.assertEqual(bundle["coverage"]["signatures_verified"], 1)
            self.assertEqual(bundle["coverage"]["packages_inspected"], 1)
            self.assertEqual(gh_bundle.incomplete_checks(bundle), [])
        with patch.object(gh_bundle, "android_tool", return_value=None):
            diff = self.agent.compare_releases(key, "old.apk", "new.APK")["apk"]
            self.assertEqual(self.agent.get_trust_assessment(key)["decision"], "BLOCK")
            self.assertIsNone(diff["same_signers"])
            self.assertIsNone(diff["permissions_added"])
            bundle = gh_bundle.offline(self.agent, key, self.directory)
            self.assertEqual(gh_bundle.incomplete_checks(bundle), ["apk_signature"])
            self.assertEqual(bundle["coverage"]["signatures_verified"], 0)

    def test_android_manifest_and_scope_diff(self):
        def apk(extra):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("classes.dex", b"dex")
                if extra:
                    archive.writestr("classes2.dex", b"dex")
                    archive.writestr("META-INF/xposed/scope.list", "# ignored\napp.example\napp.example\n")
            return buf.getvalue()

        def output(args, limit):
            if args[2] == "permissions":
                return b"package: org.example\n"
            tree = """E: manifest
  E: uses-sdk
    A: android:minSdkVersion(0x0101020c)=(type 0x10)0x1b
    A: android:targetSdkVersion(0x01010270)=(type 0x10)0x24
  E: application
    A: android:allowBackup(0x01010280)=(type 0x12)0x0
    A: android:debuggable(0x0101000f)=(type 0x12)0x0
"""
            if args[3].endswith("target.apk"):
                tree = tree.replace("0x1b", "0x1d").replace("0x12)0x0", "0x12)0xffffffff")
                tree += """    E: activity-alias
      A: android:name(0x01010003)="org.example.Entry"
      A: android:exported(0x01010010)=(type 0x12)0xffffffff
      E: intent-filter
        E: action
          A: android:name(0x01010003)="nested"
"""
            return tree.encode()

        with patch.object(gh_bundle, "android_tool", side_effect=lambda n: n if n == "aapt" else None), \
                patch.object(gh_bundle, "bounded", side_effect=output):
            result = gh_bundle.compare_apks(apk(False), apk(True))
        self.assertEqual(result["xposed_scope_added"], ["app.example"])
        self.assertEqual(result["dex_files_added"], ["classes2.dex"])
        self.assertEqual(result["manifest_changes"]["min_sdk"], {"before":27, "after":29})
        self.assertNotIn("target_sdk", result["manifest_changes"])
        for flag in ("allow_backup", "debuggable"):
            self.assertEqual(result["manifest_changes"][flag], {"before":False, "after":True})
        component, = result["component_changes"]
        self.assertEqual(component["component"], "activity-alias:org.example.Entry")
        self.assertIs(component["after"]["exported"], True)

    def test_apk_trust_requires_comparison_for_known_baseline(self):
        assets = [dict(id=2, name="new.apk", size=1)]
        key = self.agent.db.save(dict(self.report, assets=assets, base_assets={"old.apk":"sha256:"+"a"*64}),
                                 self.raw)["audit_id"]
        bundle = dict(assets={"new.apk":dict(apk_signature="verified", digest="verified")},
                      coverage=dict(digest_checked=1))
        self.agent._save_checks(key, "bundle", {"latest":bundle})
        self.assertFalse(self.agent.get_trust_assessment(key)["criteria"]["release_integrity"])
        pair = dict(target_asset="new.apk", same_signers=True, same_package=True)
        self.agent._save_checks(key, "apk_pairs", {"pair":pair})
        self.assertTrue(self.agent.get_trust_assessment(key)["criteria"]["release_integrity"])
        self.agent._save_checks(key, "apk_pairs", {"pair":dict(pair, same_signers=None)})
        self.assertFalse(self.agent.get_trust_assessment(key)["criteria"]["release_integrity"])

    def test_apk_invalid_signature_is_not_trusted(self):
        with patch.object(gh_bundle, "android_tool", return_value="apksigner"), \
                patch.object(gh_bundle, "bounded", side_effect=ValueError("package parser failed")):
            row = gh_bundle.apk_metadata(Path("test.apk"), permissions=False)
        self.assertEqual(row, {"apk_signature": "not-verified"})
        self.assertEqual(gh_bundle.incomplete_checks({"assets": {"test.apk": row}}), ["apk_signature"])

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


class NoiseAndFilterTests(unittest.TestCase):
    def test_comment_and_javadoc_downgrade(self):
        findings, urls, ips, _ = [], {}, {}, {}
        core._scan_code_lines(
            "app/src/main/java/Demo.java",
            [
                (1, "* Mention of InMemoryDexClassLoader and local state in Javadoc"),
                (2, "new InMemoryDexClassLoader(buf, parent);"),
            ],
            findings, urls, ips,
        )
        by_line = {f.line_num: f for f in findings if f.category == "jvm-dynamic-code-load"}
        self.assertEqual(by_line[1].severity, "INFO")
        self.assertTrue(by_line[1].message.startswith("[comment]"))
        self.assertEqual(by_line[2].severity, "HIGH")

    def test_zero_width_zwj_in_tests_downgraded_strict_kept(self):
        findings, urls, ips = [], {}, {}
        core._scan_code_lines(
            "app/src/test/java/EmojiTest.java",
            [
                (1, 'String f = "a\u200db";'),
                (2, 'String s = "a\u200bb";'),
            ],
            findings, urls, ips,
        )
        by_line = {f.line_num: f for f in findings if f.category == "zero-width-stealth"}
        self.assertEqual(by_line[1].severity, "INFO")
        self.assertEqual(by_line[2].severity, "HIGH")

    def test_long_keywords_literal_downgraded(self):
        findings, urls, ips = [], {}, {}
        long_kw = '.keywords("' + ("holiday snow " * 60) + '")'
        core._scan_code_lines("Design.java", [(1, long_kw)], findings, urls, ips)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "long-obfuscated-line")
        self.assertEqual(findings[0].severity, "INFO")

    def test_version_like_ips_filtered(self):
        findings, urls, ips = [], {}, {}
        core._scan_code_lines(
            "Clients.java",
            [
                (1, 'String maxTestedVersion = "13.4.7.0";'),
                (2, 'String url = "http://203.0.113.5/api";'),
            ],
            findings, urls, ips,
        )
        self.assertNotIn("13.4.7.0", ips)
        self.assertIn("203.0.113.5", ips)

    def test_supply_unpinned_pip_and_gradle_git_clone(self):
        wf = "@@ -0,0 +1,3 @@\n+pip install --quiet telethon cryptg\n+pip install requests==2.32.0\n+pip install -r requirements.txt\n"
        rows = list(gh_inventory.inventory(".github/workflows/ci.yml", wf, False, "supply"))
        pip_rows = [r for r in rows if r["category"] == "unpinned-pip-install"]
        self.assertEqual(len(pip_rows), 1)
        self.assertEqual(pip_rows[0]["packages"], ["telethon", "cryptg"])

        gr = '@@ -0,0 +1,1 @@\n+commandLine "git", "clone", "--depth", "1", "https://github.com/LSPosed/LSPlant.git"\n'
        grows = list(gh_inventory.inventory("embedded/native/build.gradle", gr, False, "supply"))
        self.assertTrue(any(r["category"] == "git-dependency-clone" for r in grows))

    def test_get_findings_side_category_exclude_moved_and_network_boilerplate(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "projects.json"
            cfg.write_text(json.dumps({"projects": [{"repo": "acme/demo", "track": "releases", "audited_tag": "v1.0", "audited_sha": "a" * 40}]}))
            agent = gh_agent.Agent(cfg, Mock())
            report = {
                "repo": "acme/demo", "status": "UPDATE",
                "audited_tag": "v1.0", "audited_sha": "a" * 40,
                "latest_tag": "v2.0", "latest_sha": "b" * 40,
                "diff_source": "github-api", "review_id": "rev1", "error": None,
                "files_summary": [], "assets": [], "commits": [],
                "findings": [
                    {"severity": "HIGH", "category": "rollback-removed", "file": "Old.java", "line_num": 1,
                     "message": "Review removed line (base): rollback-removed; possible move to New.java:1", "side": "base"},
                    {"severity": "HIGH", "category": "security-check-removed", "file": "Old.java", "line_num": 2,
                     "message": "Review removed line (base): security-check-removed", "side": "base"},
                    {"severity": "HIGH", "category": "jvm-dynamic-code-load", "file": "New.java", "line_num": 5,
                     "message": "JVM/Android dynamic class or DEX loader added", "snippet": "new InMemoryDexClassLoader()"},
                ],
            }
            raw = {
                "app/src/main/assets/lang/en.json": '@@ -0,0 +1,1 @@\n+"k": "https://example.com/a"\n',
                "app/src/main/java/Api.java": '@@ -0,0 +1,2 @@\n+String a = "http://schemas.android.com/apk/res/android";\n+String b = "https://api.service.example/v1";\n',
            }
            aid = agent.db.save(report, raw)["audit_id"]
            self.assertEqual(agent.get_findings(aid, side="target")["total"], 1)
            self.assertEqual(agent.get_findings(aid, side="base", exclude_moved=True)["total"], 1)
            self.assertEqual(agent.get_findings(aid, category="jvm-dynamic-code-load")["total"], 1)
            all_net = agent.get_network_inventory(aid, exclude_boilerplate=False)
            clean_net = agent.get_network_inventory(aid, exclude_boilerplate=True)
            self.assertEqual(all_net["total"], 3)
            self.assertEqual(clean_net["total"], 1)
            self.assertEqual(clean_net["items"][0]["host"], "api.service.example")

    def test_test_py_classification_clean_url_package_ip_and_overview_sort(self):
        self.assertTrue(core.is_doc_or_test_path(".github/scripts/test_apk_naming.py"))
        self.assertEqual(core.classify_file_kind(".github/scripts/test_apk_naming.py"), "test")
        self.assertIsNone(core._clean_url("http://}"))
        self.assertIsNone(core._clean_url("https://}"))
        self.assertEqual(core._clean_url("https://example.com/"), "https://example.com/")
        self.assertIsNone(core._clean_url("https://bit.ly/}"))
        self.assertEqual(core._clean_url("https://bit.ly/abc}"), "https://bit.ly/abc")
        self.assertEqual(core._clean_url("https://example.com/path."), "https://example.com/path")

        findings, urls, ips = [], {}, {}
        core._scan_code_lines(
            "ClientManager.java",
            [(1, 'forkgram("org.forkgram.messenger", "Forkgram", false, false, "", "13.4.7.0"),')],
            findings, urls, ips,
        )
        self.assertNotIn("13.4.7.0", ips)

        overview = gh_agent.Agent._overview({
            "repo": "acme/demo", "status": "UPDATE", "files_summary": [], "commits": [],
            "findings": [
                {"severity": "HIGH", "category": "rollback-removed", "file": "A_Base.java", "line_num": 1, "side": "base"},
                {"severity": "HIGH", "category": "jvm-dynamic-code-load", "file": "Z_Target.java", "line_num": 9},
            ],
        })
        self.assertEqual(overview["findings"][0]["file"], "Z_Target.java")
        self.assertEqual(overview["findings"][1]["file"], "A_Base.java")

    def test_network_inventory_hosts_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "projects.json"
            cfg.write_text(json.dumps({"projects": [{"repo": "acme/demo", "track": "releases", "audited_tag": "v1.0", "audited_sha": "a" * 40}]}))
            agent = gh_agent.Agent(cfg, Mock())
            report = {
                "repo": "acme/demo", "status": "UPDATE",
                "audited_tag": "v1.0", "audited_sha": "a" * 40,
                "latest_tag": "v2.0", "latest_sha": "b" * 40,
                "diff_source": "github-api", "review_id": "rev1", "error": None,
                "files_summary": [], "assets": [], "commits": [], "findings": [],
            }
            raw = {
                "Api.java": '@@ -0,0 +1,2 @@\n+prefs.put("k", "v");\n+String u = "https://api.service.example/v1";\n',
            }
            aid = agent.db.save(report, raw)["audit_id"]
            self.assertEqual(agent.get_network_inventory(aid, hosts_only=False)["total"], 2)
            hosts = agent.get_network_inventory(aid, hosts_only=True)
            self.assertEqual(hosts["total"], 1)
            self.assertEqual(hosts["items"][0]["host"], "api.service.example")
