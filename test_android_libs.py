import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import gh_android_libs as libs
import gh_apk_diff as apk
import gh_axml
from test_apk_diff import _build_dex


def archive(**files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as stream:
        for name, raw in files.items():
            stream.writestr(name, raw)
    return out.getvalue()


class LibraryTests(unittest.TestCase):
    def test_literal_production_paths_only(self):
        text = """
        implementation files('libs/demo.jar')
        api(files("libs/demo.aar"))
        /* implementation files('ignored.jar') */
        implementation files('../outside.jar')
        testImplementation files("test.jar")
        implementation files("/outside.jar")
        """
        self.assertEqual(list(libs.local_files('app/build.gradle', text)),
                         ['app/libs/demo.jar', 'app/libs/demo.aar'])

    def test_manifest_and_type_evidence(self):
        raw = archive(**{"net/vendor/pkg/K.class": b"fixture"})
        aar = archive(**{"classes.jar": raw, "AndroidManifest.xml": b"""
          <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="net.vendor">
            <uses-permission android:name="demo.PERMISSION"/>
            <application><receiver android:name=".Receiver" android:exported="true"/></application>
          </manifest>"""})
        dep = dict(ecosystem="Maven", name="demo:lib", version="1", evidence="declared",
                   usages=[dict(configuration="implementation")])
        with patch.object(libs, "maven_aar", return_value=aar) as fetch:
            libs.inventory(None, None, [], [dep])
            fetch.assert_not_called()
            lib = libs.inventory(None, None, [], [dep, dep, dict(dep, version="../x")], True)
            fetch.assert_called_once()
        facts = dict(package_prefixes={"net.vendor.pkg": 2}, dex_files=["classes.dex"],
                     type_names={"net.vendor.pkg":["net.vendor.pkg.K","net.vendor.pkg.Other"]},
                     permissions=["demo.PERMISSION", "unknown"], exported_components=[
                         "receiver:net.vendor.Receiver", "receiver:androidx.app.Unknown"])
        result = apk.compare_apk_to_source(facts, dict(libraries=lib, scanned_files=2))
        self.assertEqual(result["permissions"]["unexplained_in_apk"], ["unknown"])
        self.assertEqual(result["permissions"]["library_match"][0]["libraries"], ["demo:lib:1"])
        self.assertEqual(result["summary"]["packages_unexplained"], 1)
        self.assertEqual(result["packages"]["library_type_matches"][0]["matched_names"], 1)
        self.assertEqual(result["exported_components"]["unexplained_in_apk"], ["receiver:androidx.app.Unknown"])
        self.assertEqual(len(result["exported_components"]["library_match"]), 1)

    def test_static_jar_and_invalid_input(self):
        jar = archive(**{"org/sample/Test.class": b"fixture"})
        with patch.object(libs, "git_archive", side_effect=[jar, b"broken"]):
            result = libs.inventory(None, "sha", ["a.jar", "b.jar"])
        self.assertEqual(result["classes"], {"org.sample.Test":"a.jar"})
        self.assertEqual(result["coverage"]["errors"][0]["name"], "b.jar")
        with self.assertRaises(ValueError):
            libs.manifest_facts("<!DOCTYPE manifest><manifest/>")

    def test_rare_prefix_not_silently_excluded(self):
        names = [f"Lvendor/p{i}/C;" for i in range(160)]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"demo.apk"
            path.write_bytes(archive(**{"classes.dex":_build_dex(names, list(range(len(names))))}))
            facts = apk.extract_apk_facts(path)
        result = apk.compare_apk_to_source(facts,{})
        self.assertEqual(result["summary"]["packages_unexplained"], 160)
        self.assertEqual(result["packages"]["unexplained_in_apk_truncated"], 10)

    def test_provider_authorities(self):
        root = (("manifest",), {})
        path = ("manifest", "application", "provider")
        one = (path, dict(name="FileProvider", authorities="sample.files", exported=False))
        two = (path, dict(name="FileProvider", authorities="sample.updates", exported=False))
        self.assertEqual(len(gh_axml.manifest_details([root, one, two])["components"]), 2)
        with self.assertRaises(ValueError):
            gh_axml.manifest_details([root, one, one])

    def test_pom_opt_in_jar_fallback_and_one_hop(self):
        pom = b"""<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>
          <dependency><groupId>net</groupId><artifactId>child</artifactId><version>2</version></dependency>
          <dependency><groupId>net</groupId><artifactId>ignored</artifactId><version>2</version>
          <scope>test</scope></dependency></dependencies></project>"""
        dep = dict(ecosystem="Maven", name="net:parent", version="1", evidence="declared",
                   usages=[dict(configuration="api")])
        aar = archive(**{"AndroidManifest.xml": b'<manifest package="net.parent"/>'})
        jar = archive(**{"net/child/Foo.class": b"https://tile.example.org/path"})
        with self.assertRaises(ValueError):
            libs.inventory(None, None, [], [dep], query_transitive=True)
        with patch.object(libs, "maven_file", side_effect=[
                pom, aar, libs.urllib.error.HTTPError("url", 404, "", {}, None), jar]) as fetch:
            result = libs.inventory(None, None, [], [dep], True, True)
        self.assertEqual([call.args[-1] for call in fetch.call_args_list], ["pom", "aar", "aar", "jar"])
        self.assertEqual(result["coverage"]["errors"], [])
        self.assertEqual(result["coverage"]["artifacts"][1]["via"], ["net:parent:1"])
        self.assertEqual(result["namespaces"], {"net.parent": ["net:parent:1"]})
        self.assertEqual(result["host_classes"][("net.child.Foo", "tile.example.org")], ["net:child:2"])
        self.assertEqual(list(libs.pom_children(pom.replace(b"child", b"../child"))), [None])
        with self.assertRaises(ValueError):
            list(libs.pom_children(b"<!DOCTYPE project><project/>"))

    def test_generated_and_reference_evidence_stays_reviewable(self):
        names = ["net.app.Foo$$ExternalSyntheticLambda2", "net.app.R$string",
                 "net.app.Foo$$ExternalSyntheticLambdaFake", "net.app.Reference"]
        facts = dict(dex_files=["classes.dex"], package_prefixes={"net.app": 4},
                     definitions=names[:3], type_names={"net.app": names})
        source = dict(scanned_files=1, libraries=dict(classes={"net.app.Foo": "foo.jar"},
                                                       namespaces={"net.app": ["app.aar"]}))
        result = apk.compare_apk_to_source(facts, source)
        self.assertEqual(result["summary"]["generated_candidates"], 2)
        self.assertEqual(result["packages"]["reference_only"], names[3:])
        self.assertEqual(result["packages"]["unexplained_in_apk"][0]["examples"], names[2:3])
        facts["dex_gaps"] = [{"reason": "incomplete"}]
        result = apk.compare_apk_to_source(facts, source)
        self.assertEqual(result["packages"]["reference_only"], [])
        self.assertTrue(result["partial"])
        self.assertEqual(result["status"], "review")
