import base64
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import gh_agent
import gh_audit as core
import gh_ota
import gh_watch


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional signature verifier")
class OtaTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self.signer = ec.generate_private_key(ec.SECP256R1())
        key = self.signer.public_key().public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"projects.json"
        entry = core.ProjectEntry("owner/demo")
        core.save_projects(self.path,[entry])
        self.agent = gh_agent.Agent(self.path, core.GitHubClient(None))
        report = dict(repo=entry.repo, status="UNAUDITED", latest_sha="1"*40, assets=[], review_id="review",
                      findings=[], files_summary=[], commits=[], coverage={"complete": True})
        self.key = self.agent.db.save(report, {})["audit_id"]
        bundle = dict(assets={"app.apk":dict(package="app", apk_signature="verified",
                                            android_manifest=dict(version_code=1))},
                      coverage={"digest_checked":1, "attestations_verified":0})
        self.agent._save_checks(self.key,"bundle",{"latest":bundle})
        self.policy = self.path.with_name("policy.json")
        self.policy.write_text(json.dumps(dict(audit_id=self.key, url="https://updates.example/updates.json",
            app="app", version_code=1, keys=[base64.b64encode(key).decode()])))
        self.cfg = gh_ota.configuration(self.policy, self.agent)

    def signed(self, serial=5, digit="a", blocked=False, app="app", removed=False):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        raw = json.dumps(dict(app=app, schema=1, serial=serial, blocked=[100001] if blocked else [],
            updates=[] if removed else [dict(build=100001, size=1, sha256=digit*64)])).encode()
        sig = self.signer.sign(raw, ec.ECDSA(hashes.SHA256()))
        return json.dumps(dict(manifest=base64.b64encode(raw).decode(),sig=base64.b64encode(sig).decode())).encode()

    def observe(self, raw):
        with patch.object(gh_ota,"fetch",return_value=raw):
            return gh_ota.check(self.agent,self.cfg)

    def test_replay_conflict_and_recovery(self):
        self.assertEqual(self.observe(self.signed())["candidates"],[100001])
        self.assertFalse(self.observe(self.signed())["changed"])
        self.assertEqual(self.agent.get_trust_assessment(self.key)["decision"],"REVIEW")
        self.assertEqual(self.observe(self.signed(4))["status"],"ROLLBACK")
        self.assertEqual(self.agent.get_trust_assessment(self.key)["decision"],"BLOCK")
        self.assertEqual(self.observe(self.signed(5,blocked=True))["status"],"SERIAL_CONFLICT")
        self.assertEqual(self.observe(self.signed(6,"b"))["status"],"BUILD_CONFLICT")
        event = self.observe(self.signed(6,blocked=True))
        self.assertEqual(event["candidates"],[])
        self.assertTrue(self.agent.get_trust_assessment(self.key)["criteria"]["ota_clear"])
        self.assertEqual(self.agent.get_audit_report(self.key)["ota"]["last_verified_serial"],6)

    def test_reappearing_build_keeps_its_original_digest(self):
        self.observe(self.signed())
        self.assertEqual(self.observe(self.signed(6, removed=True))["candidates"], [])
        self.agent = gh_agent.Agent(self.path, core.GitHubClient(None))
        result = self.observe(self.signed(7, digit="b"))
        self.assertEqual(result["status"], "BUILD_CONFLICT")
        self.assertEqual(result["last_verified_serial"], 6)

    def test_failed_checks_preserve_watermark(self):
        self.observe(self.signed())
        box = json.loads(self.signed(7))
        box["sig"] = "AAAA"
        self.assertEqual(self.observe(json.dumps(box).encode())["status"],"INVALID_SIGNATURE")
        self.assertEqual(self.observe(self.signed(app="other"))["status"],"INVALID_MANIFEST")
        self.assertEqual(self.observe(b"{}")["status"],"INVALID_MANIFEST")
        with patch.object(gh_ota,"fetch",side_effect=TimeoutError):
            self.assertEqual(gh_ota.check(self.agent,self.cfg)["status"],"FETCH_ERROR")
        self.assertEqual(self.observe(self.signed(3))["last_verified_serial"],5)

    def test_ota_only_never_polls_git_or_runs_recipes(self):
        original = self.path.read_bytes()
        with patch.object(gh_watch,"poll",side_effect=AssertionError), patch.object(
                gh_ota,"fetch",return_value=self.signed()), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gh_watch.main(["-c",str(self.path),"--ota",str(self.policy),"--once"]),0)
        self.assertEqual(json.loads(out.getvalue())["status"],"VERIFIED")
        self.assertEqual(original,self.path.read_bytes())
        self.policy.write_text(self.policy.read_text().replace("https://","http://"))
        with self.assertRaises(ValueError):
            gh_ota.configuration(self.policy,self.agent)
