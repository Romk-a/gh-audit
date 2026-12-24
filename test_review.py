"""Offline behavior, parser and persistent review regressions."""
import difflib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import gh_agent
import gh_audit as core
import gh_review

OLD = """def store(token):
    verify_signature(token)
    save(token)

def login():
    store(token)
"""
NEW = """def store(token):
    try:
        for path in slots:
            os.replace(tmp, path)
    except OSError:
        os.unlink(tmp)
        raise

def login():
    store(token)
"""


def diff(before, after):
    return "".join(list(difflib.unified_diff(before.splitlines(True), after.splitlines(True)))[2:])


class ReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg = Path(tmp.name) / "projects.json"
        self.repo = "demo/repo"
        self.entry = core.ProjectEntry(self.repo, audited_sha="1"*40, audited_tag="v1", trusted_authors=["alice"])
        core.save_projects(self.cfg, [self.entry, core.ProjectEntry("demo/other")])
        self.client = Mock(spec=core.GitHubClient)
        self.client.get_latest_target.return_value = {"tag": "v2", "sha": "2"*40}
        self.client.get_file_text.side_effect = lambda repo, path, sha: OLD if sha == "1"*40 else NEW
        self.client.resolve_ref_sha.return_value = "1"*40
        self.client.compare.return_value = {
            "commits": [{"sha": "2"*40, "author": {"login": "other"},
                         "commit": {"author": {"name": "alice", "email": "alice@users.noreply.github.com"},
                                    "verification": {"verified": False, "reason": "invalid"}}}],
            "files": [
                {"filename": "a.py", "status": "modified", "patch": diff(OLD, NEW)},
                {"filename": "tests/test_store.py", "status": "modified",
                 "patch": diff("def test_old():\n    assert store(x)\n",
                               "def test_save():\n    mock.patch('abc')\n    with raises(OSError):\n        store(x)\n")}]}
        self.agent = gh_agent.Agent(self.cfg, self.client)
        self.key = self.agent.audit_project(self.repo, local_git=False)["audit_id"]

    def test_scoring_and_origin(self):
        summary = self.agent.get_review_summary(self.key, True)
        ov = summary["overview"]
        self.assertIn("metadata-only-trust", ov["commits"][0]["origin_flags"])
        categories = {f["category"] for f in ov["findings"]}
        self.assertTrue({"login-mismatch", "signature-invalid", "partial-file-replacement",
                         "security-check-removed"}.issubset(categories), categories)
        self.assertGreater(ov["changed_files"][0]["risk_score"], 0)
        rows = self.agent.get_behavior_summary(self.key)["items"]
        self.assertIn(("base", 2), [(r["side"], r["line"]) for r in rows])
        self.assertIn(("target", 4), [(r["side"], r["line"]) for r in rows])

    def test_signature_states_and_mixed_range(self):
        cases = {
            "valid": "verified", "unsigned": "unsigned", "invalid": "invalid",
            "unknown_key": "unverified", "unverified_email": "unverified",
            "gpgverify_unavailable": "unverified", "future_reason": "unverified", None: "unverified",
        }
        commits = []
        for reason, expected in cases.items():
            verification = {"verified": reason == "valid", "reason": reason}
            commit = {"author": {"login": "alice"}, "commit": {"verification": verification}}
            commits.append(commit)
            origin = core._origin(commit, set())
            self.assertEqual(origin["signature_status"], expected)
            self.assertEqual(origin["verification_reason"], reason)
        findings = core.analyze_compare_payload({"commits": commits})[0]
        categories = {f.category for f in findings}
        self.assertEqual(categories, {"signature-invalid", "signature-unknown_key", "signature-unverified_email",
                                      "signature-gpgverify_unavailable", "signature-unknown", "unsigned-commits"})
        self.assertIn("1 of 8", next(f.message for f in findings if f.category == "unsigned-commits"))
        self.assertEqual(core._origin({}, set())["signature_status"], "unverified")
        self.assertEqual([flag for flag, reason in core._GIT_SIGNATURE_REASONS.items() if reason == "unsigned"], ["N"])

    def test_missing_patch_reports_path(self):
        with self.assertRaisesRegex(ValueError, "missing.py"):
            self.agent.get_file_ranges(self.key, [
                dict(path=p, start_line=1, end_line=3) for p in ("a.py", "missing.py")])

    def test_check_moves_and_removals(self):
        for action, category in (("verify(x)", "security-check"), ("rollback()", "rollback")):
            moved = gh_review.behavior(diff(action+"\n", "    "+action+"\n"), "a.py")
            self.assertEqual(moved, [("MEDIUM", category+"-moved", 1, k) for k in ("removed", "added")])
            old = f"def f():\n    {action}\n    if ok:\n        pass\n"
            new = f"def f():\n    if ok:\n        {action}\n        pass\n"
            rows = gh_review.behavior(diff(old, new), "a.py")
            self.assertIn(("HIGH", category+"-moved", 3, "added"), rows)
            rows = gh_review.behavior(diff((action+"\n")*2, "    "+action+"\n"), "a.py")
            self.assertEqual(sum(r[1] == category+"-removed" for r in rows), 1)
            self.assertEqual(sum(r[1] == category+"-moved" for r in rows), 2)

    def audit_pair(self, old, new):
        self.client.get_file_text.side_effect = lambda repo, path, sha: old if sha == "1"*40 else new
        self.client.compare.return_value["files"] = [
            {"filename": "a.py", "status": "modified", "patch": diff(old, new)}]
        return self.agent.audit_project(self.repo, local_git=False)["audit_id"]

    def test_findings_keep_all_lines_and_function_risks(self):
        old = "".join(f"def f{i}():\n    verify(x)\n    pass\n" for i in range(8))
        key = self.audit_pair(old, old.replace("    verify(x)\n", ""))
        rows = self.agent.get_findings(key, path="a.py")["items"]
        self.assertEqual([(r["side"], r["line_num"]) for r in rows], [("base", i*3+2) for i in range(8)])
        summary = self.agent.get_review_summary(key, True)["overview"]
        self.assertTrue(summary["truncated"]["findings"])
        grouped, = [r for r in summary["findings"] if r["file"] == "a.py"]
        self.assertEqual(grouped["occurrences"], 8)
        self.assertEqual(grouped["additional_lines"], [5, 8, 11, 14])
        funcs = self.agent.get_changed_functions(key, "a.py")["items"]
        self.assertEqual(len(funcs), 8)
        for func in funcs:
            self.assertIn("security-check-removed", func["base"]["risks"])
            self.assertFalse(func["target"]["risks"])

    def test_independent_source_pages(self):
        def source(char):
            return "".join(f"def {name}():\n    return '{char*7100}'\n" for name in ("f", "g"))
        old, new = source("a"), source("b")
        key = self.audit_pair(old, new)
        read = self.agent.get_changed_functions
        first = read(key, "a.py")["items"]
        offsets = {"f": {"base": first[0]["base"]["next_source_offset"]},
                   "g": {"target": first[1]["target"]["next_source_offset"]}}
        second = read(key, "a.py", source_offsets=offsets)["items"]
        for i, side, expected in ((0, "base", old), (1, "target", new)):
            full = first[i][side]["source"] + second[i][side]["source"]
            self.assertEqual(full, "\n".join(expected.splitlines()[i*2:i*2+2]))
            self.assertIsNone(second[i][side]["next_source_offset"])
        self.assertEqual(first[0]["target"], second[0]["target"])
        self.assertEqual(first[1]["base"], second[1]["base"])
        for bad in ({"f": {"base": -1}}, {"absent": {"target": 0}}, {"g": {"bad": 1}}):
            with self.assertRaises(ValueError):
                read(key, "a.py", source_offsets=bad)
        with self.assertRaises(ValueError):
            read(key, "a.py", source_offset=1)
        self.assertEqual(read(key, "a.py", symbol="f", source_offset=2)["items"][0]["base"]["source_offset"], 2)

    def test_cache_ignores_legacy_keys(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.agent.db.path)) as db, db:
            db.execute("DROP TABLE patch_lengths_v2")
            db.execute("CREATE TABLE patch_lengths(audit_id, context, path, length)")
            db.execute("INSERT INTO patch_lengths VALUES(?, 4, 'a.py', 1)", (self.key,))
        for numbered in (False, True):
            for context in range(4):
                opts = dict(context_lines=context, line_numbers=numbered)
                first = self.agent.get_diffs(self.key, **opts)
                self.assertEqual(first["total"], len(first["items"]))
                self.assertEqual(first, self.agent.get_diffs(self.key, **opts))
        with closing(sqlite3.connect(self.agent.db.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM patch_lengths_v2").fetchone()[0], 8)
            self.assertEqual(db.execute("SELECT length FROM patch_lengths").fetchone()[0], 1)

    def test_rules(self):
        patch = diff("rollback()\n", """save(token)
write(token)
chmod(path, mode)
login()
requests.get(host)
struct.pack_into(buffer)
verify=False
""")
        self.assertTrue({"credential-storage", "credential-duplication", "permission-change",
                         "auth-behavior-change", "network-destination-change", "binary-modification",
                         "rollback-removed", "security-check-disabled"}.issubset(
                             {r[1] for r in gh_review.behavior(patch)}))
        fixed = NEW.replace("os.unlink(tmp)", "restore_backups()\n        os.unlink(tmp)")
        self.assertNotIn("partial-file-replacement", {r[1] for r in gh_review.behavior(diff(OLD, fixed), "a.py")})

    def test_function_context(self):
        result = self.agent.get_changed_functions(self.key, "a.py", symbol="store")
        self.assertFalse(result["errors"])
        row, = result["items"]
        self.assertEqual(row["target"]["callers"], ["login"])
        self.assertIn("verify_signature", row["removed_calls"])
        self.assertIn("replace", row["added_calls"])
        self.assertIn("partial-file-replacement", row["target"]["risks"])
        self.assertIn("verify_signature", row["base"]["source"])
        self.assertEqual([call.args[-1] for call in self.client.get_file_text.call_args_list], ["1"*40, "2"*40])
        self.client.get_file_text.side_effect = core.GitHubError("offline")
        self.assertEqual(len(self.agent.get_changed_functions(self.key, "a.py")["errors"]), 2)

    def test_added_removed_and_renamed(self):
        files = self.client.compare.return_value["files"]
        files[:] = [{"filename": "m.py", "previous_filename": "old.py", "status": "renamed", "patch": diff(OLD, NEW)},
                    {"filename": "a.py", "status": "added", "patch": diff("", NEW)},
                    {"filename": "b.py", "status": "removed", "patch": diff(OLD, "")}]
        key = self.agent.audit_project(self.repo, local_git=False)["audit_id"]
        self.agent.get_changed_functions(key, "m.py")
        self.assertEqual(self.client.get_file_text.call_args_list[0].args[1], "old.py")
        self.assertEqual(self.agent.get_changed_functions(key, "a.py", "base")["items"], [])
        self.assertEqual(self.agent.get_changed_functions(key, "b.py", "target")["items"], [])
        self.assertEqual(self.client.get_file_text.call_count, 4)

    def test_test_changes(self):
        self.client.reset_mock()
        result = self.agent.get_test_changes(self.key)
        counts = result["counts"]
        for tag in ("removed_assertion", "added_mock", "added_exception", "removed_test", "added_test"):
            self.assertEqual(counts[tag], 1)
        self.assertTrue(any("store" in item["references"] for item in result["items"]))
        self.assertFalse(self.client.mock_calls)

    def test_ranges_and_numbered_pages(self):
        ranges = [{"path": "a.py", "start_line": 2, "end_line": 4, "side": side} for side in ("base", "target")]
        rows = self.agent.get_file_ranges(self.key, ranges)["items"]
        self.assertIn("verify_signature", rows[0]["items"])
        self.assertIn("os.replace", rows[1]["items"])
        numbered = self.agent.get_diffs(self.key, line_numbers=True)["items"]
        self.assertIn("2: -    verify_signature", numbered)
        self.assertNotEqual(numbered, self.agent.get_diffs(self.key)["items"])
        self.assertEqual(self.agent.get_diffs(self.key, line_numbers=True)["items"], numbered)
        with self.assertRaises(ValueError):
            self.agent.get_file_ranges(self.key, ranges * 7)

    def test_adaptive_pages(self):
        files = self.client.compare.return_value["files"]
        files[:] = [dict(filename=f"{i}.py", status="added", patch=diff("", "x"*17000+"\n")) for i in range(3)]
        key = self.agent.audit_project(self.repo, local_git=False)["audit_id"]
        cursor, parts = "", []
        for _ in range(3):
            result = self.agent.get_diffs(key, cursor=cursor)
            cursor = result["next_cursor"]
            parts.append(result["items"])
        self.assertIsNone(cursor)
        self.assertTrue(all(part.count("===") == 2 for part in parts))
        self.assertEqual("".join(parts), "".join(self.agent.get_diffs(key, offset=i, limit=24000)["items"]
                                                  for i in (0, 24000, 48000)))

    def test_journal(self):
        original = self.cfg.read_bytes()
        def save(issue):
            return self.agent.save_review_notes(self.key, "review", [issue], ["static"], ["replayed"])
        event = save(dict(title="risk", severity="MEDIUM", file="a.py"))["findings"][0]
        issue = event["issue_id"]
        for status in ("accepted_risk", "fix_pending"):
            save(dict(issue_id=issue, status=status))
        self.entry.audited_sha = "2"*40
        self.entry.audited_tag = "v2"
        self.client.resolve_ref_sha.return_value = "2"*40
        self.assertEqual(original, self.cfg.read_bytes())
        core.save_projects(self.cfg, [self.entry])
        self.agent = gh_agent.Agent(self.cfg, self.client)
        result = self.agent.check_updates(only_actionable=True)
        self.assertEqual(result["ok_pending"][self.repo]["pending_issues"][0]["status"], "fix_pending")
        save(dict(issue_id=issue, status="resolved", resolution="tested"))
        self.assertEqual(self.agent.get_review_issues(self.repo)["total"], 0)
        save(dict(issue_id=issue, status="regressed"))
        self.assertNotIn("resolution", self.agent.get_review_issues(self.repo)["items"][0])
        self.assertEqual(self.agent.get_review_notes(self.repo, self.key)["total"], 5)
        self.assertEqual(self.agent.get_review_summary(self.key)["pending_count"], 1)

    def test_journal_atomic_scope(self):
        other, = self.agent.save_review_notes(self.key, "review", [dict(title="risk", severity="HIGH")], [], [])["findings"]
        with self.assertRaises(ValueError):
            self.agent.save_review_notes(self.key, "bad", [dict(title="new", severity="HIGH"),
                dict(issue_id=other["issue_id"], status="resolved")], [], [])
        self.assertEqual(self.agent.get_review_notes(self.repo)["total"], 1)
        self.assertEqual(self.agent.get_review_issues(self.repo)["total"], 1)
        self.assertEqual(self.agent.get_review_issues("demo/other")["total"], 0)

    @unittest.skipUnless(all(importlib.util.find_spec(m) for m in (
        "tree_sitter", "tree_sitter_javascript", "tree_sitter_typescript", "tree_sitter_go")), "optional parsers")
    def test_tree_sitter(self):
        for suffix, code in [(".js", "const f = () => g()"), (".ts", "function f():void {g()}"),
                             (".go", "package main\nfunc f() { g() }\n")]:
            self.assertEqual(gh_review.functions("test"+suffix, code)["f"]["calls"], ["g"])
