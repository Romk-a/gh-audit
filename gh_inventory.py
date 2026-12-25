"""Audit-scoped inventories. Stored patches are data, never Python imports."""
from __future__ import annotations

import json
import re
import zlib
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import gh_audit as core
import gh_review
import gh_dependencies
import gh_gradle
import gh_apk_diff
import gh_bundle
import gh_tools

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_checks (
    audit_id TEXT, kind TEXT, name TEXT, body BLOB NOT NULL,
    PRIMARY KEY (audit_id, kind, name)
);
"""
TOOLS = ("get_project_overview", "get_source_tree", "get_source_files", "record_source_review",
         "get_review_coverage", "get_security_overview", "get_network_inventory",
         "get_supply_chain_summary", "audit_dependencies", "verify_release_bundle",
         "sync_review_issues", "get_audit_report")


def page(rows, offset, limit, maximum=gh_tools.MAX_ITEMS):
    from gh_agent import page as paginate
    return paginate(rows, offset, limit, maximum)


def domain(raw):
    try:
        host = urlsplit(raw).hostname
        return host if host and re.fullmatch(r"[a-z0-9._:-]+", host) else None
    except ValueError:
        return None


SIGNALS = {
    "credentials": r"(?i)refresh_token|access_token|keychain|keyring|credentials?|api_key|password",
    "persistence": r"(?i)write_atomic|writefile|fs::write|localstorage|sqlite|to_string_pretty",
    "process": r"Command::new|subprocess\.|child_process|execSync|os\.system",
    "permissions": r"chmod|set_permissions|permissions:|sudo\b",
    "network": r"https?://|\bfetch\(|\.post\(|\.get\(\s*url|bearer_auth",
    "signing": r"(?i)attestation|signing_key|signing_private|codesign|signtool|gpg --|minisign",
}
SIGNALS = {key: re.compile(value) for key, value in SIGNALS.items()}
SUPPLY = {
    "permissions": r"\bpermissions:|\b[\w-]+:\s*write\b",
    "secret-reference": r"secrets[.\[]|GITHUB_TOKEN",
    "download": r"\b(curl|wget|Invoke-WebRequest|DownloadFile)\b",
    "integrity": r"(?i)sha(256|512)|checksum|integrity",
    "signature": SIGNALS["signing"],
    "lifecycle": r'"(?:preinstall|install|postinstall|prepare)"\s*:',
    "git-dependency-clone": r"""\bgit\s+clone\b|["']git["']\s*,\s*["']clone["']""",
}
BOILERPLATE_HOSTS = {
    "schemas.android.com", "developer.android.com", "d.android.com",
    "www.w3.org", "ns.adobe.com", "example.com",
}
UNPINNED_PIP_RE = re.compile(r"\bpip3?\s+install\b(?P<args>[^\n;|&]+)")
METHOD = re.compile(r'(?i)\b(GET|POST|PUT|DELETE|PATCH|HEAD)\s*\(')
URL = re.compile(r'https?://[^\s"\x27<>\x60]+')
DATA = {"credential": SIGNALS["credentials"], "identity": re.compile("email|user_id"),
        "body": re.compile(r"\.json\(|\.form\(|body:|payload")}
AUTH = re.compile(r"(?i)bearer_auth|authorization|basic_auth|x-api-key")


def sensitive_flows(path, rows):
    """Short, intra-block lexical hints. Keep secret values and raw expressions out of results."""
    tracked = {}
    for change, _, number, text in rows:
        if change in ("header", "summary") or re.match(r"^\s*(?:(?:pub|async)\s+)*(def|fn|function|class)\s", text):
            tracked.clear()
        if change not in ("snapshot", "added", "context"):
            continue
        if text.strip().startswith(("//", "#", "/*")):
            continue
        tracked = {k:v for k,v in tracked.items() if number-v <= 12}
        variables = set(re.findall(r"\b[A-Za-z_]\w*\b", text))
        inputs = [tracked[k] for k in variables if k in tracked]
        if SIGNALS["credentials"].search(text):
            inputs.append(number)
        assignment = re.match(r"^\s*(?:(?:let|const|var|mut)\s+)*([a-zA-Z_]\w*)\s*=(?!=)", text)
        if assignment:
            name = assignment[1]
            tracked.pop(name, None)
            if inputs:
                tracked[name] = min(inputs)
        if inputs and change != "context":
            for sink, pattern in (("disk", SIGNALS["persistence"]), ("request", AUTH),
                                  ("log", re.compile(r"(?i)\b(?:log|print|debug|info|warn|error)\w*!?\s*\("))):
                if pattern.search(text):
                    yield dict(file=path, line=number, source_line=min(inputs), change=change,
                               category="credential-"+sink+"-hint")


def inventory(path, raw, baseline, mode):
    kind = core.classify_file_kind(path)
    if kind in ("doc", "test", "lockfile"):
        return
    rows = list(gh_review.lines(raw, baseline))
    constants = {}
    if mode == "network":
        for tag, _, _, text in rows:
            match = re.search(r"""^\s*(?:(?:pub|export)\s+)?(?:(?:const|let|var|static)\s+)?([A-Za-z_]\w*)\s*(?::[^=]{0,100})?=\s*['"](https?://[^'"]+)""", text)
            if match and tag != "removed":
                constants[match[1]] = match[2]
    for i, (change, old, new, line) in enumerate(rows):
        if change not in ("snapshot", "added", "removed"):
            continue
        meta = dict(file=path, line=old or new, change=change)
        if mode == "network":
            urls = URL.findall(line)
            method = METHOD.search(line)
            ref = re.search(r"\b(?:get|post|put|delete|patch|fetch|urlopen)\(\s*([A-Za-z_]\w*)", line, re.I)
            if ref and ref[1] in constants and change != "removed" and not urls:
                urls = [constants[ref[1]]]
            if not urls and not (method and method[1].lower() != "get" or
                                 re.search(r'\b(fetch|urlopen)\(|\.get\(\s*(url|endpoint)', line)):
                continue
            context = " ".join(x[3] for x in rows[i:i+7] if x[0] in (change, "context")).split(";")[0]
            for url in urls or [""]:
                if url and not domain(url) and not method:
                    continue
                yield dict(meta, host=domain(url), tls=url.startswith("https:") if url else None,
                           method=method[1].upper() if method else None,
                           auth_hint=bool(AUTH.search(context)),
                           data_hints=[k for k, r in DATA.items() if r.search(context)],
                           purpose_hint=Path(path).stem, kind=kind,
                           request_hint=bool(method or ref))
        elif mode == "supply":
            if kind != "build" and not path.startswith((".github/", "scripts/")):
                continue
            action = re.search(r'\buses:\s*["\x27]?([\w./-]+)@([^\s"\x27]+)', line)
            if action:
                yield dict(meta, category="action", action=action[1], pinned=bool(re.fullmatch("[a-fA-F0-9]{40}", action[2])))
            for category, pattern in SUPPLY.items():
                if re.search(pattern, line):
                    yield dict(meta, category=category)
            pip_m = UNPINNED_PIP_RE.search(line)
            if pip_m and not line.lstrip().startswith("#"):
                raw_args = pip_m.group("args")
                if "--require-hashes" not in raw_args and not re.search(r"(?:^|\s)(?:-r|--requirement)\b", raw_args):
                    tokens = [t for t in raw_args.split() if not t.startswith("-") and not t.startswith(".")]
                    unpinned = [t for t in tokens if "==" not in t and "@" not in t and t not in {"pip", "setuptools", "wheel"}]
                    if unpinned:
                        yield dict(meta, category="unpinned-pip-install", packages=unpinned[:10])
        else:
            for category, regex in SIGNALS.items():
                if regex.search(line):
                    yield dict(meta, category=category)
    if mode == "security":
        yield from sensitive_flows(path, rows)
        for hit in core.keychain_changes(path, rows):
            yield dict(file=path, line=hit.line_num, category=hit.category, severity=hit.severity)


class Inventory:
    def _save_checks(self, key, kind, values):
        with closing(self.db.connect()) as db, db:
            db.executemany("INSERT OR REPLACE INTO audit_checks VALUES(?,?,?,?)",
                           ((key, kind, name, zlib.compress(json.dumps(value).encode()))
                            for name, value in values.items()))

    def _checks(self, key, kind):
        with closing(self.db.connect()) as db:
            return {name: json.loads(zlib.decompress(body)) for name, body in db.execute(
                "SELECT name, body FROM audit_checks WHERE audit_id=? AND kind=?", (key, kind))}

    def _stored(self, key):
        with closing(self.db.connect()) as db:
            for path, body in db.execute("SELECT path, content FROM patches WHERE audit_id=? ORDER BY path", (key,)):
                yield path, json.loads(zlib.decompress(body))

    def _tree(self, key, report):
        marks = self._checks(key, "review")
        sizes = {p: len(raw.encode()) for p, raw in self._stored(key)}
        return [dict(path=f["filename"], kind=f.get("kind") or core.classify_file_kind(f["filename"]),
                     risk=f.get("risk_score", 0), stored_bytes=sizes.get(f["filename"]),
                     review=marks.get(f["filename"])) for f in report["files_summary"]]

    def get_source_tree(self, audit_id: str, offset: int = 0, limit: int = 50,
                        remaining: bool = False) -> dict[str, Any]:
        """Track per-file review progress offline. List risk-ranked files, reviewer marks and stored sizes. A null size means evidence is unavailable."""
        report = self._report(audit_id)
        rows = self._tree(audit_id, report)
        return page([r for r in rows if not remaining or not r["review"]], offset, limit)

    def get_source_files(self, audit_id: str, paths: list[str], offset: int = 0,
                         side: str = "stored") -> dict[str, Any]:
        """Read up to 12 files by path with separate result pages. Defaults to stored patches or snapshots. Selecting base or target fetches pinned source online."""
        if not isinstance(paths, list) or not 1 <= len(paths) <= 12 or not all(isinstance(p, str) for p in paths):
            raise ValueError("Expected 1..12 file paths")
        report = self._report(audit_id)
        limit = gh_tools.MAX_CHARS // len(paths)
        items = []
        from gh_agent import page as paginate
        for path in paths:
            if side == "stored":
                raw = self.db.load(audit_id, path=path)
                items.append(dict(path=path, **paginate(raw, offset, limit, gh_tools.MAX_CHARS)))
            else:
                items.append(self.get_file_content(audit_id, path, side, offset, limit))
        return dict(items=items, scope=side if side != "stored" else
                    "snapshot" if report["status"] == "UNAUDITED" else "diff")

    def record_source_review(self, audit_id: str, paths: list[str], note: str,
                             reviewed: bool = True) -> dict[str, Any]:
        """Record or clear local reviewer marks for explicitly inspected files. Reading files alone never marks them reviewed. Returns updated coverage."""
        report = self._report(audit_id)
        if (not isinstance(paths, list) or not 1 <= len(paths) <= 100 or type(reviewed) is not bool
                or not isinstance(note, str) or not note.strip() or len(note) > 512):
            raise ValueError("Expected 1..100 paths and a concise review note")
        allowed = {r["path"] for r in self._tree(audit_id, report)
                   if r["stored_bytes"] is not None and r["kind"] != "lockfile"}
        if not all(isinstance(p, str) and p in allowed for p in paths):
            raise ValueError("Unavailable source or summarized lockfile")
        mark = dict(note=note, time=datetime.now(timezone.utc).isoformat()) if reviewed else None
        self._save_checks(audit_id, "review", dict.fromkeys(paths, mark))
        return self.get_review_coverage(audit_id)

    def get_review_coverage(self, audit_id: str) -> dict[str, Any]:
        """Read scanner, manual review, dependency and binary coverage offline. Use get_source_tree with remaining=true to locate pending files."""
        report = self._report(audit_id)
        rows = self._tree(audit_id, report)
        bundle = self._checks(audit_id, "bundle").get("latest", {})
        deps = self._checks(audit_id, "deps").get("latest", {})
        return dict(scanner_coverage=report.get("coverage"), source_review_coverage=dict(
            scope="snapshot" if report["status"] == "UNAUDITED" else "diff", listed=len(rows),
            reviewed=sum(bool(r["review"]) for r in rows), unavailable=sum(r["stored_bytes"] is None for r in rows),
            remaining=sum(not r["review"] for r in rows)), binary_coverage=dict(
            release_assets=len(report["assets"]), **bundle.get("coverage", {})),
            dependency_coverage=deps.get("coverage"))

    def get_project_overview(self, audit_id: str) -> dict[str, Any]:
        """Infer project layout, possible entry points and dependency manifests from the audit’s saved path list. Use get_source_tree for individual review status."""
        report = self._report(audit_id)
        paths = [f["filename"] for f in report["files_summary"]]
        return dict(repo=report["repo"], sha=report["latest_sha"], status=report["status"],
                    extensions=Counter(Path(p).suffix for p in paths).most_common(30),
                    components=Counter(p.split("/")[0] for p in paths).most_common(30),
                    entry_points=[p for p in paths if Path(p).stem in ("index","main","__main__","app","lib","server")][:50],
                    manifests=[p for p in paths if Path(p).name in gh_dependencies.MANIFESTS
                               or gh_gradle.is_manifest(p)][:50],
                    coverage=self.get_review_coverage(audit_id))

    def _inventory(self, key, mode, offset, limit, exclude_boilerplate=False, hosts_only=False):
        report = self._report(key)
        baseline = report["status"] == "UNAUDITED"
        rows = [row for p, raw in self._stored(key) for row in inventory(p, raw, baseline, mode)]
        if mode == "network":
            if exclude_boilerplate:
                rows = [r for r in rows if not core.is_localization_path(r["file"])
                        and (r.get("host") or "") not in BOILERPLATE_HOSTS]
            if hosts_only:
                rows = [r for r in rows if r.get("host")]
        counts = Counter(r.get("category") or r.get("host") or "dynamic" for r in rows)
        result = dict(scope="snapshot" if baseline else "changed lines", counts=counts.most_common(50),
                      **page(rows, offset, limit))
        if mode == "security":
            result["flow_hints"] = [r for r in rows if "source_line" in r][:20]
            result["alerts"] = [r for r in rows if r.get("severity")=="HIGH"][:50]
        if mode == "network":
            domains = {k: {r["host"] for r in rows if r["change"] == k and r["host"]}
                       for k in ("added", "removed")}
            result.update(added_only=sorted(domains["added"] - domains["removed"])[:100],
                          removed_only=sorted(domains["removed"] - domains["added"])[:100])
        return result

    def get_network_inventory(self, audit_id: str, exclude_boilerplate: bool = False,
                              hosts_only: bool = False,
                              offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """Find URL, domain and request hints in stored text offline. Use exclude_boilerplate=true to omit locales/schemas and hosts_only=true to omit hostless dynamic calls."""
        if type(exclude_boilerplate) is not bool or type(hosts_only) is not bool:
            raise ValueError("Expected boolean exclude_boilerplate and hosts_only")
        return self._inventory(audit_id, "network", offset, limit,
                               exclude_boilerplate=exclude_boilerplate, hosts_only=hosts_only)

    def get_security_overview(self, audit_id: str, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """Locate sensitive operations and related scanner signals in saved source or patches. Treat lexical matches as leads requiring code review."""
        result = self._inventory(audit_id, "security", offset, limit)
        hits = self._report(audit_id)["findings"]
        result["groups"] = [dict(severity=s, category=c, count=n) for (s,c),n in
                            Counter((h["severity"], h["category"]) for h in hits).most_common()]
        return result

    def get_supply_chain_summary(self, audit_id: str, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """Inspect stored CI actions, permission settings, secret references, download and signing patterns offline. Use audit_dependencies for package versions."""
        return self._inventory(audit_id, "supply", offset, limit)

    def sync_review_issues(self, repo: str, offset: int = 0, limit: int = 10) -> dict[str, Any]:
        """Fetch linked repository issue states and cache them locally. Closed issues trigger review without resolving local findings or writing to the repository."""
        repo = self._entry(repo).repo
        import gh_journal
        with closing(self.db.connect()) as db:
            rows = [r for r in gh_journal.current(db, repo) if r.get("github_issue")]
        result = page(rows, offset, limit, gh_tools.page_limit("sync_review_issues"))
        for row in result["items"]:
            number = int(row["github_issue"])
            issue = self.client.get_json(f"/repos/{repo}/issues/{number}")
            if issue.get("number") != number or issue.get("pull_request") is not None:
                raise ValueError("Expected linked repository issue")
            row.update(github_state=issue["state"], recheck_required=issue["state"] == "closed"
                       and row["status"] in gh_journal.ACTIVE)
        self._save_checks("repo:"+repo.lower(), "linked", {
            r["issue_id"]:dict(number=r["github_issue"], state=r["github_state"],
                               checked_at=datetime.now(timezone.utc).isoformat()) for r in result["items"]})
        return result

    def audit_dependencies(self, audit_id: str, query_osv: bool = False, offset: int = 0,
                           limit: int = 50, refresh: bool = False) -> dict[str, Any]:
        """Inventory locks and static Gradle declarations at pinned revisions. Check coverage.partial. May fetch repository files. Only query_osv=true sends package names and versions to OSV."""
        page([], offset, limit)
        if type(query_osv) is not bool or type(refresh) is not bool:
            raise ValueError("Expected boolean query_osv and refresh")
        report = self._report(audit_id)
        data = self._checks(audit_id, "deps").get("latest")
        if refresh or not data or data.get("inventory_version") != gh_dependencies.INVENTORY_VERSION or (query_osv and not data["osv_requested"]):
            data = gh_dependencies.analyze(self, report, query_osv)
            self._save_checks(audit_id, "deps", {"latest": data})
        rows = data.pop("packages")
        return dict(data, **page(rows, offset, limit))

    def verify_release_bundle(self, audit_id: str, verify_hashes: bool = True, verify_signatures: bool = True,
                              verify_attestations: bool = True, compare_embedded_binaries: bool = True,
                              inspect_installers: bool = True, compare_base: bool = False,
                              compare_source: bool = False, query_maven: bool = False,
                              query_transitive: bool = False) -> dict[str, Any]:
        """Recheck the tag, download release assets and save hash, signature, provenance and inspection evidence. Use compare_base for APK changes, compare_source for pinned Git and local libraries. Only query_maven=true sends coordinates to Maven Central."""
        if type(query_transitive) is not bool or (query_transitive and query_maven is not True):
            raise ValueError("query_transitive requires query_maven=true")
        if type(query_maven) is not bool or (query_maven and compare_source is not True):
            raise ValueError("query_maven requires compare_source=true")
        if verify_hashes is not True:
            raise ValueError("Digest checks cannot be disabled")
        if type(compare_base) is not bool or type(compare_source) is not bool:
            raise ValueError("Expected boolean compare_base and compare_source")
        report = self._report(audit_id)
        source_comparisons = {}
        src_facts = None
        declared = []

        def compare_apk(path, metadata):
            # Inspect the exact bytes already hashed and signature-checked by gh_bundle.
            nonlocal src_facts, declared
            if src_facts is None:
                sha = report.get("latest_sha")
                rdir = self.cache.repo_dir(report["repo"])
                if not sha:
                    raise ValueError("Missing pinned SHA")
                if not rdir.is_dir():
                    rdir = self.cache.ensure_repo(report["repo"], [sha])
                deps = self._checks(audit_id, "deps").get("latest")
                if not deps:
                    deps = gh_dependencies.analyze(self, report, query_osv=False)
                    self._save_checks(audit_id, "deps", {"latest": deps})
                packages = deps.get("packages", [])
                declared = [p["name"] for p in packages if p.get("name")]
                src_facts = gh_apk_diff.source_facts_from_git(
                    rdir, sha, dependencies=packages, query_maven=query_maven,
                    query_transitive=query_transitive)
            facts = gh_apk_diff.extract_apk_facts(path, metadata)
            source_comparisons[path.name] = gh_apk_diff.compare_apk_to_source(facts, src_facts, declared)

        try:
            assets = self._assets(report, "target")
            data = gh_bundle.verify(self, dict(report, audit_id=audit_id), assets, verify_signatures, verify_attestations,
                                    compare_embedded_binaries, inspect_installers,
                                    apk_comparator=compare_apk if compare_source else None)
        except (ValueError, RuntimeError, OSError) as exc:
            self._save_checks(audit_id, "bundle", {"latest": dict(error=type(exc).__name__, assets={},
                warnings=["release recheck failed"], coverage=dict(digest_checked=0, attestations_verified=0))})
            raise
        if compare_base and report.get("status") == "UPDATE":
            base_comparisons = []
            try:
                base_apks = [a["name"] for a in self._assets(report, "base") if a["name"].lower().endswith(".apk")]
                target_apks = [a["name"] for a in assets if a["name"].lower().endswith(".apk")]
                pairs = [(base_apks[0], target_apks[0])] if len(base_apks) == 1 and len(target_apks) == 1 else []
                for b_name, t_name in pairs:
                    diff = self.compare_releases(audit_id, b_name, t_name, offset=0, limit=5)
                    apk = diff.get("apk") or {}
                    base_comparisons.append({
                        "base_asset": b_name,
                        "target_asset": t_name,
                        "same_signers": apk.get("same_signers"),
                        "same_package": apk.get("same_package"),
                        "base_signers": (apk.get("before") or {}).get("signer_sha256"),
                        "target_signers": (apk.get("after") or {}).get("signer_sha256"),
                        "permissions_added": apk.get("permissions_added"),
                        "permissions_removed": apk.get("permissions_removed"),
                        "dex_files_added": apk.get("dex_files_added"),
                        "dex_files_removed": apk.get("dex_files_removed"),
                        "xposed_scope_added": apk.get("xposed_scope_added"),
                        "xposed_scope_removed": apk.get("xposed_scope_removed"),
                        "manifest_changes": apk.get("manifest_changes"),
                        "component_changes": apk.get("component_changes"),
                    })
            except (ValueError, RuntimeError, OSError) as exc:
                data.setdefault("warnings", []).append(f"base APK comparison failed: {type(exc).__name__}")
            data["base_comparisons"] = base_comparisons
        if compare_source:
            data["source_comparisons"] = source_comparisons
        self._save_checks(audit_id, "bundle", {"latest": data})
        return data

    def get_audit_report(self, audit_id: str) -> dict[str, Any]:
        """Consolidate saved coverage, findings, trust criteria, unresolved issues and release evidence offline. Reports pending checks without running them. Use get_review_summary for triage."""
        summary = self._report(audit_id, summary=True)
        notes = self.get_review_notes(summary["repo"], audit_id, limit=1)["items"]
        deps = self._checks(audit_id, "deps").get("latest", {})
        linked = self._checks("repo:"+summary["repo"].lower(), "linked")
        issues = self.get_review_issues(summary["repo"], limit=100)
        changed = {r["filename"] for r in self._report(audit_id)["files_summary"]}
        for issue in issues["items"]:
            state = linked.get(issue["issue_id"])
            if state and state["number"] == issue.get("github_issue"):
                issue["github"] = state
            issue["recheck_required"] = (issue.get("github",{}).get("state") == "closed"
                                         or issue.get("file") in changed and issue["audit_id"] != audit_id)
        project = self.get_project_overview(audit_id)
        release = self._checks(audit_id, "bundle").get("latest")
        limits = []
        coverage = project["coverage"]
        if not (coverage["scanner_coverage"] or {}).get("complete"):
            limits.append("scanner coverage incomplete or unknown")
        if coverage["source_review_coverage"]["remaining"]:
            limits.append("source review pending")
        trust = self.get_trust_assessment(audit_id, limit=5)
        if any(pair["same_signers"] is False for pair in trust["apk_comparisons"]):
            limits.append("APK signer changed")
        elif trust["criteria"].get("apk_signer_continuity") is False:
            limits.append("APK signer comparison pending")
        if trust["criteria"].get("apk_package_match") is False:
            limits.append("APK package changed")
        if trust["criteria"]["no_known_advisories"] is None or deps.get("coverage", {}).get("partial"):
            limits.append("dependency review incomplete")
        if deps and deps.get("gradle_manifests"):
            limits.append("Gradle declarations are static estimates, transitive resolution not performed")
        if not deps or not deps["coverage"]["lockfiles"]:
            limits.append("no target lockfiles parsed")
        if summary["assets"] and not release:
            limits.append("release checks pending")
        if self._checks(audit_id, "hash_conflicts"):
            limits.append("conflicting asset hashes")
        if release:
            if any(row.get("partial") for row in release.get("source_comparisons", {}).values()):
                limits.append("partial APK source or library comparison")
            if release.get("error"):
                limits.append("release recheck failed")
            elif not release.get("tag_rechecked"):
                limits.append("offline release verification")
            if release["coverage"]["digest_checked"] != summary["assets"]:
                limits.append("missing or failed asset digests")
            limits.extend("unverified " + kind for kind in gh_bundle.incomplete_checks(release))
            if any(row.get("apk_files_error") or row.get("apk_details_error") or
                   row.get("apk_manifest") in ("error", "tool-unavailable") for row in release["assets"].values()):
                limits.append("incomplete APK metadata")
            if not release["coverage"]["attestations_verified"]:
                limits.append("no verified attestations")
            if any(r.get("inspection") in ("incomplete", "partial") for r in release["assets"].values()):
                limits.append("partial package inspection")
        ota = self._checks(audit_id, "ota").get("latest")
        if ota and ota["status"] != "VERIFIED":
            limits.append("OTA verification failed: " + ota["status"])
        elif ota and ota["candidates"]:
            limits.append("new OTA builds need review")
        return dict(summary=summary, project=project, limitations=limits, ota=ota,
                    trust=trust,
                    asset_hashes=self.get_asset_hashes(audit_id)["items"],
                    security=self.get_security_overview(audit_id, limit=5),
                    behavior=self.get_behavior_summary(audit_id, limit=5),
                    network=self.get_network_inventory(audit_id, limit=5),
                    supply_chain=self.get_supply_chain_summary(audit_id, limit=5),
                    dependencies={k:v for k,v in deps.items() if k != "packages"},
                    release=release,
                    authors=dict(Counter(c.get("author") or "unknown" for c in self._report(audit_id)["commits"])),
                    issues=issues["items"], issue_count=issues["total"],
                    rebuilds=self._checks(audit_id, "rebuild"),
                    latest_review=notes[0] if notes else None, verdict=notes[0]["verdict"] if notes else "REVIEW")
