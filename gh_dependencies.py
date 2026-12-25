"""Read pinned lockfiles without executing package managers or package scripts."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import gh_audit as core
import gh_gradle

INVENTORY_VERSION = 2

MANIFESTS = {"package.json", "Cargo.toml", "go.mod", "pyproject.toml", "requirements.txt"}
LOCKS = {"Cargo.lock", "uv.lock", "go.sum", "yarn.lock", "pnpm-lock.yaml", "package-lock.json"}
MAX_FILE = 8 * 1024**2


def files(agent, report, sha):
    repo = report["repo"]
    directory = agent.cache.repo_dir(repo)
    if directory.is_dir():
        try:
            output = agent.cache._run_git(["-C", str(directory), "ls-tree", "-rz", sha])
            return {p: meta.split()[2] for item in output.split("\0") if item
                    for meta,p in [item.split("\t", 1)] if meta.startswith("100")}
        except core.GitHubError:
            pass
    return {f["path"]: None for f in agent.client.get_tree_items(repo, sha)
            if f.get("mode", "100644").startswith("100")}


def read(agent, report, sha, path, oid):
    if oid:
        args = ["-C", str(agent.cache.repo_dir(report["repo"])), "cat-file"]
        if int(agent.cache._run_git(args + ["-s", oid])) > MAX_FILE:
            raise ValueError("Oversized blob")
        return agent.cache._run_git(args + ["blob", oid])
    return agent.client.get_file_text(report["repo"], path, sha)


def package(eco, name, version, source="", digest="", scope="unknown", lifecycle=False):
    if not name or not version:
        raise ValueError("Missing package name or version")
    source = str(source or "")
    host = urlsplit(source.removeprefix("registry+").removeprefix("git+")).hostname
    return dict(ecosystem=eco, name=str(name), version=str(version), host=host,
                source_id=hashlib.sha256(source.encode()).hexdigest() if source else None,
                integrity=digest or None, scope=scope, lifecycle=bool(lifecycle))


def parse(name, text, *, skipped=None):
    if gh_gradle.is_lock(name):
        for module, version, configurations in gh_gradle.lock_entries(text, skipped if skipped is not None else []):
            yield dict(package("Maven", module, version), evidence="locked", configurations=configurations)
    elif name == "package-lock.json":
        root = json.loads(text)
        if "packages" in root:
            for path,p in root["packages"].items():
                if "node_modules/" not in path or p.get("link"):
                    continue
                yield package("npm", p.get("name") or path.split("node_modules/")[-1], p["version"],
                              p.get("resolved"), p.get("integrity"), "dev" if p.get("dev") else "runtime",
                              p.get("hasInstallScript"))
        else:
            stack = [root["dependencies"]]
            while stack:
                for key,p in stack.pop().items():
                    stack.append(p.get("dependencies", {}))
                    yield package("npm", key, p["version"], p.get("resolved"), p.get("integrity"),
                                  "dev" if p.get("dev") else "runtime")
    elif name in ("Cargo.lock", "uv.lock"):
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        for p in tomllib.loads(text)["package"]:
            src = p.get("source", "")
            if name == "Cargo.lock":
                if src:
                    yield package("crates.io", p["name"], p["version"], src, p.get("checksum"))
            elif not ("editable" in src or "virtual" in src):
                hashes = sorted(x["hash"] for x in [*p.get("wheels", []), p.get("sdist", {})] if "hash" in x)
                yield package("PyPI", p["name"], p["version"], next(iter(src.values()), ""),
                              hashlib.sha256(json.dumps(hashes).encode()).hexdigest() if hashes else None)
    elif name == "go.sum":
        for number, line in enumerate(text.splitlines(), 1):
            fields = line.split()
            if not fields:
                continue
            if len(fields) != 3 or not re.fullmatch(r"v[0-9][^/]*(?:/go[.]mod)?", fields[1]):
                if skipped is not None:
                    skipped.append(number)
                continue
            mod, version, digest = fields
            yield package("Go", mod, version.removesuffix("/go.mod").removeprefix("v"), digest=digest)
    elif name == "yarn.lock":
        for block in re.split(r"\n(?=[^\s#])", text):
            header = block.partition("\n")[0].strip('"\x27 ')
            version = re.search(r'(?m)^  version:?\s+"?([^"\s]+)', block)
            if version and not header.startswith("__metadata"):
                integrity = re.search(r'(?m)^  (?:integrity|checksum):?\s+(\S+)', block)
                src = re.search(r'(?m)^  resolved\s+"([^"]+)', block)
                yield package("npm", header[0] + header[1:].split("@")[0], version[1],
                              src[1] if src else "", integrity[1] if integrity else "")
    elif name == "pnpm-lock.yaml":
        section = re.split(r"(?m)^packages:\s*$", text)[1]
        section = re.split(r"(?m)^\S", section)[0]
        for block in re.split(r"\n(?=  \S)", section):
            header = block.partition("\n")[0].strip(" ':\x22/").split("(")[0]
            m = re.fullmatch(r"(.+)[@/](\d[^/]*)", header)
            if m:
                integrity = re.search(r"integrity:\s*([^\s,}]+)", block)
                src = re.search(r"tarball:\s*([^\s,}]+)", block)
                yield package("npm", m[1], m[2], src[1] if src else "", integrity[1] if integrity else "")


def query(packages):
    payload = {"queries":[dict(package=dict(name=p["name"], ecosystem=p["ecosystem"]),
                               version=p["version"]) for p in packages]}
    req = urllib.request.Request("https://api.osv.dev/v1/querybatch", json.dumps(payload).encode(),
                                 {"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=20) as res:
        results = json.loads(res.read(4 * 1024**2))["results"]
    if len(results) != len(packages):
        raise ValueError("Incomplete OSV response")
    for p,r in zip(packages, results):
        p["advisories"] = [v["id"] for v in r.get("vulns", [])]
        p["osv_complete"] = not r.get("next_page_token")


def analyze(agent, report, query_osv):
    errors, hooks, locks, manifests = [], [], [], []
    scopes = {}
    def cargo_scopes(text):
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        root = tomllib.loads(text)
        for group, scope in (("dependencies","runtime"),("dev-dependencies","dev"),("build-dependencies","build")):
            for name, value in root.get(group, {}).items():
                actual = value.get("package", name) if isinstance(value, dict) else name
                scopes.setdefault(actual, set()).add(scope)
    def collect(sha, side):
        if not sha:
            return []
        rows = []
        try:
            tree = files(agent, report, sha)
        except core.GitHubError as exc:
            errors.append(dict(side=side, reason="tree unavailable", status=exc.status_code))
            return []
        scripts = {}
        script_bytes = 0
        paths = sorted((p for p in tree if core.is_lockfile(p) or gh_gradle.is_manifest(p)
                        or Path(p).name in ("package.json", "Cargo.toml")),
                       key=lambda p: (not core.is_lockfile(p), p))
        if len(paths) > 100:
            errors.append(dict(side=side, reason="manifest limit", skipped=len(paths)-100))
        for path in paths[:100]:
            name = Path(path).name
            try:
                if gh_gradle.is_manifest(path):
                    text = read(agent, report, sha, path, tree[path])
                    script_bytes += len(text.encode())
                    if len(text) > 1024**2 or script_bytes > 16 * 1024**2:
                        raise ValueError("Gradle manifest size limit")
                    scripts[path] = text
                    continue
                if gh_gradle.is_lock(path):
                    name = path
                elif name not in LOCKS and name not in ("package.json", "Cargo.toml"):
                    raise ValueError("Unsupported lock")
                text = read(agent, report, sha, path, tree[path])
                if name == "Cargo.toml":
                    if side == "target":
                        cargo_scopes(text)
                    continue
                if name == "package.json":
                    hooks.extend(dict(path=path, side=side, script=k) for k in json.loads(text).get("scripts", {})
                                 if k in ("preinstall", "install", "postinstall", "prepare"))
                    continue
                skipped = []
                entries = list(parse(name, text, skipped=skipped))
                if skipped:
                    errors.append(dict(side=side, path=path, reason="malformed Gradle lock rows" if gh_gradle.is_lock(path) else "malformed go.sum rows",
                                       skipped=len(skipped), lines=skipped[:10]))
                if not entries and name != "go.sum" and not gh_gradle.is_lock(path):
                    raise ValueError("No packages parsed")
                locks.append(dict(path=path, side=side, packages=len(entries),
                                  partial=bool(skipped) or name in ("pnpm-lock.yaml","yarn.lock")))
                rows.extend(dict(p, path=path) for p in entries)
            except (ValueError, KeyError, TypeError, IndexError, AttributeError, ImportError, core.GitHubError) as exc:
                errors.append(dict(side=side, path=path, reason=type(exc).__name__))
        declarations, scanned = gh_gradle.declarations(scripts, side, errors)
        manifests.extend(scanned)
        for decl in declarations:
            item = package("Maven", decl.pop("module"), decl.pop("version"))
            rows.append(dict(item, evidence="declared", **decl))
        return rows
    old = collect(report.get("audited_sha"), "base")
    rows = collect(report["latest_sha"], "target")
    def key(p):
        if p.get("evidence") == "declared":
            return "declared", p["name"], p["version"]
        return p["path"], p["name"], p["version"]
    previous = {}
    versions = {}
    for p in old:
        if p.get("evidence"):
            versions.setdefault((p["evidence"], p["name"]), set()).add(p["version"])
        previous.setdefault(key(p), []).append(p)
    base_missing = any(e.get("side") == "base" for e in errors)
    for p in rows:
        if p["ecosystem"] == "crates.io" and p["name"] in scopes:
            p["scope_hint"] = sorted(scopes[p["name"]])
        prior = previous.get(key(p), [])
        p["changes"] = ([k for k in ("source_id", "integrity") if all(p[k] != x[k] for x in prior)]
                        if prior else ["base-unknown"] if base_missing else ["new"] if report.get("audited_sha") else [])
        if p.get("evidence") and not base_missing:
            prior_versions = versions.get((p["evidence"], p["name"]), set())
            if prior_versions and p["version"] not in prior_versions:
                p["changes"] = ["version"]
                p["previous_versions"] = sorted(prior_versions)
            elif prior and all(x["path"] != p["path"] for x in prior):
                p["changes"] = ["declaration-path"]
    target_names = {(p.get("evidence"), p["name"]) for p in rows}
    missing = [dict(evidence=kind, name=name, previous_versions=sorted(values))
               for (kind, name), values in sorted(versions.items()) if (kind, name) not in target_names]
    if query_osv:
        for i in range(0, min(len(rows), 10000), 100):
            try:
                query(rows[i:i+100])
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
                errors.append(dict(reason="OSV "+type(exc).__name__, offset=i))
                break
    rows.sort(key=lambda p: (not p.get("advisories"), not p["changes"], not p["lifecycle"], p["name"]))
    return dict(checked_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                inventory_version=INVENTORY_VERSION, gradle_manifests=manifests,
                gradle_not_observed=missing[:100], gradle_not_observed_count=len(missing),
                packages=rows, locks=locks, errors=errors, lifecycle=hooks, osv_requested=query_osv,
                sources=Counter(p["host"] for p in rows if p["host"]).most_common(50),
                new_hosts=sorted({p["host"] for p in rows if p["host"]}-{p["host"] for p in old}) if old and not base_missing else [],
                coverage=dict(entries=len(rows), osv_checked=sum(bool(p.get("osv_complete")) for p in rows),
                              affected=sum(bool(p.get("advisories")) for p in rows) if any("advisories" in p for p in rows) else None,
                              gradle_declared=sum(p.get("evidence")=="declared" for p in rows),
                              gradle_locked=sum(p.get("evidence")=="locked" for p in rows),
                              lockfiles=sum(x["side"]=="target" for x in locks), errors=len(errors),
                              partial=bool(errors or manifests or any(x["partial"] for x in locks)
                                           or (query_osv and any(not p.get("osv_complete") for p in rows)))))
