"""Offline contributor signals and release archive comparison for gh-audit."""
from __future__ import annotations

import hashlib
import re
import statistics
from collections import Counter, defaultdict

import gh_bundle
from gh_audit import LocalGitCache, inspect_archive_entries

BUILD = re.compile(
    r"(^|/)(?:\.github/workflows/.*|\.gitlab-ci\.yml|Makefile|GNUmakefile|CMakeLists\.txt|"
    r"configure(?:\.ac|\.in)?|[^/]+\.(?:m4|am|gradle|gradle\.kts)|"
    r"gradle\.properties|gradle-wrapper\.properties|maven-wrapper\.properties|"
    r"build\.rs|Dockerfile(?:\..*)?|setup\.py|setup\.cfg|pyproject\.toml|"
    r"package\.json|\.npmrc|\.yarnrc(?:\.yml)?|pom\.xml|Cargo\.toml|go\.mod|"
    r"\.gitmodules|gradlew|mvnw)$"
)
RECORD_SPLIT_RE = re.compile(r"\0\0(?=[0-9a-f]{40}\0)")
ARCHIVES = (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tar", ".zip", ".whl")
MAX_ARCHIVE = 50 * 1024 * 1024


def contributors(cache: LocalGitCache, repo: str, sha: str, sample: int) -> dict:
    """Count touches once per non-merge commit, using Git author names as labels."""
    directory = cache.ensure_repo(repo, [sha])
    log = cache._run_git(["-C", str(directory), "log", "--no-merges", "--no-renames",
                          "--name-only", "-z", "--format=%x00%H%x00%an", f"-{sample + 1}", sha, "--"])
    # Git paths cannot contain NUL. Split before each 40-hex commit SHA header so empty commits/authors never break unpacking.
    records = RECORD_SPLIT_RE.split(log[1:]) if log else []
    counts = defaultdict(Counter)
    for record in records[:sample]:
        parts = record.split("\0", 2)
        author = parts[1] if len(parts) > 1 else ""
        raw_paths = parts[2].removeprefix("\n") if len(parts) > 2 else ""
        paths = [p for p in raw_paths.split("\0") if p]
        builds = sum(bool(BUILD.search(path)) for path in paths)
        counts[author].update(commits=1, build_commits=int(builds > 0),
                              build_only=int(builds > 0 and builds == len(paths)))
    rows = [{"author": author, **c, "ratio": c["build_commits"] / c["commits"]}
            for author, c in counts.items()]
    ratios = [r["ratio"] for r in rows if r["commits"] >= 10]
    median = statistics.median(ratios) if ratios else 0
    mad = statistics.median(abs(x - median) for x in ratios) if ratios else 0
    relative = len(ratios) >= 5 and mad > 0.001
    for row in rows:
        ratio = row["ratio"]
        level = "insufficient" if row["commits"] < 10 else "none"
        if row["commits"] >= 10 and row["build_only"] >= 0.6 * row["build_commits"]:
            if relative:
                z = 0.67449 * (ratio - median) / mad
                row["robust_z"] = round(z, 2)
                if ratio >= 0.15 and z >= 3:
                    level = "high" if z >= 5 else "medium"
            elif ratio >= 0.25:
                level = "high" if ratio >= 0.5 else "medium"
        row["signal"] = level
        row["ratio"] = round(ratio, 4)
    rows.sort(key=lambda r: (["high", "medium", "none", "insufficient"].index(r["signal"]),
                             -r["ratio"], -r["commits"], r["author"]))
    return {"mode": "relative" if relative else "absolute", "sampled": min(sample, len(records)),
            "truncated": len(records) > sample, "contributors": rows}


def compare_archives(old: bytes, old_name: str, new: bytes, new_name: str) -> dict:
    """Compare raw blobs and link targets without extracting either archive to disk."""
    def index(data, name):
        if not name.lower().endswith(ARCHIVES + (".apk",)) or len(data) > MAX_ARCHIVE:
            raise ValueError("Unsupported archive or compressed size above 50 MiB")
        info = inspect_archive_entries(data, name)
        if info["oversized"] or info["duplicate_paths"] or len(info["blobs"]) != len(info["paths"]):
            raise ValueError("Archive exceeds inspection limits or contains ambiguous entries")
        tree = {p: ("file", sha[0]) for p, sha in info["blobs"].items()}
        tree.update({p: ("link", target) for p, target in info["symlinks"]})
        return tree, {"name": name, "sha256": hashlib.sha256(data).hexdigest(),
                      "entries": len(tree), "unsafe_count": len(info["unsafe_paths"]),
                      "unsafe_paths": info["unsafe_paths"][:10]}

    left, before = index(old, old_name)
    right, after = index(new, new_name)
    changes = []
    for path in left.keys() | right.keys():
        a, b = left.get(path), right.get(path)
        if a == b:
            continue
        change = {"path": path, "build": bool(BUILD.search(path)),
                  "status": "added" if not a else "removed" if not b else "modified"}
        for label, item in (("old_link", a), ("new_link", b)):
            if item and item[0] == "link":
                change[label] = item[1]
        changes.append(change)
    changes.sort(key=lambda c: (not c["build"], "new_link" not in c, c["path"]))
    apk = {}
    if old_name.lower().endswith(".apk") and new_name.lower().endswith(".apk"):
        apk["apk"] = gh_bundle.compare_apks(old, new)
    return {**apk, "before": before, "after": after, "counts": dict(Counter(c["status"] for c in changes)),
            "changes": changes}
