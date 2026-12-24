"""Entry point for isolated installs and the offline release demonstration."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys

import gh_audit as core


class DemoRelease:
    """Static responses consumed by the ordinary audit engine. No network client."""

    def get_repo_info(self, repo):
        return {"full_name": repo}

    def resolve_ref_sha(self, repo, tag):
        return "1" * 40

    def get_latest_target(self, entry):
        asset = dict(id=9, name="app.zip", size=3, digest="sha256:" + hashlib.sha256(b"new").hexdigest())
        return dict(tag="v1", sha="1"*40, assets=[asset])


def example():
    patch = "@@ -1,2 +1,1 @@\n-verify(signature)\n install(package)\n"
    change = dict(filename="install.py", status="modified", patch=patch)
    hits, *_ = core.analyze_compare_payload(dict(commits=[], files=[change]))
    entry = core.ProjectEntry("example/demo", audited_tag="v1", audited_sha="1"*40,
                              audited_assets={"app.zip": "sha256:" + hashlib.sha256(b"old").hexdigest()})
    report = core.audit_project(DemoRelease(), entry)
    return dict(synthetic=True, patch=patch, findings=[h.to_dict() for h in hits],
                same_tag=dict(status=report["status"], findings=report["findings"]))


def demo(as_json=False):
    data = example()
    if as_json:
        print(json.dumps(data, ensure_ascii=False))
        return 0
    print("gh-audit  /  offline demo  /  synthetic releases")
    print("\n01  Installer update\n" + data["patch"].rstrip())
    for item in data["findings"]:
        print(f"{item['severity']}  {item['file']}:{item['line_num']}  {item['category']}")
    print("\n02  Same tag and commit, changed download")
    print(data["same_tag"]["status"], " app.zip ", data["same_tag"]["findings"][0]["category"])
    print("\nInspect the removed check and compare the asset before updating.")
    return 0


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--version"]:
        from importlib.metadata import version
        print(version("gh-audit-mcp"))
        return 0
    config = os.environ.get("GH_AUDIT_CONFIG") or str(
        Path(os.environ.get("XDG_CONFIG_HOME") or Path.home()/".config")/"gh-audit"/"projects.json")
    if args[:1] == ["watch"]:
        from gh_watch import main as watch
        return watch(["-c", config, *args[1:]])
    return core.main(["-c", config, *args])


if __name__ == "__main__":
    raise SystemExit(main())
