"""One-off GitHub Actions baseline. Never import or execute the target project."""
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gh_agent
import gh_audit as core


def run(client, repo, fmt, root):
    repo = core.normalize_repo_name(repo)
    if fmt not in ("sarif", "json"):
        raise ValueError("Expected sarif or json")
    folder = Path(tempfile.mkdtemp(prefix="gh-audit-", dir=root))
    report = folder / ("review." + fmt)
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        config = Path(temp)/"projects.json"
        entry = core.ProjectEntry(repo, track=core.resolve_track(client, repo, "auto"))
        core.save_projects(config, [entry])
        agent = gh_agent.Agent(config, client)
        result = agent.audit_project(repo, local_git=False)
        key = result["audit_id"]
        data = agent.export_sarif(key) if fmt == "sarif" else agent.export_review(key)
        report.write_text(json.dumps(data, ensure_ascii=False)+"\n", encoding="utf-8")
    return report, result["status"]


if __name__ == "__main__":
    client = core.GitHubClient(os.environ.get("GH_AUDIT_TOKEN") or None)
    path, status = run(client, os.environ["GH_AUDIT_REPOSITORY"], os.environ["GH_AUDIT_FORMAT"],
                       os.environ["RUNNER_TEMP"])
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
        print(f"report={path}\nstatus={status}", file=outputs)
    print(f"Baseline status {status}. Inspect the report and coverage before making a decision.")
    sys.exit(1 if status in ("ERROR", "TAMPERED_TAG") else 0)
