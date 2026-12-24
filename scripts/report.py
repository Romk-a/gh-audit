"""Generate aggregate review data from a GitHub compare response without publishing source text."""
from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gh_audit


def summarize(data):
    findings, *_ = gh_audit.analyze_compare_payload(data)
    files = data["files"]
    return dict(base=data["base_commit"]["sha"], target=data["commits"][-1]["sha"],
                commits=data["total_commits"], files=len(files), patches=sum(bool(f.get("patch")) for f in files),
                additions=sum(f["additions"] for f in files), deletions=sum(f["deletions"] for f in files),
                signals=dict(Counter(hit.severity for hit in findings)))


if __name__ == "__main__":
    print(json.dumps(summarize(json.load(sys.stdin)), indent=2))
