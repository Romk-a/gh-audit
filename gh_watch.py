"""Local monitor. Emit JSON lines on state changes, never approve or install updates."""
from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys
import time

import gh_agent
import gh_audit as core
import gh_evidence
import gh_rebuild
import gh_ota


def recipes_from(path):
    if path is None:
        return []
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Recipe file exceeds 64 KiB")
    rows = json.loads(raw)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 32:
        raise ValueError("Expected 1..32 recipes")
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"repo", "asset", "command", "output", "timeout"}:
            raise ValueError("Recipe requires repo, asset, command, output, timeout")
        if (not isinstance(row["command"], list) or not row["command"] or
                not all(isinstance(s, str) and s and "\0" not in s for s in
                        [row["repo"], row["asset"], row["output"], *row["command"]]) or
                type(row["timeout"]) is not int or not 1 <= row["timeout"] <= 3600):
            raise ValueError("Invalid recipe values")
        row["repo"] = core.normalize_repo_name(row["repo"]).lower()
    return rows


def run_recipes(agent, key, recipes):
    report = agent._report(key)
    if report["status"] not in ("UPDATE", "UNAUDITED"):
        raise ValueError("Only audited baseline or update targets can be rebuilt")
    results = []
    for row in recipes:
        if row["repo"].lower() != report["repo"].lower():
            continue
        try:
            if not any(a["name"] == row["asset"] for a in report["assets"]):
                raise ValueError("Recipe asset absent from audited release")
            agent.cache.ensure_repo(report["repo"], [report["latest_sha"]])
            results.append(gh_rebuild.rebuild(agent, key, row["asset"], row["output"],
                                              row["command"], row["timeout"]))
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            failure = dict(asset=row["asset"], error=type(exc).__name__,
                           reason=str(exc)[:240] if isinstance(exc, ValueError) else "Build or checkout failed")
            agent._save_checks(key, "rebuild", {row["asset"]: failure})
            results.append(failure)
    return results


def poll(agent, recipes, profile="standard"):
    for entry in core.load_projects(agent.config):
        channel = "repo:" + entry.repo.lower()
        try:
            report, patches = agent._audit_raw(entry)
            previous = agent._checks(channel, "monitor").get("latest", {})
            state = gh_evidence.fingerprint([report.get(k) for k in (
                "status", "audited_sha", "latest_tag", "latest_sha", "review_id", "error", "findings", "coverage")])
            key = previous.get("audit_id")
            changed = previous.get("state") != state
            if changed:
                key = None if report["status"] == "OK" else agent.db.save(report, patches)["audit_id"]
            decision = agent.get_trust_assessment(key, profile)["decision"] if key else None
            selected = [row for row in recipes if row["repo"].lower() == entry.repo.lower()]
            recipe_hash = gh_evidence.fingerprint(selected) if selected else None
            event = dict(recipe_hash=recipe_hash, repo=entry.repo, status=report["status"], sha=report["latest_sha"],
                         audit_id=key, state=state, profile=profile, decision=decision,
                         pending=agent._pending(entry.repo).get("pending_count", 0))
            if event == previous and report["status"] != "ERROR":
                continue
            builds = []
            if selected and (changed or recipe_hash != previous.get("recipe_hash")) and report["status"] in ("UPDATE", "UNAUDITED"):
                builds = run_recipes(agent, key, selected)
            if builds:
                event["decision"] = agent.get_trust_assessment(key, profile)["decision"]
            agent._save_checks(channel, "monitor", {"latest": event})
            yield dict(event, builds=builds, error=report.get("error"))
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            yield dict(repo=entry.repo, status="ERROR", error=type(exc).__name__)


def _main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-c", "--config", type=Path, default=core.DEFAULT_CONFIG_PATH)
    parser.add_argument("--once", action="store_true", help="Single pass for a scheduler")
    parser.add_argument("--interval", type=int, default=3600, help="Seconds after each pass, minimum 60")
    parser.add_argument("--profile", choices=gh_evidence.PROFILES, default="standard")
    parser.add_argument("--recipes", type=Path, help="Explicit trusted local JSON recipes, disabled by default")
    parser.add_argument("--ota", type=Path, help="Only check the signed OTA channel in this trusted local policy")
    parser.add_argument("--audit-id", help="Run recipes once on this saved audit instead of polling")
    args = parser.parse_args(argv)
    if args.interval < 60 or (args.audit_id and not args.recipes):
        raise ValueError("Use interval >= 60 and supply --recipes with --audit-id")
    if args.ota:
        if args.recipes or args.audit_id:
            raise ValueError("OTA monitoring is separate from rebuild recipes")
        agent = gh_agent.Agent(args.config, core.GitHubClient(None))
        cfg = gh_ota.configuration(args.ota, agent)
        while True:
            event = gh_ota.check(agent, cfg)
            if args.once or event["changed"]:
                print(json.dumps(event), flush=True)
            if args.once:
                return 0 if event["status"] == "VERIFIED" else 1
            time.sleep(args.interval)
    agent = gh_agent.Agent(args.config, core.GitHubClient(core.resolve_github_token(None)))
    recipes = recipes_from(args.recipes)
    if args.audit_id:
        rows = run_recipes(agent, args.audit_id, recipes)
        if not rows:
            raise ValueError("No matching recipe for this audit")
        print(json.dumps(rows))
        return 0 if rows and all(r.get("both_match_release") for r in rows) else 1
    while True:
        failed = False
        for event in poll(agent, recipes, args.profile):
            print(json.dumps(dict(event, observed_at=dt.datetime.now(dt.timezone.utc).isoformat())), flush=True)
            failed |= event["status"] == "ERROR" or any(not r.get("both_match_release") for r in event["builds"])
        if args.once:
            return 1 if failed else 0
        time.sleep(args.interval)


def main(argv=None):
    try:
        return _main(argv)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps(dict(status="ERROR", error=type(exc).__name__, reason=str(exc)[:240])))
        return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
