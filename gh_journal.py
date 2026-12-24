"""Append-only human/agent review history, independent of automatic findings and approval."""
from __future__ import annotations

import datetime as dt
import json
import uuid
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS review_notes (
    seq INTEGER PRIMARY KEY, repo TEXT NOT NULL, audit_id TEXT NOT NULL, body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS notes_repo ON review_notes(repo, seq);
CREATE INDEX IF NOT EXISTS notes_audit ON review_notes(audit_id, seq);
CREATE TABLE IF NOT EXISTS review_events (
    seq INTEGER NOT NULL, repo TEXT NOT NULL, issue_id TEXT NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY(repo, issue_id, seq)
);
"""
ACTIVE = ("open", "accepted_risk", "fix_pending", "regressed")
STATES = ACTIVE + ("resolved", "false_positive")


def check_text(value, size=512, required=False):
    if not isinstance(value, str) or len(value) > size or (required and not value.strip()):
        raise ValueError(f"Expected text up to {size} characters")
    return value


def current(db, repo, issue_id=None):
    query = """SELECT body FROM review_events e WHERE repo=? AND seq=(
        SELECT MAX(seq) FROM review_events WHERE repo=e.repo AND issue_id=e.issue_id)"""
    args = [repo]
    if issue_id is not None:
        query += " AND issue_id=?"
        args.append(issue_id)
    return [json.loads(row[0]) for row in db.execute(query + " ORDER BY seq DESC, issue_id", args)]


def save(history, summary, verdict, findings, limitations, tested_scenarios):
    repo = summary["repo"]
    check_text(verdict, 2048, True)
    for group in (findings, limitations, tested_scenarios):
        if not isinstance(group, list) or len(group) > 50:
            raise ValueError("Expected arrays with at most 50 entries")
    for value in limitations + tested_scenarios:
        check_text(value, 1024, True)
    note = dict(audit_id=summary["audit_id"], repo=repo, sha=summary["latest_sha"], verdict=verdict,
                recorded_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                limitations=limitations, tested_scenarios=tested_scenarios)
    events = []
    with closing(history.connect()) as db, db:
        seq = db.execute("INSERT INTO review_notes(repo,audit_id,body) VALUES(?,?,?)",
                         (repo, note["audit_id"], json.dumps(note, ensure_ascii=False))).lastrowid
        for item in findings:
            if not isinstance(item, dict) or set(item) - {
                    "issue_id", "title", "file", "symbol", "severity", "status", "resolution", "evidence", "github_issue"}:
                raise ValueError("Unknown finding fields")
            for key, value in item.items():
                check_text(value, 2048 if key in ("evidence", "resolution") else 512)
            if "github_issue" in item:
                number = item["github_issue"]
                if not number.isascii() or not number.isdecimal() or len(number) > 10 or int(number) < 1:
                    raise ValueError("Expected a positive GitHub issue number as a string")
            if "issue_id" in item:
                prior = current(db, repo, item["issue_id"])
                if not prior or "status" not in item:
                    raise ValueError("Expected existing project issue_id and status")
                event = prior[0]
                if item["status"] in ACTIVE:
                    event.pop("resolution", None)
            else:
                check_text(item.get("title"), required=True)
                event = dict(issue_id=uuid.uuid4().hex, introduced_sha=note["sha"], status="open")
            event.update(item, audit_id=note["audit_id"], sha=note["sha"], seq=seq)
            if event["status"] not in STATES or event.get("severity") not in ("INFO", "MEDIUM", "HIGH", "CRITICAL"):
                raise ValueError("Invalid status or severity")
            check_text(event["title"], required=True)
            if event["status"] not in ACTIVE:
                check_text(item.get("resolution"), 2048, True)
            if any(e["issue_id"] == event["issue_id"] for e in events):
                raise ValueError("Duplicate issue_id")
            db.execute("INSERT INTO review_events VALUES(?,?,?,?)",
                       (seq, repo, event["issue_id"], json.dumps(event, ensure_ascii=False)))
            events.append(event)
    return dict(note, seq=seq, findings=events)


def notes(history, repo, audit_id, offset, limit):
    filt, args = ("repo=? AND audit_id=?", (repo, audit_id)) if audit_id else ("repo=?", (repo,))
    with closing(history.connect()) as db:
        total = db.execute("SELECT COUNT(*) FROM review_notes WHERE " + filt, args).fetchone()[0]
        rows = db.execute("SELECT seq,body FROM review_notes WHERE " + filt +
                          " ORDER BY seq DESC LIMIT ? OFFSET ?", (*args, limit, offset))
        items = [dict(json.loads(body), seq=seq, findings=[
            json.loads(r[0]) for r in db.execute("SELECT body FROM review_events WHERE seq=?", (seq,))])
                 for seq, body in rows]
    return dict(items=items, total=total, next_offset=offset+limit if offset+limit < total else None)
