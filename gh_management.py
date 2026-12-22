"""Optional MCP tools. Mutating operations require a client-side dialog."""
import dataclasses
import re
from typing import Any

from pydantic import BaseModel

import gh_audit as core


class Confirmation(BaseModel):
    confirm: bool


def register(mcp, agent, management, approval):
    path = agent.config

    async def confirm(message):
        reply = await mcp.get_context().elicit(message=message, schema=Confirmation)
        if reply.action != "accept" or not reply.data.confirm:
            raise ValueError("Change declined")

    def project(repo):
        name = core.normalize_repo_name(repo)
        entries = core.load_projects(path)
        entry = next((e for e in entries if e.repo.lower() == name.lower()), None)
        if not entry:
            raise ValueError("Unknown project")
        return entries, entry

    async def add_project(repo: str, track: str = "auto") -> dict[str, Any]:
        """Add an unaudited project after confirmation. Never pin a revision or trust authors."""
        name = core.normalize_repo_name(repo)
        entries = core.load_projects(path)
        if any(e.repo.lower() == name.lower() for e in entries):
            raise ValueError("Already tracked. Use set_track.")
        track = core.resolve_track(agent.client, name, track)
        await confirm(f"Добавить {name} в конфигурацию с режимом {track} без baseline?")
        core.save_if_unchanged(path, entries, entries + [core.ProjectEntry(name, track=track)])
        return {"repo": name, "track": track}

    async def remove_project(repo: str) -> dict[str, Any]:
        """Remove configuration and baseline after confirmation. Retain audit history."""
        entries, entry = project(repo)
        await confirm(f"Удалить {entry.repo} вместе с baseline и списком доверенных авторов? История останется.")
        core.save_if_unchanged(path, entries, [e for e in entries if e is not entry])
        return {"removed": entry.repo}

    async def set_track(repo: str, track: str) -> dict[str, Any]:
        """Change tracking mode with explicit confirmation of baseline reset."""
        entries, entry = project(repo)
        track = core.resolve_track(agent.client, entry.repo, track)
        if entry.track != track:
            await confirm(f"{entry.repo} — сменить {entry.track} на {track} и сбросить baseline "
                          f"{entry.audited_sha or '—'}? Доверенные авторы сохранятся.")
            core.change_track(path, entries, entry, track, True)
        return {"repo": entry.repo, "track": track}

    async def approve_project(audit_id: str, review_id: str) -> dict[str, Any]:
        """Approve a saved review after client confirmation and target revalidation. Does not trust authors."""
        report = agent.get_review_summary(audit_id)
        if (report["status"] not in ("UPDATE", "UNAUDITED") or not review_id
                or report.get("review_id") != review_id
                or (report["status"] == "UNAUDITED" and not report["files"])):
            raise ValueError("Expected matching, reviewable audit and review IDs")
        entries, entry = project(report["repo"])
        coverage = report.get("coverage") or {}
        await confirm(f"Подтвердить {entry.repo} на SHA {report['latest_sha']}? "
                      f"Находки {report['findings']}. Полнота проверки {coverage.get('complete', 'неизвестна')}. "
                      f"Review ID {review_id}")
        if not core._approve_review(path, entries, entry, agent.client, review_id, False,
                                    tag=report["latest_tag"], sha=report["latest_sha"]):
            raise ValueError("Review mismatch. Audit again.")
        return {"repo": entry.repo, "approved_sha": entry.audited_sha}

    async def trust_authors(repo: str, logins: list[str]) -> dict[str, Any]:
        """Explicitly trust named GitHub logins on a pinned project after a separate dialog."""
        entries, entry = project(repo)
        if not entry.audited_sha:
            raise ValueError("Approve a baseline first")
        if not 1 <= len(logins) <= 30 or not all(
                re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}(?:\[bot\])?", name) for name in logins):
            raise ValueError("Expected 1..30 GitHub logins")
        names = list(dict.fromkeys(entry.trusted_authors + logins))
        await confirm(f"Добавить к доверенным авторам {entry.repo} следующие логины — {', '.join(logins)}?")
        updated = dataclasses.replace(entry, trusted_authors=names)
        core.save_if_unchanged(path, entries, [updated if e is entry else e for e in entries])
        return {"repo": entry.repo, "trusted_authors": names}

    if management:
        for tool in (add_project, remove_project, set_track):
            mcp.add_tool(tool, structured_output=True)
    if approval:
        for tool in (approve_project, trust_authors):
            mcp.add_tool(tool, structured_output=True)
