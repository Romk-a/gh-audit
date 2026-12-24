"""Shared discovery metadata for MCP, the JSON CLI and the static reference."""

COMPACT = (
    "get_capabilities", "list_projects", "check_updates", "audit_project",
    "get_audit_history", "get_review_summary", "get_findings", "get_changed_files",
    "get_diffs", "search_files", "get_file_content", "get_commits",
    "get_assets", "verify_release_bundle", "get_audit_report",
)

# Only descriptions are added to the SDK's generated schemas. Runtime validators
# and the existing Python signatures remain authoritative.
COMMON = {
    "repo": "Configured GitHub owner/repo from list_projects.",
    "audit_id": "Local audit_id from audit_project, check_updates or get_audit_history.",
    "review_id": "Exact review_id paired with this audit_id. Requires user approval.",
    "track": "auto, releases, tags or branch:<name>.",
    "logins": "1–30 GitHub logins explicitly approved for trust.",
    "path": "Exact repository-relative path from the audit.",
    "paths": "Exact audited paths in requested order. Overrides kinds.",
    "side": "base for the approved revision or target for the candidate.",
    "offset": "Zero-based item index. Resume with next_offset.",
    "limit": "Items per page, 1–100.",
    "status": "active, all, or one issue state from get_capabilities.statuses.",
    "verdict": "Nonempty review conclusion up to 2048 characters. Does not approve a release.",
    "findings": "Up to 50 issues. Supply title and severity for new issues or issue_id for updates.",
    "limitations": "Up to 50 coverage gaps or uncertainties, each 1–1024 characters.",
    "tested_scenarios": "Up to 50 checks actually performed, each 1–1024 characters.",
    "ranges": "1–12 objects with path, start_line and end_line (inclusive, 1-based, max 500 lines each). Optional side, offset and limit.",
    "include_callers": "Include possible callers matched by name in the same file.",
    "symbol": "Exact qualified or short function name. Empty selects all changed functions.",
    "include_source": "Include function bodies as well as coordinates and change metadata.",
    "source_offset": "Zero-based character offset for a single function body.",
    "source_offsets": "Resume several bodies by exact symbol and side, e.g. {\"A.run\":{\"target\":800}}.",
    "symbols": "Extra symbol names to find in changed tests.",
    "only_actionable": "Group unchanged repositories separately and keep updates, errors and pending issues visible.",
    "include_overview": "Include findings, changed files and commits. Check overview.truncated.",
    "local_git": "auto selects Git when useful, true forces local Git, false uses the GitHub API only.",
    "format": "Overview style when requested. compact groups signals, minimal prioritizes risks, full expands details.",
    "max_chars": "Character budget per compact or minimal overview, 512–100000.",
    "severity": "CRITICAL, HIGH, MEDIUM or INFO. Empty selects all levels.",
    "kinds": "Comma-separated build, code, lockfile, test, doc or all.",
    "context_lines": "Unchanged lines around each change or match, 0–3.",
    "min_risk_score": "Include files at or above this nonnegative risk score.",
    "cursor": "Pass next_cursor unchanged with the same filters and offset zero.",
    "line_numbers": "Prefix stored lines with base:target line numbers.",
    "pattern": "Search text, 1–512 characters. Literal unless regex is enabled.",
    "scope": "auto uses snapshot for a baseline or diff for an update. Use added or removed to narrow an update.",
    "case_sensitive": "Match letter case exactly.",
    "regex": "Interpret pattern as a time-limited regular expression. Requires the regex package.",
    "start_line": "First source line, starting at 1 on the selected side.",
    "end_line": "Last source line inclusive. Select up to 500 consecutive lines.",
    "sample": "Number of Git commits to sample, 1–5000.",
    "asset": "Exact target release filename from get_assets.",
    "attestation": "Run gh attestation verify. Required for non-archives.",
    "base_asset": "Filename from get_assets with side=base.",
    "target_asset": "Comparable filename from get_assets with side=target.",
    "remaining": "Only list files without a recorded source review.",
    "note": "Nonempty reviewer note up to 512 characters.",
    "reviewed": "True records a review declaration. False clears it.",
    "query_osv": "Opt in to sending dependency names and versions to OSV.",
    "refresh": "Recompute and replace cached dependency results for this audit.",
    "verify_hashes": "Must remain true. SHA-256 checks are mandatory.",
    "verify_signatures": "Check applicable package and platform signatures using available tools.",
    "verify_attestations": "Request GitHub provenance checks for applicable assets via gh.",
    "compare_embedded_binaries": "Compare hashes of matching executables across packages. Requires inspection.",
    "inspect_installers": "Inspect package contents. Binary comparison also triggers inspection.",
    "versions": "How many prior distinct targets to inspect, 1–20.",
    "previous_ids": "1–5 earlier audit IDs for the same repository.",
    "profile": "Trust criteria, standard or strict. Independent of MCP tool selection.",
    "include_notes": "Include local review notes in the export. Check for private details before sharing.",
    "checksum": "Exact SHA-256 checksum from get_external_reviews for this audit.",
}

CHAR_PAGES = {"get_file_content", "get_file_lines", "get_file_diff", "get_diffs", "get_external_review"}
OVERRIDES = {
    "add_project": {"repo": "GitHub owner/repo or GitHub repository URL to start tracking."},
    "get_review_notes": {"audit_id": "Optional saved audit ID for this repository. Omit for all reviews."},
    "get_changed_functions": {"side": "base, target or both revisions.", "limit": "Functions per page, 1–50."},
    "get_findings": {"path": "Exact path to filter findings. Empty selects all files."},
    "get_diffs": {"limit": "Characters per page, 1–24000. Omit for adaptive paging.",
                  "offset": "Zero-based character offset. Leave at zero when using cursor."},
    "search_files": {"max_chars": "Page character budget, 1024–24000."},
    "get_source_files": {"paths": "1–12 repository-relative paths.",
                         "offset": "Zero-based character offset applied to each file.",
                         "side": "stored reads local evidence. base and target fetch full files from GitHub."},
    "record_source_review": {"paths": "1–100 saved paths, excluding summarized lockfiles."},
}


def describe(tool, parameters):
    """Describe only the inputs actually exposed in this version of a tool."""
    result = {}
    for key in parameters:
        if key in OVERRIDES.get(tool, {}):
            text = OVERRIDES[tool][key]
        elif tool in CHAR_PAGES and key in ("offset", "limit"):
            text = ("Zero-based character offset. Resume with next_offset." if key == "offset"
                    else "Characters per page, 1–24000.")
        elif key == "limit" and tool in ("check_updates", "get_review_notes", "sync_review_issues"):
            text = "Items per page, 1–20."
        else:
            text = COMMON[key]
        result[key] = text
    return result
