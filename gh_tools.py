"""Shared discovery metadata for MCP, the JSON CLI and the static reference."""

import logging

LOG = logging.getLogger(__name__)

MAX_ITEMS = 100
MAX_CHARS = 24000
MAX_CONTEXT = 3
OVERVIEW_MIN = 512
OVERVIEW_MAX = 100000
SEARCH_MIN = 1024
PAGE_LIMITS = {
    "check_updates": 20,
    "get_review_notes": 20,
    "sync_review_issues": 20,
    "get_changed_functions": 50,
}


COMPACT = (
    "get_capabilities", "list_projects", "check_updates", "audit_project",
    "get_audit_history", "get_review_summary", "get_findings", "get_changed_files",
    "get_diffs", "search_files", "get_file_content", "get_commits",
    "get_assets", "verify_release_bundle", "get_audit_report",
)

# Only descriptions are added to the SDK's generated schemas. Runtime validators
# and the existing Python signatures remain authoritative.
COMMON = {
    "repo": "Configured owner/repo or host/owner/repo from list_projects.",
    "audit_id": "Local audit_id from audit_project, check_updates or get_audit_history.",
    "review_id": "Exact review_id paired with this audit_id. Requires user approval.",
    "track": "auto, releases, tags or branch:<name>.",
    "logins": "1–30 GitHub logins explicitly approved for trust.",
    "path": "Exact repository-relative path from the audit.",
    "paths": "Exact audited paths in requested order. Overrides kinds.",
    "side": "base for the approved revision or target for the candidate.",
    "offset": "Zero-based item index. Resume with next_offset.",
    "status": "active, all, or one issue state from get_capabilities.statuses.",
    "verdict": "Nonempty review conclusion up to 2048 characters. Does not approve a release.",
    "findings": "Up to 50 issues. Supply title and severity for new issues or issue_id for updates.",
    "limitations": "Up to 50 coverage gaps or uncertainties, each 1–1024 characters.",
    "tested_scenarios": "Up to 50 checks actually performed, each 1–1024 characters.",
    "ranges": "1–12 objects with path, start_line and end_line (inclusive, 1-based, max 500 lines each). Optional side, offset and limit.",
    "cross_file": "Look for Java and Kotlin caller candidates in changed files using cached Git or saved patches. Requires include_callers=true.",
    "include_callers": "Include possible callers matched by name in the same file.",
    "symbol": "Exact qualified or short function name. Empty selects all changed functions.",
    "include_source": "Include function bodies as well as coordinates and change metadata.",
    "source_offset": "Zero-based character offset for a single function body.",
    "source_offsets": "Resume several bodies by exact symbol and side, e.g. {\"A.run\":{\"target\":800}}.",
    "symbols": "Extra symbol names to find in changed tests.",
    "only_actionable": "Group unchanged repositories separately and keep updates, errors and pending issues visible.",
    "include_overview": "Include findings, changed files and commits. Check overview.truncated.",
    "local_git": "auto selects Git when useful, true forces local Git, false uses the repository API only.",
    "format": "Overview style when requested. compact groups signals, minimal prioritizes risks, full expands details.",
    "max_chars": f"Character budget per compact or minimal overview, {OVERVIEW_MIN}–{OVERVIEW_MAX}.",
    "severity": "CRITICAL, HIGH, MEDIUM or INFO. Empty selects all levels.",
    "category": "Exact finding category to filter. Empty selects all categories.",
    "exclude_moved": "When true, omit base-side findings that have a cross-file 'possible move to' match.",
    "exclude_boilerplate": "When true, omit localization files (assets/lang/*.json, locales) and schema/doc boilerplate hosts.",
    "hosts_only": "When true, omit rows without a parsed hostname (such as generic dynamic method calls).",
    "compare_base": "When true on an UPDATE, also compare matching base and target APKs (signer, permissions, components).",
    "query_maven": "Requires compare_source. Explicitly send direct Gradle coordinates to Maven Central to inspect AAR/JAR metadata. Off by default.",
    "query_transitive": "Requires query_maven. Fetch direct POMs and one level of fixed compile/runtime dependencies from Maven Central. Off by default.",
    "compare_source": "When true, compare compiled APK DEX strings, classes, permissions and exported components against pinned target source and local JAR/AAR names. May clone the repository.",
    "kinds": "Comma-separated build, code, lockfile, test, doc or all.",
    "context_lines": f"Unchanged lines around each change or match, 0–{MAX_CONTEXT}.",
    "min_risk_score": "Include files at or above this nonnegative risk score.",
    "compact": "Return only files on this diff page and summarize skipped files. Keep this flag on subsequent pages.",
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
FILE_FILTERS = {
    "author": "Select files by saved commit author (login or name, case-insensitive). Requires local Git cache.",
    "commit": "Select files by unique SHA prefix (7–40 hex digits). Requires local Git cache.",
}
OVERRIDES = {
    "add_project": {"repo": "GitHub owner/repo or a GitHub, Forgejo or Gitea URL to start tracking."},
    "get_review_notes": {"audit_id": "Optional saved audit ID for this repository. Omit for all reviews."},
    "get_changed_functions": {"side": "base, target or both revisions."},
    "get_findings": {"path": "Exact path to filter findings. Empty selects all files.",
                     "side": "base, target, or empty for both sides."},
    "get_changed_files": FILE_FILTERS,
    "get_diffs": {**FILE_FILTERS, "offset": "Zero-based character offset. Leave at zero when using cursor."},
    "search_files": {"max_chars": f"Page character budget, {SEARCH_MIN}–{MAX_CHARS}."},
    "get_source_files": {"paths": "1–12 repository-relative paths.",
                         "offset": "Zero-based character offset applied to each file.",
                         "side": "stored reads local evidence. base and target fetch full files from the repository."},
    "record_source_review": {"paths": "1–100 saved paths, excluding summarized lockfiles."},
}


def page_limit(tool):
    if tool in CHAR_PAGES:
        return MAX_CHARS
    return PAGE_LIMITS.get(tool, MAX_ITEMS)


def describe(tool, parameters, *, strict=False):
    """Keep unknown inputs usable at runtime. Reject missing metadata in CI."""
    result = {}
    overrides = OVERRIDES.get(tool, {})
    for key in parameters:
        if key in overrides:
            text = overrides[key]
        elif key == "limit":
            unit = "Characters" if tool in CHAR_PAGES else "Items"
            if tool == "get_changed_functions":
                unit = "Functions"
            text = f"{unit} per page, 1–{page_limit(tool)}."
            if tool == "get_diffs":
                text += " Omit for adaptive paging."
        elif tool in CHAR_PAGES and key == "offset":
            text = "Zero-based character offset. Resume with next_offset."
        else:
            text = COMMON.get(key)
        if not isinstance(text, str) or not text.strip():
            message = f"Missing parameter description for {tool}.{key}"
            if strict:
                raise ValueError(message)
            LOG.warning(message)
            # Leave any native SDK description and the input type intact.
            continue
        result[key] = text
    return result
