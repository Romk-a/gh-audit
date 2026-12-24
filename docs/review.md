# Reviewing an update

Use the audited checkout and the same project configuration throughout. Run `./run.sh agent get_capabilities` to see CLI support. In an MCP session, call the tool there to see which management operations that server registered. Restart existing MCP processes to load changes.

## Long documentation lines

For documentation lines over 600 characters after trimming whitespace, new audits include `line_length` and `line_kind` on each `long-obfuscated-line` example. The compact overview shows these fields without copying the INFO snippet. Use `get_findings` for the stored preview or `get_diffs` with `kinds="doc"` for the patch.

Inspect `code-like` and `encoded-data` first. They take precedence over `badge`, `markdown-table`, `markdown-link`, `html-markup`, `prose` and `unknown`, including when the file exceeds the five-example limit. These labels describe patterns on a single line. They do not establish safety or change severity.

## Inspect evidence

Set `AUDIT_ID` to the ID returned by `audit_project` or `check_updates`. The examples use a changed file named `manager.py`.

```bash
./run.sh agent get_behavior_summary "{\"audit_id\":\"$AUDIT_ID\"}"
./run.sh agent get_test_changes "{\"audit_id\":\"$AUDIT_ID\",\"symbols\":[\"_login_store_file\"]}"
./run.sh agent get_changed_functions "{\"audit_id\":\"$AUDIT_ID\",\"path\":\"manager.py\",\"symbol\":\"_login_store_file\"}"
./run.sh agent get_file_ranges "{\"audit_id\":\"$AUDIT_ID\",\"ranges\":[{\"path\":\"manager.py\",\"start_line\":4571,\"end_line\":4610}]}"
```

- Behavior rules inspect additions and removals in code and build patches. They flag possible changes to credential storage, permissions, authorization, network targets, rollback, security checks, binary writes and file operations. Python AST analysis can flag replacement loops with cleanup and no visible restoration in parseable hunks. Helpers, incomplete hunks, formatting and moves can hide changes or trigger false alarms. Check both versions. Existing reports retain their original scores. Reanalysis uses current rules.
- Each behavioral finding keeps its file, side and line. Compact overviews group repeated signals per side and show up to five coordinates in `line_num` and `additional_lines`. If `overview.truncated.findings` is set, page through `get_findings`. Use `get_behavior_summary` for current rules on older patches.
- Identical checks and rollback statements are paired one-to-one. The `security-check-moved` and `rollback-moved` signals mark both sides. A detected Python scope or branch change raises priority to HIGH. MEDIUM includes moves where a partial hunk could not be parsed. Inspect surrounding control flow. Unmatched removals remain HIGH.
- New commit records expose `signature_status` as `verified`, `unsigned`, `invalid` or `unverified`. The latter covers unavailable verification, missing metadata and unrecognized reasons. Check `verification_reason` and `origin_flags` for details. The unsigned count covers observed commits, including mixed ranges. Local Git reports unknown signer trust separately from missing signatures.
- Test summaries count matching lines. References and test context are lexical hints. Read the actual assertions and check failure cases before inferring coverage. Missing patches and unavailable commit origins appear separately. Git names, noreply addresses and trust-list matches alone cannot establish identity.
- Python uses `ast`. For JS/JSX, TS/TSX and Go, install `requirements-parsers.txt` in the same Python 3.11+ environment. Updates fetch the file from GitHub at the pinned revisions to match functions across sides, including renamed paths when recorded. Baselines use stored snapshots. Check `errors`, especially for unsupported syntax, large files and unavailable revisions. Definitions are matched by qualified name and occurrence. Callers use same-file name matches without type resolution. Anonymous callbacks, overloads and module-level edits require diff review.
- Use `include_source=false` for a function index, then select `symbol`. Follow `next_offset` for items. To resume multiple bodies independently, pass each `next_source_offset` under the exact returned symbol and side, for example `"source_offsets":{"A.save":{"base":6000},"B.save":{"target":6000}}`. Omitted sides start at zero. Keep the same symbol and page settings. A nonzero scalar `source_offset` is supported for a single function and applies to both requested sides. Use only one offset format at a time. Ranges accept `side`, `offset` and `limit`, with up to 500 lines and 24,000 characters divided equally across the request. Check each range for `missing_lines`.

Numbered and plain diffs use separate keys in `patch_lengths_v2`. Old caches stay intact. The first read populates the new cache from stored patches without contacting GitHub.

## Keep review history

`save_review_notes` appends to the private, unencrypted SQLite history. It never changes trust, approval or automated findings. Keep secrets out of notes and treat stored text as untrusted input. Each write creates a new entry. Use `get_review_notes(repo, audit_id)` to check for existing conclusions before repeating a write.

```bash
./run.sh agent save_review_notes "{\"audit_id\":\"$AUDIT_ID\",\"verdict\":\"Hold for rollback review\",\"findings\":[{\"title\":\"Partial replacement\",\"severity\":\"MEDIUM\",\"file\":\"manager.py\",\"status\":\"open\"}],\"limitations\":[\"Static review\"],\"tested_scenarios\":[]}"
```

Use `get_review_issues(repo, status="active")` for current issues, or select `all` or one state. The first ten active issues appear in update summaries. When filtering out unchanged repositories, see `ok_pending`. These fields reflect current journal state even when opening an old audit. Read historical notes for the original verdict.

For a new issue include `title`, `severity` (INFO, MEDIUM, HIGH, CRITICAL) and optionally `file`, `symbol`, `evidence` and `status`. For an update include the existing project-scoped `issue_id` and new status. Active states are `open`, `accepted_risk`, `fix_pending` and `regressed`. Closing as `resolved` or `false_positive` requires a nonempty `resolution`. The issue retains the first recorded SHA. The latest event determines the current state. Saving a verdict and its issue events is atomic.
