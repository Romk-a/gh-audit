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
- Python uses `ast`. For Java, Kotlin, JS/JSX, TS/TSX and Go, install `requirements-parsers.txt` in the same Python 3.11+ environment. Updates fetch the file from GitHub at the pinned revisions to match functions across sides, including renamed paths when recorded. Baselines use stored snapshots. Check `errors`, especially for unsupported syntax, large files and unavailable revisions. Definitions are matched by qualified name and occurrence. Same-file callers use names and, for Java and Kotlin, argument counts when available. Anonymous callbacks, overloads and module-level edits require diff review.
- Use `include_source=false` for a function index, then select `symbol`. Follow `next_offset` for items. To resume multiple bodies independently, pass each `next_source_offset` under the exact returned symbol and side, for example `"source_offsets":{"A.save":{"base":6000},"B.save":{"target":6000}}`. Omitted sides start at zero. Keep the same symbol and page settings. A nonzero scalar `source_offset` is supported for a single function and applies to both requested sides. Use only one offset format at a time. Ranges accept `side`, `offset` and `limit`, with up to 500 lines and 24,000 characters divided equally across the request. Check each range for `missing_lines`.

Numbered and plain diffs use separate keys in `patch_lengths_v2`. Old caches stay intact. The first read populates the new cache from stored patches without contacting GitHub.

## Keep review history

`save_review_notes` appends to the private, unencrypted SQLite history. It never changes trust, approval or automated findings. Keep secrets out of notes and treat stored text as untrusted input. Each write creates a new entry. Use `get_review_notes(repo, audit_id)` to check for existing conclusions before repeating a write.

```bash
./run.sh agent save_review_notes "{\"audit_id\":\"$AUDIT_ID\",\"verdict\":\"Hold for rollback review\",\"findings\":[{\"title\":\"Partial replacement\",\"severity\":\"MEDIUM\",\"file\":\"manager.py\",\"status\":\"open\"}],\"limitations\":[\"Static review\"],\"tested_scenarios\":[]}"
```

Use `get_review_issues(repo, status="active")` for current issues, or select `all` or one state. The first ten active issues appear in update summaries. When filtering out unchanged repositories, see `ok_pending`. These fields reflect current journal state even when opening an old audit. Read historical notes for the original verdict.

For a new issue include `title`, `severity` (INFO, MEDIUM, HIGH, CRITICAL) and optionally `file`, `symbol`, `evidence` and `status`. For an update include the existing project-scoped `issue_id` and new status. Active states are `open`, `accepted_risk`, `fix_pending` and `regressed`. Closing as `resolved` or `false_positive` requires a nonempty `resolution`. The issue retains the first recorded SHA. The latest event determines the current state. Saving a verdict and its issue events is atomic.


## Large comparisons

With `compact=true`, `get_diffs` returns the same text and cursors. Only paths contributing to the current page appear in `included_files`. The selection totals are `included_count` and `skipped_count`. Check `skipped_reasons` even though `skipped_files` is empty. Omit the flag for complete path lists.

Java method and constructor analysis uses Tree-sitter. Calls in incomplete diff hunks can be partial. Check full source before deciding whether a guard still runs. When a removed check or rollback statement has one exact match in another file, `get_behavior_summary` includes the target file and line in `possible_move`. The original HIGH remains. Repeated matches are ambiguous and receive no candidate. The scanner ignores translation strings in recognized locale JSON paths and standalone Canvas state restoration calls for rollback detection.


## Java and Kotlin callers

Install the optional parsers from `requirements-parsers.txt` and check for `.java`, `.kt` and `.kts` in `function_extensions`. Request `get_changed_functions` with `include_callers=true` and `cross_file=true`. The latter defaults to false. Check each side's `possible_external_callers` and the response's `caller_coverage`.

The search starts with other stored changes that mention a requested method name. It reads pinned Git blobs when available, falling back to individual diff hunks or baseline snapshots. Each result includes a path, line, possible caller, evidence source and match type. The parser checks explicit receiver types, qualified names, imports and argument counts. A partial syntax tree is marked `partial`. Unchanged files, dynamic dispatch, inheritance, extension functions and overloads of equal arity can lead to missing or ambiguous matches. Check the source before drawing conclusions.

Per request the search tries up to 64 cached blobs, skips patches over one million characters, and stops at 1,200 parsed fragments or eight million characters. Each symbol gets up to 25 candidates per side. Inspect `oversized`, `missing_parser`, `limited` and `omitted` when present.
