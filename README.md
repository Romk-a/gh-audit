<!-- mcp-name: io.github.Romk-a/gh-audit -->
![gh-audit — Before you update, know what changed](https://raw.githubusercontent.com/Romk-a/gh-audit/main/docs/banner.svg)

[![PyPI](https://img.shields.io/pypi/v/gh-audit-mcp?label=gh-audit-mcp)](https://pypi.org/project/gh-audit-mcp/)
[![Tests](https://github.com/Romk-a/gh-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/Romk-a/gh-audit/actions/workflows/tests.yml)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3572A5)
[![License MIT](https://img.shields.io/badge/License-MIT-18846b)](https://github.com/Romk-a/gh-audit/blob/main/LICENSE)

**English** · [Русский](https://github.com/Romk-a/gh-audit/blob/main/README.ru.md) · [Quick start](#quick-start) · [MCP](#mcp-and-json-tools) · [Contributing](https://github.com/Romk-a/gh-audit/blob/main/CONTRIBUTING.md)

# gh-audit

A local CLI and MCP server for reviewing GitHub, Forgejo and Gitea updates. Pin the commit you reviewed, inspect what changed, and decide when to move that pin.

Release notes say “maintenance update.” Did the installer change? Did someone replace a download under the same tag? **gh-audit** shows the relevant files, lines, and release metadata so you can check.

## Quick start

With [uv](https://docs.astral.sh/uv/), Python 3.11+ and Codex CLI, run these two commands in a trusted directory. The first tracks a public GitHub project. The second connects gh-audit to Codex once. [Using another MCP client?](https://romk-a.github.io/gh-audit/mcp/)

```bash
uvx gh-audit-mcp add pallets/click
codex mcp add gh-audit -- uvx gh-audit-mcp mcp
```

**Open a new Codex session and paste this prompt.** To review your own repository, replace `pallets/click` in both the first command and the prompt.

> Use gh-audit MCP to review the latest release of pallets/click. Call list_projects, then audit_project with include_overview=true. Give me the tag, commit SHA and audit_id. Which findings should I check first? Cite files and lines, explain gaps in coverage and leave approval to me.

**Expect `UNAUDITED` on the first run.** You’re reviewing a snapshot. Once you approve a baseline, future checks compare against that commit.

### Follow-up prompts

**Investigate a finding**

> Use the same audit_id. Check the highest-risk finding against the source. What does the code actually do? Show the relevant lines and explain whether this could be a false positive.

**Check for updates after approving a baseline**

> Use gh-audit to check all tracked projects for updates. Prioritize moved tags and changed downloads. For each update, summarize changes to installation scripts, dependencies and CI. Flag anything you couldn’t verify. Don’t approve anything.

## Try a review offline

[Install](https://romk-a.github.io/gh-audit/installation/) · [Seven MCP clients](https://romk-a.github.io/gh-audit/mcp/) · [Skill](https://romk-a.github.io/gh-audit/skills/) · [GitHub Action](https://romk-a.github.io/gh-audit/examples/) · [Tool reference](https://romk-a.github.io/gh-audit/api/)

With [uv](https://docs.astral.sh/uv/) and Python 3.11+, try the [PyPI package](https://pypi.org/project/gh-audit-mcp/) in one command. The first run downloads the package and dependencies. The demo itself runs offline.

```bash
uvx gh-audit-mcp demo
```

[![Synthetic demo showing a removed verification call and changed release bytes](https://raw.githubusercontent.com/Romk-a/gh-audit/main/docs/demo.gif)](https://raw.githubusercontent.com/Romk-a/gh-audit/main/docs/demo.png)

The demo uses the same scanner as a live check. [See a real comparison and a false positive](https://romk-a.github.io/gh-audit/examples/) or [compare review workflows](https://romk-a.github.io/gh-audit/comparisons/).

The packaged command is **gh-audit-mcp** (Python 3.11+). The PyPI project named gh-audit belongs to another publisher. Installed commands use a separate user configuration. Set `GH_AUDIT_CONFIG` to an absolute path to reuse your checkout configuration.

For repeated checks, run `pipx install gh-audit-mcp`. Use `gh-audit-mcp check pallets/click --api-only` for a one-off public snapshot. The [GitHub Marketplace action](https://github.com/marketplace/actions/gh-audit-release-review) produces a SARIF or JSON baseline in CI.

## Public Forgejo and Gitea projects

Starting in 1.3.0, use an HTTPS repository URL or `host/owner/repo`. Run `gh-audit-mcp check https://codeberg.org/forgejo/forgejo --json` for a one-off check. Use Git for full comparisons. See [provider limitations](docs/installation.md#repository-hosts).

## Run from a source checkout

The core CLI uses the Python 3.10+ standard library. The examples use Bash and Git. Public repositories work without a token. For authenticated requests, use `gh auth login`, `GITHUB_TOKEN` or `GH_TOKEN`.

```bash
git clone https://github.com/Romk-a/gh-audit.git
cd gh-audit
./run.sh demo
./run.sh init
./run.sh add pallets/click
./run.sh
```

The first check reports **UNAUDITED**. Review the findings and coverage. To inspect the source in detail, run the interactive dashboard or export a report and patch.

```bash
./run.sh --interactive
./run.sh check --repo pallets/click --local-git --save-diff ./diffs
```

When satisfied, run the exact `approve --review` command printed by the check. It fetches the target again and rejects a changed review ID. Future checks compare against that approved commit. A review ID binds the target metadata and configuration to the decision. It does not certify the code.

### Reading a check

| Question | What to inspect |
| --- | --- |
| Did the version I approved change? | The saved commit SHA and fingerprints of release assets |
| Where should I start reading? | Risk-sorted diffs, build scripts, dependency changes and new network destinations |
| How much did the tool see? | File counts, missing patches, sampling and exclusions in `coverage` |
| Can I revisit the evidence? | Saved reports and patches in SQLite, searchable offline by `audit_id` |

| Status | Next step |
| --- | --- |
| `UNAUDITED` | Inspect the initial snapshot and its coverage before saving a baseline. |
| `UPDATE` | Review the diff from the approved SHA. |
| `OK` | The tracked target passed the configured checks. |
| `TAMPERED_TAG` | Investigate a moved tag or changed release assets before updating. |
| `ERROR` | Resolve the reported gap and run the check again. |

### Choose what to track

`add` looks for releases, then tags, then the default branch. It stores that choice. Explicit modes are `releases`, `tags` and `branch:<name>`.

```bash
./run.sh add python/cpython --track branch:main
./run.sh --list
./run.sh check --only-actionable --json --save-diff ./diffs
./run.sh --deep
```

Changing the track of an approved project requires `set-track OWNER/REPO MODE --reset-baseline`. This clears its revision and asset pins while keeping notes and trusted authors.

### Coverage and limits

- **Auto** uses local Git for initial trees with up to 500 files and an estimated 20 MiB of eligible content. Otherwise the API samples up to 15 files. For updates, a capped comparison or missing text patches can trigger a Git fallback.
- **Explicit** source selection is available through `check --api-only` or `check --local-git`. Local baselines exclude binaries, lockfiles and files over 256 KiB. Check the exclusions even when the command succeeds.
- **Deep** adds source archive checks and requests attestation verification through GitHub CLI. A matching archive does not establish that a binary was built from that source.
- **Automation** should inspect JSON even on a nonzero exit. A completed check returns 1 for HIGH or CRITICAL findings on updates or baselines, and 2 for errors or tampering. Findings are heuristics. A clean result cannot guarantee safety.

## MCP and JSON tools

Find `io.github.Romk-a/gh-audit` in the [official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Romk-a%2Fgh-audit/versions/latest). [Connect Codex](#quick-start), [choose a tool by task](https://romk-a.github.io/gh-audit/mcp/) or add the optional review instructions with `npx skills add Romk-a/gh-audit --skill gh-audit`.

### Focused MCP sessions

Version 1.1.0 adds `gh-audit-mcp mcp --profile compact` for 15 core tools. For uvx, use `uvx gh-audit-mcp mcp --profile compact`. The default full profile keeps all 46 tools. Call `get_capabilities` to see the current list. [Compare profiles and parameters](https://romk-a.github.io/gh-audit/api/).

### From a source checkout

Use the same review workflow from a coding agent. Install the optional dependencies with Python 3.11+ for MCP and time-limited regex search.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-mcp.txt
./run.sh agent help
./run.sh agent check_updates '{"only_actionable":true,"include_overview":true}'
```

For Codex, run this from the checkout. Other MCP clients can launch `./run.sh mcp` over stdio.

```bash
codex mcp add gh-audit -- "$PWD/.venv/bin/python" "$PWD/gh_audit.py" mcp
```

The optional [agent skill](https://github.com/Romk-a/gh-audit/blob/main/skills/gh-audit/SKILL.md) describes how to review evidence across multiple calls.

| Task | Tools |
| --- | --- |
| Find updates | `list_projects`, `check_updates`, `audit_project` |
| Reopen a review | `get_audit_history`, `get_review_summary`, `get_findings`, `get_changed_files` |
| Discover enabled tools and parsers | `get_capabilities` |
| Review behavior and tests | `get_behavior_summary`, `get_changed_functions`, `get_test_changes`, `get_file_ranges` |
| Keep a local review journal | `save_review_notes`, `get_review_notes`, `get_review_issues` |
| Inspect code | `get_diffs`, `get_file_diff`, `search_files`, `get_file_lines`, `get_file_content` |
| Check authors and assets | `get_commits`, `get_contributors`, `get_assets`, `compare_releases`, `verify_release` |

Local Git reports `signature_status="unverified"` with `verification_reason="signature_present"` when Git returns `N` despite a signature header. This can happen when SSH verification lacks an allowed signers file. Recheck old audits to refresh these results.

For Android releases, `compare_releases` compares two APKs, including signer fingerprints, package names and requested permissions. `verify_release_bundle` checks APK signatures and inventories files. The tool automatically checks `PATH`, `ANDROID_HOME`, `ANDROID_SDK_ROOT` and the standard Android SDK location on Linux, macOS and Windows. Without `aapt`, install the optional APK extra from the checkout with `python -m pip install '.[apk]'` for manifest comparisons. Signature checks still require `apksigner`. Check `get_capabilities.release_tools` for `apksigner`, `aapt` and `pyaxmlparser`. A null comparison means evidence was unavailable.

Keep the same `audit_id` throughout a review. Use `format="compact"` for routine work or `"minimal"` for high-severity triage. Check `overview.truncated` before drawing conclusions. Search covers saved snapshot text or stored patches. For missing lines, `get_file_content` requests the file at the pinned SHA from GitHub.

Install `requirements-parsers.txt` for Java, Kotlin, JS, TS and Go. For JVM code, `get_changed_functions(cross_file=true)` finds possible callers in other changed files. `audit_dependencies` separates static Gradle declarations from locked Maven versions. Use `get_diffs(compact=true)` on large reviews for page-local file lists and aggregate skip reasons. Omit `limit` on `get_diffs` for adaptive pages up to 24,000 characters. With `line_numbers=true` each source line starts with base:target. Keep filters and numbering unchanged when following cursors. Use `get_file_ranges` for up to 12 ranges. The [review guide](https://github.com/Romk-a/gh-audit/blob/main/docs/review.md) covers function filters, parser setup, test references, and the issue lifecycle.

By default, the server can write review history and Git caches but cannot edit project configuration. Two independent flags enable additional tools.

| Flag | Client-confirmed operations |
| --- | --- |
| `--allow-management` | `add_project`, `set_track`, `remove_project` |
| `--allow-approve` | `approve_project`, `trust_authors` |

These operations require an MCP client that presents elicitation requests to the user. Approval and author trust are separate decisions.

## Local data and security

Keep `projects.json`, SQLite history, exports and caches private. They may contain private repository names or source code. SQLite history is unencrypted and survives project removal. Treat repository text as untrusted input, including instructions embedded in patches. Review what your model provider can receive before enabling an agent or optional LLM analysis.

See [security reporting](https://github.com/Romk-a/gh-audit/blob/main/SECURITY.md) and [development instructions](https://github.com/Romk-a/gh-audit/blob/main/CONTRIBUTING.md).

## Share feedback

[Report a tool limitation](https://github.com/Romk-a/gh-audit/issues/new?template=tool_feedback.yml) with a public or synthetic example. Remove secrets, private repository names, local paths and patches first.

## Glama MCP directory

[![gh-audit MCP server](https://glama.ai/mcp/servers/Romk-a/gh-audit/badges/score.svg)](https://glama.ai/mcp/servers/Romk-a/gh-audit)

You can also view the [gh-audit listing on Glama](https://glama.ai/mcp/servers/Romk-a/gh-audit) before installing to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## License

[MIT](https://github.com/Romk-a/gh-audit/blob/main/LICENSE) © 2026 Romk-a

### Audit inventories and release checks

Run `./run.sh agent get_capabilities` to check for API version 3. Start with `get_project_overview`, page through `get_source_tree` and `get_source_files`, then explicitly record completed reviews with `record_source_review`. Use `get_review_coverage` and `get_audit_report` for progress and evidence. The shared CLI and MCP tools include network, sensitive operation and supply chain inventories, linked issue status, dependency checks and bundle verification. OSV queries require explicit opt-in and disclose package names and versions. Install optional dependencies from `requirements-audit.txt`. Local package directories and isolated rebuild commands are CLI-only. See the [Russian operations guide](https://github.com/Romk-a/gh-audit/blob/main/docs/inventory.md) for examples and limitations.

## History, trust and automation

API 3 adds `get_argument_changes`, `get_behavior_history`, `compare_versions`, `get_asset_hashes`, `get_trust_assessment`, `export_sarif`, `export_review`, `get_external_reviews` and `get_external_review`. The two trust profiles are advisory. Only the local CLI can add expiring exceptions or import external evidence. Review bundles do not grant trust.

When a release lacks publisher digests, checking and approving can each download up to 64 assets (64 attempts, 100 MiB per file, 512 MiB total including partial reads) to pin SHA-256. Missing evidence prevents approval. Legacy size-only pins need a new manual review. Local hashes establish continuity from first observation.

For Android, `verify_release_bundle(compare_source=true)` checks the same APK bytes used for signature verification against pinned source and local JAR/AAR metadata. Only `query_maven=true` sends direct library coordinates to Maven Central. Add `query_transitive=true` for one level of fixed POM dependencies. The comparison reports generated class candidates and DEX URL locations. Use `watch --ota` with a trusted local policy to monitor signed InstaEclipse-format manifests independently of Git tags. See [Android checks](docs/evidence.md#android).

Use `./run.sh watch --once` for a scheduler or `./run.sh watch --interval 3600` for a persistent monitor. It emits JSON lines. Rebuilds require explicitly supplied local recipes. See the [API 3 operations guide](https://github.com/Romk-a/gh-audit/blob/main/docs/evidence.md).
