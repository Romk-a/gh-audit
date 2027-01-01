# Release history

## 1.4.0

- Filter `get_changed_files` and `get_diffs` by author or unique commit SHA prefix using the local Git cache. Each selected file lists matching commits. Patches and scores still cover the full audit, including changes by other authors.
- Follow Git-detected renames and preserve whitespace in paths. Report ambiguous commit prefixes and incomplete commit lists.
- Show audited versions for unchanged projects in `check_updates(only_actionable=true)`. Include the latest tag when it differs from the audited tag at the same SHA.
- Group repeated commit origin warnings by author and flag. Reduce false alarms from UI variables, keyword lists and version comments while retaining authentication and network signals.
- Lower rollback removal severity only for a likely renamed call with the same receiver and arguments in the same change block.

## 1.3.1

- Show missing finding snippets from saved baseline snapshots and both sides of a diff. Look up only lines requested on the current page.
- List up to 20 oversized files in baseline coverage for both local Git and API scans.
- Reduce false alarms from Java and Kotlin collection operations, removed translations, version strings and Android vector drawables. Detect file deletion calls and retain IP addresses in explicit network contexts.

- Retry timed-out APK downloads of 10–100 MiB once with a 180-second socket timeout, retaining download budgets and digest checks.
- Skip authentication keyword warnings for JSON translation string pairs while keeping network and credential checks active.

## 1.3.0

- Match APK type names against pinned local JAR/AAR files and explain permissions with library manifests. Maven Central AAR/JAR lookup and one level of POM dependencies require separate opt-ins.
- Report DEX URL sites, matching library host literals, generated class candidates and reference-only types. Keep inferred origins visible for review.
- Inspect providers that share a class but have different authorities. Report missing APK metadata and distinguish class-name evidence from source declarations.
- Monitor signed schema-1 Android OTA manifests with `watch --ota`. Detect serial rollback, replaced manifests and changed build hashes independently of release tags.
- Track public Forgejo and Gitea projects by HTTPS URL or host/owner/repo. Existing owner/repo entries keep using GitHub.
- Resolve exact Forgejo tags and branches, check same-repository release downloads and report unavailable GitHub attestations explicitly.
- Use local Git by default for Forgejo/Gitea comparisons. API-only mode respects the Git restriction and reports incomplete comparisons.
- Distinguish Git-reported binaries and content-preserving renames from missing text patches in coverage.

## 1.2.0

- Trace Java and Kotlin changes across files and inspect static Gradle dependencies.
- Inspect Android manifests and compare APKs with a previous release or pinned source. Review unexplained packages, hosts, permissions and exported components. Dependency and obfuscation samples show the ten largest groups and omitted counts.
- Filter findings by category and side, exclude moved code and boilerplate hosts, and request compact diffs.
- Preserve valid root URLs during inventory and open local audit history on Windows using inherited directory permissions.

## 1.1.0

- Start a 15-tool MCP session with `gh-audit-mcp mcp --profile compact`. The default full profile keeps all 46 review tools. Management and approval are separate opt-ins.
- Discover the active profile through `get_capabilities`. Tool descriptions now explain when to use similar operations. Parameter descriptions are available in MCP schemas, JSON CLI help and the [API reference](https://romk-a.github.io/gh-audit/api/).
- Share optional redacted feedback through the [issue form](https://github.com/Romk-a/gh-audit/issues/new?template=tool_feedback.yml). The server never submits it automatically.

## 1.0.1

- Fix the official MCP Registry namespace casing from `io.github.romk-a/gh-audit` to `io.github.Romk-a/gh-audit` in `server.json`, `README.md`, and the publish workflow.

## 1.0.0

- Review GitHub updates with a local CLI and 46 default MCP tools. Management and approvals remain opt-in.
- Inspect risk-ranked changes, release fingerprints, build scripts and dependency evidence. Retain the reviewed SHA and local history across sessions.
- Try the offline demo, one-off repository check, GitHub Action and review skill.
- Export SARIF and portable evidence. List imported reviews by checksum and read their contents in bounded pages.
- A missing verifier leaves a review incomplete. Confirmed hash conflicts block a passing assessment.

The packaged command requires Python 3.11+. The checkout CLI works with the Python 3.10+ standard library. Existing checkout users should set GH_AUDIT_CONFIG to their existing projects.json when switching to the installed command. The new distribution is named gh-audit-mcp.

[Documentation](https://romk-a.github.io/gh-audit/) · [Security model](https://romk-a.github.io/gh-audit/security-model/)
