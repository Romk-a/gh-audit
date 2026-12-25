# Release history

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
