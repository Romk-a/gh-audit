# Release history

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
