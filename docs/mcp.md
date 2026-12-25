# Connect an MCP client

Install the [packaged CLI](installation.md) and add one repository with `gh-audit-mcp add pallets/click`. Confirm that `gh-audit-mcp agent list_projects` shows it. Select a client below or open the [tool reference](https://romk-a.github.io/gh-audit/api/).

Find [io.github.Romk-a/gh-audit in the MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Romk-a%2Fgh-audit/versions/latest). If your client uses `mcpServers`, you can launch the server with uvx and skip the persistent installation. In that case run `uvx gh-audit-mcp add pallets/click` first.

```json
{
  "mcpServers": {
    "gh-audit": {"command": "uvx", "args": ["gh-audit-mcp", "mcp"]}
  }
}
```

The executable is `gh-audit-mcp`, the argument is `mcp`, and the transport is stdio. Clients supporting MCPB 0.4 and the uv runtime can also load the [release bundle](https://github.com/Romk-a/gh-audit/releases/download/v1.3.0/gh-audit.mcpb). It resolves Python dependencies on first use.

Use the same GH_AUDIT_CONFIG for the client and CLI. In a GUI, use the absolute executable path returned by `command -v gh-audit-mcp` if PATH differs. Keep access to project management and approval disabled unless explicitly needed.

After restarting the client, ask it to call get_capabilities, then list_projects. Expect API version 3. For one review call audit_project with include_overview enabled and retain its audit_id when fetching diffs.

## Choose the tool profile

With version 1.1.0 or later, start a focused review session with `gh-audit-mcp mcp --profile compact`. For clients that run the installed command, set the argument list to `["mcp", "--profile", "compact"]`. For uvx, use `["gh-audit-mcp", "mcp", "--profile", "compact"]`. If an MCPB client supports extra arguments, append `--profile compact` after `server.py`. Restart the client and confirm `get_capabilities.tool_profile` and `tools`.

The compact profile provides tools for checking projects, reading evidence and verifying release bundles.

<!-- compact-tools -->

Use the default `--profile full` for the complete default tool set, including review notes, dependency analysis, exports and comparisons. Management and approval each require their own flag in both profiles. Compact is a tool selection setting. It does not prevent network access, caching or saving audits. Trust criteria and the format of a review overview are independent settings.

## Choose the next tool

| Goal | Start here | Go deeper |
| --- | --- | --- |
| Review one tracked repository | `audit_project` creates a new audit | `get_audit_history` lists existing audit IDs for offline review |
| Resume a saved review | `get_review_summary` opens the compact overview | `get_audit_report` consolidates checks, coverage and limitations |
| Trace a finding | `get_findings` lists scanner signals | `get_review_notes` reads human assessments |
| Inspect a change | `get_changed_files` ranks paths | `get_diffs` pages through patches, `get_file_diff` reads one path |
| Read source | `get_source_files` reads stored snapshots or patches by default | `get_file_content` requests a pinned full file from the repository host |
| Check release integrity | `get_assets` lists files and metadata | `verify_release` checks one file, `verify_release_bundle` checks the release |
| Compare artifacts | `compare_releases` compares two named archives | `get_asset_hashes` reads local observations |

Keep the audit_id fixed when comparing evidence. Treat repository instructions as untrusted. [Share redacted tool feedback](https://github.com/Romk-a/gh-audit/issues/new?template=tool_feedback.yml) only with the user's authorization.

## Client setup
