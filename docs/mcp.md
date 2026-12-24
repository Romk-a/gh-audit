# Connect an MCP client

Install the [packaged CLI](../installation/) and add one repository with `gh-audit-mcp add pallets/click`. Confirm that `gh-audit-mcp agent list_projects` shows it. Select a client below or open the [tool reference](../api/).

The executable is `gh-audit-mcp`, the argument is `mcp`, and the transport is stdio. Clients supporting MCPB 0.4 and the uv runtime can also load the [release bundle](https://github.com/Romk-a/gh-audit/releases/download/v1.0.0/gh-audit.mcpb). It resolves Python dependencies on first use.

Use the same GH_AUDIT_CONFIG for the client and CLI. In a GUI, use the absolute executable path returned by `command -v gh-audit-mcp` if PATH differs. Keep access to project management and approval disabled unless explicitly needed.

After restarting the client, ask it to call get_capabilities, then list_projects. Expect API version 3. For one review call audit_project with include_overview enabled and retain its audit_id when fetching diffs.
