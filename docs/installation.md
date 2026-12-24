# Install gh-audit

The packaged CLI and MCP server require Python 3.11 or later. Use Git and [uv](https://docs.astral.sh/uv/) for the commands below. The base CLI also runs directly from a checkout with Python 3.10+ and the standard library.

## From the release

Download the wheel from [GitHub Releases](https://github.com/Romk-a/gh-audit/releases/tag/v1.0.0). Compare the file hash with the published SHA256SUMS. From your download directory run

```bash
pipx install ./gh_audit_mcp-1.0.0-py3-none-any.whl
gh-audit-mcp demo
```

To run the same release directly from GitHub without a permanent installation use

```bash
uvx --from git+https://github.com/Romk-a/gh-audit.git@v1.0.0 gh-audit-mcp demo
```

The distribution name is **gh-audit-mcp**. The PyPI project named gh-audit belongs to another publisher. Check the [project metadata](https://github.com/Romk-a/gh-audit/blob/main/pyproject.toml) before installing.

## From a trusted checkout

```bash
git clone https://github.com/Romk-a/gh-audit.git
cd gh-audit
python3 gh_audit.py demo
uv tool install .
gh-audit-mcp --version
```

For optional syntax parsers and signature checks use `uv tool install '.[parsers,audit]'` in the checkout. Native platform verifiers are separate tools.

## Choose a configuration

The installed command uses `$XDG_CONFIG_HOME/gh-audit/projects.json` or `~/.config/gh-audit/projects.json`. Set `GH_AUDIT_CONFIG` to an absolute path to share a configuration with a checkout. The checkout CLI defaults to projects.json beside gh_audit.py. Both accept `-c` before the command. History is private SQLite data alongside the configuration. Back up both before moving to another machine.
