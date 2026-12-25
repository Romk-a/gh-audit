# Install gh-audit

The packaged CLI and MCP server require Python 3.11 or later. Choose [uv](https://docs.astral.sh/uv/) for a single run or [pipx](https://pipx.pypa.io/) for a persistent command. The base CLI also runs directly from a checkout with Python 3.10+ and the standard library.

## From PyPI

Run the [published package](https://pypi.org/project/gh-audit-mcp/) without a checkout. The first invocation downloads dependencies. The demonstration uses synthetic data and runs offline.

```bash
uvx gh-audit-mcp demo
```

For a persistent installation, use

```bash
pipx install gh-audit-mcp
gh-audit-mcp --version
gh-audit-mcp demo
```

## From the release

Download the wheel from [GitHub Releases](https://github.com/Romk-a/gh-audit/releases/tag/v1.3.0). Compare the file hash with the published SHA256SUMS. From your download directory run

```bash
pipx install ./gh_audit_mcp-1.3.0-py3-none-any.whl
gh-audit-mcp demo
```

To run the same release directly from GitHub without a permanent installation use

```bash
uvx --from git+https://github.com/Romk-a/gh-audit.git@v1.3.0 gh-audit-mcp demo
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

## Repository hosts

Use `owner/repo` for GitHub. For a public Forgejo or Gitea server with the v1 API at the domain root, use a full HTTPS URL or `host/owner/repo`. Only enter hosts you intend to contact. The repository identifier includes the hostname, so two projects on different hosts retain separate audit histories.

```bash
gh-audit-mcp check https://codeberg.org/forgejo/forgejo --json
gh-audit-mcp add codeberg.org/forgejo/forgejo --track releases
gh-audit-mcp agent list_projects
```

The default mode prefers local Git for Forgejo and Gitea. A first check may clone a large repository. Use `--api-only` to prevent Git fallback during a check. API comparisons on these hosts are always partial and a missing file list produces an error. The separate MCP tools `compare_versions` and `get_contributors` require Git on those hosts.

GitHub token headers are confined to the configured GitHub API. Forgejo and Gitea API requests are anonymous. Release downloads require a repository release URL on the same host. GitHub attestations are unavailable on other hosts. GitLab, private Forgejo API authentication and installations under URL subpaths are outside this release.
