# Contributing to gh-audit

Start with a small reproducible case. For a scanner change, include a line that should trigger the rule and a similar line that should remain quiet. For a GitHub integration change, use the local HTTP fixtures or temporary Git repositories.

## Run the tests

The core suite runs on Python 3.10+ with Git installed. It opens a loopback HTTP server and does not require GitHub credentials.

```bash
python3 -m unittest discover -v
bash -n run.sh
```

Use Python 3.11+ for MCP and regex integration tests.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-mcp.txt
.venv/bin/python -m unittest discover -v
```

## Where to make changes

| File | Responsibility |
| --- | --- |
| `gh_audit.py` | CLI, GitHub client, local Git cache, checks and approval |
| `gh_agent.py` | JSON and MCP tools, saved evidence and pagination |
| `gh_management.py` | Optional client-confirmed configuration changes |
| `gh_analysis.py` | Archive comparison and contributor statistics |

Keep the core CLI usable without third-party packages. Include a regression test and update the relevant documentation for behavior changes. Use synthetic fixtures and remove private names, tokens and local paths from examples.

For sensitive findings, follow [SECURITY.md](SECURITY.md).
