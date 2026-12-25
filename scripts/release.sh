#!/usr/bin/env bash
set -euo pipefail
version=$(python -c 'import json;print(json.load(open("server.json"))["version"])')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
if [[ -d dist && -n "$(ls -A dist)" ]]; then
  echo "Use a clean checkout or move the existing dist directory before building." >&2
  exit 1
fi
python -m build
python scripts/bundle.py
python -m twine check dist/*.whl dist/*.tar.gz
python -m pip install dist/*.whl
test "$(gh-audit-mcp --version)" = "$version"
gh-audit-mcp demo
python scripts/smoke_mcp.py "$(command -v gh-audit-mcp)" mcp
python scripts/smoke_mcp.py "$(command -v gh-audit-mcp)" mcp --profile compact
(cd dist && sha256sum *.whl *.tar.gz *.mcpb server.json > SHA256SUMS)
