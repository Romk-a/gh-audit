# Run your first review

Run the [offline demo](../examples/) from the installed CLI. It passes a synthetic diff and two fingerprints through the real scanner. It reads no projects and needs no token.

```bash
gh-audit-mcp demo
```

## Inspect one public project

```bash
gh-audit-mcp check pallets/click --api-only
```

A positional target requests a fresh snapshot without altering saved projects. It can fetch GitHub metadata, source files and release assets. UNAUDITED means there is no approved baseline. Check the coverage and omitted files. For more detail see the [security model](../security-model/).

## Track future changes

```bash
gh-audit-mcp add pallets/click
gh-audit-mcp check --repo pallets/click
gh-audit-mcp agent audit_project '{"repo":"pallets/click","include_overview":true}'
```

Inspect the evidence before using the approval command printed by the tracked check. It rechecks the target and stores a baseline only on success. Run the same tracked check later to see the diff. Use `gh-audit-mcp watch --once` to emit a monitoring event. Monitoring never installs the update.
