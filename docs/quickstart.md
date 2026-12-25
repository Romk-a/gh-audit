# Run your first review

Run the [offline demo](examples.md) from the installed CLI. It passes a synthetic diff and two fingerprints through the real scanner. It reads no projects and needs no token.

```bash
gh-audit-mcp demo
```

## Inspect one public project

```bash
gh-audit-mcp check pallets/click --api-only
```

A positional target requests a fresh snapshot without altering saved projects. It can fetch GitHub metadata, source files and release assets. UNAUDITED means there is no approved baseline. Check the coverage and omitted files. For more detail see the [security model](security-model.md).

## Track future changes

```bash
gh-audit-mcp add pallets/click
gh-audit-mcp check --repo pallets/click
gh-audit-mcp agent audit_project '{"repo":"pallets/click","include_overview":true}'
```

Inspect the evidence before using the approval command printed by the tracked check. It rechecks the target and stores a baseline only on success. Run the same tracked check later to see the diff.

## Public Forgejo and Gitea projects

Use a full HTTPS URL or include the host in the project name. For example, to check Forgejo's own repository on Codeberg, run

```bash
gh-audit-mcp check codeberg.org/forgejo/forgejo --json
```

The first check may clone a large repository. With `--api-only`, comparisons on these hosts are partial. See [supported hosts and authentication](installation.md#repository-hosts).

## Release integrity

After `audit_project`, pass its `audit_id` to `verify_release_bundle` in your MCP client. Check the tag target, asset names and digests against your saved baseline. If the same tag now points to a different commit or a file changed under the same name, pause the update and investigate. On a first review, save the fingerprints and check the publisher independently.

For APKs, [compare the release with source and libraries](android.md). Review missing verifiers and [coverage limits](security-model.md) before approving anything.

## Monitoring

Run `gh-audit-mcp watch --once` from a scheduler for a single pass or `gh-audit-mcp watch --interval 3600` for hourly checks. To monitor a supported Android update feed independently of repository tags, use [signed OTA monitoring](android.md#signed-ota-monitoring). Both modes leave installation and approval to you.
