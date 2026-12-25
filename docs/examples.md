# Read the evidence

In the [terminal demo](demo.png), an installer loses a verification call. The finding points to line 1 in the base version. Read both sides to check whether verification moved elsewhere. A second example keeps the tag and commit fixed but changes the SHA-256 of app.zip. That triggers TAMPERED_TAG. Investigate repackaging or replacement before installing.

## A real comparison from gh-audit

We ran the diff scanner on [873d964 → 1aaf467](https://github.com/Romk-a/gh-audit/compare/873d964...1aaf467). The GitHub response contained one commit and 19 patches for 19 files, with 1,644 additions and 96 deletions. The scanner emitted 7 HIGH, 25 MEDIUM and 8 INFO signals.

One HIGH signal flagged a removed line in [the old tool list](https://github.com/Romk-a/gh-audit/blob/873d964/gh_agent.py#L34). Comparing the [new line](https://github.com/Romk-a/gh-audit/blob/1aaf467/gh_agent.py#L36) shows the list was extended with evidence tools. The word “verify” in a tool name triggered a false positive. This illustrates why a signal needs a human reading the surrounding code.

This example covers GitHub compare data only. It makes no claim about the safety of a release or its binaries. The [aggregate JSON](example.json) contains no source text. Reproduce the comparison from the v1.1.0 checkout with GitHub CLI.

```bash
gh api repos/Romk-a/gh-audit/compare/873d964...1aaf467 | python3 scripts/report.py
```

## Android release review

See how a reviewer [traced 893 class definitions and 25 hosts](android.md#worked-example) using a set of manually selected archives. The example separates full name matches from inferred compiler output.

## GitHub Action

The [Marketplace action](https://github.com/marketplace/actions/gh-audit-release-review) generates SARIF or JSON. On a Linux runner with Python 3.10+ the composite action can inspect a public project's current snapshot without checking out or running the target. For reproducible deployments pin the action to the reviewed commit SHA.

```yaml
name: Review a public project
on: workflow_dispatch
permissions:
  contents: read
jobs:
  baseline:
    runs-on: ubuntu-latest
    steps:
      - id: audit
        uses: Romk-a/gh-audit@v1.3.0
        with:
          repository: pallets/click
          output: sarif
      - run: cat "$REPORT"
        env:
          REPORT: ${{ steps.audit.outputs.report }}
```

The action makes an API-only baseline. Its status and temporary report path are step outputs. Choose json for a portable review including coverage. Inspect the results within the same job. Findings are advisory. A failed scan fails the step. SARIF paths belong to the target revision, so importing cross-project results into the calling repository can attach findings to unrelated files.
