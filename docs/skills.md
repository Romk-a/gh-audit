# Install the review skill

The skill guides evidence collection in an AI client. First [configure the MCP server](../mcp/) or install the CLI. Review the [skill source](https://github.com/Romk-a/gh-audit/tree/main/skills/gh-audit) and use a supported Node version for the Skills CLI.

```bash
npx skills add Romk-a/gh-audit --skill gh-audit
```

Try asking “Review updates for my tracked projects. Explain changes to downloads, installer scripts and permissions. Include evidence and coverage gaps. Leave approvals unchanged.”

For a saved audit, specify the audit ID and request offline analysis. The skill includes a [Russian reference](https://github.com/Romk-a/gh-audit/blob/main/skills/gh-audit/references/review.ru.md).
