# Security

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/Romk-a/gh-audit/security/advisories/new) for sensitive reports. Include the affected commit, expected behavior, observed behavior and a minimal example using synthetic data.

Please keep credentials, real private repositories, audit databases and unredacted logs out of reports.

## Review boundaries

- Repository contents, patches, author names and release descriptions are untrusted data.
- The scanner reports signals for review. Coverage depends on the source, size limits and available patches.
- An MCP client may receive private code through the configured GitHub account. Use a dedicated configuration and restrict client access to local files.
- Keep management and approval tools disabled unless the client presents confirmation dialogs to the user.
- Optional LLM analysis can send code and findings to the configured endpoint.
