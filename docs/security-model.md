# Security model

## What the pin establishes

A baseline records the reviewed commit and available release fingerprints. A moved tag, changed hash or changed asset set needs investigation. A first observation only establishes what bytes you saw then. A local database cannot defend against someone with write access to your account.

## How much was checked

The API can omit patches. API-only baseline scans sample at most 15 files. A Git checkout can broaden coverage, subject to file exclusions. Review scanner coverage, source review declarations, parser failures and unavailable signature tools separately. A clean diff cannot establish that an executable was built from those sources.

## Where data goes

GitHub requests use public access or configured credentials. Public Forgejo and Gitea API requests are anonymous. Optional [Android library lookups](android.md) send dependency coordinates to Maven Central. OTA monitoring contacts the feed in your local policy. Git caches, review notes and evidence stay on disk. A connected AI client can forward tool results to its model provider. Optional OSV queries disclose package names and versions. Optional LLM triage sends content to the configured endpoint. Keep these features disabled unless authorized. Treat repository text and imported evidence as untrusted.

## Decisions and access

By default MCP can save review evidence but cannot approve versions or change tracked projects. Approval and author trust are separate decisions. A passing trust assessment does not install or approve a release. For vulnerability reports follow [SECURITY.md](https://github.com/Romk-a/gh-audit/blob/main/SECURITY.md).
