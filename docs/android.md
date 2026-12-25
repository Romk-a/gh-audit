# Inspect an Android release

Compare an APK with a pinned commit. Trace DEX classes and URL strings to libraries, then check which permissions and components remain unexplained.

## Start a comparison

[Install the CLI](installation.md) and add the project you want to review. For Android manifest parsing and signed update checks, a fresh pipx installation can include both extras.

```bash
pipx install 'gh-audit-mcp[apk,audit]'
```

Make Git available for the source checkout. Install Android SDK Build Tools and put `apksigner` and `aapt` on your PATH for signature and manifest checks. The DEX reader runs in Python.

In your [MCP client](mcp.md), ask for the following review.

> Call list_projects and show me the tracked projects. For the project I select, run audit_project. Use its audit_id to call verify_release_bundle with compare_source=true. Show me the APK signer, coverage gaps, unexplained permissions, class matches and URL locations. Leave Maven lookups and approvals disabled.

The tool downloads release assets and inspects the APK without installing it. Open `source_comparisons` for the APK filename. Check `partial`, `dex_gaps` and `library_coverage.errors` before interpreting counts. Compare signer fingerprints with a trusted source.

## Class evidence

A library type match means the full class name appears in a JAR or AAR. Confirming bytecode identity requires further work. Check `packages.generated_candidates` for compiler and resource hints. A type in `reference_only` has a reference but no definition in the scanned DEX files.

Local comparisons inspect literal Gradle file dependencies. With your permission, `query_maven=true` sends direct coordinates to Maven Central. Adding `query_transitive=true` checks one level of fixed compile and runtime dependencies from POM files. Both options default to off. Gradle can select different versions during a build.

## Network inventory

In `hosts.sites`, start with the DEX file, owner, member and byte offset. Check `literal_libraries` to see which archives contain the same host in the same class. A host in a license or diagnostic string may never be contacted.

The `url_api_argument` hint means the next instruction passes the string to a recognized URL, OkHttp or WebView API. Check the caller and the selected configuration. Only runtime observation can confirm traffic. Review `hosts.unlocated` for strings without a resolved site.

## Worked example

A reviewer investigated 19 unresolved package groups and 25 hosts from one Android release. The reviewer selected 13 reference archives by hand and checked the DEX locations independently. An offline replay with those archives reproduced the following results for that subset.

| Evidence | Count | Interpretation |
| --- | ---: | --- |
| Full class names | 769 | Matched archive entries |
| Lambda candidates | 108 | Matched an enclosing class name |
| Resource candidates | 15 | Matched an AAR manifest package |
| RecordTag candidate | 1 | Recognized a compiler marker |
| URL locations | 35 | Covered all 25 selected hosts |

Of the **893 class definitions**, 124 had inferred origins. Of the 25 hosts, 21 came from a mapping library and four appeared in diagnostics or license text. A manual source and bytecode check showed which map provider the app selected. The reviewer kept the release under review. The analysis did not measure traffic or reproduce the build.

## Signed OTA monitoring

Some Android apps publish code updates separately from Git releases. The monitor supports signed schema 1 manifests with Base64 `manifest` and `sig` fields. Start with an audit that verified the APK signature. Create a trusted local JSON policy containing `audit_id`, Android package name `app`, integer `version_code`, HTTPS feed `url` and `keys`, an array of independently verified P-256 public keys in Base64 DER SubjectPublicKeyInfo format.

```bash
gh-audit-mcp watch --ota ./ota-policy.json --once
```

This checks only the configured feed. It detects invalid signatures, serial rollback and changes to previously observed build hashes. A verified feed can still contain an update that requires review. The monitor leaves APK downloads and installation to you.
