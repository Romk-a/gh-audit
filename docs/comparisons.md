# Choose a review workflow

| Question | Starting point | What gh-audit adds |
| --- | --- | --- |
| What did the maintainer announce? | Release notes | Compare the announcement with changed code and downloads |
| What changed between two revisions? | Git diff or GitHub compare | Keep a reviewed SHA across checks and prioritize files |
| Do dependency versions have advisories? | Dependency scanner | Relate optional OSV results to changes in the same review |
| Is the download the one I previously reviewed? | A saved checksum | Recheck the tag and named release files together |
| Was this binary built from the claimed source? | Provenance and reproducible builds | Record verification results and inspect remaining gaps |

Use specialist tools for full dependency resolution, dynamic analysis and platform-specific verification. Review findings from multiple sources before deciding whether to update.
