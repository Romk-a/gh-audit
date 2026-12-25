#!/usr/bin/env bash
# Run from the tested main checkout. Resume at the first unpublished stage.
set -euo pipefail
repo=Romk-a/gh-audit
sha=$(git rev-parse HEAD)
version=$(jq -er .version server.json)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
tag=v$version
major=v${version%%.*}
[[ -z $(git status --porcelain) && $(git branch --show-current) == main ]]
[[ $(git remote get-url origin) == "https://github.com/$repo.git" ]]
test "$(gh api "repos/$repo/commits/main" --jq .sha)" = "$sha"
gh api "repos/$repo/actions/runs?head_sha=$sha&event=push" |
  jq -e '[.workflow_runs[] | select(.conclusion=="success") | .path] as $ok |
    all(["tests","release","examples","docs"][]; . as $name | $ok | index(".github/workflows/"+$name+".yml") != null)'
# The macOS runner pool can remain unassigned for long periods.
mac=$(gh api "repos/$repo/actions/workflows/macos.yml/runs?head_sha=$sha&event=push" --jq '.workflow_runs[0].conclusion // .workflow_runs[0].status')
case "$mac" in
  success) ;;
  queued) echo "macOS runner still queued. Check its result separately." >&2 ;;
  *) echo "macOS status: $mac" >&2; exit 1 ;;
esac
work=$(mktemp -d)
dispatch() {
  local url id
  url=$(gh workflow run "$1.yml" -R "$repo" --ref main -f commit="$sha")
  echo "$url"
  id=${url##*/}
  [[ "$id" =~ ^[0-9]+$ ]] || { echo "Check Actions for the dispatched run before resuming." >&2; exit 1; }
  gh run watch "$id" -R "$repo" --exit-status --interval 8
}
stage=${1:-release}
case "$stage" in release|pypi|registry|verify) ;; *) exit 2 ;; esac
if [[ $stage == release ]]; then dispatch release; fi
test "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha)" = "$sha"
gh release download "$tag" -R "$repo" --dir "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
if [[ $stage == release || $stage == pypi ]]; then dispatch publish-pypi; fi
curl -fsSL --retry 6 --retry-all-errors "https://pypi.org/pypi/gh-audit-mcp/$version/json" -o "$work/pypi.json"
for file in "$work"/*.whl "$work"/*.tar.gz; do
  digest=$(sha256sum "$file" | cut -d' ' -f1)
  jq -e --arg file "${file##*/}" --arg sha "$digest" 'any(.urls[]; .filename==$file and .digests.sha256==$sha)' "$work/pypi.json"
done
python3 -m venv "$work/env"
# PyPI's version endpoint can update before the Simple index used by pip.
for delay in 5 10 20 40 0; do
  if "$work/env/bin/python" -m pip install --no-cache-dir --index-url https://pypi.org/simple \
      "gh-audit-mcp==$version" 2>&1 | tee "$work/install.log"; then
    break
  fi
  if [[ $delay == 0 ]] || ! grep -Fq "No matching distribution found for gh-audit-mcp==$version" "$work/install.log"; then
    exit 1
  fi
  echo "Waiting ${delay}s for PyPI to index $version" >&2
  sleep "$delay"
done
cli="$work/env/bin/gh-audit-mcp"
test "$("$cli" --version)" = "$version"
"$cli" demo --json | jq -e '.same_tag.status=="TAMPERED_TAG"'
"$work/env/bin/python" scripts/smoke_mcp.py "$cli" mcp
"$work/env/bin/python" scripts/smoke_mcp.py "$cli" mcp --profile compact
"$cli" agent help > "$work/cli.json"
curl -fsSL https://romk-a.github.io/gh-audit/tools.json -o "$work/docs.json"
jq -es 'map(map_values(.parameters | keys)) | .[0] == .[1]' "$work/cli.json" "$work/docs.json"
if [[ $stage != verify ]]; then dispatch publish-mcp; fi
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Romk-a%2Fgh-audit/versions/latest" |
  jq -e --slurpfile expected server.json '.server.version==$expected[0].version and .server.packages==$expected[0].packages and ._meta["io.modelcontextprotocol.registry/official"].status=="active"'
test "$(gh api "repos/$repo/commits/main" --jq .sha)" = "$sha"
ref=refs/tags/$major
old=$(git ls-remote origin "$ref" | cut -f1)
if [[ $old != "$sha" ]]; then
  if [[ -n $old ]]; then git merge-base --is-ancestor "$old" "$sha"; fi
  git push --force-with-lease="$ref:$old" origin "$sha:$ref"
fi
test "$(git ls-remote origin "$ref" | cut -f1)" = "$sha"
echo "Verified $tag and $major at $sha. Verification files in $work"
