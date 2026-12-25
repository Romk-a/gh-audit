"""Repository addressing and provider-specific API semantics."""
import re
import urllib.parse

GITHUB_API = "https://api.github.com"


class GitHubError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


_HOST_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?::[0-9]{1,5})?$"
)


def parse_repo_target(repo: str) -> tuple[str, str, bool]:
    """Split 'owner/repo' or 'host/owner/repo' into (host, owner_repo, is_github)."""
    parts = repo.split("/")
    if len(parts) == 2:
        return ("github.com", repo, True)
    if len(parts) == 3:
        host = parts[0].lower()
        return (host, f"{parts[1]}/{parts[2]}", host in ("github.com", "www.github.com"))
    raise ValueError(f"Invalid normalized repository identifier: {repo}")


def is_github_repo(repo: str) -> bool:
    return parse_repo_target(repo)[2]


def repo_api_base(repo: str, github_api_base: str = GITHUB_API) -> str:
    host, _, is_gh = parse_repo_target(repo)
    if is_gh:
        return github_api_base.rstrip("/")
    return f"https://{host}/api/v1"


def repo_remote_url(repo: str, default_base: str = "https://github.com") -> str:
    host, owner_repo, is_gh = parse_repo_target(repo)
    if is_gh:
        return f"{default_base.rstrip('/')}/{owner_repo}.git"
    return f"https://{host}/{owner_repo}.git"


def repo_html_url(repo: str, suffix: str = "") -> str:
    host, owner_repo, is_gh = parse_repo_target(repo)
    base = f"https://github.com/{owner_repo}" if is_gh else f"https://{host}/{owner_repo}"
    return f"{base}{suffix}"


def repo_compare_url(repo: str, base_sha: str, head_sha: str) -> str:
    return repo_html_url(repo, f"/compare/{base_sha}...{head_sha}")


def _translate_forgejo_path(path: str) -> str:
    """Translate GitHub-style query parameters to Forgejo/Gitea conventions."""
    parsed = urllib.parse.urlsplit(path)
    if not parsed.query:
        return path
    q = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    translated = [("limit" if k == "per_page" else k, v) for k, v in q]
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(translated), parsed.fragment)
    )


def normalize_repo_name(raw: str) -> str:
    """Normalize 'owner/repo', GitHub URL, or Forgejo/Gitea URL into 'owner/repo' or 'host/owner/repo'."""
    text = raw.strip().rstrip("/")
    if not text:
        raise ValueError("Repository name cannot be empty.")
    host: str | None = None
    first_seg = text.split("/", 1)[0].lower()
    has_host_prefix = (
        "://" in text
        or first_seg in ("github.com", "www.github.com")
        or ("." in first_seg and "/" in text and _HOST_RE.fullmatch(first_seg) is not None)
    )
    if has_host_prefix:
        if "://" not in text:
            text = "https://" + text
        parsed = urllib.parse.urlparse(text)
        if parsed.scheme not in ("https", "http") or parsed.username is not None or parsed.password is not None:
            raise ValueError("Unsupported repository URL or embedded credentials")
        netloc = parsed.netloc.lower()
        if netloc in ("gitlab.com", "www.gitlab.com"):
            raise ValueError(f"Unsupported host '{parsed.netloc}' (GitLab is not supported yet).")
        if netloc not in ("github.com", "www.github.com"):
            if not _HOST_RE.fullmatch(netloc) or parsed.port == 0:
                raise ValueError(f"Unsupported host '{parsed.netloc}'.")
            host = netloc
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"Invalid repository URL: {raw}")
        owner, repo = parts[0], parts[1]
    else:
        parts = text.split("/")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ValueError(f"Expected 'owner/repo' or repository URL, got: {raw}")
        owner, repo = parts[0], parts[1]

    if repo.endswith(".git"):
        repo = repo[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo) or repo in (".", ".."):
        raise ValueError(f"Invalid repository identifier: {raw}")
    if host:
        return f"{host}/{owner}/{repo}"
    return f"{owner}/{repo}"


class GitHubProvider:
    source = "github-api"

    @staticmethod
    def asset_url(client, repo, asset):
        if type(asset.get("id")) is int:
            return f"{client.api_base}/repos/{repo}/releases/assets/{asset['id']}"
        url = asset.get("browser_download_url") or ""
        if url.startswith(client.api_base + "/"):
            return url
        raise GitHubError("Missing GitHub asset ID")

    @staticmethod
    def branch_url(repo, branch):
        return repo_html_url(repo, "/tree/" + urllib.parse.quote(branch, safe="/"))

    @staticmethod
    def branch(client, repo, branch):
        return client.resolve_ref_sha(repo, branch)

    @staticmethod
    def resolve(client, repo, ref):
        quoted_ref = urllib.parse.quote(ref, safe="/")
        # Try tag ref first, then branches, then commits endpoint
        for ref_kind in (f"tags/{quoted_ref}", f"heads/{quoted_ref}"):
            try:
                data = client.get_json(f"/repos/{repo}/git/ref/{ref_kind}")
                obj = data["object"]
                if obj["type"] == "tag":
                    tag_obj = client.get_json(f"/repos/{repo}/git/tags/{obj['sha']}")
                    while tag_obj.get("object", {}).get("type") == "tag":
                        tag_obj = client.get_json(f"/repos/{repo}/git/tags/{tag_obj['object']['sha']}")
                    return tag_obj["object"]["sha"]
                return obj["sha"]
            except GitHubError:
                continue
        commit = client.get_json(f"/repos/{repo}/commits/{quoted_ref}")
        return commit["sha"]


class ForgejoProvider:
    """Forgejo and Gitea share the public v1 API."""
    source = "forgejo-api"

    @staticmethod
    def asset_url(client, repo, asset):
        url = asset.get("browser_download_url")
        prefix = repo_html_url(repo, "/releases/download/")
        if not isinstance(url, str) or not url.lower().startswith(prefix.lower()):
            raise GitHubError("Missing or unexpected Forgejo/Gitea release download URL")
        return url

    @staticmethod
    def branch_url(repo, branch):
        return repo_html_url(repo, "/src/branch/" + urllib.parse.quote(branch, safe="/"))

    @staticmethod
    def branch(client, repo, branch):
        name = urllib.parse.quote(branch, safe="")
        data = client.get_json(f"/repos/{repo}/branches/{name}")
        if not isinstance(data, dict) or data.get("name") != branch:
            raise GitHubError("Expected an exact branch match")
        return _commit_id((data.get("commit") or {}).get("id"))

    @staticmethod
    def resolve(client, repo, ref):
        # Release lookups must never fall back to a branch or prefix match.
        name = urllib.parse.quote(ref, safe="/")
        data = client.get_json(f"/repos/{repo}/git/refs/tags/{name}")
        rows = data if isinstance(data, list) else [data]
        matches = [r for r in rows if isinstance(r, dict) and r.get("ref") == f"refs/tags/{ref}"]
        if len(matches) != 1:
            raise GitHubError(f"Expected one exact tag for {ref}")
        obj = matches[0].get("object")
        seen = set()
        while isinstance(obj, dict):
            sha = _commit_id(obj.get("sha"))
            if obj.get("type") == "commit":
                return sha
            if obj.get("type") != "tag" or sha in seen or len(seen) >= 16:
                break
            seen.add(sha)
            tag = client.get_json(f"/repos/{repo}/git/tags/{sha}")
            obj = tag.get("object") if isinstance(tag, dict) else None
        raise GitHubError(f"Cannot resolve {ref} to a commit")


def _commit_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{40}", value):
        raise GitHubError("Missing or malformed Git object ID")
    return value


def provider_for(repo):
    return GitHubProvider if is_github_repo(repo) else ForgejoProvider


def resolve_request(path, api_base):
    """Route the client's repository paths without sending GitHub credentials to another host."""
    if path.startswith(("https://", "http://")):
        return path, path.startswith(api_base + "/") or path == api_base
    if path.startswith("/repos/"):
        host, _, tail = path[len("/repos/"):].partition("/")
        if "." in host and _HOST_RE.fullmatch(host.lower()) and host.lower() not in ("github.com", "www.github.com"):
            return f"https://{host.lower()}/api/v1" + _translate_forgejo_path("/repos/" + tail), False
    return api_base + path, True
