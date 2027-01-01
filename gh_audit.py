#!/usr/bin/env python3
"""
gh_audit.py - Security-focused GitHub release & diff auditor.

Tracks audited commit SHAs for open-source GitHub repositories, detects tag
re-pointing/tampering, fetches exact code diffs from the audited SHA to the
latest release/tag, scans added lines for supply-chain red flags, and optionally
checks release archive contents or summarizes diffs via an OpenAI-compatible LLM.

Uses Python 3.10+ standard library only (zero pip dependencies).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import dataclasses
import datetime as dt
import hashlib
import http.client
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import gh_review
import gh_gradle
from gh_providers import (
    GITHUB_API, GitHubError, is_github_repo, normalize_repo_name, parse_repo_target,
    provider_for, repo_api_base, repo_compare_url, repo_html_url, repo_remote_url, resolve_request,
)


DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "projects.json"
DEFAULT_GIT_CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / "gh-audit" / "repos"
USER_AGENT = "gh-release-audit/1.0"


# ---------------------------------------------------------------------------
# Terminal formatting
# ---------------------------------------------------------------------------


class Color:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def red(self, text: str) -> str:
        return self.wrap("31;1", text)

    def yellow(self, text: str) -> str:
        return self.wrap("33;1", text)

    def green(self, text: str) -> str:
        return self.wrap("32;1", text)

    def cyan(self, text: str) -> str:
        return self.wrap("36;1", text)

    def dim(self, text: str) -> str:
        return self.wrap("2", text)

    def bold(self, text: str) -> str:
        return self.wrap("1", text)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class ProjectEntry:
    repo: str
    track: str = "releases"  # "releases", "tags", or "branch:<name>"
    audited_tag: str | None = None
    audited_sha: str | None = None
    audited_at: str | None = None
    include_prereleases: bool = False
    trusted_authors: list[str] = dataclasses.field(default_factory=list)
    audited_assets: dict[str, str] = dataclasses.field(default_factory=dict)
    notes: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProjectEntry":
        return cls(
            repo=normalize_repo_name(data["repo"]),
            track=data.get("track", "releases"),
            audited_tag=data.get("audited_tag"),
            audited_sha=data.get("audited_sha"),
            audited_at=data.get("audited_at"),
            include_prereleases=bool(data.get("include_prereleases", False)),
            trusted_authors=list(data.get("trusted_authors", [])),
            audited_assets=dict(data.get("audited_assets") or {}),
            notes=data.get("notes", ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM, INFO
    category: str
    file: str
    line_num: int | None
    message: str
    snippet: str = ""
    side: str | None = None
    line_kind: str | None = None
    line_length: int | None = None

    def to_dict(self) -> dict[str, Any]:
        row = dataclasses.asdict(self)
        for key in ("side", "line_kind", "line_length"):
            if row[key] is None:
                row.pop(key)
        return row


# ---------------------------------------------------------------------------
# Static Supply-Chain Analyzer
# ---------------------------------------------------------------------------

HIGH_RISK_FILE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(^|/)\.github/workflows/"), "GitHub Actions workflow modified"),
    (re.compile(r"(^|/)\.gitlab-ci\.yml$"), "GitLab CI config modified"),
    (re.compile(r"(^|/)(Makefile|GNUmakefile|CMakeLists\.txt|configure(\.ac|\.in)?)$"), "Build system file modified"),
    (re.compile(r"(^|/)m4/.*\.m4$"), "Autoconf m4 macro modified (xz-style vector)"),
    (re.compile(r"(^|/)Dockerfile(\..*)?$"), "Dockerfile modified"),
    (re.compile(r"(^|/)(setup\.py|setup\.cfg|pyproject\.toml)$"), "Python packaging/build file modified"),
    (re.compile(r"(^|/)package\.json$"), "npm package.json modified (check scripts)"),
    (re.compile(r"(^|/)(\.npmrc|\.yarnrc(\.yml)?)$"), "npm/Yarn config modified (check registry/plugins/yarnPath)"),
    (re.compile(r"(^|/)(Cargo\.toml|go\.mod|pom\.xml|build\.gradle(\.kts)?)$"), "Package manifest modified"),
    (
        re.compile(r"(^|/)(settings\.gradle(\.kts)?|gradle\.properties|gradle-wrapper\.properties|maven-wrapper\.properties)$"),
        "Gradle/Maven wrapper or build settings modified",
    ),
    (re.compile(r"(^|/)build\.rs$"), "Rust build.rs compile-time script modified"),
    (re.compile(r"(^|/)\.gitmodules$"), "Git submodules config modified"),
    (re.compile(r"\.(sh|bash|zsh|ps1|bat|cmd)$", re.IGNORECASE), "Shell/script file modified"),
]

MEDIA_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4",
}
BINARY_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".wasm", ".bin",
    ".jar", ".aar", ".dex", ".class", ".apk", ".pyc", ".pyd", ".node",
    ".tar", ".gz", ".zip", ".7z", ".xz", ".keystore", ".jks",
}

# Patterns checked ONLY on newly added lines ('+') in diff patches.
ADDED_LINE_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "HIGH",
        "pipe-to-shell",
        re.compile(r"\b(curl|wget|fetch)\b[^\n|]*\|\s*(sh|bash|zsh|python3?|perl|pwsh|iex)\b", re.IGNORECASE),
        "Download piped directly to shell/interpreter",
    ),
    (
        "HIGH",
        "powershell-exec",
        re.compile(r"\b(Invoke-Expression|IEX|EncodedCommand|-enc\s+[A-Za-z0-9+/=]{12,})\b", re.IGNORECASE),
        "PowerShell dynamic/encoded execution",
    ),
    (
        "HIGH",
        "npm-lifecycle-hook",
        re.compile(r'"(preinstall|install|postinstall|prepare)"\s*:', re.IGNORECASE),
        "Package install lifecycle hook added/changed",
    ),
    (
        "HIGH",
        "encoded-exec-chain",
        re.compile(
            r"(base64\.(b64decode|decodebytes)|atob\(|Buffer\.from\([^)]+,\s*['\"]base64['\"]|base64\s+-d)"
            r".{0,120}(eval|exec|Function|subprocess|os\.system|spawn|sh\b|bash\b)",
            re.IGNORECASE,
        ),
        "Base64 decoding combined with execution on same line",
    ),
    (
        "HIGH",
        "credential-path",
        re.compile(
            r"(/\.ssh/|id_rsa|id_ed25519|/\.aws/credentials|/\.gnupg/|/\.kube/config|"
            r"/\.config/gh/hosts\.yml|/\.npmrc|/\.pypirc|/\.netrc|/\.docker/config\.json|"
            r"/etc/shadow|wallet\.dat|Login Data|Local State|Cookies\.sqlite|MetaMask|keychain)",
            re.IGNORECASE,
        ),
        "Reference to sensitive credential/key path",
    ),
    (
        "HIGH",
        "python-deserialization",
        re.compile(r"\b(pickle\.loads|marshal\.loads|ctypes\.CDLL|ctypes\.windll)\b"),
        "Unsafe deserialization or native library load",
    ),
    (
        "HIGH",
        "compressed-encoded-payload",
        re.compile(
            r"\b(zlib|lzma|bz2|gzip)\.decompress\s*\(\s*(base64\.|bytes\.fromhex|codecs\.decode)",
            re.IGNORECASE,
        ),
        "Compressed + encoded payload unpacking chain",
    ),
    (
        "HIGH",
        "jvm-dynamic-code-load",
        re.compile(r"\b(DexClassLoader|InMemoryDexClassLoader|PathClassLoader|URLClassLoader|defineClass)\b"),
        "JVM/Android dynamic class or DEX loader added",
    ),
    (
        "HIGH",
        "build-wrapper-url",
        re.compile(r"^\s*distributionUrl\s*=", re.IGNORECASE),
        "Build wrapper distributionUrl modified (verify official host)",
    ),
    (
        "HIGH",
        "exfil-endpoint",
        re.compile(
            r"(discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot[0-9]{5,}:[A-Za-z0-9_-]{20,}|"
            r"webhook\.site/|oastify\.com|interact\.sh|burpcollaborator\.net)",
            re.IGNORECASE,
        ),
        "Hardcoded webhook or collaborator exfiltration endpoint",
    ),
    (
        "MEDIUM",
        "dynamic-eval-exec",
        re.compile(
            r"(?<!\.)\b(eval|exec|new\s+Function)\s*\(|"
            r"\b(os\.system|os\.popen|subprocess\.(Popen|run|call|check_output)|child_process\.(exec|execSync|spawn))\s*\(|"
            r"\b(Runtime\.getRuntime\(\)\.exec|ProcessBuilder|System\.(load|loadLibrary))\s*\(|"
            r"\b((?:std::process::)?Command::new|exec\.Command(?:Context)?)\s*\("
        ),
        "Dynamic code execution or process spawn added",
    ),
    (
        "MEDIUM",
        "hex-unicode-escape-blob",
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){8,}"),
        "Long hex/unicode escape sequence (possible obfuscated payload)",
    ),
    (
        "MEDIUM",
        "env-secret-access",
        re.compile(r"\b(GITHUB_TOKEN|NPM_TOKEN|PYPI_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|DISCORD_TOKEN|TELEGRAM_BOT_TOKEN)\b"),
        "Reference to sensitive environment variable/token",
    ),
    (
        "HIGH",
        "powershell-evasion",
        re.compile(r"(?:-w(?:indowstyle)?\s+hidden|-e(?:xecutionpolicy|p)\s+bypass)\b", re.IGNORECASE),
        "PowerShell stealth/execution-policy bypass flags",
    ),
    (
        "HIGH",
        "dynamic-obfuscated-lookup",
        re.compile(r"(?:getattr\(\s*__builtins__|\b__import__\s*\(|globalThis\[|\[['\"]ev['\"]\s*\+\s*['\"]al['\"]\])"),
        "Obfuscated dynamic builtin/eval lookup",
    ),
    (
        "MEDIUM",
        "charcode-obfuscation",
        re.compile(r"(?:String\.fromCharCode\s*\(|(?:chr\(\d+\)\s*\+\s*){3,})"),
        "Character-code string construction (possible obfuscation)",
    ),
    (
        "INFO",
        "base64-usage",
        re.compile(r"\b(b64decode|atob|base64\s+-d|FromBase64String)\b", re.IGNORECASE),
        "Base64 decoding introduced",
    ),
]

LOCKFILE_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.lock", "uv.lock", "poetry.lock", "Pipfile.lock",
    "go.sum", "composer.lock", "Gemfile.lock",
}
DOC_OR_TEST_PATH_RE = re.compile(
    r"(^|/)(docs?|tests?|__tests__|spec|examples?|fixtures?)/|"
    r"(^|/)(README|CHANGELOG|HISTORY|CONTRIBUTING|LICENSE)(\.(md|rst|txt|adoc))?$|"
    r"((^|/)test_[^/]+\.py|_test\.(py|go)|\.test\.(js|ts|jsx|tsx)|\.spec\.(js|ts)|"
    r"\.(md|rst|txt))$",
    re.IGNORECASE,
)
LOCALIZATION_PATH_RE = gh_review.LOCALIZATION_PATH_RE
BIDI_CHARS_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060\ufeff]")
ZERO_WIDTH_STRICT_RE = re.compile(r"[\u200b\u2060\ufeff]")
GLASSWORM_UNICODE_RE = re.compile(
    r"[\U000e0100-\U000e01ef]|[\ufe00-\ufe0f]{2,}|(?<!\U0001f3f4)[\U000e0000-\U000e007f]{2,}"
)
NOREPLY_LOGIN_RE = re.compile(r"^(?:\d+\+)?([^@]+)@users\.noreply\.github\.com$", re.IGNORECASE)

URL_RE = re.compile(r"https?://[^\s'\"`<>)\]]+")
RAW_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
BENIGN_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.1"}
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _clean_url(raw: str) -> str | None:
    """Strip trailing punctuation and reject placeholder/broken URLs without a valid host."""
    cleaned = raw.rstrip(".,;:}")
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return None
    host = parsed.hostname
    if not host or any(ch in host for ch in ("{", "}", "\\")):
        return None
    if parsed.path == "/" and raw.rstrip(".,;:").endswith("/}"):
        return None
    return cleaned


DOC_ONLY_PATH_RE = re.compile(
    r"(^|/)docs?/|"
    r"(^|/)(README|CHANGELOG|HISTORY|CONTRIBUTING|LICENSE)(?:\.[A-Za-z0-9_-]+)*$|"
    r"\.(md|rst|txt|adoc)$",
    re.IGNORECASE,
)


def is_lockfile(filename: str) -> bool:
    return Path(filename).name in LOCKFILE_NAMES or gh_gradle.is_lock(filename)


def is_doc_or_test_path(filename: str) -> bool:
    return bool(DOC_OR_TEST_PATH_RE.search(filename))


def classify_file_kind(filename: str) -> str:
    """Classify a repository path into lockfile, build, doc, test, or code."""
    if is_lockfile(filename):
        return "lockfile"
    if gh_gradle.is_manifest(filename) or any(p.search(filename) for p, _ in HIGH_RISK_FILE_PATTERNS):
        return "build"
    if DOC_ONLY_PATH_RE.search(filename):
        return "doc"
    if is_doc_or_test_path(filename):
        return "test"
    return "code"


def is_localization_path(filename: str) -> bool:
    return bool(LOCALIZATION_PATH_RE.search(filename))


def cap_repeated_findings(findings: list[Finding], max_per_file_cat: int = 5) -> list[Finding]:
    """Keep at most max_per_file_cat findings per (file, category), summarizing any excess."""
    kept: list[Finding] = []
    counts: dict[tuple[str, str], int] = {}
    overflow: dict[tuple[str, str], int] = {}
    replaceable: dict[str, list[int]] = {}
    for fd in findings:
        if fd.side is not None:
            # Keep every change coordinate for get_findings and function-level review.
            kept.append(fd)
            continue
        key = (fd.file, fd.category)
        cur = counts.get(key, 0) + 1
        counts[key] = cur
        priority = fd.line_kind in ("code-like", "encoded-data")
        if cur <= max_per_file_cat:
            if fd.line_kind and not priority:
                replaceable.setdefault(fd.file, []).append(len(kept))
            kept.append(fd)
        else:
            # Keep late code/data examples even after a run of Markdown rows.
            if priority and replaceable.get(fd.file):
                kept[replaceable[fd.file].pop()] = fd
            overflow[key] = overflow.get(key, 0) + 1
    for (fname, cat), extra in overflow.items():
        kept.append(
            Finding(
                severity="INFO",
                category=cat,
                file=fname,
                line_num=None,
                message=f"... +{extra} more '{cat}' occurrence(s) suppressed in {fname}",
            )
        )
    return kept


def summarize_lockfile_patch(filename: str, patch: str, max_items: int = 40) -> str:
    """Extract only security-relevant signals (new URLs, git refs, added packages) from a noisy lockfile patch."""
    added_lines = [text.strip() for _, text in iter_added_lines(patch)]
    interesting: list[str] = []
    seen: set[str] = set()
    for line in added_lines:
        if any(tok in line for tok in ("resolved", "git+", "ssh://", "http://", "https://", "tarball", "integrity")) and "integrity" not in line:
            item = line[:160]
        elif (filename.endswith("go.sum") or gh_gradle.is_lock(filename)) and line:
            item = line[:160]
        elif line.startswith('"node_modules/') or line.startswith('name = "'):
            item = line[:160]
        else:
            continue
        if item not in seen:
            seen.add(item)
            interesting.append(item)
        if len(interesting) >= max_items:
            break
    header = f"# [lockfile summary for {filename}: {len(added_lines)} added lines, showing {len(interesting)} key entries]"
    if not interesting:
        return header + "\n# (only hashes/versions updated)\n"
    return header + "\n" + "\n".join(f"+ {x}" for x in interesting) + "\n"


def iter_added_lines(patch: str) -> list[tuple[int, str]]:
    """Return (new_file_line_number, line_content_without_plus) for added lines in a unified diff."""
    added: list[tuple[int, str]] = []
    cur_line = 0
    for raw in patch.splitlines():
        if raw.startswith("@@"):
            m = HUNK_HEADER_RE.match(raw)
            if m:
                cur_line = int(m.group(1))
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added.append((cur_line, raw[1:]))
            cur_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            continue
        elif raw.startswith("\\"):
            continue
        else:
            cur_line += 1
    return added


def _check_file_metadata(filename: str, status: str, has_patch: bool, findings: list[Finding]) -> None:
    """Flag sensitive build/CI files and binary artifacts."""
    for pattern, desc in HIGH_RISK_FILE_PATTERNS:
        if pattern.search(filename):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    category="sensitive-file",
                    file=filename,
                    line_num=None,
                    message=f"{desc} ({status})",
                )
            )
            break

    ext = Path(filename).suffix.lower()
    if ext in BINARY_EXTENSIONS and status in ("added", "modified"):
        findings.append(
            Finding(
                severity="HIGH",
                category="binary-file",
                file=filename,
                line_num=None,
                message=f"Binary or executable artifact {status} directly in git tree",
            )
        )
    elif not has_patch and status in ("added", "modified"):
        findings.append(
            Finding(
                severity="INFO",
                category="no-patch",
                file=filename,
                line_num=None,
                message=f"Patch omitted by GitHub API (binary or oversized diff, status={status})",
            )
        )


def keychain_access(filename, lines):
    """Match the macOS security CLI option in the same short command block."""
    begin = None
    for number, line in lines:
        if line.strip().startswith(("#", "//", "/*")):
            continue
        if "add-generic-password" in line:
            begin = number
        if begin is not None and number - begin <= 16 and re.search(r"""(?:^|[\s'"])-A(?:$|[\s'",])""", line):
            yield Finding("HIGH", "keychain-unrestricted", filename, number,
                          "Keychain item permits access by all applications", "add-generic-password -A")
            begin = None
        if ";" in line:
            begin = None


def keychain_changes(filename, rows):
    """Only flag newly introduced ACL options. Unchanged command arguments provide context."""
    context = []
    added = set()
    for change, _, number, text in rows:
        if change in ("added", "context", "snapshot"):
            context.append((number, text))
            if change != "context":
                added.add(number)
    return [hit for hit in keychain_access(filename, context) if hit.line_num in added]


def _doc_line_kind(line: str) -> str:
    """Describe a long, stripped documentation line without judging its safety."""
    # Inspect the entire line before recognizing presentation markup.
    if re.search(r"(?i)\b(?:eval|exec|atob|btoa|Function)\s*\(|javascript\s*:|<script\b|"
                 r"\bon(?:error|load|click)\s*=|\b(?:curl|wget)\b[^|\n]{0,256}\|\s*(?:ba)?sh\b", line):
        return "code-like"
    if re.search(r"(?i);base64,|[a-z0-9+/]{300}|(?:%[0-9a-f]{2}){40}", line, re.ASCII):
        return "encoded-data"
    if re.search(r"(?i)\b(?:def|function)\s+\w+\s*\(|\b(?:const|let|var)\s+\w+\s*=|\x60{3}", line):
        return "code-like"
    lower = line.lower()
    if ("![" in line or "<img" in lower) and any(
        marker in lower for marker in ("shields.io/", "badge.svg", "/badge/", "badgen.net/")
    ):
        return "badge"
    if line.count("|") >= 2 and (line.startswith("|") or line.endswith("|") or " | " in line):
        return "markdown-table"
    if ("[" in line and "](" in line and ")" in line) or "<https://" in lower or "<http://" in lower:
        return "markdown-link"
    if re.search(r"<[a-zA-Z][\w:-]*(?:\s|/?>)", line):
        return "html-markup"
    if re.search(r"\b\w+\s+\w+\s+\w+", line):
        return "prose"
    return "unknown"


def _is_comment_line(filename: str, stripped: str) -> bool:
    """Return True when a stripped line is a single-line or block/Javadoc comment."""
    suffix = Path(filename).suffix.lower()
    if suffix in {".ps1", ".psm1", ".sh", ".bash", ".zsh", ".py", ".pyi", ".yml", ".yaml", ".properties", ".toml"}:
        return stripped.removeprefix("\ufeff").lstrip().startswith("#")
    if suffix in {".java", ".kt", ".kts", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".gradle", ".groovy"}:
        return stripped.startswith(("//", "/*", "*/")) or stripped == "*" or stripped.startswith("* ")
    return False


_VERSION_CONTEXT_RE = re.compile(
    r"(?i)\b(?:version(?:Name|Code|Str)?|ver|maxTestedVersion|minVersion|targetVersion|since|release|changelog|api_level)\b"
)


_PACKAGE_ID_RE = re.compile(r"""["'](?:com|org|net|io|app|me|de|ru|uz|tw|xyz|top|ua|ir|it|fork|nu)\.[a-zA-Z0-9_]+\.[a-zA-Z0-9_.]+["']""")
_ANDROID_VECTOR_PATH_RE = re.compile(r"(?:^|/)res/drawable[^/]*/[^/]+\.xml$", re.IGNORECASE)


def _is_version_like_ip(text: str, start: int, end: int, *, comment: bool = False) -> bool:
    """Return True when an IPv4-shaped match sits in an obvious software-version context."""
    # Substring of a longer dotted number (e.g. 460.0.0.30.74 or 1.2.3.4.5) is a version, not IPv4.
    if (start >= 2 and text[start - 1] == "." and text[start - 2].isdigit()) or (
        end + 1 < len(text) and text[end] == "." and text[end + 1].isdigit()
    ):
        return True
    before = text[max(0, start - 40):start]
    after = text[end:end + 24]
    if re.search(r"(?i)\b(?:https?://|(?:host|ip|addr|server|proxy|endpoint|connect|socket|bind)\b)", before):
        return False
    if comment and re.search(r"(?i)\b(?:telegram|telegraph|beta|alpha|rc|build|client|sdk)\s+$", before):
        return True
    if text.startswith("0.0.", start):
        return True
    if re.search(r"(?:^|[\s\"'(=:])[vV]$", before):
        return True
    if _VERSION_CONTEXT_RE.search(before) or _VERSION_CONTEXT_RE.search(after):
        return True
    if _PACKAGE_ID_RE.search(text):
        return True
    return False


def _scan_code_lines(
    filename: str,
    lines: list[tuple[int, str]],
    findings: list[Finding],
    seen_urls: dict[str, None],
    seen_ips: dict[str, None],
    seen_doc_urls: dict[str, None] | None = None,
    instruction_rows=None,
) -> None:
    """Run added-line heuristic rules, Trojan Source Unicode checks, and extract URLs/IPs."""
    doc_or_test = is_doc_or_test_path(filename)
    documentation = classify_file_kind(filename) == "doc"
    l10n = is_localization_path(filename)
    lockfile = is_lockfile(filename)

    for number, reason in gh_review.instruction_risks(filename, lines if instruction_rows is None else instruction_rows):
        findings.append(Finding("HIGH", "prompt-injection-" + reason, filename, number,
                                "Potential instruction manipulation in agent configuration"))
    for line_no, text in lines:
        stripped = text.strip()

        # Invisible / Trojan Source Unicode checks (allow Persian/Arabic ZWNJ/ZWJ & RTL in localization files)
        if not l10n and BIDI_CHARS_RE.search(text):
            findings.append(
                Finding(
                    severity="HIGH",
                    category="trojan-source-bidi",
                    file=filename,
                    line_num=line_no,
                    message="Bidirectional Unicode control character detected (Trojan Source vector)",
                    snippet=repr(stripped[:120]),
                )
            )
        zw_re = ZERO_WIDTH_STRICT_RE if l10n else ZERO_WIDTH_RE
        zw_match = zw_re.search(text)
        if zw_match and not (line_no == 1 and zw_match.start() == 0 and text.startswith("\ufeff")):
            strict_zw = bool(ZERO_WIDTH_STRICT_RE.search(text))
            zw_sev = "INFO" if (doc_or_test and not strict_zw) else "HIGH"
            zw_prefix = "[doc/test] " if (doc_or_test and not strict_zw) else ""
            findings.append(
                Finding(
                    severity=zw_sev,
                    category="zero-width-stealth",
                    file=filename,
                    line_num=line_no,
                    message=f"{zw_prefix}Zero-width / invisible Unicode character detected",
                    snippet=repr(stripped[:120]),
                )
            )
        if GLASSWORM_UNICODE_RE.search(text):
            findings.append(
                Finding(
                    severity="HIGH",
                    category="stealth-unicode-payload",
                    file=filename,
                    line_num=line_no,
                    message="Hidden Variation-Selector / Unicode-Tag sequence detected (GlassWorm vector)",
                    snippet=repr(stripped[:120]),
                )
            )

        if lockfile:
            # In lockfiles, only extract non-registry URLs and skip noisy generic heuristics
            for u in URL_RE.findall(text):
                clean_u = u.rstrip(".,;:")
                if not any(h in clean_u for h in ("registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "crates.io")):
                    seen_urls.setdefault(clean_u, None)
            continue

        if len(stripped) > 600:
            presentation = (l10n or filename.endswith(".css") or re.search(r"/[a-z]{2}-[A-Z]{2}\.json$", filename) or
                            (_ANDROID_VECTOR_PATH_RE.search(filename) and "android:pathData=" in stripped) or
                            (filename.endswith((".jsx", ".tsx")) and stripped.startswith("<")) or
                            (stripped.startswith("writeFileSync(") and "README.txt" in stripped) or
                            re.match(r'\.keywords\s*\("[^"]+"\)', stripped) or
                            re.match(r"(?:const HELP: &str = |<[^>]+(?:className|style)=)", stripped))
            active = re.search(r"(?i)eval\(|exec\(|atob\(|javascript:|https?://|base64|[A-Za-z0-9+/]{300}", text)
            sev = "INFO" if doc_or_test or (presentation and not active) else "HIGH"
            prefix = "[doc/test] " if doc_or_test else ""
            findings.append(
                Finding(
                    severity=sev,
                    category="long-obfuscated-line",
                    file=filename,
                    line_num=line_no,
                    message=f"{prefix}Very long line ({len(stripped)} chars) — possible minified/obfuscated payload",
                    snippet=stripped[:140] + "...",
                    line_kind=_doc_line_kind(stripped) if documentation else None,
                    line_length=len(stripped) if documentation else None,
                )
            )

        comment = _is_comment_line(filename, stripped)
        for sev, cat, rule_re, msg in ADDED_LINE_RULES:
            if rule_re.search(text):
                example = comment and cat in {"pipe-to-shell", "powershell-exec", "powershell-evasion",
                                              "dynamic-eval-exec", "encoded-exec-chain",
                                              "jvm-dynamic-code-load", "credential-path"}
                informational = ((cat == "credential-path" and (l10n or stripped.startswith(("//", "#", "/*", 'return Err("'))))
                                 or (cat == "npm-lifecycle-hook" and (l10n or re.search(r"/[a-z]{2}-[A-Z]{2}\.json$", filename))))
                eff_sev = "INFO" if doc_or_test or example or informational else sev
                eff_msg = f"[doc/test] {msg}" if doc_or_test else f"[comment] {msg}" if example else msg
                findings.append(
                    Finding(
                        severity=eff_sev,
                        category=cat,
                        file=filename,
                        line_num=line_no,
                        message=eff_msg,
                        snippet=stripped[:160],
                    )
                )

        target_urls = seen_doc_urls if (doc_or_test and seen_doc_urls is not None) else seen_urls
        for u in URL_RE.findall(text):
            clean_u = _clean_url(u)
            if clean_u:
                target_urls.setdefault(clean_u, None)
        if not doc_or_test:
            for ip_m in RAW_IP_RE.finditer(text):
                ip = ip_m.group(0)
                if ip in BENIGN_IPS or ip.startswith("127."):
                    continue
                if not _is_version_like_ip(text, ip_m.start(), ip_m.end(), comment=comment):
                    seen_ips.setdefault(ip, None)


def analyze_baseline_files(
    files_content: list[tuple[str, str]],
) -> tuple[list[Finding], list[str], list[str], list[str]]:
    """Scan initial codebase files of an unaudited repo using the same supply-chain rules."""
    findings: list[Finding] = []
    seen_urls: dict[str, None] = {}
    seen_doc_urls: dict[str, None] = {}
    seen_ips: dict[str, None] = {}
    for filename, content in files_content:
        _check_file_metadata(filename, "baseline", True, findings)
        numbered = [(idx, line) for idx, line in enumerate(content.splitlines(), start=1)]
        if classify_file_kind(filename) in ("build", "code") and not is_localization_path(filename):
            findings.extend(keychain_access(filename, numbered))
        _scan_code_lines(filename, numbered, findings, seen_urls, seen_ips, seen_doc_urls)
    return cap_repeated_findings(findings), list(seen_urls.keys()), list(seen_ips.keys()), list(seen_doc_urls.keys())


_GIT_SIGNATURE_REASONS = {
    "G": "valid", "U": "unknown_trust", "N": "unsigned", "B": "invalid",
    "E": "verification_error", "X": "expired_signature", "Y": "expired_key", "R": "revoked_key",
}
_INVALID_SIGNATURES = {"invalid", "malformed_signature", "expired_key", "expired_signature",
                       "revoked_key", "not_signing_key", "bad_email"}
_UNVERIFIED_SIGNATURES = {"unknown_key", "unverified_email", "no_user", "unknown_signature_type",
                          "gpgverify_error", "gpgverify_unavailable", "unknown_trust", "verification_error",
                          "signature_present"}


def _origin(cm, trusted):
    meta = cm.get("commit") or {}
    login = (cm.get("author") or {}).get("login")
    local = cm.get("_local_identity", False)
    declared = meta.get("author") or {}
    match = NOREPLY_LOGIN_RE.match(declared.get("email") or "")
    verification = meta.get("verification") or {}
    reason = verification.get("reason")
    flags = []
    if not login or local:
        flags.append("unlinked-identity")
    elif match and match[1].lower() != login.lower():
        flags.append("login-mismatch")
    if trusted and _is_commit_trusted(cm, trusted) and (local or not login or login.lower() not in trusted):
        flags.append("metadata-only-trust")
    if verification.get("verified") is True and reason in (None, "valid"):
        state = "verified"
    elif reason == "unsigned":
        state = "unsigned"
    elif reason in _INVALID_SIGNATURES:
        state = "invalid"
        flags.append("signature-" + reason)
    else:
        state = "unverified"
        flags.append("signature-" + (reason if reason in _UNVERIFIED_SIGNATURES else "unknown"))
    return {"identity_source": "git" if local or not login else "github",
            "signature_status": state, "verification_reason": reason, "origin_flags": flags}


def _is_commit_trusted(cm: dict[str, Any], trusted_low: set[str]) -> bool | None:
    """Return True/False against trusted_authors, or None if no trusted_authors list is configured."""
    if not trusted_low:
        return None
    author_login = (cm.get("author") or {}).get("login")
    commit_meta = cm.get("commit") or {}
    commit_author = commit_meta.get("author") or {}
    git_author = commit_author.get("name") or ""
    git_email = commit_author.get("email") or ""
    m_nr = NOREPLY_LOGIN_RE.match(git_email)
    noreply_login = m_nr.group(1) if m_nr else None
    candidates = {x.lower() for x in (author_login, noreply_login, git_author, git_email) if x}
    return bool(candidates & trusted_low)


def analyze_compare_payload(
    compare_data: dict[str, Any],
    trusted_authors: list[str] | None = None,
) -> tuple[list[Finding], list[str], list[str], list[str]]:
    """
    Analyze a GitHub compare payload (commits + files) for supply-chain red flags.

    Returns (findings, added_code_urls, added_ips, added_doc_urls).
    """
    findings: list[Finding] = []
    trusted = {a.lower() for a in (trusted_authors or [])}
    seen_urls: dict[str, None] = {}
    seen_doc_urls: dict[str, None] = {}
    seen_ips: dict[str, None] = {}

    commits = compare_data.get("commits", [])
    unsigned_count = 0
    new_authors: set[str] = set()
    origin_flag_groups: dict[tuple[str, str], list[str]] = {}

    for c in commits:
        author_login = (c.get("author") or {}).get("login")
        commit_meta = c.get("commit", {})
        commit_author = commit_meta.get("author") or {}
        git_author = commit_author.get("name") or "unknown"
        git_email = commit_author.get("email") or ""
        m_nr = NOREPLY_LOGIN_RE.match(git_email)
        noreply_login = m_nr.group(1) if m_nr else None
        identity = author_login or noreply_login or git_author
        candidates = {x.lower() for x in (author_login, noreply_login, git_author, git_email) if x}
        if trusted and not (candidates & trusted):
            new_authors.add(identity)
        origin = _origin(c, trusted)
        sha12 = c.get("sha", "")[:12]
        for flag in origin["origin_flags"]:
            origin_flag_groups.setdefault((identity, flag), []).append(sha12)
        if origin["signature_status"] == "unsigned":
            unsigned_count += 1

    for (identity, flag), shas in origin_flag_groups.items():
        sev = "INFO" if flag == "unlinked-identity" else "MEDIUM"
        if len(shas) == 1:
            msg = f"{shas[0]} {identity}: {flag}"
        else:
            sample = ", ".join(shas[:3])
            suffix = f", +{len(shas) - 3} more" if len(shas) > 3 else ""
            msg = f"{len(shas)} commit(s) by {identity}: {flag} ({sample}{suffix})"
        findings.append(Finding(sev, flag, "<commits>", None, msg))

    if new_authors:
        findings.append(
            Finding(
                severity="MEDIUM",
                category="new-author",
                file="<commits>",
                line_num=None,
                message=f"Commits from author(s) outside trusted_authors: {', '.join(sorted(new_authors))}",
            )
        )
    if unsigned_count:
        findings.append(
            Finding(
                severity="INFO",
                category="unsigned-commits",
                file="<commits>",
                line_num=None,
                message=f"{unsigned_count} of {len(commits)} observed commit(s) are unsigned",
            )
        )

    moves = gh_review.MoveIndex()
    for f in compare_data.get("files", []):
        filename = f.get("filename", "")
        status = f.get("status", "modified")
        patch = f.get("patch")

        _check_file_metadata(filename, status, patch is not None, findings)
        if not patch:
            continue
        target_rows = ((new, text, kind == "added") for kind, _, new, text in gh_review.lines(patch, False)
                       if new is not None)
        _scan_code_lines(filename, iter_added_lines(patch), findings, seen_urls, seen_ips, seen_doc_urls, target_rows)
        if classify_file_kind(filename) in ("build", "code"):
            findings.extend(keychain_changes(filename, gh_review.lines(patch, False)))
            for severity, category, number, change in gh_review.behavior(patch, filename, moves):
                side = "base" if change == "removed" else "target"
                findings.append(Finding(severity, category, filename, number,
                                        f"Review {change} line ({side}): {category}", side=side))

    for hit in findings:
        if hit.category in ("rollback-removed", "security-check-removed"):
            target = moves.candidate(hit.file, hit.line_num)
            if target:
                hit.message += f"; possible move to {target['file']}:{target['line']}"
    return cap_repeated_findings(findings), list(seen_urls.keys()), list(seen_ips.keys()), list(seen_doc_urls.keys())


# ---------------------------------------------------------------------------
# GitHub API Client & Local Git Fallback
# ---------------------------------------------------------------------------


class AssetDigestMismatch(GitHubError):
    """Downloaded bytes disagree with a known SHA-256."""


def check_digest(data, expected):
    if not isinstance(expected, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", expected):
        raise GitHubError("Missing or unsupported SHA-256")
    if expected != "sha256:" + hashlib.sha256(data).hexdigest():
        raise AssetDigestMismatch("Asset digest mismatch")


VERSION_TAG_RE = re.compile(
    r"^v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-_.]?([0-9A-Za-z.-]+))?$"
)
PRERELEASE_TOKENS = ("alpha", "beta", "rc", "pre", "dev", "nightly", "canary", "snapshot")


def _parse_version_tag(name: str) -> tuple[str, tuple[int, ...], bool, str] | None:
    m = VERSION_TAG_RE.match(name.strip())
    if not m:
        return None
    nums = tuple(int(g) for g in m.groups()[:4] if g is not None)
    if len(nums) < 3:
        nums = nums + (0,) * (3 - len(nums))
    suffix = m.group(5) or ""
    low_suf = suffix.lower()
    is_pre = bool(suffix) and (
        any(tok in low_suf for tok in PRERELEASE_TOKENS)
        or (low_suf[0].isalpha() and not low_suf.startswith("p"))
    )
    scheme = "calver" if 1970 <= nums[0] <= 2100 else "semver"
    return scheme, nums, is_pre, suffix


def _pick_latest_tag(tags: list[dict[str, Any]], include_prereleases: bool = False) -> dict[str, Any]:
    """Select the highest version tag from a GitHub /tags page without mixing CalVer and SemVer."""
    if not tags:
        raise ValueError("tags list must not be empty")
    parsed_items: list[tuple[dict[str, Any], str, tuple[int, ...], bool, str]] = []
    active_scheme: str | None = None
    for t in tags:
        parsed = _parse_version_tag(t.get("name", ""))
        if parsed is not None:
            scheme, nums, is_pre, suffix = parsed
            if active_scheme is None:
                active_scheme = scheme
            if scheme == active_scheme:
                parsed_items.append((t, scheme, nums, is_pre, suffix))
    if not parsed_items:
        return tags[0]
    pool = parsed_items if include_prereleases else [x for x in parsed_items if not x[3]]
    if not pool:
        pool = parsed_items
    best = max(pool, key=lambda x: (x[2], not x[3], x[4]))
    return best[0]


@dataclasses.dataclass
class DownloadBudget:
    remaining: int = 512 * 1024**2
    attempts: int = 64


def observe_assets(client, repo, assets, *, cache=None, reuse=()):
    """Fill absent digests from bounded downloads, separately from publisher metadata."""
    rows, seen = [], set()
    budget = DownloadBudget()
    for original in assets:
        asset = dict(original)
        name = asset.get("name")
        if not name or name in seen:
            raise GitHubError("Missing or duplicate release asset name")
        seen.add(name)
        asset.pop("local_sha256", None)
        asset.pop("hash_error", None)
        asset.pop("expected_sha256", None)
        rows.append(asset)
        if asset.get("digest"):
            if not isinstance(asset["digest"], str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", asset["digest"]):
                asset["hash_error"] = "Malformed or unsupported publisher digest"
            continue
        size = asset.get("size")
        if type(size) is not int or size < 0:
            asset["hash_error"] = "Missing or invalid asset size"
        elif size > 100 * 1024**2:
            asset["hash_error"] = "Asset exceeds 100 MiB"
        elif not budget.attempts:
            asset["hash_error"] = "Asset download attempt limit reached"
        elif size > budget.remaining or not budget.remaining:
            asset["hash_error"] = "Asset download byte budget exceeded"
        if asset.get("hash_error"):
            continue
        try:
            budget.attempts -= 1
            data = download_checked_asset(client, asset, repo=repo, budget=budget,
                                          cache=cache if name in reuse else None)
            asset["local_sha256"] = "sha256:" + hashlib.sha256(data).hexdigest()
        except (GitHubError, OSError) as exc:
            asset["hash_error"] = str(exc)[:200]
    return rows


def pinned_assets(assets):
    if any(not re.fullmatch(r"sha256:[a-f0-9]{64}", a.get("digest") or a.get("local_sha256") or "")
           for a in assets):
        raise GitHubError("Incomplete SHA-256 evidence for release assets")
    return extract_asset_fingerprints(assets)


def extract_asset_fingerprints(assets: list[dict[str, Any]]) -> dict[str, str]:
    """Build {asset_name: digest_or_size_fingerprint} for release tamper tracking."""
    out: dict[str, str] = {}
    for a in assets:
        name = a.get("name")
        if not name:
            continue
        if a.get("digest"):
            out[name] = str(a["digest"])
        elif a.get("local_sha256"):
            out[name] = a["local_sha256"]
        elif a.get("size") is not None:
            out[name] = f"size:{a['size']}"
    return out


def resolve_github_token(explicit_token: str | None = None) -> str | None:
    if explicit_token:
        return explicit_token.strip()
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    gh_bin = shutil.which("gh")
    if gh_bin:
        try:
            res = subprocess.run(
                [gh_bin, "auth", "token"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return None


class GitHubClient:
    def __init__(self, token: str | None = None, api_base: str = GITHUB_API) -> None:
        self.token = token
        self.api_base = api_base.rstrip("/")
        self.rate_remaining: str | None = None
        self._lock = threading.Lock()

    def _headers(self, accept: str = "application/vnd.github+json", *, is_github: bool = True) -> dict[str, str]:
        if not is_github:
            return {
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
        headers = {
            "Accept": accept,
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _resolve_request_url(self, path: str) -> tuple[str, bool]:
        return resolve_request(path, self.api_base)

    def get_json(self, path: str) -> Any:
        url, is_gh = self._resolve_request_url(path)
        headers = self._headers(is_github=is_gh)
        token = headers.pop("Authorization", None)
        req = urllib.request.Request(url, headers=headers)
        if token:
            req.add_unredirected_header("Authorization", token)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                rem = resp.headers.get("X-RateLimit-Remaining")
                if rem is not None and is_gh:
                    with self._lock:
                        self.rate_remaining = rem
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                msg = json.loads(body).get("message", body)
            except json.JSONDecodeError:
                msg = body
            label = "GitHub" if is_gh else "Forgejo/Gitea"
            if is_gh and exc.code == 403 and "rate limit" in msg.lower():
                raise GitHubError(
                    f"GitHub API rate limit exceeded ({msg}). Set GITHUB_TOKEN or login with `gh auth login`.",
                    status_code=exc.code,
                ) from exc
            raise GitHubError(f"{label} API HTTP {exc.code} for {url}: {msg}", status_code=exc.code) from exc
        except urllib.error.URLError as exc:
            raise GitHubError(f"Network error contacting {url}: {exc.reason}") from exc

    def download_bytes(self, url: str, *, budget: DownloadBudget | None = None, timeout: int = 60) -> bytes:
        req = urllib.request.Request(url, headers={"Accept": "application/octet-stream", "User-Agent": USER_AGENT})
        # Never forward a GitHub bearer token to a redirected storage host.
        if self.token and url.startswith(self.api_base + "/"):
            req.add_unredirected_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                limit = 100 * 1024**2
                buf = io.BytesIO()
                while True:
                    count = min(65536, limit + 1 - buf.tell())
                    if budget is not None:
                        count = min(count, budget.remaining + 1)
                    try:
                        chunk = resp.read(count)
                    except http.client.IncompleteRead as exc:
                        if budget is not None:
                            budget.remaining = max(0, budget.remaining - len(exc.partial))
                        raise GitHubError("Incomplete asset download") from exc
                    if not chunk:
                        return buf.getvalue()
                    if budget is not None:
                        budget.remaining -= len(chunk)
                        if budget.remaining < 0:
                            budget.remaining = 0
                            raise GitHubError("Asset download byte budget exceeded")
                    buf.write(chunk)
                    if buf.tell() > limit:
                        raise GitHubError("Asset download exceeds 100 MiB")
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise exc.reason from exc
            raise GitHubError(f"Failed downloading {url}: {exc}") from exc

    def get_repo_info(self, repo: str) -> dict[str, Any]:
        info = self.get_json(f"/repos/{repo}")
        host, owner_repo, is_gh = parse_repo_target(repo)
        if not is_gh and isinstance(info, dict):
            full_name = info.get("full_name") or owner_repo
            if "/" in full_name and not full_name.lower().startswith(f"{host}/"):
                info = {**info, "full_name": f"{host}/{full_name}"}
        return info

    def resolve_ref_sha(self, repo: str, ref: str) -> str:
        """Resolve tag or branch name to its exact commit SHA (peeling annotated tags)."""
        return provider_for(repo).resolve(self, repo, ref)

    def get_release_assets_by_tag(self, repo: str, tag: str) -> dict[str, str]:
        """Fetch release asset fingerprints for a specific tag, returning {} if no GitHub Release exists."""
        try:
            rel = self.get_json(f"/repos/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}")
        except GitHubError as exc:
            if exc.status_code == 404:
                return {}
            raise
        return pinned_assets(observe_assets(self, repo, rel.get("assets") or []))

    def get_latest_target(self, entry: ProjectEntry) -> dict[str, Any]:
        """Return target metadata: {tag, sha, published_at, html_url, body, assets, author}."""
        if entry.track == "releases":
            if entry.include_prereleases:
                releases = [
                    r for r in self.get_json(f"/repos/{entry.repo}/releases?per_page=10")
                    if not r.get("draft")
                ]
                if not releases:
                    raise GitHubError(f"No releases found for {entry.repo}", status_code=404)
                rel = releases[0]
            else:
                try:
                    rel = self.get_json(f"/repos/{entry.repo}/releases/latest")
                except GitHubError as exc:
                    if exc.status_code != 404:
                        raise
                    # Fallback on 404 if repo only publishes prereleases
                    releases = [
                        r for r in self.get_json(f"/repos/{entry.repo}/releases?per_page=10")
                        if not r.get("draft")
                    ]
                    if not releases:
                        raise
                    stable = [r for r in releases if not r.get("prerelease")]
                    rel = stable[0] if stable else releases[0]
            tag = rel["tag_name"]
            sha = self.resolve_ref_sha(entry.repo, tag)
            return {
                "tag": tag,
                "sha": sha,
                "published_at": rel.get("published_at") or rel.get("created_at"),
                "html_url": rel.get("html_url"),
                "body": rel.get("body") or "",
                "assets": rel.get("assets") or [],
                "tarball_url": rel.get("tarball_url"),
                "author": (rel.get("author") or {}).get("login"),
                "prerelease": bool(rel.get("prerelease", False)),
            }

        if entry.track == "tags":
            tags = self.get_json(f"/repos/{entry.repo}/tags?per_page=30")
            if not tags:
                raise GitHubError(f"No tags found for {entry.repo}", status_code=404)
            t = _pick_latest_tag(tags, include_prereleases=entry.include_prereleases)
            sha = self.resolve_ref_sha(entry.repo, t["name"])
            return {
                "tag": t["name"],
                "sha": sha,
                "published_at": None,
                "html_url": repo_html_url(entry.repo, f"/releases/tag/{t['name']}"),
                "body": "",
                "assets": [],
                "tarball_url": t.get("tarball_url"),
                "author": None,
                "prerelease": False,
            }

        if entry.track.startswith("branch:"):
            branch = entry.track.split(":", 1)[1]
            sha = provider_for(entry.repo).branch(self, entry.repo, branch)
            tarball_url = (
                f"{self.api_base}/repos/{entry.repo}/tarball/{branch}"
                if is_github_repo(entry.repo)
                else repo_html_url(entry.repo, f"/archive/{urllib.parse.quote(branch, safe='/')}.tar.gz")
            )
            return {
                "tag": branch,
                "sha": sha,
                "published_at": None,
                "html_url": provider_for(entry.repo).branch_url(entry.repo, branch),
                "body": "",
                "assets": [],
                "tarball_url": tarball_url,
                "author": None,
                "prerelease": False,
            }

        raise GitHubError(f"Unsupported track mode: {entry.track}")

    def compare(self, repo: str, base_sha: str, head_sha: str) -> dict[str, Any]:
        return self.get_json(f"/repos/{repo}/compare/{base_sha}...{head_sha}")

    def get_tree_items(self, repo: str, sha: str) -> list[dict[str, Any]]:
        data = self.get_json(f"/repos/{repo}/git/trees/{sha}?recursive=1")
        if data.get("truncated"):
            raise GitHubError(f"Git tree for {repo}@{sha[:8]} truncated by repository API")
        if not isinstance(data.get("tree"), list):
            raise GitHubError("Malformed GitHub tree response")
        return [item for item in data["tree"] if item.get("type") == "blob"]

    def get_tree_paths(self, repo: str, sha: str) -> set[str]:
        return {item["path"] for item in self.get_tree_items(repo, sha)}

    def get_file_text(self, repo: str, path: str, ref_sha: str) -> str:
        encoded_path = urllib.parse.quote(path, safe="/")
        data = self.get_json(f"/repos/{repo}/contents/{encoded_path}?ref={ref_sha}")
        if isinstance(data, dict) and data.get("encoding") == "base64":
            raw = base64.b64decode(data.get("content", ""))
            return raw.decode("utf-8", errors="replace")
        if isinstance(data, dict) and data.get("encoding") != "none" and isinstance(data.get("content"), str):
            return data["content"]
        raise GitHubError(f"Unexpected content payload for {repo}:{path}")

    def get_recent_commits(self, repo: str, ref_sha: str, limit: int = 10) -> list[dict[str, Any]]:
        return self.get_json(f"/repos/{repo}/commits?sha={ref_sha}&per_page={limit}")


# ---------------------------------------------------------------------------
# Local Bare Git Cache (bypasses 300-file Compare API & 15-file baseline caps)
# ---------------------------------------------------------------------------


class LocalGitCache:
    """Manages local bare partial-clone repos for complete diffs and full baseline scans."""

    def __init__(self, cache_dir: Path = DEFAULT_GIT_CACHE_DIR, remote_base: str = "https://github.com") -> None:
        self.cache_dir = Path(cache_dir)
        self.remote_base = remote_base.rstrip("/")
        self._locks_guard = threading.Lock()
        self._repo_locks: dict[str, threading.Lock] = {}

    def _lock_for(self, repo: str) -> threading.Lock:
        with self._locks_guard:
            return self._repo_locks.setdefault(repo.lower(), threading.Lock())

    def repo_dir(self, repo: str) -> Path:
        return self.cache_dir / f"{repo.replace('/', '__').replace(':', '_port_')}.git"

    @staticmethod
    def _git_bin() -> str:
        git_bin = shutil.which("git")
        if not git_bin:
            raise GitHubError("`git` binary not found for local git cache.")
        return git_bin

    @staticmethod
    def _git_env() -> dict[str, str]:
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        return env

    def _run_git(self, args: list[str], cwd: Path | None = None, timeout: int = 120) -> str:
        git_bin = self._git_bin()
        cmd = [git_bin, "-c", "core.quotepath=false", *args]
        try:
            res = subprocess.run(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=self._git_env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise GitHubError(f"git failed ({' '.join(cmd)}): {exc}") from exc
        if res.returncode != 0:
            raise GitHubError(f"git {' '.join(args[:3])} failed: {res.stderr.strip() or res.stdout.strip()}")
        return res.stdout

    def matching_paths(self, repo: str, revisions: list[str], matching: set[str]) -> dict[str, list[str]]:
        """Map filenames to matching SHAs, following Git-detected renames newest first."""
        directory = self.repo_dir(repo)
        if not directory.is_dir():
            raise ValueError("Missing local git cache; run audit_project with local_git=true")
        # No implicit fetches from partial clones, replacements or user-configured signatures.
        args = ["--no-replace-objects", "-c", "protocol.allow=never", "log",
                "--no-show-signature", "--no-decorate", "--format=%x00%H", "-z",
                "--name-status", "-M", "--diff-merges=first-parent"]
        aliases, paths = {}, {}
        # Saved local logs and recent baseline samples are newest first. Process
        # only saved revisions and bound argv even for very long comparisons.
        for start in range(0, len(revisions), 128):
            batch = revisions[start:start + 128]
            try:
                raw = self._run_git(args + ["--no-walk=unsorted", *batch, "--"], cwd=directory)
            except GitHubError as exc:
                raise ValueError("Cannot read local git cache offline; refresh with local_git=true") from exc
            fields = iter(raw.split("\0"))
            sha = None
            seen = set()
            for field in fields:
                if not field:
                    sha = next(fields, None)
                    if sha is None:
                        break
                    seen.add(sha)
                    continue
                status = field.lstrip("\n")
                old = next(fields, None)
                name = next(fields, None) if status.startswith("R") else old
                if not old or not name or not sha:
                    raise ValueError("Malformed local git name-status output")
                target = aliases.get(name, name)
                if old != name:
                    aliases[old] = target
                    aliases.pop(name, None)
                elif status == "A":
                    aliases.pop(name, None)
                if sha in matching:
                    paths.setdefault(target, []).append(sha)
            if seen != set(batch):
                raise ValueError("Incomplete local git commit history")
        return paths

    def cached_source(self, repo: str, sha: str, path: str) -> str | None:
        """Read a small pinned source blob without fetching missing partial-clone objects."""
        directory = self.repo_dir(repo)
        if not directory.is_dir() or not re.fullmatch(r"[a-fA-F0-9]{40}", sha or ""):
            return None
        args = ["-C", str(directory), "--no-replace-objects", "-c", "protocol.allow=never", "cat-file"]
        spec = sha + ":" + path
        try:
            if int(self._run_git(args + ["-s", spec], timeout=5)) <= 1_000_000:
                return self._run_git(args + ["blob", spec], timeout=5)
        except (ValueError, GitHubError):
            pass
        return None

    def ensure_repo(self, repo: str, shas: list[str] | None = None, remote_url: str | None = None) -> Path:
        rdir = self.repo_dir(repo)
        url = remote_url or repo_remote_url(repo, self.remote_base)
        git_bin = self._git_bin()
        git_env = self._git_env()
        with self._lock_for(repo):
            if not rdir.exists():
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                self._run_git(["clone", "--bare", "--filter=blob:limit=1m", url, str(rdir)])
            else:
                self._run_git(["-C", str(rdir), "fetch", "--tags", "--force", "origin"])
            for sha in shas or []:
                if not sha:
                    continue
                chk = subprocess.run(
                    [git_bin, "-C", str(rdir), "cat-file", "-e", f"{sha}^{{commit}}"],
                    env=git_env,
                    capture_output=True,
                    check=False,
                )
                if chk.returncode != 0:
                    self._run_git(["-C", str(rdir), "fetch", "origin", sha])
        return rdir

    def _local_commits(self, rdir: Path, revision: str) -> list[dict[str, Any]]:
        log = ["-C", str(rdir), "log", "--no-show-signature", "--no-decorate", "-z"]
        # NUL framing keeps author-controlled separators out of the verification field.
        fields = self._run_git(log + ["--format=%H%x00%an%x00%ae%x00%G?%x00%s", revision]).split("\0")
        if fields.pop() or len(fields) % 5:
            raise GitHubError("Malformed local commit log")
        # Git can return N for SSH signatures without an allowedSignersFile.
        # Only inspect top-level headers, never message text or embedded mergetags.
        headers = {}
        if "N" in fields[3::5]:
            raw = self._run_git(log + ["--pretty=raw", revision])
            for record in raw.split("\0"):
                if not record:
                    continue
                header = record.partition("\n\n")[0]
                oid = header.partition("\n")[0].removeprefix("commit ")
                headers[oid] = bool(re.search(r"(?m)^gpgsig(?:-sha256)? ", header))
        commits: list[dict[str, Any]] = []
        for offset in range(0, len(fields), 5):
            sha, author_name, author_email, sig_flag, subject = fields[offset:offset+5]
            reason = _GIT_SIGNATURE_REASONS.get(sig_flag, "unknown")
            if sig_flag == "N":
                if sha not in headers:
                    reason = "verification_error"
                elif headers[sha]:
                    reason = "signature_present"
            m_nr = NOREPLY_LOGIN_RE.match(author_email)
            gh_login = m_nr.group(1) if m_nr else None
            commits.append(
                {
                    "sha": sha,
                    "author": {"login": gh_login or author_name},
                    "_local_identity": True,
                    "commit": {
                        "message": subject,
                        "author": {"name": author_name, "email": author_email},
                        "verification": {"verified": sig_flag == "G",
                                         "reason": reason},
                    },
                }
            )

        return commits

    def compare(self, repo: str, base_sha: str, head_sha: str, remote_url: str | None = None) -> dict[str, Any]:
        rdir = self.ensure_repo(repo, [base_sha, head_sha], remote_url=remote_url)
        git_bin = self._git_bin()

        # Check divergence / force-push
        is_anc = subprocess.run(
            [git_bin, "-C", str(rdir), "merge-base", "--is-ancestor", base_sha, head_sha],
            env=self._git_env(),
            capture_output=True,
            check=False,
        )
        status_str = "ahead" if is_anc.returncode == 0 else "diverged"

        commits = self._local_commits(rdir, f"{base_sha}..{head_sha}")

        # File stats via NUL-delimited --name-status and --numstat (handles renames & Unicode safely)
        ns_out = self._run_git(["-C", str(rdir), "diff", "--name-status", "-M", "-z", base_sha, head_sha])
        num_out = self._run_git(["-C", str(rdir), "diff", "--numstat", "-M", "-z", base_sha, head_sha])

        previous = {}
        exclusions = {}
        status_map: dict[str, str] = {}
        code_to_status = {"A": "added", "M": "modified", "D": "removed", "R": "renamed", "C": "copied"}
        ns_toks = ns_out.split("\0")
        idx = 0
        while idx < len(ns_toks) and ns_toks[idx]:
            code = ns_toks[idx]
            idx += 1
            st = code_to_status.get(code[0], "modified")
            if code[0] in ("R", "C"):
                if idx + 1 >= len(ns_toks):
                    break
                fname = ns_toks[idx + 1]
                previous[fname] = ns_toks[idx]
                if code == "R100":
                    exclusions[fname] = "unchanged_rename"
                idx += 2
            else:
                fname = ns_toks[idx] if idx < len(ns_toks) else ""
                idx += 1
            if fname:
                status_map[fname] = st

        stats_map: dict[str, tuple[int, int]] = {}
        num_toks = num_out.split("\0")
        idx = 0
        while idx < len(num_toks) and num_toks[idx]:
            rec = num_toks[idx]
            idx += 1
            cols = rec.split("\t", 2)
            if len(cols) < 3:
                continue
            add_s, del_s, fname = cols[0], cols[1], cols[2]
            if fname == "":
                fname = num_toks[idx + 1] if idx + 1 < len(num_toks) else ""
                idx += 2
            adds = int(add_s) if add_s.isdigit() else 0
            dels = int(del_s) if del_s.isdigit() else 0
            if fname:
                stats_map[fname] = (adds, dels)
                if add_s == del_s == "-":
                    exclusions[fname] = "binary"

        raw_diff = self._run_git(["-C", str(rdir), "diff", "-U3", "--no-color", base_sha, head_sha], timeout=180)
        patches_by_file = _split_git_diff_by_file(raw_diff)

        files: list[dict[str, Any]] = []
        ordered_names = list(dict.fromkeys(list(status_map.keys()) + list(patches_by_file.keys())))
        for fname in ordered_names:
            adds, dels = stats_map.get(fname, (0, 0))
            files.append(
                {
                    "filename": fname,
                    "status": status_map.get(fname, "modified"),
                    **({"previous_filename": previous[fname]} if fname in previous else {}),
                    "additions": adds,
                    "deletions": dels,
                    "patch": patches_by_file.get(fname),
                    **({"patch_exclusion": exclusions[fname]} if fname in exclusions and fname not in patches_by_file else {}),
                }
            )

        return {
            "status": status_str,
            "total_commits": len(commits),
            "commits": commits,
            "files": files,
            "_source": "local-git",
        }

    def collect_baseline_snapshot(
        self,
        repo: str,
        sha: str,
        max_export_files: int = 80,
        max_export_bytes: int = 131072,
        remote_url: str | None = None,
        stats: dict | None = None,
    ) -> tuple[list[str], list[tuple[str, str]], list[tuple[str, str]]]:
        """
        Return (all_tree_paths, all_text_files_for_scan, prioritized_files_for_export).

        Reads eligible text files locally via a single batched `cat-file`.
        """
        rdir = self.ensure_repo(repo, [sha], remote_url=remote_url)
        stats = _scan_stats() if stats is None else stats
        ls_out = self._run_git(["-C", str(rdir), "ls-tree", "-rz", sha])
        all_paths, candidates = [], []
        for record in ls_out.split("\0"):
            if not record:
                continue
            meta, path = record.split("\t", 1)
            _, kind, oid = meta.split()
            if kind != "blob":
                continue
            all_paths.append(path)
            if _eligible(path, stats):
                candidates.append((path, oid))
        candidates.sort(key=lambda pair: _baseline_file_priority(pair[0]))

        all_text_files: list[tuple[str, str]] = []
        exported_files: list[tuple[str, str]] = []
        exported_bytes = 0
        if not candidates:
            return all_paths, all_text_files, exported_files

        git_bin = shutil.which("git") or "git"
        batch_input = "".join(f"{oid}\n" for _, oid in candidates).encode("ascii")
        proc = subprocess.run(
            [git_bin, "-C", str(rdir), "cat-file", "--batch"],
            input=batch_input, env=self._git_env(),
            capture_output=True,
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            raise GitHubError(f"git cat-file --batch failed: {proc.stderr.decode('utf-8', errors='replace').strip()}")

        raw = proc.stdout
        pos = 0
        for path, oid in candidates:
            nl = raw.find(b"\n", pos)
            if nl == -1:
                raise GitHubError("Incomplete git cat-file output")
            header = raw[pos:nl].decode("utf-8", errors="replace")
            pos = nl + 1
            if header.endswith(" missing"):
                stats["failed_files"] += 1
                continue
            parts = header.split()
            if len(parts) != 3 or parts[:2] != [oid, "blob"]:
                raise GitHubError("Invalid git cat-file output")
            size = int(parts[2])
            blob_bytes = raw[pos : pos + size]
            pos += size + 1  # skip trailing '\n' emitted by --batch
            if len(blob_bytes) != size:
                raise GitHubError("Incomplete git blob")
            if size > 262144:
                _record_oversized(stats, path)
                continue
            if b"\x00" in blob_bytes:
                stats["excluded_binary"] += 1
                continue
            text = blob_bytes.decode("utf-8", errors="replace")
            all_text_files.append((path, text))
            if len(exported_files) < max_export_files and exported_bytes < max_export_bytes:
                exported_files.append((path, text))
                exported_bytes += len(blob_bytes)

        return all_paths, all_text_files, exported_files


def _split_git_diff_by_file(raw_diff: str) -> dict[str, str]:
    """Split a full `git diff` output into {b_filename: hunk_patch_text}."""
    result: dict[str, str] = {}
    cur_file: str | None = None
    cur_lines: list[str] = []
    in_hunks = False

    def flush() -> None:
        nonlocal cur_file, cur_lines, in_hunks
        if cur_file is not None and cur_lines:
            result[cur_file] = "\n".join(cur_lines)
        cur_file = None
        cur_lines = []
        in_hunks = False

    for line in raw_diff.splitlines():
        if line.startswith("diff --git "):
            flush()
            # Fallback parse from header; refined by `+++ b/...` line below when present
            parts = line.split(" b/", 1)
            cur_file = parts[1].strip('"') if len(parts) == 2 else None
            continue
        if cur_file is None:
            continue
        if not in_hunks and line.startswith("+++ b/"):
            cur_file = line[6:].strip('"')
            continue
        if line.startswith("@@"):
            in_hunks = True
        if in_hunks:
            cur_lines.append(line)
    flush()
    return result


# ---------------------------------------------------------------------------
# Archive / Tarball vs Git Tree Check
# ---------------------------------------------------------------------------


def git_blob_sha1(data: bytes) -> str:
    """Compute the exact Git blob SHA-1 for raw file bytes (`blob <size>\\0<data>`)."""
    h = hashlib.sha1(f"blob {len(data)}\0".encode("ascii"))
    h.update(data)
    return h.hexdigest()


def _normalize_archive_member_path(raw: str) -> str:
    parts = [seg for seg in raw.replace("\\", "/").split("/") if seg and seg != "."]
    return "/".join(parts)


def _strip_single_archive_root(
    items: list[tuple[str, Any]],
    all_paths: list[str] | None = None,
) -> list[tuple[str, Any]]:
    cleaned = [
        (norm, val)
        for p, val in items
        if (norm := _normalize_archive_member_path(p))
    ]
    ref_paths = (
        [norm for p in all_paths if (norm := _normalize_archive_member_path(p))]
        if all_paths is not None
        else [p for p, _ in cleaned]
    )
    if ref_paths and all("/" in p for p in ref_paths):
        roots = {p.split("/", 1)[0] for p in ref_paths}
        if len(roots) == 1 and not next(iter(roots)).startswith("."):
            return [(p.split("/", 1)[1], val) for p, val in cleaned]
    return cleaned


def inspect_archive_entries(raw_bytes: bytes, filename: str) -> dict[str, Any]:
    """
    Inspect a .tar.* or .zip archive for paths, git blob SHA-1s, symlinks, and path traversal.

    Returns {
        "paths": set[str],
        "blobs": dict[str, tuple[str, str]],  # path -> (raw_git_sha1, crlf_normalized_git_sha1)
        "symlinks": list[tuple[str, str]],    # (path, target)
        "unsafe_paths": list[str],
        "oversized": bool,
    }
    """
    MAX_MEMBER_BYTES = 32 * 1024 * 1024
    MAX_TOTAL_UNCOMPRESSED = 128 * 1024 * 1024
    total_read = 0
    oversized = False
    raw_blobs: list[tuple[str, tuple[str, str] | None]] = []
    raw_symlinks: list[tuple[str, str]] = []
    unsafe_paths: list[str] = []

    def _is_unsafe(member_name: str) -> bool:
        name = member_name.replace("\\", "/")
        return (
            name.startswith("/")
            or bool(re.match(r"^[A-Za-z]:", name))
            or ".." in name.split("/")
            or not _normalize_archive_member_path(member_name)
        )

    lower = filename.lower()
    if lower.endswith((".zip", ".whl", ".apk")):
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if _is_unsafe(info.filename):
                    unsafe_paths.append(info.filename)
                mode = (info.external_attr >> 16) & 0o170000
                is_symlink = mode == 0o120000
                if info.file_size > MAX_MEMBER_BYTES or total_read + info.file_size > MAX_TOTAL_UNCOMPRESSED:
                    oversized = True
                    raw_blobs.append((info.filename, None))
                    continue
                with zf.open(info) as fp:
                    data = fp.read(MAX_MEMBER_BYTES + 1)
                if len(data) > MAX_MEMBER_BYTES:
                    oversized = True
                    raw_blobs.append((info.filename, None))
                    continue
                total_read += len(data)
                if is_symlink:
                    target = data.decode("utf-8", errors="replace")
                    raw_symlinks.append((info.filename, target))
                sha_raw = git_blob_sha1(data)
                norm = data.replace(b"\r\n", b"\n")
                sha_norm = sha_raw if norm is data or len(norm) == len(data) else git_blob_sha1(norm)
                raw_blobs.append((info.filename, (sha_raw, sha_norm)))
    elif any(lower.endswith(ext) for ext in (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tar")):
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
            for member in tf:
                if member.isdir():
                    continue
                if _is_unsafe(member.name):
                    unsafe_paths.append(member.name)
                if member.issym() or member.islnk():
                    target = member.linkname or ""
                    raw_symlinks.append((member.name, target))
                    tbytes = target.encode("utf-8", errors="replace")
                    raw_blobs.append((member.name, (git_blob_sha1(tbytes), git_blob_sha1(tbytes))))
                    continue
                if not member.isfile():
                    continue
                if member.size > MAX_MEMBER_BYTES or total_read + member.size > MAX_TOTAL_UNCOMPRESSED:
                    oversized = True
                    raw_blobs.append((member.name, None))
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    raw_blobs.append((member.name, None))
                    continue
                data = extracted.read(MAX_MEMBER_BYTES + 1)
                if len(data) > MAX_MEMBER_BYTES:
                    oversized = True
                    raw_blobs.append((member.name, None))
                    continue
                total_read += len(data)
                sha_raw = git_blob_sha1(data)
                norm = data.replace(b"\r\n", b"\n")
                sha_norm = sha_raw if len(norm) == len(data) else git_blob_sha1(norm)
                raw_blobs.append((member.name, (sha_raw, sha_norm)))
    else:
        return {"paths": set(), "blobs": {}, "symlinks": [], "unsafe_paths": [], "oversized": False, "duplicate_paths": False}

    # Normalize links with the same root as regular files without mixing entry types.
    combined_raw_paths = [p for p, _ in raw_blobs] + [p for p, _ in raw_symlinks]
    norm_blobs = _strip_single_archive_root(raw_blobs, combined_raw_paths)
    norm_syms = _strip_single_archive_root(raw_symlinks, combined_raw_paths)
    paths = {p for p, _ in norm_blobs}
    blobs = {p: val for p, val in norm_blobs if val is not None}
    return {
        "duplicate_paths": len(norm_blobs) != len(paths),
        "paths": paths,
        "blobs": blobs,
        "symlinks": norm_syms,
        "unsafe_paths": unsafe_paths,
        "oversized": oversized,
    }


def extract_archive_paths(raw_bytes: bytes, filename: str) -> set[str]:
    """Return normalized relative file paths inside a .tar.* or .zip archive."""
    return inspect_archive_entries(raw_bytes, filename)["paths"]


def asset_cache_key(asset):
    return f"{asset.get('id')}:{asset.get('name')}"


def download_checked_asset(
    client: GitHubClient,
    asset: dict[str, Any],
    *,
    repo: str | None = None,
    cache: dict[str, bytes] | None = None,
    budget: DownloadBudget | None = None,
) -> bytes:
    """Check available metadata against exactly the bytes passed to downstream inspections."""
    cache_key = asset_cache_key(asset)
    if cache is not None and cache_key in cache:
        data = cache[cache_key]
        validate_asset_bytes(asset, data)
        return data
    if repo:
        download_url = provider_for(repo).asset_url(client, repo, asset)
    else:
        download_url = asset["browser_download_url"]
    try:
        data = client.download_bytes(download_url, budget=budget) if budget else client.download_bytes(download_url)
    except TimeoutError:
        size = asset.get("size")
        if (not str(asset.get("name", "")).lower().endswith(".apk")
                or type(size) is not int or not 10 * 1024**2 <= size <= 100 * 1024**2):
            raise
        # Restart from byte zero. Bytes already read still count against the shared budget.
        if budget is not None:
            if budget.attempts <= 0 or budget.remaining < size:
                raise
            budget.attempts -= 1
        data = client.download_bytes(download_url, budget=budget, timeout=180)
    validate_asset_bytes(asset, data)
    if cache is not None:
        cache[cache_key] = data
    return data


def validate_asset_bytes(asset, data):
    if asset.get("size") is not None and len(data) != asset["size"]:
        raise GitHubError("Asset size mismatch")
    for field in ("digest", "local_sha256", "expected_sha256"):
        if asset.get(field):
            check_digest(data, asset[field])


def _record_downloads(report, cache):
    for asset in report["assets"]:
        data = cache.get(asset_cache_key(asset))
        if data is not None:
            asset["local_sha256"] = "sha256:" + hashlib.sha256(data).hexdigest()


def archive_candidates(assets):
    extensions = (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tar", ".zip", ".whl")
    return [a for a in assets if a.get("name", "").lower().endswith(extensions)][:3]


def check_source_archives(
    client: GitHubClient,
    repo: str,
    target_sha: str,
    assets: list[dict[str, Any]],
    *,
    asset_cache: dict[str, bytes] | None = None,
) -> list[Finding]:
    """Compare uploaded source archive assets against the git tree (paths, blob SHA-1s, symlinks)."""
    findings: list[Finding] = []
    archive_assets = archive_candidates(assets)
    if not archive_assets:
        return findings

    try:
        tree_items = client.get_tree_items(repo, target_sha)
    except GitHubError as exc:
        findings.append(Finding("INFO", "tarball-check", "<release-assets>", None, f"Skipped tree compare: {exc}"))
        return findings

    git_paths = {it["path"] for it in tree_items}
    git_shas = {it["path"]: it["sha"] for it in tree_items if it.get("sha")}
    git_symlinks = {it["path"] for it in tree_items if it.get("mode") == "120000"}

    for asset in archive_assets:
        name = asset["name"]
        size = asset.get("size", 0)
        if type(size) is not int or size < 0:
            findings.append(Finding("INFO", "tarball-check", name, None, "Missing or invalid asset size"))
            continue
        if size > 50 * 1024 * 1024:
            findings.append(
                Finding("INFO", "tarball-check", name, None, f"Skipped archive >50MB ({size} bytes)")
            )
            continue
        raw = download_checked_asset(client, asset, repo=repo, cache=asset_cache)
        inspected = inspect_archive_entries(raw, name)
        if inspected["oversized"] or inspected["duplicate_paths"]:
            findings.append(Finding("HIGH", "archive-incomplete", name, None,
                                    "Inspection incomplete: size limit or duplicate archive paths"))
        arch_paths: set[str] = inspected["paths"]
        if not arch_paths and not inspected["unsafe_paths"] and not inspected["symlinks"]:
            findings.append(Finding("INFO", "archive-empty", name, None, "No files available for comparison"))
            continue

        if inspected["unsafe_paths"]:
            sample_u = ", ".join(inspected["unsafe_paths"][:5])
            findings.append(
                Finding(
                    severity="CRITICAL",
                    category="archive-unsafe-path",
                    file=name,
                    line_num=None,
                    message=f"Archive contains path-traversal or absolute member path(s): {sample_u}",
                )
            )

        bad_links: list[str] = []
        for lpath, ltarget in inspected["symlinks"]:
            joined = os.path.normpath(os.path.join(os.path.dirname(lpath), ltarget))
            if ltarget.startswith("/") or joined.startswith("..") or (git_shas and lpath not in git_symlinks):
                bad_links.append(f"{lpath} -> {ltarget}")
        if bad_links:
            findings.append(
                Finding(
                    severity="HIGH",
                    category="archive-suspicious-symlink",
                    file=name,
                    line_num=None,
                    message=f"Archive contains unexpected or escaping symlink(s): {', '.join(bad_links[:5])}",
                )
            )

        # Byte-for-byte Git blob SHA-1 verification for files present in both git tag and archive
        if git_shas:
            mismatched: list[str] = []
            for p, (sha_raw, sha_norm) in inspected["blobs"].items():
                expected_sha = git_shas.get(p)
                if expected_sha and expected_sha not in (sha_raw, sha_norm):
                    mismatched.append(p)
            if mismatched:
                mismatched.sort()
                sample_m = ", ".join(mismatched[:8])
                more_m = f" (+{len(mismatched) - 8} more)" if len(mismatched) > 8 else ""
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        category="archive-content-mismatch",
                        file=name,
                        line_num=None,
                        message=(
                            f"Release archive modified {len(mismatched)} tracked file(s) vs git tag {target_sha[:8]}: "
                            f"{sample_m}{more_m}"
                        ),
                    )
                )

        extra_in_archive = sorted(arch_paths - git_paths)
        suspicious_extra = [p for p in extra_in_archive if not p.endswith(".egg-info/PKG-INFO")]
        if suspicious_extra:
            sample = ", ".join(suspicious_extra[:8])
            more = f" (+{len(suspicious_extra) - 8} more)" if len(suspicious_extra) > 8 else ""
            findings.append(
                Finding(
                    severity="HIGH" if len(suspicious_extra) < 200 else "INFO",
                    category="archive-drift",
                    file=name,
                    line_num=None,
                    message=(
                        f"Release archive contains {len(suspicious_extra)} file(s) absent from git tag "
                        f"(may be build artifacts OR xz-style injection): {sample}{more}"
                    ),
                )
            )
    return findings


ATTESTATION_SKIP_EXTS = (".sha256", ".sha512", ".md5", ".sig", ".asc", ".txt", ".md", ".jsonl")


def attestation_candidates(assets):
    return [a for a in assets if a.get("name") and not a["name"].lower().endswith(ATTESTATION_SKIP_EXTS)
            and type(a.get("size")) is int and 0 <= a["size"] <= 100 * 1024**2][:3]


def verify_release_attestations(
    client: GitHubClient,
    repo: str,
    assets: list[dict[str, Any]],
    *,
    asset_cache: dict[str, bytes] | None = None,
) -> list[Finding]:
    """Verify binary/archive release assets against GitHub Sigstore attestations via `gh attestation verify`."""
    findings: list[Finding] = []
    if not is_github_repo(repo):
        return [Finding("INFO", "attestation-skipped", "<release-assets>", None,
                        "GitHub attestations are unavailable for this provider")]
    gh_bin = shutil.which("gh")
    if not gh_bin:
        findings.append(
            Finding("INFO", "attestation-skipped", "<release-assets>", None, "`gh` CLI not found; skipped attestation verification")
        )
        return findings

    candidates = attestation_candidates(assets)
    if not candidates:
        return findings

    with tempfile.TemporaryDirectory(prefix="gh_audit_att_") as tmpdir:
        for asset in candidates:
            name = asset["name"]
            if type(asset.get("id")) is not int and not asset.get("browser_download_url") and not asset.get("url"):
                continue
            target_path = Path(tmpdir) / ("asset-" + Path(name).name)
            try:
                target_path.write_bytes(download_checked_asset(client, asset, repo=repo, cache=asset_cache))
            except AssetDigestMismatch as exc:
                findings.append(Finding("CRITICAL", "asset-digest-changed", name, None, str(exc)))
                continue
            except GitHubError as exc:
                findings.append(Finding("INFO", "attestation-error", name, None, f"Download failed: {exc}"))
                continue

            try:
                proc = subprocess.run(
                    [gh_bin, "attestation", "verify", str(target_path), "-R", repo, "--format", "json"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                findings.append(Finding("INFO", "attestation-error", name, None, f"gh attestation verify failed: {exc}"))
                continue

            if proc.returncode == 0:
                findings.append(
                    Finding(
                        "INFO",
                        "attestation-verified",
                        name,
                        None,
                        "Sigstore build provenance attestation verified via `gh attestation verify`",
                    )
                )
            else:
                msg = (proc.stderr or proc.stdout or "no attestation").strip().splitlines()[0][:140]
                if "unknown command" in msg.lower():
                    findings.append(
                        Finding(
                            "INFO",
                            "attestation-skipped",
                            name,
                            None,
                            f"`gh` CLI lacks `attestation` subcommand ({msg}); upgrade gh >= 2.49",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            "MEDIUM",
                            "attestation-missing",
                            name,
                            None,
                            f"No verified GitHub artifact attestation ({msg})",
                        )
                    )
    return findings


# ---------------------------------------------------------------------------
# Optional LLM Triage (OpenAI-compatible endpoint, stdlib urllib)
# ---------------------------------------------------------------------------


LOCAL_LLM_CANDIDATES = (
    ("llama.cpp", "http://127.0.0.1:8080/v1"),
    ("ollama", "http://127.0.0.1:11434/v1"),
)


def detect_local_llm(candidates: tuple[tuple[str, str], ...] = LOCAL_LLM_CANDIDATES) -> tuple[str, str] | None:
    """Probe local OpenAI-compatible servers and return (base_url, first_model_id) if reachable."""
    for _name, base_url in candidates:
        req = urllib.request.Request(f"{base_url.rstrip('/')}/models", headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            models = data.get("data") or []
            if models and isinstance(models[0], dict) and models[0].get("id"):
                return base_url, str(models[0]["id"])
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, KeyError, IndexError):
            continue
    return None


def resolve_llm_config(
    explicit_base_url: str | None = None,
    explicit_model: str | None = None,
) -> dict[str, Any]:
    """Build LLM config from env/flags, auto-detecting local Ollama/llama.cpp when unset."""
    env_base = os.environ.get("OPENAI_BASE_URL", "").strip()
    env_key = os.environ.get("OPENAI_API_KEY", "").strip() or None
    env_model = os.environ.get("GH_AUDIT_LLM_MODEL", "").strip()

    base_url = explicit_base_url or env_base
    model = explicit_model or env_model

    if not base_url and not env_key:
        detected = detect_local_llm()
        if detected:
            base_url, detected_model = detected
            if not model:
                model = detected_model

    return {
        "enabled": True,
        "base_url": base_url or "https://api.openai.com/v1",
        "model": model or "gpt-4o-mini",
        "api_key": env_key,
    }


def _post_openai_chat(prompt: str, model: str, base_url: str, api_key: str | None) -> str:
    payload = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
        }
    ).encode("utf-8")

    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"].strip()
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, json.JSONDecodeError) as exc:
        return f"[LLM error ({endpoint}, model={model}): {exc}]"


def llm_summarize_diff(
    repo: str,
    old_ref: str,
    new_ref: str,
    compare_data: dict[str, Any],
    findings: list[Finding],
    model: str,
    base_url: str,
    api_key: str | None,
) -> str:
    """Send a bounded diff summary + high-risk patches to an OpenAI-compatible chat API."""
    commits_text = "\n".join(
        f"- {c['sha'][:8]} ({(c.get('author') or {}).get('login') or 'git'}): "
        f"{c['commit']['message'].splitlines()[0]}"
        for c in compare_data.get("commits", [])[:40]
    )
    findings_text = "\n".join(
        f"- [{f.severity}] {f.file}:{f.line_num or '-'} {f.message}"
        for f in findings[:30]
    )
    patches_budget = 24000
    patch_chunks: list[str] = []
    for f in compare_data.get("files", []):
        p = f.get("patch")
        if not p:
            continue
        chunk = f"=== {f['filename']} ({f['status']}, +{f['additions']}/-{f['deletions']}) ===\n{p}\n"
        if len(chunk) > 4000:
            chunk = chunk[:4000] + "\n... [truncated]\n"
        if sum(len(x) for x in patch_chunks) + len(chunk) > patches_budget:
            break
        patch_chunks.append(chunk)

    prompt = (
        f"You are auditing an open-source GitHub update for supply-chain security / backdoors.\n"
        f"Repo: {repo}\nRange: {old_ref} -> {new_ref}\n\n"
        f"Commits:\n{commits_text or '(none)'}\n\n"
        f"Static scanner findings:\n{findings_text or '(none)'}\n\n"
        f"Diff excerpts:\n{''.join(patch_chunks) or '(no patches)'}\n\n"
        "Respond concisely in Russian:\n"
        "1. Что реально изменилось функционально (2-4 пункта).\n"
        "2. Есть ли признаки бэкдора, скрытой обфускации, утечки данных или опасных build/CI правок.\n"
        "3. Вердикт: SAFE / REVIEW CAREFULLY / SUSPICIOUS."
    )
    return _post_openai_chat(prompt, model=model, base_url=base_url, api_key=api_key)


def llm_audit_baseline(
    repo: str,
    ref_label: str,
    tree_paths: list[str],
    commits: list[dict[str, Any]],
    files_content: list[tuple[str, str]],
    findings: list[Finding],
    model: str,
    base_url: str,
    api_key: str | None,
) -> str:
    """Audit an initial (unaudited) repository snapshot via an OpenAI-compatible LLM."""
    commits_text = "\n".join(
        f"- {c['sha'][:8]} ({c['author']}): {c['message']}" for c in commits[:15]
    )
    findings_text = "\n".join(
        f"- [{f.severity}] {f.file}:{f.line_num or '-'} {f.message}" for f in findings[:30]
    )
    tree_preview = "\n".join(tree_paths[:80])
    if len(tree_paths) > 80:
        tree_preview += f"\n... (+{len(tree_paths) - 80} more files)"

    budget = 24000
    file_chunks: list[str] = []
    for path, content in files_content:
        chunk = f"=== {path} ===\n{content}\n"
        if len(chunk) > 6000:
            chunk = chunk[:6000] + "\n... [truncated]\n"
        if sum(len(x) for x in file_chunks) + len(chunk) > budget:
            break
        file_chunks.append(chunk)

    prompt = (
        f"You are performing an initial security audit of an open-source GitHub repository before running/installing it.\n"
        f"Repo: {repo}\nTarget: {ref_label}\n\n"
        f"Files in repo ({len(tree_paths)} total):\n{tree_preview or '(empty)'}\n\n"
        f"Recent commits:\n{commits_text or '(none)'}\n\n"
        f"Static scanner findings:\n{findings_text or '(none)'}\n\n"
        f"Source code excerpts:\n{''.join(file_chunks) or '(no source files fetched)'}\n\n"
        "Respond concisely in Russian:\n"
        "1. Что этот проект делает по коду (без доверия к README).\n"
        "2. Какие системные/сетевые/файловые действия выполняет, есть ли бэкдоры, обфускация, кража токенов/кредов или опасная логика.\n"
        "3. Вердикт: SAFE / REVIEW CAREFULLY / SUSPICIOUS."
    )
    return _post_openai_chat(prompt, model=model, base_url=base_url, api_key=api_key)


# ---------------------------------------------------------------------------
# Config Persistence
# ---------------------------------------------------------------------------


def load_projects(path: Path) -> list[ProjectEntry]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [ProjectEntry.from_dict(item) for item in data.get("projects", [])]


def save_projects(path: Path, entries: list[ProjectEntry]) -> None:
    payload = {
        "schema_version": 1,
        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "projects": [e.to_dict() for e in entries],
    }
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_mode: int | None = None
    if path.exists():
        try:
            existing_mode = path.stat().st_mode & 0o777
        except OSError:
            existing_mode = None
    tmp_fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fp:
            fp.write(serialized)
            fp.flush()
            os.fsync(fp.fileno())
        if existing_mode is not None:
            os.chmod(tmp_path, existing_mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# Reporting & Core Audit Flow
# ---------------------------------------------------------------------------


def annotate_and_sort_files(
    files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attach risk_score and findings_count per file and sort highest-risk executable files first."""
    sev_weight = {"CRITICAL": 100, "HIGH": 30, "MEDIUM": 10, "INFO": 1}
    scores: dict[str, int] = {}
    counts: dict[str, int] = {}
    for fd in findings:
        fn = fd.get("file", "")
        scores[fn] = scores.get(fn, 0) + sev_weight.get(fd.get("severity", "INFO"), 1)
        counts[fn] = counts.get(fn, 0) + 1

    annotated: list[dict[str, Any]] = []
    for f in files:
        fn = f["filename"]
        base_tier = (
            100 if any(p.search(fn) for p, _ in HIGH_RISK_FILE_PATTERNS)
            else 0 if is_lockfile(fn) or is_doc_or_test_path(fn)
            else 5
        )
        rscore = scores.get(fn, 0) + (base_tier if scores.get(fn, 0) else 0)
        entry = dict(f)
        entry["kind"] = classify_file_kind(fn)
        entry["risk_score"] = rscore
        entry["findings_count"] = counts.get(fn, 0)
        annotated.append(entry)

    # Keep lockfiles last and benign doc/test files (risk_score < 10) below real source code
    annotated.sort(
        key=lambda x: (
            1 if (is_lockfile(x["filename"]) and x["risk_score"] < 10) else 0,
            1 if (is_doc_or_test_path(x["filename"]) and x["risk_score"] < 10) else 0,
            -x["risk_score"],
            _baseline_file_priority(x["filename"])[0],
            x["filename"],
        )
    )
    return annotated


def build_unified_patch_text(
    compare_data: dict[str, Any],
    findings: list[dict[str, Any]] | None = None,
) -> str:
    """Build risk-sorted unified diff text, summarizing noisy lockfiles instead of dumping hashes."""
    raw_files = compare_data.get("files", [])
    if findings is not None:
        order = [
            f["filename"]
            for f in annotate_and_sort_files(
                [
                    {
                        "filename": rf["filename"],
                        "status": rf.get("status"),
                        "additions": rf.get("additions", 0),
                        "deletions": rf.get("deletions", 0),
                    }
                    for rf in raw_files
                ],
                findings,
            )
        ]
        by_name = {rf["filename"]: rf for rf in raw_files}
        ordered_files = [by_name[name] for name in order if name in by_name]
    else:
        ordered_files = raw_files

    parts: list[str] = []
    for f in ordered_files:
        fname = f["filename"]
        parts.append(
            f"diff --git a/{fname} b/{fname}\n"
            f"# status={f.get('status')} +{f.get('additions', 0)}/-{f.get('deletions', 0)}\n"
        )
        patch = f.get("patch")
        if patch and is_lockfile(fname):
            parts.append(summarize_lockfile_patch(fname, patch))
        elif patch:
            parts.append(patch + "\n")
        else:
            parts.append("# [patch omitted by GitHub API]\n")
    return "\n".join(parts)


BASELINE_PRIORITY_EXTS = {
    ".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".ps1", ".bat", ".cmd",
    ".go", ".rs", ".c", ".cpp", ".h", ".hpp", ".rb", ".php", ".pl", ".lua",
    ".kt", ".kts", ".java", ".gradle", ".groovy", ".swift", ".cs", ".xml",
}
BASELINE_SKIP_EXTS = BINARY_EXTENSIONS | MEDIA_EXTENSIONS | {".svg", ".pdf", ".lock"}


def _baseline_file_priority(path: str) -> tuple[int, str]:
    low = path.lower()
    if gh_review.INSTRUCTION_PATH.search(path) or any(p.search(path) for p, _ in HIGH_RISK_FILE_PATTERNS):
        return (0, path)
    if Path(low).suffix in BASELINE_PRIORITY_EXTS:
        return (1, path)
    if low.startswith("readme") or low.endswith(".md") or low.endswith((".json", ".toml", ".yaml", ".yml")):
        return (2, path)
    return (3, path)


def _scan_stats():
    return dict(excluded_binary=0, excluded_lockfiles=0, oversized=0, oversized_files=[], failed_files=0, unsampled=0)


def _record_oversized(stats, path):
    stats["oversized"] += 1
    paths = stats.setdefault("oversized_files", [])
    if len(paths) < 20:
        paths.append(path)


def _eligible(path, stats):
    if is_lockfile(path) or path.lower().endswith(".lock"):
        stats["excluded_lockfiles"] += 1
    elif Path(path).suffix.lower() in BASELINE_SKIP_EXTS:
        stats["excluded_binary"] += 1
    else:
        return True
    return False


def _collect_baseline_snapshot(client, repo, sha, items, stats):
    candidates = []
    for item in items:
        if _eligible(item["path"], stats):
            if (item.get("size") or 0) > 65536:
                _record_oversized(stats, item["path"])
            else:
                candidates.append(item)
    candidates.sort(key=lambda it: _baseline_file_priority(it["path"]))
    files, total = [], 0
    for i, item in enumerate(candidates):
        if i >= 15 or total >= 32000:
            stats["unsampled"] = len(candidates) - i
            break
        path = item["path"]
        try:
            text = client.get_file_text(repo, path, sha)
        except GitHubError:
            stats["failed_files"] += 1
            continue
        if "\x00" in text:
            stats["excluded_binary"] += 1
            continue
        files.append((path, text))
        total += len(text.encode())
    return [it["path"] for it in items], files


def _baseline(client, entry, sha, mode, cache, result):
    stats = _scan_stats()
    items = None
    use_git = mode is True
    if mode == "auto" and cache and shutil.which("git"):
        if not is_github_repo(entry.repo):
            # Forgejo/Gitea /git/trees truncates at 1000 items; always prefer local git when available.
            use_git = True
        else:
            items = client.get_tree_items(entry.repo, sha)
            use_git = len(items) <= 500 and sum(
                it.get("size") if isinstance(it.get("size"), int) else 262144
                for it in items if Path(it["path"]).suffix.lower() not in BASELINE_SKIP_EXTS
                and not is_lockfile(it["path"])) <= 20 * 1024**2
    if use_git:
        try:
            paths, files, _ = cache.collect_baseline_snapshot(entry.repo, sha, stats=stats)
            result["diff_source"] = "local-git"
        except (GitHubError, OSError, subprocess.SubprocessError) as exc:
            if mode is True:
                raise GitHubError(str(exc)) from exc
            result["findings"].append(Finding("INFO", "git-fallback", "<repo>", None,
                                               "Local Git failed, using API sample").to_dict())
            stats = _scan_stats()
            use_git = False
    if not use_git:
        if items is None:
            items = client.get_tree_items(entry.repo, sha)
        paths, files = _collect_baseline_snapshot(client, entry.repo, sha, items, stats)
    complete = bool(files) and not any(stats[k] for k in ("failed_files", "oversized", "unsampled", "excluded_lockfiles"))
    result["coverage"] = dict(source=result["diff_source"], total_files=len(paths),
                              scanned_files=len(files), complete=complete, **stats)
    if not files:
        raise GitHubError("Baseline contains no scanned text files")
    if not complete:
        result["findings"].append(Finding("INFO", "baseline-partial", "<repo>", None,
            f"Scanned {len(files)}/{len(paths)} files. See coverage for exclusions and failures.").to_dict())
    return paths, files


def _review_id(entry: ProjectEntry, target: dict[str, Any]) -> str:
    """Bind the baseline and the observed release, independent of GitHub asset order."""
    assets = [
        {**{key: asset.get(key) for key in ("name", "id", "size", "digest", "updated_at")},
         **({"local_sha256": asset["local_sha256"]} if asset.get("local_sha256") else {})}
        for asset in target.get("assets", [])
    ]
    snapshot = {
        "version": 1,
        "project": entry.to_dict(),
        "tag": target["tag"],
        "sha": target["sha"],
        "assets": sorted(assets, key=lambda a: a["name"]),
    }
    encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def audit_project(
    client: GitHubClient,
    entry: ProjectEntry,
    check_tarball: bool = False,
    llm_cfg: dict[str, Any] | None = None,
    git_cache: LocalGitCache | None = None,
    local_git: bool | str = False,
    verify_attestations: bool = False,
    patches: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Audit a single tracked project and return a structured result dict."""
    if local_git is not False and git_cache is None:
        git_cache = LocalGitCache()
    trusted_low = {a.lower() for a in entry.trusted_authors}
    result: dict[str, Any] = {
        "repo": entry.repo,
        "track": entry.track,
        "status": "UNKNOWN",
        "audited_tag": entry.audited_tag,
        "audited_sha": entry.audited_sha,
        "latest_tag": None,
        "latest_sha": None,
        "compare_url": None,
        "diff_source": provider_for(entry.repo).source,
        "has_trusted_authors": bool(trusted_low),
        "findings": [],
        "added_urls": [],
        "added_doc_urls": [],
        "added_ips": [],
        "commits": [],
        "files_summary": [],
        "assets": [],
        "patch_text": "",
        "llm_verdict": None,
        "error": None,
    }

    try:
        repo_info = client.get_repo_info(entry.repo)
        if repo_info.get("archived"):
            result["findings"].append(
                Finding("HIGH", "repo-archived", "<repo>", None, "Repository is ARCHIVED").to_dict()
            )
        canonical_name = repo_info.get("full_name", entry.repo)
        if canonical_name.lower() != entry.repo.lower():
            result["findings"].append(
                Finding(
                    "HIGH",
                    "repo-renamed",
                    "<repo>",
                    None,
                    f"Repository redirected/transferred: {entry.repo} -> {canonical_name}",
                ).to_dict()
            )

        # 1. Anti-tampering: verify saved immutable audited_tag still points to audited_sha
        # (Skip when tracking a moving branch ref; branch force-pushes are caught via compare status='diverged').
        tracked_branch = entry.track.split(":", 1)[1] if entry.track.startswith("branch:") else None
        is_branch_ref = tracked_branch is not None and entry.audited_tag == tracked_branch
        if entry.audited_tag and entry.audited_sha and not is_branch_ref:
            current_old_tag_sha = client.resolve_ref_sha(entry.repo, entry.audited_tag)
            if current_old_tag_sha != entry.audited_sha:
                result["status"] = "TAMPERED_TAG"
                result["findings"].append(
                    Finding(
                        severity="CRITICAL",
                        category="tag-repointed",
                        file="<git-tag>",
                        line_num=None,
                        message=(
                            f"Audited tag '{entry.audited_tag}' moved! "
                            f"Saved SHA {entry.audited_sha[:12]} != current SHA {current_old_tag_sha[:12]}"
                        ),
                    ).to_dict()
                )

        # 2. Fetch latest release / tag / branch
        latest = client.get_latest_target(entry)
        assets = latest.get("assets", [])
        asset_cache: dict[str, bytes] = {}
        reuse = set()
        if latest["sha"] != entry.audited_sha:
            if check_tarball:
                reuse.update(a["name"] for a in archive_candidates(assets) if type(a.get("size")) is int
                             and 0 <= a["size"] <= 50 * 1024**2)
            if verify_attestations and is_github_repo(entry.repo) and shutil.which("gh"):
                reuse.update(a["name"] for a in attestation_candidates(assets))
        latest = dict(latest, assets=observe_assets(client, entry.repo, assets, cache=asset_cache, reuse=reuse))
        for asset in latest["assets"]:
            if asset.get("hash_error") and entry.audited_sha != latest["sha"]:
                result["findings"].append(Finding("HIGH", "asset-hash-unavailable", asset["name"], None,
                                                  asset["hash_error"]).to_dict())
        result["latest_tag"] = latest["tag"]
        result["latest_sha"] = latest["sha"]
        result["published_at"] = latest.get("published_at")
        result["release_url"] = latest.get("html_url")
        result["assets"] = [
            {
                "name": a.get("name"),
                "size": a.get("size"),
                "digest": a.get("digest"),
                "local_sha256": a.get("local_sha256"),
                "hash_error": a.get("hash_error"),
                "url": a.get("browser_download_url"),
                "id": a.get("id"),
                "updated_at": a.get("updated_at"),
            }
            for a in latest.get("assets", [])
        ]

        if not entry.audited_sha:
            result["status"] = "UNAUDITED"
            result["findings"].append(
                Finding(
                    "INFO",
                    "no-baseline",
                    "<state>",
                    None,
                    f"No audited SHA saved yet. Latest is {latest['tag']} ({latest['sha'][:12]}). "
                    "Review the report before approving this baseline.",
                ).to_dict()
            )
            try:
                recent = client.get_recent_commits(entry.repo, latest["sha"], limit=10)
                result["commits"] = [
                    {
                        "sha": cm["sha"],
                        "author": (cm.get("author") or {}).get("login")
                        or (cm.get("commit", {}).get("author") or {}).get("name")
                        or "unknown",
                        "verified": bool((cm.get("commit", {}).get("verification") or {}).get("verified", False)),
                        "trusted": _is_commit_trusted(cm, trusted_low),
                        **_origin(cm, trusted_low),
                        "message": cm.get("commit", {}).get("message", "").partition("\n")[0],
                    }
                    for cm in recent
                ]
            except GitHubError:
                pass

            tree_paths, scan_files = _baseline(client, entry, latest["sha"], local_git, git_cache, result)
            base_findings, base_urls, base_ips, base_doc_urls = analyze_baseline_files(scan_files)
            if check_tarball and latest.get("assets"):
                base_findings.extend(
                    check_source_archives(client, entry.repo, latest["sha"], latest["assets"], asset_cache=asset_cache)
                )
            if verify_attestations and latest.get("assets"):
                base_findings.extend(
                    verify_release_attestations(client, entry.repo, latest["assets"], asset_cache=asset_cache)
                )

            _record_downloads(result, asset_cache)
            all_findings = result["findings"] + [f.to_dict() for f in base_findings]
            sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
            all_findings.sort(key=lambda x: sev_order.get(x["severity"], 9))
            result["findings"] = all_findings
            result["added_urls"] = base_urls
            result["added_doc_urls"] = base_doc_urls
            result["added_ips"] = base_ips
            raw_files_summary = [
                {
                    "filename": p,
                    "status": "baseline",
                    "additions": len(txt.splitlines()),
                    "deletions": 0,
                }
                for p, txt in scan_files
            ]
            result["files_summary"] = annotate_and_sort_files(raw_files_summary, all_findings)

            # Export highest-risk / prioritized executable files in patch_text
            files_by_name = dict(scan_files)
            if patches is not None:
                patches.update(files_by_name)
            exported_names = [f["filename"] for f in result["files_summary"] if f["filename"] in files_by_name]
            result["patch_text"] = "\n".join(
                f"=== {p} ===\n{files_by_name[p]}\n" for p in exported_names[:40]
            )

            if llm_cfg and llm_cfg.get("enabled"):
                finding_objs = [Finding(**f) for f in all_findings]
                result["llm_verdict"] = llm_audit_baseline(
                    repo=entry.repo,
                    ref_label=f"{latest['tag']}@{latest['sha'][:8]}",
                    tree_paths=tree_paths,
                    commits=result["commits"],
                    files_content=[(p, files_by_name[p]) for p in exported_names[:20]],
                    findings=finding_objs,
                    model=llm_cfg["model"],
                    base_url=llm_cfg["base_url"],
                    api_key=llm_cfg.get("api_key"),
                )
            if not any(a.get("hash_error") for a in latest["assets"]):
                result["review_id"] = _review_id(entry, latest)
            return result

        if latest["sha"] == entry.audited_sha:
            # Verify release assets did not change, get injected, or disappear for the same tag/sha
            if entry.audited_assets:
                current_by_name = {a["name"]: a for a in result["assets"] if a.get("name")}
                for aname, asset in current_by_name.items():
                    if aname not in entry.audited_assets:
                        result["status"] = "TAMPERED_TAG"
                        result["findings"].append(
                            Finding(
                                "CRITICAL",
                                "asset-added",
                                aname,
                                None,
                                f"New release asset '{aname}' appeared on already-audited release {entry.audited_tag}!",
                            ).to_dict()
                        )
                        continue
                    saved_fp = entry.audited_assets[aname]
                    if saved_fp.startswith("size:"):
                        cur_fp = f"size:{asset.get('size')}" if asset.get("size") is not None else None
                    else:
                        if asset.get("hash_error"):
                            continue
                        cur_fp = asset.get("digest") or asset.get("local_sha256")
                    if cur_fp != saved_fp:
                        result["status"] = "TAMPERED_TAG"
                        result["findings"].append(
                            Finding(
                                "CRITICAL",
                                "asset-digest-changed",
                                aname,
                                None,
                                f"Release asset fingerprint changed for {aname}! Saved {saved_fp} != current {cur_fp}",
                            ).to_dict()
                        )
                for saved_name in entry.audited_assets:
                    if saved_name not in current_by_name:
                        result["status"] = "TAMPERED_TAG"
                        result["findings"].append(
                            Finding(
                                "HIGH",
                                "asset-removed",
                                saved_name,
                                None,
                                f"Previously audited release asset '{saved_name}' was removed from release!",
                            ).to_dict()
                        )
            if result["status"] != "TAMPERED_TAG":
                if any(a.get("hash_error") for a in result["assets"]):
                    result.update(status="ERROR", error="Unable to recheck release hashes")
                elif any(fp.startswith("size:") for fp in entry.audited_assets.values()):
                    result.update(status="UPDATE", review_id=_review_id(entry, latest))
                    result["findings"].append(Finding("MEDIUM", "legacy-size-pin", "<release-assets>", None,
                        "Same SHA. Old pin only recorded size. Review current bytes before pinning SHA-256.").to_dict())
                else:
                    result["status"] = "OK"
            return result

        # 3. Compare audited_sha ... latest_sha
        if result["status"] != "TAMPERED_TAG":
            result["status"] = "UPDATE"

        result["compare_url"] = repo_compare_url(entry.repo, entry.audited_sha, latest["sha"])
        prefer_git = local_git == "auto" and not is_github_repo(entry.repo) and shutil.which("git")
        if (local_git is True or prefer_git) and git_cache is not None:
            compare_data = git_cache.compare(entry.repo, entry.audited_sha, latest["sha"])
            result["diff_source"] = "local-git"
        else:
            compare_data = client.compare(entry.repo, entry.audited_sha, latest["sha"])
            if not isinstance(compare_data, dict) or not isinstance(compare_data.get("files"), list):
                result["coverage"] = dict(source=result["diff_source"], complete=False,
                                          total_files=None, scanned_files=0)
                raise GitHubError("Compare response lacks a file list. Retry with local Git.")
            api_files = compare_data["files"]
            if any(not isinstance(f, dict) or not isinstance(f.get("filename"), str) for f in api_files):
                result["coverage"] = dict(source=result["diff_source"], complete=False,
                                          total_files=len(api_files), scanned_files=0)
                raise GitHubError("Unsupported compare file metadata. Retry with local Git.")
            if local_git == "auto" and git_cache is not None and shutil.which("git") and (
                len(api_files) >= 300
                or any(
                    f.get("patch") is None
                    and Path(f.get("filename", "")).suffix.lower() not in (BINARY_EXTENSIONS | MEDIA_EXTENSIONS)
                    and f.get("status") in ("added", "modified", "removed", "renamed")
                    for f in api_files
                )
            ):
                try:
                    compare_data = git_cache.compare(entry.repo, entry.audited_sha, latest["sha"])
                    result["diff_source"] = "local-git-fallback"
                except (GitHubError, OSError, subprocess.SubprocessError):
                    result["findings"].append(Finding("INFO", "git-fallback", "<compare>", None,
                                                       "Git fallback failed, using partial API diff").to_dict())

        # When using local-git, enrich commit author logins via GitHub API when only Git metadata is available
        if result["diff_source"].startswith("local-git") and entry.trusted_authors and compare_data.get("commits"):
            trusted_low = {a.lower() for a in entry.trusted_authors}
            needs_enrichment = False
            for cm in compare_data["commits"]:
                login = (cm.get("author") or {}).get("login") or ""
                c_auth = (cm.get("commit", {}).get("author") or {})
                cands = {x.lower() for x in (login, c_auth.get("name"), c_auth.get("email")) if x}
                if cm.get("_local_identity") or not (cands & trusted_low):
                    needs_enrichment = True
                    break
            if needs_enrichment:
                try:
                    gh_commits = client.get_recent_commits(
                        entry.repo, latest["sha"], limit=min(100, max(10, len(compare_data["commits"])))
                    )
                    login_by_sha = {
                        gc["sha"]: (gc.get("author") or {}).get("login")
                        for gc in gh_commits
                        if gc.get("sha") and (gc.get("author") or {}).get("login")
                    }
                    for cm in compare_data["commits"]:
                        if cm["sha"] in login_by_sha:
                            cm["author"] = {"login": login_by_sha[cm["sha"]]}
                            cm.pop("_local_identity", None)
                except GitHubError:
                    pass

        result["commits"] = [
            {
                "sha": c["sha"],
                "author": (c.get("author") or {}).get("login")
                or (c.get("commit", {}).get("author") or {}).get("name")
                or "unknown",
                "verified": bool((c.get("commit", {}).get("verification") or {}).get("verified", False)),
                "trusted": _is_commit_trusted(c, trusted_low),
                **_origin(c, trusted_low),
                "message": c.get("commit", {}).get("message", "").partition("\n")[0],
            }
            for c in compare_data.get("commits", [])
        ]
        result["total_commits"] = compare_data.get("total_commits", len(result["commits"]))

        if result["diff_source"] == "github-api" and len(compare_data.get("files", [])) >= 300:
            result["findings"].append(
                Finding(
                    "INFO",
                    "api-file-limit",
                    "<compare>",
                    None,
                    "GitHub Compare API returns at most 300 files. Use --local-git for complete diff.",
                ).to_dict()
            )

        changed = compare_data.get("files", [])
        missing = [f for f in changed if f.get("patch") is None]
        local = result["diff_source"].startswith("local-git")
        unchanged = sum(local and f.get("patch_exclusion") == "unchanged_rename" for f in missing)
        binary = sum(
            f.get("patch_exclusion") == "binary" if local else
            Path(f["filename"]).suffix.lower() in (BINARY_EXTENSIONS | MEDIA_EXTENSIONS)
            for f in missing
        )
        failed = len(missing) - binary - unchanged
        capped = result["diff_source"] == "github-api" and len(changed) >= 300
        result["coverage"] = dict(source=result["diff_source"], total_files=len(changed),
            scanned_files=len(changed)-len(missing), excluded_binary=binary, unchanged_renames=unchanged,
            failed_files=failed, truncated=capped, complete=not capped and failed == 0)
        if result["diff_source"] == "forgejo-api":
            result["coverage"]["complete"] = False
            result["findings"].append(Finding("INFO", "api-compare-partial", "<compare>", None,
                "Forgejo/Gitea API cannot confirm complete patches and ancestry. Retry with local Git.").to_dict())
        findings, urls, ips, doc_urls = analyze_compare_payload(compare_data, entry.trusted_authors)
        if compare_data.get("status") in ("diverged", "behind"):
            findings.append(
                Finding(
                    "HIGH",
                    "history-rewritten",
                    "<git-history>",
                    None,
                    f"Compare status is '{compare_data.get('status')}' — history may have been force-pushed/rewritten",
                )
            )
        if check_tarball and latest.get("assets"):
            findings.extend(
                check_source_archives(client, entry.repo, latest["sha"], latest["assets"], asset_cache=asset_cache)
            )
        if verify_attestations and latest.get("assets"):
            findings.extend(
                verify_release_attestations(client, entry.repo, latest["assets"], asset_cache=asset_cache)
            )

        _record_downloads(result, asset_cache)
        # Combine with any prior findings (e.g., repo-archived / tag-repointed)
        all_findings = result["findings"] + [f.to_dict() for f in findings]
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
        all_findings.sort(key=lambda x: sev_order.get(x["severity"], 9))
        result["findings"] = all_findings
        result["added_urls"] = urls
        result["added_doc_urls"] = doc_urls
        result["added_ips"] = ips

        raw_files_summary = [
            {
                "filename": f["filename"],
                "status": f.get("status"),
                **({"patch_exclusion": f["patch_exclusion"]} if result["diff_source"].startswith("local-git") and "patch_exclusion" in f else {}),
                **({"previous_filename": f["previous_filename"]} if f.get("previous_filename") else {}),
                "additions": f.get("additions", 0),
                "deletions": f.get("deletions", 0),
            }
            for f in compare_data.get("files", [])
        ]
        result["files_summary"] = annotate_and_sort_files(raw_files_summary, all_findings)
        if patches is not None:
            patches.update({
                f["filename"]: (
                    summarize_lockfile_patch(f["filename"], f["patch"]).rstrip("\n")
                    if is_lockfile(f["filename"])
                    else f["patch"]
                )
                for f in compare_data.get("files", [])
                if isinstance(f.get("patch"), str)
            })
        result["patch_text"] = build_unified_patch_text(compare_data, all_findings)

        if llm_cfg and llm_cfg.get("enabled"):
            finding_objs = [Finding(**f) for f in all_findings]
            result["llm_verdict"] = llm_summarize_diff(
                repo=entry.repo,
                old_ref=f"{entry.audited_tag or ''}@{entry.audited_sha[:8]}",
                new_ref=f"{latest['tag']}@{latest['sha'][:8]}",
                compare_data=compare_data,
                findings=finding_objs,
                model=llm_cfg["model"],
                base_url=llm_cfg["base_url"],
                api_key=llm_cfg.get("api_key"),
            )

    except (GitHubError, OSError, subprocess.SubprocessError) as exc:
        result["status"] = "ERROR"
        result["error"] = str(exc)

    if result["status"] == "UPDATE" and not any(a.get("hash_error") for a in latest["assets"]):
        result["review_id"] = _review_id(entry, latest)
    return result


def print_result(res: dict[str, Any], c: Color, full_diff: bool = False, config: Path | None = None) -> None:
    status = res["status"]
    badge_map = {
        "OK": c.green("[OK]"),
        "UPDATE": c.yellow("[UPDATE]"),
        "UNAUDITED": c.cyan("[UNAUDITED]"),
        "TAMPERED_TAG": c.red("[CRITICAL: TAG TAMPERED]"),
        "ERROR": c.red("[ERROR]"),
    }
    badge = badge_map.get(status, status)
    old_part = f"{res['audited_tag'] or '-'}@{(res['audited_sha'] or '-')[:8]}"
    new_part = f"{res['latest_tag'] or '-'}@{(res['latest_sha'] or '-')[:8]}"
    print(f"\n{badge} {c.bold(res['repo'])}  {old_part} -> {new_part}")

    if res.get("error"):
        print(f"  {c.red('Error:')} {res['error']}")
        return

    if cov := res.get("coverage"):
        print(f"  Coverage: {cov['scanned_files']}/{cov['total_files']} ({cov['source']}, complete={cov['complete']})")
    if res.get("compare_url"):
        print(f"  Compare: {res['compare_url']}")
    if res.get("published_at"):
        print(f"  Published: {res['published_at']}")

    commits = res.get("commits", [])
    files = res.get("files_summary", [])
    if commits or files:
        total_add = sum(f["additions"] for f in files)
        total_del = sum(f["deletions"] for f in files)
        print(
            f"  Scope: {res.get('total_commits', len(commits))} commit(s), "
            f"{len(files)} file(s) (+{total_add}/-{total_del})"
        )

    if commits:
        print(f"  {c.bold('Commits:')}")
        for cm in commits[:15]:
            state = cm.get("signature_status", "verified" if cm["verified"] else "unverified")
            sig = c.green(state) if state == "verified" else c.dim(state)
            print(f"    {cm['sha'][:8]} [{cm['author']}] ({sig}) {cm['message']}")
        if len(commits) > 15:
            print(f"    ... +{len(commits) - 15} more commit(s)")

    if files:
        print(f"  {c.bold('Changed files (risk-sorted):')}")
        for f in files[:25]:
            rinfo = f" [risk={f['risk_score']}]" if f.get("risk_score") else ""
            print(f"    {f['status']:8s} +{f['additions']:<4d} -{f['deletions']:<4d} {f['filename']}{rinfo}")
        if len(files) > 25:
            print(f"    ... +{len(files) - 25} more file(s)")

    findings = res.get("findings", [])
    if findings:
        print(f"  {c.bold('Red Flags / Findings:')}")
        for fd in findings:
            sev = fd["severity"]
            sev_txt = (
                c.red(f"[{sev}]") if sev in ("CRITICAL", "HIGH")
                else c.yellow(f"[{sev}]") if sev == "MEDIUM"
                else c.cyan(f"[{sev}]")
            )
            loc = f"{fd['file']}:{fd['line_num']}" if fd["line_num"] else fd["file"]
            print(f"    {sev_txt} {loc} — {fd['message']}")
            if fd.get("snippet"):
                print(f"      {c.dim(fd['snippet'])}")
    elif status == "UPDATE":
        print(f"  {c.green('No heuristic red flags triggered in diff.')}")

    if res.get("added_urls"):
        print(f"  {c.bold('New URLs in diff:')}")
        for u in res["added_urls"][:15]:
            print(f"    - {u}")
    if res.get("added_ips"):
        print(f"  {c.bold('New IPv4s in diff:')} {', '.join(res['added_ips'][:10])}")

    if res.get("assets") and status in ("UPDATE", "UNAUDITED"):
        print(f"  {c.bold('Release assets:')}")
        for a in res["assets"][:10]:
            dig = f" digest={a['digest']}" if a.get("digest") else ""
            if a.get("local_sha256"):
                dig += f" local={a['local_sha256']}"
            print(f"    - {a['name']} ({a['size']} bytes){dig}")

    if res.get("llm_verdict"):
        print(f"  {c.bold('LLM Triage:')}")
        for line in res["llm_verdict"].splitlines():
            print(f"    {line}")

    if full_diff and res.get("patch_text"):
        print(f"\n{c.bold('--- FULL PATCH ---')}")
        print(res["patch_text"])

    if config is not None and res.get("review_id"):
        command = [sys.argv[0]] if Path(sys.argv[0]).name == "gh-audit-mcp" else ["python3", "gh_audit.py"]
        if config != DEFAULT_CONFIG_PATH:
            command.extend(["-c", str(config)])
        command.extend(["approve", res["repo"], "--review", res["review_id"]])
        print(f"  {c.dim('Approve after review:')} {shlex.join(command)}")


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.config)
    if path.exists() and not args.force:
        print(f"{path} already exists (use --force to overwrite).", file=sys.stderr)
        return 1
    save_projects(path, [])
    print(f"Initialized empty config at {path}")
    return 0


def resolve_tracked_ref(client, entry, ref):
    if entry.track == f"branch:{ref}":
        return provider_for(entry.repo).branch(client, entry.repo, ref)
    return client.resolve_ref_sha(entry.repo, ref)


def resolve_track(client, repo, track):
    if track == "auto":
        metadata = client.get_repo_info(repo)
        try:
            client.get_json(f"/repos/{repo}/releases/latest")
            return "releases"
        except GitHubError as exc:
            if exc.status_code != 404:
                raise
        releases = client.get_json(f"/repos/{repo}/releases?per_page=10")
        if any(not r.get("draft") for r in releases):
            return "releases"
        if client.get_json(f"/repos/{repo}/tags?per_page=1"):
            return "tags"
        track = "branch:" + (metadata.get("default_branch") or "")
    if track in ("tags", "releases"):
        return track
    if track.startswith("branch:"):
        branch = track[7:]
        if (branch and not branch.startswith(("-", "/")) and not branch.endswith(("/", "."))
                and not any(x in branch for x in ("..", "//", "@{"))
                and not re.search(r"[\s\x00-\x1f\x7f~^:?*\[\\]", branch)
                and all(not part.startswith(".") and not part.endswith(".lock") for part in branch.split("/"))):
            return track
    raise ValueError("Expected auto, releases, tags or branch:<name>")


def save_if_unchanged(path, original, updated):
    if load_projects(path) != original:
        raise ValueError("Configuration changed. Reload and retry.")
    save_projects(path, updated)


def change_track(path, entries, entry, track, reset):
    if entry.track == track:
        return
    if entry.audited_sha and not reset:
        raise ValueError("Changing track clears the baseline. Use --reset-baseline to confirm.")
    changed = dataclasses.replace(entry, track=track, audited_sha=None, audited_tag=None,
                                  audited_at=None, audited_assets={})
    save_if_unchanged(path, entries, [changed if e is entry else e for e in entries])


def cmd_set_track(args, client):
    path = Path(args.config)
    entries = load_projects(path)
    name = normalize_repo_name(args.repo)
    entry = next((e for e in entries if e.repo.lower() == name.lower()), None)
    if entry is None:
        raise ValueError(f"{name} is not tracked")
    track = resolve_track(client, entry.repo, args.track)
    change_track(path, entries, entry, track, args.reset_baseline)
    print(f"{entry.repo} track={track}")
    return 0


def cmd_add(args: argparse.Namespace, client: GitHubClient) -> int:
    path = Path(args.config)
    entries = load_projects(path)
    try:
        repo_name = normalize_repo_name(args.repo)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if any(e.repo.lower() == repo_name.lower() for e in entries):
        print(f"{repo_name} is already tracked in {path}.", file=sys.stderr)
        return 1

    trusted = [x.strip() for x in (args.trust or "").split(",") if x.strip()]
    entry = ProjectEntry(
        repo=repo_name,
        track=resolve_track(client, repo_name, args.track),
        include_prereleases=args.prereleases,
        trusted_authors=trusted,
        notes=args.notes or "",
    )

    if args.tag:
        sha = resolve_tracked_ref(client, entry, args.tag)
        entry.audited_tag = args.tag
        entry.audited_sha = sha
        entry.audited_at = dt.datetime.now(dt.timezone.utc).isoformat()
        if not entry.track.startswith("branch:"):
            entry.audited_assets = client.get_release_assets_by_tag(entry.repo, args.tag)
        print(f"Added {entry.repo} pinned at audited {args.tag} ({sha[:12]})")
    elif args.baseline_latest:
        target = client.get_latest_target(entry)
        entry.audited_tag = target["tag"]
        entry.audited_sha = target["sha"]
        entry.audited_at = dt.datetime.now(dt.timezone.utc).isoformat()
        entry.audited_assets = pinned_assets(observe_assets(client, entry.repo, target.get("assets", [])))
        print(f"Added {entry.repo} pinned at current latest {target['tag']} ({target['sha'][:12]})")
    else:
        print(f"Added {entry.repo} track={entry.track} (unaudited — run `check` to inspect latest, then `approve`)")

    save_if_unchanged(path, entries, entries + [entry])
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    path = Path(args.config)
    entries = load_projects(path)
    try:
        repo_name = normalize_repo_name(args.repo)
    except ValueError:
        repo_name = args.repo
    kept = [e for e in entries if e.repo.lower() != repo_name.lower()]
    if len(kept) == len(entries):
        print(f"{repo_name} not found in {path}.", file=sys.stderr)
        return 1
    save_projects(path, kept)
    print(f"Removed {repo_name} from {path}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    path = Path(args.config)
    entries = load_projects(path)
    if not entries:
        print(f"No projects in {path}. Add one with: gh_audit.py add owner/repo")
        return 0
    print(f"{'REPO':35s} {'TRACK':12s} {'AUDITED TAG':16s} {'SHA':10s} {'AUDITED AT'}")
    print("-" * 95)
    for e in entries:
        sha = (e.audited_sha or "-")[:8]
        tag = e.audited_tag or "-"
        at = (e.audited_at or "-")[:19]
        print(f"{e.repo:35s} {e.track:12s} {tag:16s} {sha:10s} {at}")
    return 0


def _collect_commit_authors(
    client: GitHubClient,
    entry: ProjectEntry,
    new_sha: str,
    cached_commits: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Collect commit author logins from compare range (or recent commits for initial baseline)."""
    if cached_commits:
        return [cm["author"] for cm in cached_commits if cm.get("author")]
    try:
        if entry.audited_sha and entry.audited_sha != new_sha:
            raw_commits = client.compare(entry.repo, entry.audited_sha, new_sha).get("commits", [])
        else:
            raw_commits = client.get_recent_commits(entry.repo, new_sha, limit=10)
    except GitHubError as exc:
        print(f"Warning: could not fetch commit authors: {exc}", file=sys.stderr)
        return []
    authors: list[str] = []
    for cm in raw_commits:
        login = (cm.get("author") or {}).get("login") or (cm.get("commit", {}).get("author") or {}).get("name")
        if login:
            authors.append(login)
    return authors


def _approve_review(
    path: Path, entries: list[ProjectEntry], entry: ProjectEntry, client: GitHubClient,
    review_id: str, trust_authors: bool, *, tag: str | None = None, sha: str | None = None,
    commits: list[dict[str, Any]] | None = None,
) -> bool:
    """Revalidate the reviewed target before committing any trust changes."""
    latest = client.get_latest_target(entry)
    latest = dict(latest, assets=observe_assets(client, entry.repo, latest.get("assets", [])))
    if (any(a.get("hash_error") for a in latest["assets"]) or _review_id(entry, latest) != review_id
            or (tag is not None and tag != latest["tag"])
            or (sha is not None and sha != latest["sha"])):
        print("Review mismatch. Run check again and review the current target.", file=sys.stderr)
        return False

    if entry.audited_tag and entry.audited_sha and entry.track != f"branch:{entry.audited_tag}":
        if resolve_tracked_ref(client, entry, entry.audited_tag) != entry.audited_sha:
            print(
                "Previously audited tag moved (TAMPERED_TAG). "
                "Inspect via check; re-pin only via remove + add --tag after manual verification.",
                file=sys.stderr,
            )
            return False

    authors = list(entry.trusted_authors)
    if trust_authors:
        for login in _collect_commit_authors(client, entry, latest["sha"], commits):
            if login not in authors:
                authors.append(login)

    if load_projects(path) != entries:
        print("Configuration changed. Reload and run check again.", file=sys.stderr)
        return False
    approved = dataclasses.replace(
        entry, audited_tag=latest["tag"], audited_sha=latest["sha"],
        audited_at=dt.datetime.now(dt.timezone.utc).isoformat(),
        audited_assets=pinned_assets(latest["assets"]),
        trusted_authors=authors,
    )
    save_projects(path, [approved if item is entry else item for item in entries])
    # The dashboard and the project menu both hold references to this entry.
    entry.audited_tag = approved.audited_tag
    entry.audited_sha = approved.audited_sha
    entry.audited_at = approved.audited_at
    entry.audited_assets = approved.audited_assets
    entry.trusted_authors = approved.trusted_authors
    return True


def cmd_approve(args: argparse.Namespace, client: GitHubClient) -> int:
    path = Path(args.config)
    entries = load_projects(path)
    try:
        repo_name = normalize_repo_name(args.repo)
    except ValueError:
        repo_name = args.repo
    target_entry = next((e for e in entries if e.repo.lower() == repo_name.lower()), None)
    if not target_entry:
        print(f"{repo_name} not found in {path}.", file=sys.stderr)
        return 1

    if not _approve_review(path, entries, target_entry, client, args.review, args.trust_authors,
                           tag=args.tag, sha=args.sha):
        return 1
    print(f"Approved {target_entry.repo} -> {target_entry.audited_tag} @ {target_entry.audited_sha[:12]}")
    return 0


def _save_diff_bundle(out_dir: Path, res: dict[str, Any]) -> Path:
    """Save risk-sorted .patch and compact .report.json for an audited result."""
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_repo = res["repo"].replace("/", "__")
    old_s = (res.get("audited_sha") or "none")[:8]
    new_s = (res.get("latest_sha") or "head")[:8]
    stem = f"{safe_repo}__{old_s}..{new_s}"
    patch_file = out_dir / f"{stem}.patch"
    patch_file.write_text(res.get("patch_text") or "", encoding="utf-8")

    report_copy = dict(res)
    report_copy.pop("patch_text", None)
    report_file = out_dir / f"{stem}.report.json"
    report_file.write_text(json.dumps(report_copy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return patch_file


def _audit_entries_parallel(
    entries: list[ProjectEntry],
    client: GitHubClient,
    check_tarball: bool = False,
    llm_cfg: dict[str, Any] | None = None,
    git_cache: LocalGitCache | None = None,
    local_git: bool | str = False,
    verify_attestations: bool = False,
    jobs: int = 6,
) -> list[dict[str, Any]]:
    if len(entries) <= 1 or jobs <= 1:
        return [
            audit_project(
                client=client,
                entry=e,
                check_tarball=check_tarball,
                llm_cfg=llm_cfg,
                git_cache=git_cache,
                local_git=local_git,
                verify_attestations=verify_attestations,
            )
            for e in entries
        ]

    ordered: list[dict[str, Any] | None] = [None] * len(entries)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(jobs, len(entries))) as pool:
        future_map = {
            pool.submit(
                audit_project,
                client=client,
                entry=e,
                check_tarball=check_tarball,
                llm_cfg=llm_cfg,
                git_cache=git_cache,
                local_git=local_git,
                verify_attestations=verify_attestations,
            ): idx
            for idx, e in enumerate(entries)
        }
        for fut in concurrent.futures.as_completed(future_map):
            ordered[future_map[fut]] = fut.result()
    return [r for r in ordered if r is not None]


def cmd_check(args: argparse.Namespace, client: GitHubClient, c: Color) -> int:
    path = Path(args.config)
    if getattr(args, "target", None):
        if args.repo:
            raise ValueError("Choose either a one-off target or --repo for a tracked project")
        name = normalize_repo_name(args.target)
        entries = [ProjectEntry(name, track=resolve_track(client, name, "auto"))]
    else:
        entries = load_projects(path)
    if not entries:
        print(f"No projects in {path}. Add one with: gh_audit.py add owner/repo")
        return 1

    if args.repo:
        try:
            repo_name = normalize_repo_name(args.repo)
        except ValueError:
            repo_name = args.repo
        entries = [e for e in entries if e.repo.lower() == repo_name.lower()]
        if not entries:
            print(f"{repo_name} not found in {path}.", file=sys.stderr)
            return 1

    llm_cfg = None
    if args.llm:
        llm_cfg = resolve_llm_config(args.llm_base_url, args.llm_model)

    cache_dir = Path(args.git_cache_dir) if getattr(args, "git_cache_dir", None) else DEFAULT_GIT_CACHE_DIR
    git_cache = LocalGitCache(cache_dir=cache_dir)
    local_git = getattr(args, "local_git", "auto")
    verify_att = bool(getattr(args, "verify_attestations", False))
    jobs = max(1, int(getattr(args, "jobs", 6) or 6))

    results = _audit_entries_parallel(
        entries=entries,
        client=client,
        check_tarball=args.check_tarball,
        llm_cfg=llm_cfg,
        git_cache=git_cache,
        local_git=local_git,
        verify_attestations=verify_att,
        jobs=jobs,
    )

    saved_paths: dict[str, tuple[str, str]] = {}
    exit_code = 0
    for res in results:
        if res["status"] in ("TAMPERED_TAG", "ERROR"):
            exit_code = 2
        elif res["status"] in ("UPDATE", "UNAUDITED") and any(
            f["severity"] in ("CRITICAL", "HIGH") for f in res["findings"]
        ):
            exit_code = max(exit_code, 1)

        if args.save_diff and (res.get("patch_text") or res["status"] != "OK"):
            pfile = _save_diff_bundle(Path(args.save_diff), res)
            rfile = pfile.with_suffix(".report.json")
            saved_paths[res["repo"]] = (str(pfile), str(rfile))

    display_results = (
        [r for r in results if r["status"] != "OK"]
        if getattr(args, "only_actionable", False)
        else results
    )

    if args.json:
        cleaned = []
        for r in display_results:
            if args.save_diff and not args.full_diff:
                sev_counts: dict[str, int] = {}
                for fd in r.get("findings", []):
                    sev_counts[fd["severity"]] = sev_counts.get(fd["severity"], 0) + 1
                p_path, r_path = saved_paths.get(r["repo"], ("", ""))
                cleaned.append(
                    {
                        "repo": r["repo"],
                        "status": r["status"],
                        "audited_tag": r.get("audited_tag"),
                        "audited_sha": r.get("audited_sha"),
                        "latest_tag": r.get("latest_tag"),
                        "latest_sha": r.get("latest_sha"),
                        "review_id": r.get("review_id"),
                        "diff_source": r.get("diff_source"),
                        "coverage": r.get("coverage"),
                        "commits_count": len(r.get("commits", [])),
                        "files_count": len(r.get("files_summary", [])),
                        "findings_counts": sev_counts,
                        "patch_file": p_path or None,
                        "report_file": r_path or None,
                        "error": r.get("error"),
                    }
                )
            else:
                copy = dict(r)
                if not args.full_diff:
                    copy.pop("patch_text", None)
                cleaned.append(copy)
        print(json.dumps(cleaned, indent=2, ensure_ascii=False))
    else:
        if not display_results and getattr(args, "only_actionable", False):
            print(c.green(f"All {len(results)} tracked project(s) are up-to-date [OK]."))
        for res in display_results:
            print_result(res, c, full_diff=args.full_diff, config=None if getattr(args, "target", None) else path)

    return exit_code


# ---------------------------------------------------------------------------
# Interactive CLI Dashboard
# ---------------------------------------------------------------------------


def _format_status_cell(res: dict[str, Any] | None, c: Color) -> str:
    if res is None:
        return c.dim("не проверено")
    status = res["status"]
    findings = res.get("findings", [])
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")

    flag_parts: list[str] = []
    if crit:
        flag_parts.append(f"CRIT:{crit}")
    if high:
        flag_parts.append(f"HIGH:{high}")
    if med:
        flag_parts.append(f"MED:{med}")
    flag_str = f" ({','.join(flag_parts)})" if flag_parts else ""

    if status == "OK":
        return c.green("OK")
    if status == "TAMPERED_TAG":
        return c.red(f"TAMPERED_TAG{flag_str}")
    if status == "ERROR":
        err = (res.get("error") or "error")[:32]
        return c.red(f"ERROR: {err}")
    if status == "UNAUDITED":
        return c.cyan(f"UNAUDITED{flag_str}")
    if status == "UPDATE":
        files_cnt = len(res.get("files_summary", []))
        label = f"UPDATE {files_cnt}f{flag_str}"
        return c.red(label) if (crit or high) else c.yellow(label)
    return status


def _refresh_projects(
    entries: list[ProjectEntry],
    client: GitHubClient,
    cache: dict[str, dict[str, Any]],
    check_tarball: bool,
    llm_cfg: dict[str, Any] | None = None,
    git_cache: LocalGitCache | None = None,
    local_git: bool | str = False,
    verify_attestations: bool = False,
    jobs: int = 6,
) -> None:
    total = len(entries)
    if sys.stdout.isatty() and total:
        print(f"\rПроверяю {total} проект(ов)...".ljust(72), end="", flush=True)
    results = _audit_entries_parallel(
        entries=entries,
        client=client,
        check_tarball=check_tarball,
        llm_cfg=llm_cfg,
        git_cache=git_cache,
        local_git=local_git,
        verify_attestations=verify_attestations,
        jobs=jobs,
    )
    for res in results:
        cache[res["repo"].lower()] = res
    if sys.stdout.isatty() and total:
        print("\r" + " " * 72 + "\r", end="", flush=True)


def _render_dashboard(
    config_path: Path,
    entries: list[ProjectEntry],
    cache: dict[str, dict[str, Any]],
    client: GitHubClient,
    check_tarball: bool,
    c: Color,
) -> None:
    token_state = c.green("OK") if client.token else c.yellow("NONE (60 req/h)")
    tarball_state = c.green("ON") if check_tarball else c.dim("OFF")
    rate = f" | API left: {client.rate_remaining}" if client.rate_remaining else ""

    print("\n" + "=" * 100)
    print(f"{c.bold('gh-audit')} | Config: {config_path} | Token: {token_state}{rate} | Tarball check: {tarball_state}")
    print("=" * 100)

    if not entries:
        print("  Список проектов пуст. Нажми [a], чтобы добавить первый GitHub-проект.")
    else:
        print(f"{'#':>2s}  {'Проект':30s} {'Режим':9s} {'Проверено':21s} {'Последний':21s} {'Статус'}")
        print("-" * 100)
        for idx, entry in enumerate(entries, start=1):
            res = cache.get(entry.repo.lower())
            audited_str = f"{entry.audited_tag or '-'}@{(entry.audited_sha or '-')[:7]}"
            if res and res.get("latest_tag"):
                latest_str = f"{res['latest_tag']}@{(res.get('latest_sha') or '-')[:7]}"
            else:
                latest_str = "-"
            status_cell = _format_status_cell(res, c)
            print(
                f"{idx:>2d}  {entry.repo[:30]:30s} {entry.track[:9]:9s} "
                f"{audited_str[:21]:21s} {latest_str[:21]:21s} {status_cell}"
            )

    print("-" * 100)
    print(
        "Действия: [1..N] отчёт по проекту  [c] проверить все  [a] добавить  "
        "[p] approve  [d] удалить  [t] tarball  [q] выход"
    )


def _view_patch_interactive(patch_text: str) -> None:
    if not patch_text.strip():
        print("Патч пустой (или не получен от GitHub API).")
        return
    less_bin = shutil.which("less")
    if sys.stdout.isatty() and less_bin:
        try:
            subprocess.run([less_bin, "-R"], input=patch_text, text=True, check=False)
            return
        except OSError:
            pass
    print("\n--- FULL PATCH ---")
    print(patch_text)


def _approve_entry_interactive(
    config_path: Path,
    entries: list[ProjectEntry],
    entry: ProjectEntry,
    client: GitHubClient,
    cache: dict[str, dict[str, Any]],
    *,
    check_tarball: bool = False,
    llm_cfg: dict[str, Any] | None = None,
    git_cache: LocalGitCache | None = None,
    local_git: bool | str = False,
    verify_attestations: bool = False,
) -> None:
    key = entry.repo.lower()
    res = cache.get(key)
    if not res or not res.get("review_id") or res["status"] not in ("UPDATE", "UNAUDITED"):
        print("Нет результата для подтверждения. Сначала выполните проверку проекта.")
        return
    tag, sha = res["latest_tag"], res["latest_sha"]
    confirm = input(f"Подтвердить {entry.repo} -> {tag} @ {sha[:12]}? [y/N]: ").strip().lower()
    if confirm not in ("y", "yes", "д", "да"):
        print("Отменено.")
        return
    trust = input("Добавить авторов коммитов в trusted_authors? [y/N]: ").strip().lower()
    if _approve_review(config_path, entries, entry, client, res["review_id"],
                       trust in ("y", "yes", "д", "да"), tag=tag, sha=sha, commits=res["commits"]):
        print(f"Сохранено: {entry.repo} -> {tag} @ {sha[:12]}")
        cache[key] = audit_project(
            client=client,
            entry=entry,
            check_tarball=check_tarball,
            llm_cfg=llm_cfg,
            git_cache=git_cache,
            local_git=local_git,
            verify_attestations=verify_attestations,
        )
    else:
        cache.pop(key, None)


def _inspect_project_menu(
    config_path: Path,
    entries: list[ProjectEntry],
    entry: ProjectEntry,
    client: GitHubClient,
    cache: dict[str, dict[str, Any]],
    check_tarball: bool,
    llm_cfg: dict[str, Any] | None,
    c: Color,
    git_cache: LocalGitCache | None = None,
    local_git: bool | str = False,
    verify_attestations: bool = False,
) -> None:
    key = entry.repo.lower()
    while True:
        if key not in cache:
            print(f"Запрашиваю данные для {entry.repo}...")
            cache[key] = audit_project(
                client=client,
                entry=entry,
                check_tarball=check_tarball,
                llm_cfg=llm_cfg,
                git_cache=git_cache,
                local_git=local_git,
                verify_attestations=verify_attestations,
            )
        res = cache[key]
        print_result(res, c, full_diff=False)
        print(
            "\n  [d] полный diff  [s] сохранить .patch+.json  [t] проверить tarball+attestation  "
            "[g] полный local-git аудит  [l] LLM-анализ  [a] approve  [Enter/b] назад"
        )
        choice = input("  Выбор > ").strip().lower()
        if choice in ("", "b", "back", "q"):
            return
        if choice == "d":
            _view_patch_interactive(res.get("patch_text", ""))
        elif choice == "s":
            patch_text = res.get("patch_text", "")
            if not patch_text and res["status"] == "OK":
                print("  Нет патча для сохранения.")
                continue
            patch_file = _save_diff_bundle(config_path.parent / "diffs", res)
            print(f"  Сохранено: {patch_file}")
        elif choice == "t":
            print(f"  Перепроверяю {entry.repo} с анализом архивов и attestations...")
            cache[key] = audit_project(
                client=client,
                entry=entry,
                check_tarball=True,
                llm_cfg=llm_cfg,
                git_cache=git_cache,
                local_git=local_git,
                verify_attestations=True,
            )
        elif choice == "g":
            print(f"  Перепроверяю {entry.repo} через локальный git-кэш...")
            cache[key] = audit_project(
                client=client,
                entry=entry,
                check_tarball=check_tarball,
                llm_cfg=llm_cfg,
                git_cache=git_cache or LocalGitCache(),
                local_git=True,
                verify_attestations=verify_attestations,
            )
        elif choice == "l":
            active_llm = dict(llm_cfg) if llm_cfg else resolve_llm_config()
            print(f"  LLM endpoint: {active_llm['base_url']} | model: {active_llm['model']}")
            custom_url = input(f"  Base URL [{active_llm['base_url']}]: ").strip()
            if custom_url:
                active_llm["base_url"] = custom_url
            custom_model = input(f"  Модель [{active_llm['model']}]: ").strip()
            if custom_model:
                active_llm["model"] = custom_model
            print(f"  Запрашиваю LLM-аудит ({active_llm['model']})...")
            cache[key] = audit_project(
                client=client,
                entry=entry,
                check_tarball=check_tarball,
                llm_cfg=active_llm,
                git_cache=git_cache,
                local_git=local_git,
                verify_attestations=verify_attestations,
            )
        elif choice == "a":
            _approve_entry_interactive(
                config_path,
                entries,
                entry,
                client,
                cache,
                check_tarball=check_tarball,
                llm_cfg=llm_cfg,
                git_cache=git_cache,
                local_git=local_git,
                verify_attestations=verify_attestations,
            )
        else:
            print("  Неизвестная команда.")


def _add_project_wizard(
    config_path: Path,
    entries: list[ProjectEntry],
    client: GitHubClient,
    cache: dict[str, dict[str, Any]],
    check_tarball: bool,
) -> None:
    raw_repo = input("Проект (owner/repo или URL): ").strip()
    if not raw_repo:
        print("Отменено.")
        return
    try:
        repo_name = normalize_repo_name(raw_repo)
    except ValueError as exc:
        print(f"Ошибка: {exc}")
        return

    if any(e.repo.lower() == repo_name.lower() for e in entries):
        print(f"{repo_name} уже есть в списке.")
        return

    print("Режим отслеживания: [0] auto (по умолч.)  [1] releases  [2] tags  [3] branch:<name>")
    track_choice = input("Режим [0]: ").strip()
    if track_choice in ("", "0", "auto"):
        try:
            track = resolve_track(client, repo_name, "auto")
            print(f"Выбран режим {track}")
        except (GitHubError, ValueError) as exc:
            print(f"Ошибка: {exc}")
            return
    elif track_choice == "2":
        track = "tags"
    elif track_choice == "3":
        branch = input("Имя ветки [main]: ").strip() or "main"
        track = f"branch:{branch}"
    elif track_choice.startswith("branch:"):
        track = track_choice
    else:
        track = "releases"

    print(
        "Базовая точка:\n"
        "  [1] Пока не проверен (увидеть последний релиз и проверить руками)\n"
        "  [2] Указать уже проверенный тег/ветку\n"
        "  [3] Зафиксировать текущий последний релиз как проверенный"
    )
    base_choice = input("Выбор [1]: ").strip() or "1"

    trust_raw = input("Trusted authors (логины через запятую, Enter пропустить): ").strip()
    trusted = [x.strip() for x in trust_raw.split(",") if x.strip()]
    notes = input("Заметка (Enter пропустить): ").strip()

    entry = ProjectEntry(repo=repo_name, track=track, trusted_authors=trusted, notes=notes)

    try:
        if base_choice == "2":
            ref = input("Проверенный тег/ветка: ").strip()
            if not ref:
                print("Тег не указан, отмена.")
                return
            sha = resolve_tracked_ref(client, entry, ref)
            entry.audited_tag = ref
            entry.audited_sha = sha
            entry.audited_at = dt.datetime.now(dt.timezone.utc).isoformat()
            if not entry.track.startswith("branch:"):
                entry.audited_assets = client.get_release_assets_by_tag(repo_name, ref)
        elif base_choice == "3":
            latest = client.get_latest_target(entry)
            entry.audited_tag = latest["tag"]
            entry.audited_sha = latest["sha"]
            entry.audited_at = dt.datetime.now(dt.timezone.utc).isoformat()
            entry.audited_assets = pinned_assets(observe_assets(client, entry.repo, latest.get("assets", [])))
    except GitHubError as exc:
        print(f"Ошибка GitHub API: {exc}")
        return

    entries.append(entry)
    save_projects(config_path, entries)
    print(f"Добавлен {entry.repo}.")
    cache[entry.repo.lower()] = audit_project(client=client, entry=entry, check_tarball=check_tarball)


def run_interactive(args: argparse.Namespace, client: GitHubClient, c: Color) -> int:
    config_path = Path(args.config)
    if not config_path.exists():
        save_projects(config_path, [])

    entries = load_projects(config_path)
    cache: dict[str, dict[str, Any]] = {}
    check_tarball = bool(getattr(args, "check_tarball", False))
    local_git = getattr(args, "local_git", "auto")
    verify_att = bool(getattr(args, "verify_attestations", False))
    jobs = max(1, int(getattr(args, "jobs", 6) or 6))
    cache_dir = Path(args.git_cache_dir) if getattr(args, "git_cache_dir", None) else DEFAULT_GIT_CACHE_DIR
    git_cache = LocalGitCache(cache_dir=cache_dir)
    llm_cfg = None
    if getattr(args, "llm", False):
        llm_cfg = resolve_llm_config(args.llm_base_url, args.llm_model)

    if entries and not getattr(args, "no_check", False):
        _refresh_projects(
            entries,
            client,
            cache,
            check_tarball=check_tarball,
            llm_cfg=llm_cfg,
            git_cache=git_cache,
            local_git=local_git,
            verify_attestations=verify_att,
            jobs=jobs,
        )

    while True:
        _render_dashboard(config_path, entries, cache, client, check_tarball, c)
        try:
            cmd = input("Команда > ").strip()
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print("\nВыход.")
            return 0

        if not cmd:
            continue
        low = cmd.lower()

        if low in ("q", "quit", "exit"):
            return 0
        if low == "c":
            if not entries:
                print("Список проектов пуст.")
                continue
            _refresh_projects(
                entries,
                client,
                cache,
                check_tarball=check_tarball,
                llm_cfg=llm_cfg,
                git_cache=git_cache,
                local_git=local_git,
                verify_attestations=verify_att,
                jobs=jobs,
            )
            continue
        if low == "t":
            check_tarball = not check_tarball
            print(f"Проверка архивов (--check-tarball): {'ON' if check_tarball else 'OFF'}")
            continue
        if low == "a":
            try:
                _add_project_wizard(config_path, entries, client, cache, check_tarball)
            except KeyboardInterrupt:
                print("\nОтменено.")
            continue
        if low == "p":
            if not entries:
                print("Список проектов пуст.")
                continue
            raw_idx = input(f"Номер проекта для approve (1..{len(entries)}): ").strip()
            if raw_idx.isdigit() and 1 <= int(raw_idx) <= len(entries):
                try:
                    _approve_entry_interactive(
                        config_path,
                        entries,
                        entries[int(raw_idx) - 1],
                        client,
                        cache,
                        check_tarball=check_tarball,
                        llm_cfg=llm_cfg,
                        git_cache=git_cache,
                        local_git=local_git,
                        verify_attestations=verify_att,
                    )
                except GitHubError as exc:
                    print(f"Ошибка GitHub API: {exc}")
            else:
                print("Неверный номер.")
            continue
        if low == "d":
            if not entries:
                print("Список проектов пуст.")
                continue
            raw_idx = input(f"Номер проекта для удаления (1..{len(entries)}): ").strip()
            if raw_idx.isdigit() and 1 <= int(raw_idx) <= len(entries):
                victim = entries[int(raw_idx) - 1]
                ans = input(f"Удалить {victim.repo}? [y/N]: ").strip().lower()
                if ans in ("y", "yes", "д", "да"):
                    entries.pop(int(raw_idx) - 1)
                    cache.pop(victim.repo.lower(), None)
                    save_projects(config_path, entries)
                    print(f"Удалён {victim.repo}.")
            else:
                print("Неверный номер.")
            continue
        if cmd.isdigit() and 1 <= int(cmd) <= len(entries):
            try:
                _inspect_project_menu(
                    config_path=config_path,
                    entries=entries,
                    entry=entries[int(cmd) - 1],
                    client=client,
                    cache=cache,
                    check_tarball=check_tarball,
                    llm_cfg=llm_cfg,
                    c=c,
                    git_cache=git_cache,
                    local_git=local_git,
                    verify_attestations=verify_att,
                )
            except KeyboardInterrupt:
                print("\nВозврат в меню.")
            continue

        print("Неизвестная команда. Введи номер проекта (1..N) или букву действия (c/a/p/d/t/q).")


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gh_audit.py",
        description="Audit GitHub, Forgejo and Gitea release diffs from your verified commit SHA to latest release. "
        "Run without subcommands for interactive CLI dashboard.",
    )
    parser.add_argument("-c", "--config", default=str(DEFAULT_CONFIG_PATH), help="Path to projects.json")
    parser.add_argument("--token", default=None, help="GitHub PAT (defaults to GITHUB_TOKEN / GH_TOKEN / `gh auth token`)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--no-check", action="store_true", help="Interactive mode: skip auto-checking GitHub on startup")
    parser.add_argument("--check-tarball", action="store_true", help="Interactive mode: enable tarball vs git tree check")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--local-git", action="store_true", default="auto", help="Force local Git")
    source.add_argument("--api-only", dest="local_git", action="store_false", help="Disable Git fallback")
    parser.add_argument("--git-cache-dir", default=None, help="Directory for local bare git cache")
    parser.add_argument("--verify-attestations", action="store_true", help="Verify release assets via `gh attestation verify`")
    parser.add_argument("--jobs", type=int, default=6, help="Max parallel repo checks (default: 6)")
    parser.add_argument("--llm", action="store_true", help="Interactive mode: enable LLM diff triage")
    parser.add_argument("--llm-base-url", default=None, help="OpenAI-compatible base URL (auto-detects local llama.cpp/Ollama)")
    parser.add_argument("--llm-model", default=None, help="LLM model name")

    sub = parser.add_subparsers(dest="command", required=False)

    demo = sub.add_parser("demo", help="Run the offline demonstration on synthetic release data")
    demo.add_argument("--json", action="store_true")
    p_init = sub.add_parser("init", help="Create empty projects.json")
    p_init.add_argument("--force", action="store_true")

    p_add = sub.add_parser("add", help="Track owner/repo or a GitHub, Forgejo or Gitea URL")
    p_add.add_argument("repo", help="owner/repo")
    p_add.add_argument("--tag", default=None, help="Already-audited tag/ref to pin as baseline")
    p_add.add_argument("--baseline-latest", action="store_true", help="Pin current latest release as audited baseline")
    p_add.add_argument("--track", default="auto", help="auto (default), releases, tags, or branch:<name>")
    p_add.add_argument("--prereleases", action="store_true", help="Include prereleases when tracking releases")
    p_add.add_argument("--trust", default="", help="Comma-separated trusted GitHub author logins")
    p_add.add_argument("--notes", default="", help="Optional notes")

    p_track = sub.add_parser("set-track", help="Change tracking mode")
    p_track.add_argument("repo")
    p_track.add_argument("track")
    p_track.add_argument("--reset-baseline", action="store_true")

    p_rm = sub.add_parser("remove", help="Remove a repo from projects.json")
    p_rm.add_argument("repo")

    sub.add_parser("list", help="List tracked repos and their audited state")

    p_agent = sub.add_parser("agent", help="Run an agent tool and emit JSON")
    p_agent.add_argument("tool", nargs="?", default="help", help="Tool name or help")
    p_agent.add_argument("arguments", nargs="?", default="{}", help="JSON object of arguments")
    p_mcp = sub.add_parser("mcp", help="Serve the agent tools over MCP stdio")
    p_mcp.add_argument("--profile", choices=("full", "compact"), default="full",
                       help="Expose all review tools (full) or a focused subset (compact)")
    p_mcp.add_argument("--allow-management", action="store_true", help="Enable project management")
    p_mcp.add_argument("--allow-approve", action="store_true", help="Enable interactive approval and trust tools")

    p_app = sub.add_parser("approve", help="Mark a release/tag/sha as audited")
    p_app.add_argument("repo", help="owner/repo")
    p_app.add_argument("--review", required=True, help="Review ID printed by check")
    p_app.add_argument("--tag", default=None, help="Also require this exact tag or branch")
    p_app.add_argument("--sha", default=None, help="Also require this full commit SHA")
    p_app.add_argument("--trust-authors", action="store_true", help="Add commit authors in range to trusted_authors")

    p_chk = sub.add_parser("check", help="Check repos for updates, tag tampering, and suspicious code diffs")
    p_chk.add_argument("target", nargs="?", help="Check owner/repo once without saving a baseline")
    p_chk.add_argument("--repo", default=None, help="Check only a single owner/repo")
    p_chk.add_argument("--only-actionable", action="store_true", help="Hide up-to-date [OK] repos from output")
    p_chk.add_argument("--full-diff", action="store_true", help="Print full unified diff")
    p_chk.add_argument("--save-diff", default=None, help="Directory to save .patch and .report.json files")
    p_chk.add_argument("--check-tarball", action="store_true", help="Compare release archive file list vs git tag tree")
    source = p_chk.add_mutually_exclusive_group()
    source.add_argument("--local-git", action="store_true", default="auto", help="Force local Git")
    source.add_argument("--api-only", dest="local_git", action="store_false", help="Disable Git fallback")
    p_chk.add_argument("--git-cache-dir", default=None, help="Directory for local bare git cache")
    p_chk.add_argument("--verify-attestations", action="store_true", help="Verify release assets via `gh attestation verify`")
    p_chk.add_argument("--jobs", type=int, default=6, help="Max parallel repo checks (default: 6)")
    p_chk.add_argument("--json", action="store_true", help="Output JSON report")
    p_chk.add_argument("--llm", action="store_true", help="Summarize and triage diff via OpenAI-compatible LLM")
    p_chk.add_argument("--llm-base-url", default=None, help="OpenAI-compatible base URL (auto-detects local llama.cpp/Ollama)")
    p_chk.add_argument("--llm-model", default=None, help="LLM model name")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    use_color = sys.stdout.isatty() and not args.no_color
    c = Color(use_color)

    if args.command == "demo":
        from gh_launch import demo
        return demo(args.json)
    if args.command == "init":
        return cmd_init(args)
    if args.command == "remove":
        return cmd_remove(args)
    if args.command == "list":
        return cmd_list(args)

    if args.command in ("agent", "mcp"):
        from gh_agent import run
        return run(args)

    token = resolve_github_token(args.token)
    client = GitHubClient(token=token)

    if not args.command:
        return run_interactive(args, client, c)

    try:
        if args.command == "add":
            return cmd_add(args, client)
        if args.command == "set-track":
            return cmd_set_track(args, client)
        if args.command == "approve":
            return cmd_approve(args, client)
        if args.command == "check":
            return cmd_check(args, client, c)
    except (GitHubError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
