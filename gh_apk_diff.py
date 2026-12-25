"""Lightweight source-to-APK comparison using pure-Python DEX parsing.

No APK code is executed and no decompiler is required.
"""
from __future__ import annotations

import json
import re
import struct
import subprocess
import urllib.parse
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

import gh_android_libs
import gh_dex

MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_STRINGS_PER_DEX = 250_000

BOILERPLATE_HOSTS = frozenset({
    "schemas.android.com",
    "developer.android.com",
    "d.android.com",
    "www.w3.org",
    "ns.adobe.com",
    "example.com",
    "schemas.xmlsoap.org",
    "apache.org",
    "www.apache.org",
    "xmlpull.org",
})

RUNTIME_PREFIXES = (
    "java.", "javax.", "android.", "androidx.", "kotlin.", "kotlinx.",
    "dalvik.", "sun.", "com.sun.", "org.w3c.", "org.xml.", "org.xmlpull.",
    "org.json.", "org.apache.", "org.intellij.", "org.jetbrains.",
    "de.robv.android.xposed.", "io.github.libxposed.",
    "com.google.android.", "com.google.gson.", "com.google.common.",
    "okhttp3.", "okio.", "junit.", "org.junit.",
    "org.bouncycastle.jsse.",
)
OBFUSCATED_PKG_RE = re.compile(r"^[a-z][0-9]?$")

# Common Maven groupId -> Java package prefixes that don't match literally.
KNOWN_GROUP_ALIASES = {
    "com.squareup.okhttp3": ("okhttp3",),
    "com.squareup.okio": ("okio",),
    "com.github.reandroid": ("com.reandroid",),
    "com.google.code.gson": ("com.google.gson",),
    "com.android.tools.build": ("com.android.apksig", "com.android.tools"),
    "ir.huri": ("ir.huri", "ir.huri.jcal"),
    "org.lsposed.hiddenapibypass": ("org.lsposed.hiddenapibypass",),
}

URL_RE = re.compile(r"https?://[^\s'\"`<>)\]\x00-\x1f]+")
PKG_DECL_RE = re.compile(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)")
CLASS_DESC_RE = re.compile(r"^L([a-zA-Z0-9_]+(?:/[a-zA-Z0-9_$]+)+);$")
DEX_FILE_RE = re.compile(r"^classes\d*\.dex$")
SOURCE_SUFFIXES = {".java", ".kt", ".kts", ".xml", ".gradle", ".properties", ".json"}


def parse_dex_strings_and_types(data: bytes, max_strings: int = MAX_STRINGS_PER_DEX) -> tuple[list[str], list[str]]:
    """Extract string table entries and type descriptors from a raw DEX buffer."""
    if len(data) < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        raise ValueError("Not a valid DEX file")
    string_ids_size, string_ids_off = struct.unpack_from("<II", data, 0x38)
    type_ids_size, type_ids_off = struct.unpack_from("<II", data, 0x40)
    if string_ids_size > max_strings:
        string_ids_size = max_strings
    if string_ids_off + string_ids_size * 4 > len(data):
        raise ValueError("Truncated DEX string_ids table")

    strings: list[str] = []
    data_len = len(data)
    for i in range(string_ids_size):
        (str_off,) = struct.unpack_from("<I", data, string_ids_off + i * 4)
        if str_off >= data_len:
            strings.append("")
            continue
        try:
            _, pos = gh_dex.uleb(data, str_off)
        except ValueError:
            strings.append("")
            continue
        end = data.find(b"\x00", pos)
        if end < 0:
            strings.append("")
            continue
        strings.append(data[pos:end].decode("utf-8", errors="ignore"))

    types: list[str] = []
    if type_ids_off + type_ids_size * 4 <= data_len:
        for i in range(type_ids_size):
            (desc_idx,) = struct.unpack_from("<I", data, type_ids_off + i * 4)
            if 0 <= desc_idx < len(strings):
                types.append(strings[desc_idx])
    return strings, types


def _valid_host(url: str) -> tuple[str, str] | None:
    cleaned = url.rstrip(".,;:")
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    if not host or "." not in host or any(c in host for c in ("{", "}", "\\", "%", " ")):
        return None
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return None
    return host, cleaned


def _pkg_prefix(dotted: str, depth: int = 3) -> str:
    parts = dotted.split(".")
    if len(parts) <= 1:
        return dotted
    return ".".join(parts[: min(depth, len(parts) - 1)])


def extract_apk_facts(apk_path: Path, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    """Extract DEX URLs, hosts, class package prefixes, and manifest facts from an APK."""
    dex_files: list[str] = []
    hosts: Counter[str] = Counter()
    urls: list[str] = []
    seen_urls: set[str] = set()
    prefixes: Counter[str] = Counter()
    class_names: set[str] = set()
    type_names = {}
    skipped_dex = 0
    definitions, sites, gaps = set(), [], []
    missing_sites = set()

    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if not DEX_FILE_RE.match(info.filename):
                continue
            if info.file_size > MAX_DEX_BYTES:
                skipped_dex += 1
                continue
            dex_files.append(info.filename)
            raw = zf.read(info)
            strings, types = parse_dex_strings_and_types(raw)
            if not types:
                skipped_dex += 1
            targets = {}
            for idx, s in enumerate(strings):
                if "http://" in s or "https://" in s:
                    for m in URL_RE.findall(s):
                        vh = _valid_host(m)
                        if not vh:
                            continue
                        host, cleaned = vh
                        hosts[host] += 1
                        targets.setdefault(idx, set()).add(host)
                        if cleaned not in seen_urls and len(urls) < 200:
                            seen_urls.add(cleaned)
                            urls.append(cleaned)
            defined, locations, errors = gh_dex.inspect(raw, strings, targets, info.filename)
            definitions.update(defined)
            gaps.extend(dict(dex=info.filename, reason=e) for e in errors)
            located = set()
            for site in locations:
                idx = site["string_index"]
                if len(sites) + len(targets[idx]) > 1000:
                    gaps.append(dict(dex=info.filename, reason="apk_site_limit"))
                    break
                for host in sorted(targets[idx]):
                    context = "url_literal"
                    if site["consumer"]:
                        context = "url_api_argument"
                    elif site["owner"].rsplit(".", 1)[-1].lower() == "license":
                        context = "license_hint"
                    elif re.search(r"(?i)\b(?:error|exception|unsupported|not supported|please|not yet supported)\b",
                                   strings[idx][:1024]):
                        context = "diagnostic_hint"
                    elif re.search(r"(?i)\b(?:documentation|see also|refer to)\b", strings[idx][:1024]):
                        context = "documentation_hint"
                    sites.append(dict(site, host=host, context=context))
                    located.add(idx)
            for idx in targets.keys() - located:
                missing_sites.update(targets[idx])
            for desc in types:
                m = CLASS_DESC_RE.match(desc)
                if not m:
                    continue
                dotted = m.group(1).replace("/", ".")
                class_names.add(dotted.split("$", 1)[0])
                prefix = _pkg_prefix(dotted, depth=3)
                if prefix:
                    prefixes[prefix] += 1
                    type_names.setdefault(prefix, set()).add(dotted)

    meta = metadata or {}
    manifest = meta.get("android_manifest") or {}
    components = manifest.get("components") or {}
    exported = sorted(
        key for key, info in components.items()
        if isinstance(info, dict) and info.get("exported") is True
    )
    selected = dict(prefixes.most_common(10000))
    return {
        "dex_files": sorted(dex_files),
        "skipped_dex": skipped_dex,
        "definitions": sorted(definitions),
        "host_sites": sites,
        "unlocated_hosts": sorted(missing_sites),
        "dex_gaps": gaps,
        "type_names": {p: sorted(type_names[p]) for p in selected},
        "omitted_prefixes": len(prefixes) - len(selected),
        "manifest_details_read": "android_manifest" in meta,
        "package": meta.get("package"),
        "permissions": sorted(meta.get("permissions") or []),
        "exported_components": exported,
        "hosts": sorted(hosts.keys()),
        "host_counts": dict(hosts.most_common(100)),
        "urls": urls,
        "package_prefixes": selected,
        "class_count": len(class_names),
    }


def _git_ls_tree(repo_dir: Path, sha: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "ls-tree", "-r", "--name-only", sha],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if proc.returncode != 0:
        return []
    return [line for line in proc.stdout.splitlines() if line]


def _git_show(repo_dir: Path, sha: str, path: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "show", f"{sha}:{path}"],
        capture_output=True, check=False, timeout=15,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="ignore")


def source_facts_from_git(repo_dir: Path, sha: str, max_bytes: int = MAX_SOURCE_BYTES, *,
                          dependencies=(), query_maven=False, query_transitive=False) -> dict[str, Any]:
    """Scan pinned source files in a local bare git cache for packages, hosts, and manifest permissions."""
    paths = _git_ls_tree(repo_dir, sha)
    packages: set[str] = set()
    hosts: set[str] = set()
    manifest_perms: set[str] = set()
    exported = set()
    source_classes: set[str] = set()
    libraries = set()
    used_bytes = 0
    scanned = 0
    incomplete = False

    for path in paths:
        if used_bytes >= max_bytes:
            incomplete = True
            break
        suffix = Path(path).suffix.lower()
        if suffix not in SOURCE_SUFFIXES:
            continue
        # Exclude unit tests so test URLs don't hide unexpected APK hosts.
        if re.search(r"(^|/)(tests?|androidTest|__tests__)/", path):
            continue
        content = _git_show(repo_dir, sha, path)
        if content is None:
            incomplete = True
            continue
        used_bytes += len(content.encode("utf-8", errors="ignore"))
        scanned += 1
        if suffix in {".java", ".kt"}:
            m = PKG_DECL_RE.search(content)
            if m:
                pkg = m.group(1)
                packages.add(pkg)
                source_classes.add(f"{pkg}.{Path(path).stem}")
        if Path(path).name in ("build.gradle", "build.gradle.kts"):
            libraries.update(gh_android_libs.local_files(path, content))
        if path.endswith("AndroidManifest.xml"):
            try:
                perms, components = gh_android_libs.manifest_facts(content)
                manifest_perms.update(perms)
                exported.update(components)
            except (ValueError, ET.ParseError):
                incomplete = True
        if "http://" in content or "https://" in content:
            for u in URL_RE.findall(content):
                vh = _valid_host(u)
                if vh:
                    hosts.add(vh[0])

    return {
        "scanned_files": scanned,
        "incomplete": incomplete,
        "libraries": gh_android_libs.inventory(repo_dir, sha, libraries, dependencies, query_maven, query_transitive),
        "source_packages": sorted(packages),
        "source_hosts": sorted(hosts),
        "manifest_permissions": sorted(manifest_perms),
        "manifest_exports": sorted(exported),
        "source_classes": sorted(source_classes),
    }


def _dep_prefixes(declared_deps: list[str], app_package: str | None) -> tuple[str, ...]:
    prefixes = list(RUNTIME_PREFIXES)
    if app_package:
        prefixes.append(app_package + ".")
    for coord in declared_deps:
        group = coord.split(":", 1)[0].strip().lower()
        if not group:
            continue
        prefixes.append(group + ".")
        for alias in KNOWN_GROUP_ALIASES.get(group, ()):
            prefixes.append(alias + ".")
    return tuple(dict.fromkeys(prefixes))


def _matches_prefix(pkg: str, prefixes: tuple[str, ...]) -> bool:
    dotted = pkg + "."
    for p in prefixes:
        norm = p if p.endswith(".") else p + "."
        if dotted.startswith(norm) or norm.startswith(dotted):
            return True
    return False


def _generated_origin(name, classes, namespaces):
    parent, suffix, number = name.rpartition("$$ExternalSyntheticLambda")
    if suffix and re.fullmatch(r"[0-9]+", number) and parent in classes:
        return "lambda", [classes[parent]]
    package, _, short = name.rpartition(".")
    if re.fullmatch(r"R(?:\$[a-z][a-z0-9_]*)?", short) and package in namespaces:
        return "resource", namespaces[package]
    if name == "com.android.tools.r8.RecordTag":
        return "record", ["D8/R8"]
    return None


def compare_apk_to_source(
    apk_facts: dict[str, Any],
    source_facts: dict[str, Any],
    declared_deps: list[str] | None = None,
) -> dict[str, Any]:
    """Compare extracted APK facts against pinned source facts and bucket unexplained items."""
    src_pkgs = tuple(source_facts.get("source_packages") or ())
    src_hosts = set(source_facts.get("source_hosts") or ())
    src_perms = set(source_facts.get("manifest_permissions") or ())
    src_classes = set(source_facts.get("source_classes") or ())
    dep_prefs = _dep_prefixes(list(declared_deps or ()), apk_facts.get("package"))

    hosts_match, hosts_boilerplate, hosts_unexplained = [], [], []
    for host in apk_facts.get("hosts") or ():
        if host in src_hosts:
            hosts_match.append(host)
        elif host in BOILERPLATE_HOSTS:
            hosts_boilerplate.append(host)
        else:
            hosts_unexplained.append(host)

    libs = source_facts.get("libraries", {})
    classes = libs.get("classes", {})
    definitions = set(apk_facts.get("definitions", []))
    generated, references = [], []
    host_sites = []
    for site in apk_facts.get("host_sites", []):
        owner, host = site["owner"], site["host"]
        host_sites.append(dict(site, class_library=classes.get(owner),
                               literal_libraries=libs.get("host_classes", {}).get((owner, host), [])))
    matched_types, matched_permissions = [], []
    pkg_source, pkg_dep, pkg_obfuscated, pkg_unexplained = [], [], [], []
    for prefix, count in sorted((apk_facts.get("package_prefixes") or {}).items(), key=lambda kv: (-kv[1], kv[0])):
        if _matches_prefix(prefix, src_pkgs):
            pkg_source.append({"prefix": prefix, "types": count})
        elif _matches_prefix(prefix, dep_prefs):
            pkg_dep.append({"prefix": prefix, "types": count})
        elif OBFUSCATED_PKG_RE.fullmatch(prefix):
            pkg_obfuscated.append({"prefix": prefix, "types": count})
        else:
            names = apk_facts.get("type_names", {}).get(prefix, [])
            matches = Counter(classes[n] for n in names if n in classes)
            if matches:
                matched_types.append(dict(prefix=prefix, matched_names=sum(matches.values()),
                                          total_names=len(names), libraries=dict(matches)))
            unknown = []
            for name in names:
                if name in classes:
                    continue
                hint = _generated_origin(name, classes, libs.get("namespaces", {}))
                if hint and name in definitions:
                    generated.append(dict(name=name, kind=hint[0], libraries=hint[1]))
                elif ("definitions" in apk_facts and not apk_facts.get("dex_gaps")
                      and not apk_facts.get("skipped_dex") and name not in definitions):
                    references.append(name)
                else:
                    unknown.append(name)
            if unknown or not names:
                pkg_unexplained.append(dict(prefix=prefix, types=count, unknown_names=len(unknown),
                                            examples=unknown[:5]))

    perms_match, perms_unexplained = [], []
    for perm in apk_facts.get("permissions") or ():
        if perm in src_perms or perm.endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"):
            perms_match.append(perm)
        elif perm in libs.get("permissions", {}):
            matched_permissions.append(dict(permission=perm, libraries=libs["permissions"][perm]))
        else:
            perms_unexplained.append(perm)

    comp_match, comp_unexplained, comp_library, comp_namespace = [], [], [], []
    exports = set(source_facts.get("manifest_exports", []))
    app = apk_facts.get("package") or ""
    for comp in apk_facts.get("exported_components") or ():
        key = comp.split("@", 1)[0]
        kind, _, cls_name = key.partition(":")
        relative = kind + ":" + cls_name[len(app):] if app and cls_name.startswith(app + ".") else key
        if key in exports or relative in exports or ("manifest_exports" not in source_facts and cls_name in src_classes):
            comp_match.append(comp)
        elif key in libs.get("components", {}):
            comp_library.append(dict(component=comp, libraries=libs["components"][key]))
        else:
            if _matches_prefix(cls_name, dep_prefs):
                comp_namespace.append(comp)
            comp_unexplained.append(comp)

    status = "clean"
    partial = (bool(source_facts.get("incomplete")) or bool(apk_facts.get("skipped_dex"))
               or bool(libs.get("coverage", {}).get("errors")) or bool(apk_facts.get("omitted_prefixes"))
               or apk_facts.get("manifest_details_read") is False or not apk_facts.get("dex_files")
               or not source_facts.get("scanned_files"))
    partial = partial or bool(apk_facts.get("dex_gaps"))
    if generated or references or partial or hosts_unexplained or perms_unexplained or comp_unexplained:
        status = "review"
    if pkg_unexplained:
        status = "unexplained" if not (status == "review") else "review"

    return {
        "status": status,
        "library_coverage": libs.get("coverage", {}),
        "dex_gaps": apk_facts.get("dex_gaps", []),
        "partial": partial,
        "summary": {
            "skipped_dex": apk_facts.get("skipped_dex", 0),
            "omitted_prefixes": apk_facts.get("omitted_prefixes", 0),
            "library_prefixes_with_matches": len(matched_types),
            "library_permissions": len(matched_permissions),
            "dex_files": len(apk_facts.get("dex_files") or []),
            "source_files_scanned": source_facts.get("scanned_files", 0),
            "generated_candidates": len(generated),
            "reference_only": len(references),
            "defined_classes": len(definitions),
            "host_sites": len(host_sites),
            "hosts_with_library_literals": len({s["host"] for s in host_sites if s["literal_libraries"]}),
            "hosts_matched": len(hosts_match),
            "hosts_unexplained": len(hosts_unexplained),
            "packages_source": len(pkg_source),
            "packages_dep": len(pkg_dep),
            "packages_obfuscated": len(pkg_obfuscated),
            "packages_unexplained": len(pkg_unexplained),
            "permissions_unexplained": len(perms_unexplained),
            "exported_unexplained": len(comp_unexplained),
        },
        "hosts": {
            "sites": host_sites,
            "unlocated": apk_facts.get("unlocated_hosts", []),
            "source_match": hosts_match,
            "boilerplate": hosts_boilerplate,
            "unexplained_in_apk": hosts_unexplained,
        },
        "packages": {
            "source_match": pkg_source[:150],
            "source_match_truncated": max(0, len(pkg_source) - 150),
            "generated_candidates": generated[:150],
            "generated_candidates_truncated": max(0, len(generated) - 150),
            "reference_only": references[:150],
            "reference_only_truncated": max(0, len(references) - 150),
            "library_type_matches": matched_types[:150],
            "library_type_matches_truncated": max(0, len(matched_types) - 150),
            "dep_namespace": pkg_dep[:10],
            "dep_namespace_truncated": max(0, len(pkg_dep) - 10),
            "obfuscated": pkg_obfuscated[:10],
            "obfuscated_truncated": max(0, len(pkg_obfuscated) - 10),
            "unexplained_in_apk": pkg_unexplained[:150],
            "unexplained_in_apk_truncated": max(0, len(pkg_unexplained) - 150),
        },
        "permissions": {
            "manifest_match": perms_match,
            "library_match": matched_permissions,
            "unexplained_in_apk": perms_unexplained,
        },
        "exported_components": {
            "source_match": comp_match,
            "library_match": comp_library,
            "namespace_only": comp_namespace,
            "unexplained_in_apk": comp_unexplained,
        },
    }


def _main() -> None:
    import argparse
    import gh_bundle

    parser = argparse.ArgumentParser(description="Compare an APK against a pinned local git revision")
    parser.add_argument("apk", type=Path)
    parser.add_argument("repo_dir", type=Path)
    parser.add_argument("sha")
    parser.add_argument("--dep", action="append", default=[])
    args = parser.parse_args()

    meta = gh_bundle.apk_metadata(args.apk)
    apk_f = extract_apk_facts(args.apk, meta)
    src_f = source_facts_from_git(args.repo_dir, args.sha)
    print(json.dumps(compare_apk_to_source(apk_f, src_f, args.dep), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    _main()
