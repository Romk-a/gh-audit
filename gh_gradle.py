"""Static Gradle inventory. Never evaluate build logic or resolve artifacts."""
from __future__ import annotations

import re
from pathlib import PurePosixPath

MODULE = re.compile(r"[\w.-]+:[\w.-]+", re.ASCII)
VERSION = re.compile(r"[\w.-]+", re.ASCII)
LOCK = re.compile(r"([\w.-]+:[\w.-]+):([\w.-]+)=(.*)", re.ASCII)
DECL = re.compile(r"""(?x)
    (?:^|[;{])\s*(?P<config>\w+)(?:\s*\(\s*|\s+)
    (?:(?:platform|enforcedPlatform)\s*\(\s*)?
    (?:(?P<ref>libs\.[\w.]+)|["'](?P<coord>[^"'\n]+)["'])
""")
CONFIG = re.compile(r"(?:implementation|api|compileOnly|runtimeOnly|annotationProcessor|classpath|kapt|ksp|"
                    r"\w+(?:Implementation|Api|CompileOnly|RuntimeOnly|AnnotationProcessor|Aar))$")
# Retain quoted coordinates and line numbers while removing comments.
COMMENTS = re.compile(r'''//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*' ''', re.S | re.X)


def is_lock(path):
    return PurePosixPath(path).name == "gradle.lockfile" or (
        "/gradle/dependency-locks/" in "/" + path and path.endswith(".lockfile"))


def is_manifest(path):
    return path.endswith((".versions.toml", ".gradle", ".gradle.kts"))


def fixed(version):
    return bool(isinstance(version, str) and VERSION.fullmatch(version)
                and not version.lower().startswith("latest.") and not version.upper().endswith("-SNAPSHOT"))


def lock_entries(text, skipped):
    for line, row in enumerate(text.splitlines(), 1):
        row = row.strip()
        if not row or row.startswith(("#", "empty=")):
            continue
        match = LOCK.fullmatch(row)
        if not match:
            skipped.append(line)
            continue
        yield match[1], match[2], match[3].split(",")


def accessor(name):
    return re.sub("[-_.]+", ".", name)


def declarations(documents, side, errors):
    """Report one row per declaration, with references to its consuming configurations."""
    libraries = {}
    manifests, entries = [], []
    references = 0

    def issue(path, reason, **details):
        if len(errors) < 200:
            errors.append(dict(side=side, path=path, reason=reason, **details))
        elif len(errors) == 200:
            errors.append(dict(side=side, reason="additional Gradle diagnostics omitted"))

    def add(path, module, version, **extra):
        if len(entries) >= 10000:
            issue(path, "Gradle declaration limit")
            return
        if not isinstance(module, str) or not MODULE.fullmatch(module) or not fixed(version):
            issue(path, "unresolved Gradle coordinate or version", **extra)
            return
        entry = dict(path=path, module=module, version=version, usages=[], **extra)
        entries.append(entry)
        return entry

    for path, text in documents.items():
        if not path.endswith(".versions.toml"):
            continue
        try:
            try:
                import tomllib
            except ImportError:
                import tomli as tomllib
            root = tomllib.loads(text)
            if any(not isinstance(root.get(section, {}), dict)
                   for section in ("versions", "libraries", "bundles", "plugins")):
                raise ValueError("Invalid catalog table")
        except (ValueError, ImportError, RecursionError):
            issue(path, "unreadable Gradle version catalog")
            continue
        versions = root.get("versions", {})
        start = len(entries)
        catalog = {}
        for alias, spec in root.get("libraries", {}).items():
            if isinstance(spec, str):
                module, _, version = spec.rpartition(":")
            elif isinstance(spec, dict):
                module = spec.get("module") or f"{spec.get('group','')}:{spec.get('name','')}"
                version = spec.get("version")
                if isinstance(version, dict) and isinstance(version.get("ref"), str):
                    version = versions.get(version["ref"])
                if isinstance(version, dict):
                    version = version.get("strictly")
            else:
                issue(path, "invalid Gradle alias", alias=alias)
                continue
            row = add(path, module, version, alias=alias)
            if row:
                catalog[accessor(alias)] = [row]
        if PurePosixPath(path).name == "libs.versions.toml":
            parent = PurePosixPath(path).parent
            scope = parent.parent if parent.name == "gradle" else parent
            libraries[scope] = catalog
            for key, names in root.get("bundles", {}).items():
                if isinstance(names, list) and names and all(isinstance(n, str) and accessor(n) in catalog for n in names):
                    catalog["bundles." + accessor(key)] = [catalog[accessor(n)][0] for n in names]
                else:
                    issue(path, "unresolved Gradle bundle", alias=key)
        manifests.append(dict(path=path, side=side, kind="catalog", declarations=len(entries)-start,
                              plugin_aliases=len(root.get("plugins", {}))))

    for path, text in documents.items():
        if path.endswith(".versions.toml"):
            continue
        catalog = next((libraries[parent] for parent in PurePosixPath(path).parents if parent in libraries), {})
        uses = 0
        clean = COMMENTS.sub(lambda m: "\n"*m[0].count("\n") if m[0].startswith("/") else m[0], text)
        for line, raw in enumerate(clean.splitlines(), 1):
            for match in DECL.finditer(raw):
                config, ref, coord = match.group("config", "ref", "coord")
                if not CONFIG.fullmatch(config) and not ref:
                    continue
                usage = dict(path=path, line=line, configuration=config)
                if ref:
                    if ref.startswith(("libs.plugins.", "libs.versions.")):
                        continue
                    targets = catalog.get(ref[5:], [])
                    if not targets:
                        issue(path, "unresolved Gradle alias", line=line, alias=ref)
                else:
                    if ":" not in coord:
                        continue
                    module, _, version = coord.rpartition(":")
                    row = add(path, module, version, line=line)
                    targets = [row] if row else []
                for entry in targets:
                    if references >= 20000:
                        issue(path, "Gradle reference limit")
                        return entries, manifests
                    references += 1
                    entry["usages"].append(usage)
                    uses += 1
        manifests.append(dict(path=path, side=side, kind="script", references=uses))
    return entries, manifests
