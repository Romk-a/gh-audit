"""Static Android library evidence. Never execute Gradle or unpack archives to disk."""
from __future__ import annotations

import hashlib
import http.client
import io
import re
import subprocess
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
import zipfile
from pathlib import PurePosixPath

import gh_gradle

MIB = 1024**2
MAX_ARCHIVE = 24 * MIB
MAX_TOTAL = 64 * MIB
MAX_LIBS = 32
MAX_CLASSES = 150_000
FILES = re.compile(r"""(?m)^\s*(?:implementation|api|runtimeOnly)\s*\(?\s*files\s*\(\s*["']([\w./+-]+\.(?:jar|aar))["']\s*\)""")
COORD = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


def local_files(script, text):
    # Only literal paths in production dependencies. No globbing or interpolation.
    text = gh_gradle.COMMENTS.sub(lambda m: " " if m[0].startswith("/") else m[0], text)
    for match in FILES.finditer(text):
        path = PurePosixPath(match[1])
        if not path.is_absolute() and ".." not in path.parts:
            yield str(PurePosixPath(script).parent / path)


def coordinates(dependencies):
    for dep in dependencies:
        if dep.get("ecosystem") != "Maven" or dep.get("evidence") != "declared":
            continue
        if not any(u.get("configuration") in ("api", "implementation", "runtimeOnly") for u in dep.get("usages", [])):
            continue
        group, _, artifact = dep["name"].partition(":")
        version = dep["version"]
        if gh_gradle.fixed(version) and all(COORD.fullmatch(x) for x in [*group.split("."), artifact, version]):
            yield group, artifact, version


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def maven_aar(coord, limit):
    return maven_file(coord, limit, "aar")


def maven_file(coord, limit, extension):
    group, artifact, version = coord
    url = (f"https://repo.maven.apache.org/maven2/{group.replace('.', '/')}/{artifact}/"
           f"{version}/{artifact}-{version}.{extension}")
    request = urllib.request.Request(url, headers={"User-Agent":"gh-audit/1.3 (Android libraries)"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=8) as response:
        return response.read(limit + 1)


def pom_children(raw):
    """One hop only. Ignore repositories, plugins, test dependencies and dynamic versions."""
    text = raw.decode("utf-8-sig")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("unsupported POM")
    root = ET.fromstring(text)
    if root.tag.split("}")[-1] != "project":
        raise ValueError("unexpected POM")
    for dep in root.findall("./{*}dependencies/{*}dependency"):
        def field(name, default=""):
            return dep.findtext("{*}" + name, default).strip()

        if (field("scope", "compile") not in ("compile", "runtime")
                or field("optional", "false") != "false" or field("classifier")
                or field("type", "jar") not in ("aar", "jar")):
            continue
        coord = field("groupId"), field("artifactId"), field("version")
        if (gh_gradle.fixed(coord[2]) and all(COORD.fullmatch(x) for x in
                                             [*coord[0].split("."), *coord[1:]])):
            yield coord
        else:
            yield None


def git_archive(repo, sha, path, limit):
    args = ["git", "-C", str(repo), "cat-file"]
    spec = f"{sha}:{path}"
    size = int(subprocess.check_output([*args, "-s", spec], timeout=15, stderr=subprocess.DEVNULL))
    if not 0 < size <= limit:
        raise ValueError("archive size limit")
    return subprocess.check_output([*args, "blob", spec], timeout=30, stderr=subprocess.DEVNULL)


def member(archive, name, limit):
    entries = [e for e in archive.infolist() if e.filename == name]
    if len(entries) != 1 or not 0 < entries[0].file_size <= limit:
        raise ValueError("missing, oversized or duplicate member")
    with archive.open(entries[0]) as stream:
        return stream.read(limit + 1)


def manifest_facts(xml):
    permissions, exported, _ = _manifest(xml)
    return permissions, exported


def _manifest(xml):
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("unsupported XML")
    root = ET.fromstring(xml)
    if root.tag != "manifest":
        raise ValueError("unexpected Android manifest")
    android = "{http://schemas.android.com/apk/res/android}"
    tools = "{http://schemas.android.com/tools}"
    permissions, exported = set(), set()
    for child in root:
        if child.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = child.get(android + "name", "")
            if name and child.get(tools + "node") != "remove":
                permissions.add(name)
    for child in root.findall("./application/*"):
        name = child.get(android + "name")
        if name and child.get(android + "exported") == "true" and child.get(tools + "node") != "remove":
            if name.startswith(".") and root.get("package"):
                name = root.get("package") + name
            exported.add(child.tag + ":" + name)
    return permissions, exported, root.get("package", "")


def archive_facts(raw, aar, host_budget):
    package = ""
    literals = set()
    permissions, exported = set(), set()
    if aar:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            xml = member(archive, "AndroidManifest.xml", MIB).decode("utf-8-sig")
            permissions, exported, package = _manifest(xml)
            if "classes.jar" not in archive.namelist():
                return set(), permissions, exported, package, literals
            raw = member(archive, "classes.jar", MAX_ARCHIVE)
    with zipfile.ZipFile(io.BytesIO(raw)) as jar:
        if len(jar.infolist()) > MAX_CLASSES:
            raise ValueError("class limit")
        classes = set()
        for entry in jar.infolist():
            name = entry.filename
            if not name.endswith(".class") or name.startswith("META-INF/"):
                continue
            cls = name[:-6].replace("/", ".")
            classes.add(cls)
            if entry.file_size > min(host_budget[0], 2 * MIB) or host_budget[1] <= 0:
                host_budget[2] += 1
                continue
            host_budget[0] -= entry.file_size
            for match in re.finditer(rb"https?://([a-zA-Z0-9.-]{1,253})(?![a-zA-Z0-9.-])", jar.read(entry)):
                literals.add((cls, match[1].decode("ascii").lower()))
                host_budget[1] -= 1
                if host_budget[1] <= 0:
                    host_budget[2] += 1
                    break
    return classes, permissions, exported, package, literals


def inventory(repo, sha, paths, dependencies=(), query_maven=False, query_transitive=False):
    """Index class names, manifest facts and host literals without saving archive contents."""
    classes, permissions, artifacts, errors = {}, {}, [], []
    components, namespaces, host_classes = {}, {}, {}
    host_budget = [128 * MIB, 50000, 0]  # uncompressed bytes, literals, skipped classes
    parents, poms = {}, []
    if query_transitive and not query_maven:
        raise ValueError("query_transitive requires query_maven")
    sources = [(p, None) for p in sorted(set(paths))]
    if query_maven:
        sources.extend((":".join(c), c) for c in sorted(set(coordinates(dependencies))))
    remaining = MAX_TOTAL
    if query_transitive:
        direct = {c for _, c in sources if c}
        for name, coord in sources[:MAX_LIBS]:
            if remaining <= 0:
                break
            if not coord:
                continue
            try:
                limit = min(remaining, MIB)
                raw = maven_file(coord, limit, "pom")
                remaining -= len(raw)
                if len(raw) > limit:
                    raise ValueError("POM size limit")
                children = set(pom_children(raw))
                poms.append(dict(name=name, sha256=hashlib.sha256(raw).hexdigest()))
                if None in children:
                    errors.append(dict(name=name, reason="unresolved POM version"))
                for child in sorted(children - direct - {None}):
                    parents.setdefault(child, []).append(name)
            except (ValueError, OSError, http.client.HTTPException, ET.ParseError) as exc:
                errors.append(dict(name=name, reason="POM " + type(exc).__name__))
        sources.extend((":".join(c), c) for c in sorted(parents))
    for name, coord in sources[:MAX_LIBS]:
        if remaining <= 0:
            errors.append(dict(reason="byte limit"))
            break
        limit = min(MAX_ARCHIVE, remaining)
        try:
            aar = bool(coord) or name.endswith(".aar")
            if coord:
                try:
                    raw = maven_aar(coord, limit)
                except urllib.error.HTTPError as exc:
                    if exc.code != 404:
                        raise
                    aar = False
                    raw = maven_file(coord, limit, "jar")
            else:
                raw = git_archive(repo, sha, name, limit)
            remaining -= len(raw)
            if len(raw) > limit:
                raise ValueError("archive size limit")
            names, perms, exported, package, literals = archive_facts(raw, aar, host_budget)
            if len(classes) + len(names) > MAX_CLASSES:
                raise ValueError("aggregate class limit")
            if package:
                namespaces.setdefault(package, []).append(name)
            for pair in literals:
                host_classes.setdefault(pair, []).append(name)
            for cls in names:
                classes.setdefault(cls, name)
            for component in exported:
                components.setdefault(component, []).append(name)
            for perm in perms:
                permissions.setdefault(perm, []).append(name)
            artifacts.append(dict(name=name, sha256=hashlib.sha256(raw).hexdigest(),
                                  origin="maven-central" if coord else "git", classes=len(names),
                                  format="aar" if aar else "jar", via=parents.get(coord, [])))
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError,
                http.client.HTTPException, zipfile.BadZipFile, ET.ParseError) as exc:
            errors.append(dict(name=name, reason=type(exc).__name__, http_status=getattr(exc, "code", None)))
    if len(sources) > MAX_LIBS:
        errors.append(dict(reason="library limit", omitted=len(sources)-MAX_LIBS))
    if host_budget[2]:
        errors.append(dict(reason="class URL scan limit", skipped=host_budget[2]))
    return dict(namespaces=namespaces, host_classes=host_classes, classes=classes, permissions=permissions, components=components,
                coverage=dict(artifacts=artifacts, errors=errors, maven_requested=query_maven,
                              transitive_requested=query_transitive, poms=poms,
                              scope="literal Gradle files and optional Maven AAR/JAR candidates"
                                    + (" including one POM hop" if query_transitive else "")))
