"""Optional standalone worker for binary Android manifests. Invoked by gh_bundle."""
import json
import re
import sys
import zipfile


COMPONENTS = {"activity", "activity-alias", "service", "receiver", "provider"}
ANDROID = "{http://schemas.android.com/apk/res/android}"


def manifest_details(elements):
    """Use declared flags only. Android defaults depend on the target SDK and intent filters."""
    values = dict(min_sdk=None, target_sdk=None, version_code=None, version_name=None,
                  allow_backup=None, debuggable=None)
    components = {}
    seen = False
    for path, attrs in elements:
        if path == ("manifest",):
            seen = True
            values.update(version_code=attrs.get("versionCode"), version_name=attrs.get("versionName"))
        elif path == ("manifest", "uses-sdk"):
            values.update(min_sdk=attrs.get("minSdkVersion"), target_sdk=attrs.get("targetSdkVersion"))
        elif path == ("manifest", "application"):
            values.update(allow_backup=attrs.get("allowBackup"), debuggable=attrs.get("debuggable"))
        elif len(path) == 3 and path[:2] == ("manifest", "application") and path[2] in COMPONENTS:
            if not attrs.get("name"):
                raise ValueError("Unnamed Android component")
            key = path[2] + ":" + attrs["name"]
            if path[2] == "provider" and attrs.get("authorities"):
                key += "@" + attrs["authorities"]
            if key in components or len(components) >= 4096:
                raise ValueError("Duplicate or excessive Android components")
            components[key] = {k: attrs.get(k) for k in ("exported", "enabled", "permission", "targetActivity")}
    if not seen:
        raise ValueError("Missing manifest")
    return dict(**values, components=components)


def xmltree_details(output):
    """Parse only the hierarchy and Android attributes from aapt dump xmltree."""
    stack = []
    elements = []
    for line in output.splitlines():
        element = re.match(r"^( *)E: ([\w.-]+)", line)
        if element:
            indent = len(element[1])
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, element[2]))
            if len(stack) <= 3:
                elements.append((tuple(s[1] for s in stack), {}))
            continue
        if not stack or len(stack) > 3:
            continue
        match = re.match(r"^ +A: android:(\w+)(?:\(0x[\da-fA-F]+\))?=(.*)$", line)
        if not match:
            continue
        key, value = match.groups()
        typed = re.fullmatch(r"\(type 0x(10|11|12)\)0x([\da-fA-F]+)", value)
        if typed:
            value = int(typed[2], 16)
            if typed[1] == "12":
                value = bool(value)
        elif value.startswith('"'):
            value = value.split('" (Raw:', 1)[0].strip('"')
        elements[-1][1][key] = value
    return manifest_details(elements)


def binary_elements(root):
    def visit(node, path):
        attrs = {}
        for key, value in node.attrib.items():
            if not key.startswith(ANDROID):
                continue
            key = key[len(ANDROID):]
            if key in ("versionCode", "minSdkVersion", "targetSdkVersion") and value.isdecimal():
                value = int(value)
            elif key in ("debuggable", "allowBackup", "exported", "enabled") and value in ("true", "false"):
                value = value == "true"
            attrs[key] = value
        yield path, attrs
        if len(path) < 3:
            for child in node:
                if isinstance(child.tag, str):
                    yield from visit(child, path + (child.tag,))
    yield from visit(root, (root.tag,))


def read_manifest(path):
    from pyaxmlparser.axmlprinter import AXMLPrinter

    limit = 4 * 1024**2
    with zipfile.ZipFile(path) as archive:
        entries = [item for item in archive.infolist() if item.filename == "AndroidManifest.xml"]
        if len(entries) != 1 or not 0 < entries[0].file_size <= limit:
            raise ValueError("Missing, ambiguous or oversized Android manifest")
        with archive.open(entries[0]) as stream:
            raw = stream.read(limit + 1)
        if len(raw) != entries[0].file_size:
            raise ValueError("Inconsistent Android manifest size")

    parser = AXMLPrinter(raw)
    root = parser.get_xml_obj()
    if not parser.is_valid() or parser.is_packed() or root is None or root.tag != "manifest":
        raise ValueError("Invalid Android manifest")
    package = root.get("package", "")
    if not re.fullmatch(r"[\w.]+", package):
        raise ValueError("Invalid Android package name")
    names = set()
    for element in root:
        if element.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = element.get("{http://schemas.android.com/apk/res/android}name")
            if not name or name.startswith(("@", "?")):
                raise ValueError("Unresolved Android permission")
            names.add(name)
    return dict(package=package, permissions=sorted(names), manifest=manifest_details(binary_elements(root)))


if __name__ == "__main__":
    print(json.dumps(read_manifest(sys.argv[1])))
