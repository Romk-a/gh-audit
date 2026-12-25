"""Conservative source-level hints for calls in stored Java and Kotlin patches."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

KOTLIN = {".kt", ".kts"}
SUFFIXES = KOTLIN | {".java"}
TYPES = {"class_declaration", "interface_declaration", "record_declaration", "enum_declaration", "object_declaration"}
METHODS = {"method_declaration", "function_declaration", "constructor_declaration", "compact_constructor_declaration"}
OWNERS = TYPES | METHODS


def child(node, kind):
    return next((part for part in node.named_children if part.type == kind), None)


def kotlin_call(node):
    if not node.named_children:
        return None, None
    func = node.named_children[0]
    if func.type not in ("identifier", "navigation_expression"):
        return None, None
    return func, child(node, "value_arguments")


def arity(node):
    params = node.child_by_field_name("parameters") or child(node, "function_value_parameters")
    if params is None or any(n.type == "spread_parameter" for n in params.named_children):
        return None
    if params.type == "function_value_parameters" and (b"=" in params.text or b"vararg" in params.text):
        return None
    return sum(n.type in ("formal_parameter", "parameter") for n in params.named_children)


def bindings(node):
    """Only explicit declarations. Do not guess receiver types from variable names."""
    if node.type in ("field_declaration", "local_variable_declaration", "formal_parameter"):
        typ = node.child_by_field_name("type")
        names = [node.child_by_field_name("name")] if node.type == "formal_parameter" else [
            v.child_by_field_name("name") for v in node.named_children if v.type == "variable_declarator"]
    elif node.type in ("parameter", "class_parameter", "variable_declaration"):
        typ, names = child(node, "user_type"), [child(node, "identifier")]
    else:
        return
    if typ:
        name = typ.text.decode().partition("<")[0]
        for var in names:
            if var:
                yield var.text.decode(), name


def references(root, wanted):
    """Match explicit receivers, imported types and direct static imports. No code execution."""
    imports, package = {}, ""
    for item in root.named_children:
        if item.type in ("import", "import_declaration"):
            match = re.fullmatch(r"import\s+(?:static\s+)?([\w.$]+)(?:\s+as\s+(\w+))?;?", item.text.decode())
            if match:
                imports[match[2] or match[1].split(".")[-1]] = match[1]
        elif item.type in ("package_header", "package_declaration"):
            package = item.text.decode().removeprefix("package").strip().rstrip(";")
    stack = [(root, "", {})]
    while stack:
        node, owner, names = stack.pop()
        if node.type in OWNERS:
            ident = node.child_by_field_name("name")
            if ident:
                owner = (owner + "." if owner else "") + ident.text.decode()
        if node.type in OWNERS or node.type in ("block", "class_body", "function_value_parameters",
                                                         "formal_parameters", "class_parameters"):
            names = names.copy()
            for item in node.named_children:
                declarations = item.named_children if item.type in (
                    "formal_parameters", "function_value_parameters", "primary_constructor",
                    "class_parameters", "property_declaration") else [item]
                for part in declarations:
                    if part.type == "class_parameters":
                        for param in part.named_children:
                            names.update(bindings(param))
                    else:
                        names.update(bindings(part))
        stack.extend((n, owner, names) for n in reversed(node.named_children))
        if node.has_error or node.type not in ("method_invocation", "call_expression"):
            continue
        if node.type == "method_invocation":
            ident = node.child_by_field_name("name")
            obj = node.child_by_field_name("object")
            method, receiver = ident.text.decode(), obj.text.decode() if obj else ""
            args = node.child_by_field_name("arguments")
        else:
            func, args = kotlin_call(node)
            if not func:
                continue
            receiver, _, method = func.text.decode().replace("?.", ".").rpartition(".")
        if not args or (method not in wanted and (receiver or method not in imports)):
            continue
        if not receiver:
            if method not in imports:
                continue
            typ, _, method = imports[method].rpartition(".")
            kind = "import"
        else:
            receiver = receiver.removeprefix("this.")
            typ = names.get(receiver, receiver)
            kind = "declared-type" if receiver in names else "qualified"
            first, dot, rest = typ.partition(".")
            typ = imports.get(first, first) + dot + rest
            if "." not in typ and package:
                typ = package + "." + typ
        count = sum(not arg.type.endswith("comment") for arg in args.named_children)
        for symbol, expected, size in wanted.get(method, ()):
            if (typ == expected or (not package and typ == expected.split(".")[-1])) and (
                    size is None or count == size):
                yield symbol, node.start_point.row, owner, kind


def changed_callers(patches, targets, baseline, parse, lines, cached):
    """Bound analysis to saved evidence. Never join unrelated hunks into one syntax tree."""
    stats = Counter()
    matches = defaultdict(list)
    for path, patch in patches:
        stats["files_considered"] += 1
        if len(patch) > 1_000_000:
            stats["oversized"] += 1
            continue
        suffix = Path(path).suffix.lower()
        for side, wanted in targets.items():
            if not wanted or not any(name in patch for name in wanted):
                continue
            full = None
            if not baseline and stats["cache_attempts"] < 64:
                stats["cache_attempts"] += 1
                full = cached(side, path)
            if full is not None:
                stats["cached_sources"] += 1
                blocks = [list(enumerate(full.split("\n"), 1))]
            else:
                blocks = [[]]
                for kind, old, new, text in lines(patch, baseline):
                    if kind == "header":
                        blocks.append([])
                    number = old if side == "base" else new
                    if number is not None:
                        blocks[-1].append((number, text))
            for block in blocks:
                if not block:
                    continue
                source = "\n".join(row[1] for row in block)
                if not any(name in source for name in wanted):
                    continue
                if stats["characters"] + len(source) > 8_000_000 or stats["parsed"] >= 1200:
                    stats["limited"] = 1
                    return matches, dict(stats)
                stats["characters"] += len(source)
                try:
                    root = parse(source, suffix)
                except ImportError:
                    stats["missing_parser"] += 1
                    continue
                stats["parsed"] += 1
                if root.has_error:
                    stats["partial"] += 1
                for symbol, index, owner, kind in references(root, wanted):
                    group = matches[side, symbol]
                    if len(group) < 25:
                        group.append(dict(path=path, line=block[index][0], caller=owner or None,
                                          match=kind, partial=root.has_error,
                                          evidence="git" if full is not None else "snapshot" if baseline else "patch"))
                    else:
                        stats["omitted"] += 1
    return matches, dict(stats)
