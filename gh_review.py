"""Static review helpers. Never import or execute the inspected sources."""
from __future__ import annotations

import ast
import importlib
import re
import textwrap
from collections import Counter, defaultdict
from pathlib import Path

FULL_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")

def lines(raw, baseline):
    old = new = None
    for i, line in enumerate(raw.splitlines(), 1):
        if baseline:
            yield "snapshot", None, i, line
        elif header := FULL_HUNK_RE.match(line):
            old, new = int(header[1]), int(header[3])
            yield "header", None, None, line
        elif old is None:
            yield "summary", None, None, line
        elif line.startswith("+"):
            yield "added", None, new, line[1:]
            new += 1
        elif line.startswith("-"):
            yield "removed", old, None, line[1:]
            old += 1
        elif line.startswith(" "):
            yield "context", old, new, line[1:]
            old += 1
            new += 1


def numbered(raw, baseline):
    marks = {"added": "+", "removed": "-", "context": " ", "snapshot": " "}
    return "\n".join(f"{old or ''}:{new or ''} {marks[k]}{text}" if k in marks else text
                     for k, old, new, text in lines(raw, baseline))


# Restrict lexical signals to changed lines. Reindentation alone is common in patches.
RULES = {
    "destructive-file-operation": r"\b(?:unlink|remove|rmtree|(?:os|fs|Path)\.replace|rename|truncate|removeSync|unlinkSync|removeAll)\s*\(",
    "permission-change": r"\b(?:f?chmod|chown|umask|setPermissions|setfacl)\b|\bmode\s*=\s*0o",
    "auth-behavior-change": r"(?:oauth|unified_login|authenticat|authoriz|login|session_flag|require_auth)",
    "network-destination-change": r"(?:https?://|\b(?:connect|fetch|urlopen|requests\.\w+|axios\.\w+)\s*\(|\b(?:endpoint|base_url|host)\s*=)",
    "binary-modification": r"\b(?:pack_into|write_bytes|mmap|WriteProcessMemory|patch_bytes|binary_patch)\s*\(|\.write\(\s*(?:edit_fix|patch|opcode|fix)\b",
}
RULES = {k: re.compile(v, re.I) for k, v in RULES.items()}
SECRET = re.compile(r"token|credential|password|secret|api_key|keyring", re.I)
STORE = re.compile(r"\b(?:write|save|dump|store|set_password|replace|copy|copyfile)\s*\(|file|path|storage|slot", re.I)
CHECK = re.compile(r"\b(?:verify|validate|check_signature|compare_digest|assert|require_auth|is_authorized|check_permission)", re.I)
ROLLBACK = re.compile(r"rollback|roll_back|restore|revert|undo|replace\(\s*(?:bak|backup)", re.I)


def _replacement_loops(source):
    """Report grouped file replacements inside a try with cleanup but no visible restore."""
    if len(source) > 256000 or "try:" not in source or "for " not in source:
        return
    # The final context line can be the next function declaration without its body.
    source = textwrap.dedent(source).rstrip()
    if re.match(r"^(?:async )?(?:def|class) ", source.split("\n")[-1]):
        source = source.rpartition("\n")[0]
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return
    for block in ast.walk(tree):
        if not isinstance(block, ast.Try) or not block.handlers:
            continue
        def calls(body):
            for node in ast.walk(ast.Module(body=body, type_ignores=[])):
                if isinstance(node, ast.Call):
                    yield node, getattr(node.func, "attr", getattr(node.func, "id", ""))

        handlers = [stmt for handler in block.handlers for stmt in handler.body] + block.finalbody
        cleanup = {name.lower() for _, name in calls(handlers)}
        if not cleanup.intersection({"unlink", "remove", "cleanup"}) or any(
                re.search("restore|rollback|replace|rename|revert", name) for name in cleanup):
            continue
        for loop in block.body:
            if isinstance(loop, (ast.For, ast.AsyncFor)):
                for call, name in calls(loop.body):
                    if name in ("replace", "rename") and len(call.args) >= 2:
                        yield call.lineno


def _python_hunks(raw):
    start, body, touched = None, [], False
    for kind, _, new, text in lines(raw, False):
        if kind == "header":
            if touched and body:
                yield start, "\n".join(body)
            start, body, touched = None, [], False
        elif new is not None:
            start = start or new
            body.append(text)
            touched |= kind == "added"
    if touched and body:
        yield start, "\n".join(body)


def _scopes(body):
    """Match Python statement locations to their enclosing named scopes and branches."""
    if not body or sum(len(text) for _, text in body) > 256000:
        return {}
    try:
        source = textwrap.dedent("\n".join(text for _, text in body))
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    result = {}
    stack = [(tree, ())]
    while stack:
        node, scope = stack.pop()
        if isinstance(node, ast.stmt):
            result[body[node.lineno - 1][0]] = scope
        for field, children in ast.iter_fields(node):
            if isinstance(children, list):
                key = (type(node).__name__, getattr(node, "name", None), field)
                if isinstance(node, (ast.If, ast.While)):
                    key += (body[node.lineno - 1][1].strip(),)
                stack.extend((child, scope + (key,)) for child in children if isinstance(child, ast.AST))
    return result


def _movements(changed, scopes):
    """Pair identical statements one-to-one, preferring matches in the same scope."""
    available = defaultdict(list)
    for n, text in changed["added"]:
        available[text, scopes["added"].get(n)].append(n)
    pairs = {}
    unmatched = []
    for n, text in changed["removed"]:
        matches = available.get((text, scopes["removed"].get(n)))
        if matches:
            pairs[n] = (matches.pop(), False)
        else:
            unmatched.append((n, text))
    by_text = defaultdict(list)
    for (text, _), numbers in available.items():
        by_text[text].extend(numbers)
    for n, text in unmatched:
        if by_text[text]:
            target = by_text[text].pop()
            pairs[n] = (target, n in scopes["removed"] and target in scopes["added"])
    return pairs


def behavior(raw, path=""):
    python = path.endswith((".py", ".pyi"))
    changed = {"added": [], "removed": []}
    scopes = {"added": {}, "removed": {}}
    bodies = {"added": [], "removed": []}

    def finish_hunk():
        for side, body in bodies.items():
            if any(CHECK.search(t) or ROLLBACK.search(t) for _, t in body):
                scopes[side].update(_scopes(body))
            body.clear()

    for kind, old, new, text in lines(raw, False):
        if python:
            if kind == "header":
                finish_hunk()
            if old is not None:
                bodies["removed"].append((old, text))
            if new is not None:
                bodies["added"].append((new, text))
        text = text.strip()
        if kind in changed and text and not text.startswith(("#", "//", "/*")):
            changed[kind].append((old or new, text))
    finish_hunk()
    moves = _movements(changed, scopes)
    targets = {target for target, _ in moves.values()}
    findings = {}
    stores = []

    def signal(category, number, kind, severity="MEDIUM"):
        findings[category, number, kind] = (severity, category, number, kind)

    for kind, entries in changed.items():
        for number, text in entries:
            if kind == "added" and number in targets:
                continue
            if kind == "removed" and number in moves:
                target, scope_changed = moves[number]
                for pattern, category in ((CHECK, "security-check-moved"), (ROLLBACK, "rollback-moved")):
                    if pattern.search(text):
                        severity = "HIGH" if scope_changed else "MEDIUM"
                        signal(category, number, "removed", severity)
                        signal(category, target, "added", severity)
                continue
            for category, pattern in RULES.items():
                if pattern.search(text):
                    signal(category, number, kind)
            if SECRET.search(text) and STORE.search(text):
                signal("credential-storage", number, kind)
                if kind == "added":
                    stores.append((number, text))
                    if re.search(r"\b(?:copy|copyfile|copy2)\(", text):
                        signal("credential-duplication", number, kind)
            if kind == "removed":
                if CHECK.search(text):
                    signal("security-check-removed", number, kind, "HIGH")
                if ROLLBACK.search(text):
                    signal("rollback-removed", number, kind, "HIGH")
            elif re.search(r"\b(?:verify|verify_ssl|check_hostname|require_auth)\s*[:=]\s*(?:false|0)\b", text, re.I):
                signal("security-check-disabled", number, kind, "HIGH")
    if len(stores) > 1 and (
            sum(bool(re.search(r"(?:write|save|store|slot)\w*\(", s, re.I)) for _, s in stores) > 1
            or any(re.search(r"\bfor\b.*\bin\b.*(?:slots|paths|staged)", s) for _, s in changed["added"])):
        for number, _ in stores:
            signal("credential-duplication", number, "added")
    if python:
        for first, source in _python_hunks(raw):
            for line in _replacement_loops(source):
                signal("partial-file-replacement", first + line - 1, "added")
    return list(findings.values())


TEST_PATTERNS = {
    "test": r"\b(?:def\s+test\w*|func\s+Test\w*|(?:it|test|describe)\s*\()",
    "assertion": r"\b(?:assert\w*|expect|require|Equal|Fatalf?)\b",
    "mock": r"\b(?:mock\w*|patch|monkeypatch|spyOn|stub)\b",
    "exception": r"\b(?:raises|assertRaises\w*|toThrow|except|throw|raise|side_effect|panic)\b",
}
TEST_PATTERNS = {k: re.compile(v, re.I) for k, v in TEST_PATTERNS.items()}


def test_changes(raw, baseline, symbols):
    test = None
    for kind, old, new, text in lines(raw, baseline):
        if kind == "header":
            test = None
        if match := TEST_PATTERNS["test"].search(text):
            test = text[match.start():].strip()[:120]
        if kind not in ("added", "removed", "snapshot"):
            continue
        tags = [key for key, pattern in TEST_PATTERNS.items() if pattern.search(text)]
        refs = sorted(symbols.intersection(re.findall(r"\b\w+\b", text)))
        if tags or refs:
            yield dict(change=kind, line=old or new, tags=tags, test_context=test, references=refs, text=text.strip()[:300])


def python_functions(source):
    tree = ast.parse(source)
    stack = [(tree, "", None)]
    rows = []
    while stack:
        node, prefix, owner = stack.pop()
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            prefix += node.name + "."
            if isinstance(node, ast.ClassDef):
                owner = None
            else:
                start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                owner = dict(name=prefix[:-1], start=start, end=node.end_lineno, calls=[])
                rows.append(owner)
        elif isinstance(node, ast.Call) and owner is not None:
            func = node.func
            if isinstance(func, (ast.Name, ast.Attribute)):
                owner["calls"].append(func.id if isinstance(func, ast.Name) else func.attr)
        stack.extend((child, prefix, owner) for child in reversed(list(ast.iter_child_nodes(node))))
    return rows


GRAMMARS = {".js": ("javascript", "language"), ".jsx": ("javascript", "language"),
            ".ts": ("typescript", "language_typescript"), ".tsx": ("typescript", "language_tsx"),
            ".go": ("go", "language")}


def tree_functions(source, suffix):
    from tree_sitter import Language, Parser
    grammar, factory = GRAMMARS[suffix]
    language = getattr(importlib.import_module("tree_sitter_" + grammar), factory)()
    root = Parser(Language(language)).parse(source.encode()).root_node
    if root.has_error:
        raise ValueError("Incomplete syntax tree")
    stack = [(root, "", None)]
    rows = []
    while stack:
        node, prefix, owner = stack.pop()
        if node.type in ("class_declaration", "function_declaration", "method_declaration",
                         "method_definition", "arrow_function", "function_expression", "generator_function_declaration"):
            name = node.child_by_field_name("name")
            start = node
            if not name and node.parent.type == "variable_declarator":
                name = node.parent.child_by_field_name("name")
                start = node.parent
            if name:
                receiver = node.child_by_field_name("receiver")
                if receiver:
                    parts = re.findall(r"\w+", receiver.text.decode())
                    if parts:
                        prefix += parts[-1] + "."
                prefix += name.text.decode() + "."
                if node.type != "class_declaration":
                    owner = dict(name=prefix[:-1], start=start.start_point.row + 1,
                                 end=node.end_point.row + 1, calls=[])
                    rows.append(owner)
        elif node.type == "call_expression" and owner is not None:
            func = node.child_by_field_name("function")
            if func and func.type in ("identifier", "member_expression", "selector_expression"):
                owner["calls"].append(func.text.decode().split(".")[-1])
        stack.extend((child, prefix, owner) for child in reversed(node.named_children))
    return rows


def functions(path, source):
    suffix = Path(path).suffix.lower()
    if len(source) > 1_000_000 or max(map(len, source.splitlines()), default=0) > 32000:
        raise ValueError("Source exceeds parser budget")
    if suffix in (".py", ".pyi"):
        rows = python_functions(source)
    elif suffix in GRAMMARS:
        rows = tree_functions(source, suffix)
    else:
        raise ValueError("Unsupported language")
    callers = defaultdict(set)
    occurrences = Counter()
    result = {}
    for row in rows:
        name = row["name"]
        occurrences[name] += 1
        key = name if occurrences[name] == 1 else f"{name}#{occurrences[name]}"
        result[key] = row
        for call in row["calls"]:
            callers[call].add(key)
    for row in rows:
        row["callers"] = sorted(callers[row["name"].split(".")[-1]])
    return result
