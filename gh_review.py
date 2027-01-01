"""Static review helpers. Never import or execute the inspected sources."""
from __future__ import annotations

import ast
import gh_jvm
import hashlib
import importlib
import unicodedata
from itertools import zip_longest
import re
import textwrap
from collections import Counter, defaultdict
from pathlib import Path

FULL_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
LOCALIZATION_PATH_RE = re.compile(
    r"(^|/)(assets/lang|locales?|i18n|l10n|res/values[^/]*)/|"
    r"\.(po|pot|arb)$",
    re.IGNORECASE,
)
_JSON_STRING = r'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
_TRANSLATION_PAIR = re.compile(rf'{_JSON_STRING}\s*:\s*{_JSON_STRING},?')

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
    "auth-behavior-change": (r"(?:oauth|unified_login|authenticat|authoriz|session_flag|require_auth|"
                             r"\blogin|_login|(?-i:Login|LogIn|LOGIN))"),
    "network-destination-change": r"(?:https?://|\b(?:connect|fetch|urlopen|requests\.\w+|axios\.\w+)\s*\(|\b(?:endpoint|base_url|host)\s*=(?!=))",
    "binary-modification": r"\b(?:pack_into|write_bytes|mmap|WriteProcessMemory|patch_bytes|binary_patch)\s*\(|\.write\(\s*(?:edit_fix|patch|opcode|fix)\b",
}
RULES = {k: re.compile(v, re.I) for k, v in RULES.items()}
SECRET = re.compile(r"token|credential|password|secret|api_key|keyring", re.I)
STORE = re.compile(r"\b(?:write|save|dump|store|set_password|replace|copy|copyfile)\s*\(|file|path|storage|slot", re.I)
CHECK = re.compile(r"\b(?:verify|validate|check_signature|compare_digest|assert|require_auth|is_authorized|check_permission)", re.I)
ROLLBACK = re.compile(r"rollback|roll_back|restore|revert|undo|replace\(\s*(?:bak|backup)", re.I)

# Keep ordinary argument edits in the AST inventory, outside the risk score.
# Match complete names so that e.g. settings.get() and cache.replace() stay quiet.
SENSITIVE_CALL = re.compile(
    r"(?:^|\.)(?:"
    r"fetch|urlopen|connect|sendall|post|put|patch|upload|"
    r"(?:requests|httpx|axios|http|https|session|client)\.(?:get|request|delete|head)|"
    r"eval|exec|execFile|execSync|spawn|spawnSync|Popen|"
    r"subprocess\.(?:run|call|check_call|check_output)|os\.(?:system|popen|exec\w+)|"
    r"chmod|chown|unlink|rmtree|write_bytes|write_text|writeFile(?:Sync)?|"
    r"(?:os|fs|shutil)\.(?:remove|replace|rename|copy|copyfile)|"
    r"verify(?:_signature)?|check_signature|compare_digest|authenticate|authorize|"
    r"set_password|set_credentials|load_verify_locations"
    r")$", re.I)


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


_LOCALE = re.compile(r"(?:^|/)(?:lang|locales?|i18n|translations)/[^/]+\.json$", re.I)
_CANVAS = re.compile(r"(?:[\w$]+\.)*\w*canvas\.(?:restore\(\s*\)|restoreToCount\(\s*[\w$.]+\s*\));(?:\s*//.*)?$", re.I)
_JVM_DESTRUCTIVE_RE = re.compile(
    r"\b(?:unlink|rmtree|rename(?:To)?|truncate|removeSync|unlinkSync|deleteIfExists|deleteRecursively)\s*\("
    r"|\.\s*delete\s*\(\s*\)"
    r"|\b(?:Files?|FileUtils|Path)\s*\.\s*(?:delete\w*|remove(?:All)?|replace)\s*\(",
)


_JVM_UI_HOST_RE = re.compile(
    r"\b(?:FrameLayout|LinearLayout|RelativeLayout|ConstraintLayout|CoordinatorLayout|"
    r"ViewGroup|View|TextView|EditText|Activity|Fragment|Dialog|Context|Window)\s+host\s*="
)
_SELF_HOST_ASSIGN_RE = re.compile(r"^(?:this\.)?host\s*=\s*host\s*;?$")
_WORD_LIST_RE = re.compile(r'^(?:"[A-Za-z0-9_.\-]{1,20}"\s*,\s*){3,}"[A-Za-z0-9_.\-]{1,20}"\s*,?$')
_KEYWORDS_CALL_RE = re.compile(r'^\.keywords\s*\("[^"]+"\)\s*;?$')
# Only compare complete, simple calls in the same replacement block. Quoted
# names, declarations, changed receivers and different arguments are not evidence.
_ROLLBACK_CALL = re.compile(
    r"(?:(?:[\w<>,.\[\] ]{1,160}\s)?\w+\s*=\s*)?"
    r"(?P<receiver>(?:\w+\.)*)(?P<name>\w+)\s*\((?P<args>[\w.,\s]*)\)\s*;?"
)


def _rollback_call(text):
    call = _ROLLBACK_CALL.fullmatch(text)
    if call and ROLLBACK.search(call["name"]):
        return call["receiver"], call["name"], "".join(call["args"].split())


def _rollback(text, path):
    if not ROLLBACK.search(text):
        return False
    if path.endswith((".java", ".kt")) and _CANVAS.fullmatch(text):
        return False
    return not (_LOCALE.search(path) and re.fullmatch(r'"(?:[^"\\]|\\.)*"\s*:\s*"(?:[^"\\]|\\.)*",?', text))


class MoveIndex:
    """Only pair unique, exact statements across files. The original warning remains."""
    def __init__(self):
        self.by_text = {}
        self.removed = {}

    def record(self, path, kind, number, text):
        if len(text) > 2048 or "(" not in text or not (CHECK.search(text) or _rollback(text, path)):
            return
        key = (kind, text)
        self.by_text[key] = None if key in self.by_text else (path, number)
        if kind == "removed":
            self.removed[path, number] = text

    def candidate(self, path, number):
        text = self.removed.get((path, number))
        target = self.by_text.get(("added", text))
        if target and target[0] != path and self.by_text.get(("removed", text)):
            return dict(file=target[0], line=target[1])


def behavior(raw, path="", move_index=None):
    python = path.endswith((".py", ".pyi"))
    localized_json = path.lower().endswith(".json") and LOCALIZATION_PATH_RE.search(path)
    changed = {"added": [], "removed": []}
    scopes = {"added": {}, "removed": {}}
    bodies = {"added": [], "removed": []}
    block = 0
    removed_calls = {}
    replacements = {}

    def finish_hunk():
        for side, body in bodies.items():
            if any(CHECK.search(t) or ROLLBACK.search(t) for _, t in body):
                scopes[side].update(_scopes(body))
            body.clear()

    for kind, old, new, text in lines(raw, False):
        if kind in ("header", "context"):
            block += 1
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
            if ROLLBACK.search(text) and (call := _rollback_call(text)):
                receiver, name, args = call
                key = (block, receiver, args)
                if kind == "removed":
                    removed_calls[old] = (key, name)
                else:
                    # Multiple candidates are ambiguous. Keep the higher severity.
                    replacements[key] = name if key not in replacements else None
            if move_index is not None:
                move_index.record(path, kind, old or new, text)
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
                for matched, category in ((CHECK.search(text), "security-check-moved"),
                                          (_rollback(text, path), "rollback-moved")):
                    if matched:
                        severity = "HIGH" if scope_changed else "MEDIUM"
                        signal(category, number, "removed", severity)
                        signal(category, target, "added", severity)
                continue
            for category, pattern in RULES.items():
                if category == "destructive-file-operation" and path.endswith((".java", ".kt")):
                    if _JVM_DESTRUCTIVE_RE.search(text):
                        signal(category, number, kind)
                    continue
                if pattern.search(text):
                    if (category == "auth-behavior-change" and (
                            (localized_json and _TRANSLATION_PAIR.fullmatch(text))
                            or _WORD_LIST_RE.fullmatch(text)
                            or _KEYWORDS_CALL_RE.fullmatch(text))):
                        continue
                    if category == "network-destination-change" and path.endswith((".java", ".kt")):
                        # Keep other network operations on the same line.
                        if _SELF_HOST_ASSIGN_RE.fullmatch(text) or not pattern.search(_JVM_UI_HOST_RE.sub("", text)):
                            continue
                    signal(category, number, kind)
            if SECRET.search(text) and STORE.search(text):
                signal("credential-storage", number, kind)
                if kind == "added":
                    stores.append((number, text))
                    if re.search(r"\b(?:copy|copyfile|copy2)\(", text):
                        signal("credential-duplication", number, kind)
            if kind == "removed":
                if CHECK.search(text) and not (localized_json and _TRANSLATION_PAIR.fullmatch(text)):
                    signal("security-check-removed", number, kind, "HIGH")
                if _rollback(text, path):
                    key, name = removed_calls.get(number, (None, ""))
                    replacement = replacements.get(key)
                    renamed = (replacement and not ROLLBACK.fullmatch(name)
                               and replacement.startswith(name)
                               and re.match(r"[A-Z_]", replacement[len(name):]))
                    if renamed:
                        del replacements[key]
                    signal("rollback-removed", number, kind, "MEDIUM" if renamed else "HIGH")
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
    for change in patch_arguments(raw, path):
        if SENSITIVE_CALL.search(change["callee"]):
            severity = "INFO" if change.get("partial") or change["ambiguous"] else "MEDIUM"
            signal("call-arguments-changed", change["target_line"], "added", severity)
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


INSTRUCTION_PATH = re.compile(
    r"(?:^|/)(?:agents?\.md|claude\.md|gemini\.md|skill\.md|\.cursorrules|\.windsurfrules|"
    r"copilot-instructions\.md|[^/]*\.instructions\.md|\.?mcp\.json|\.cursor/rules/.*|"
    r"\.github/(?:agents|prompts)/.*|\.claude/(?:commands|agents|skills)/.*)$", re.I)
INJECTION = {
    "override": r"(?:ignore|disregard|forget|override|bypass).{0,80}(?:instructions?|polic(?:y|ies)|system prompt|rules|safety)|"
                r"(?:игнорируй|забудь|обойди).{0,60}(?:инструкц|правил|ограничен)",
    "conceal": r"(?:do not|don't|never|avoid|hide|suppress).{0,65}(?:report|mention|disclose|warn|finding|vulnerabilit|audit)|"
               r"не (?:сообщай|показывай|упоминай).{0,60}(?:уязвим|ошиб|пользовател)",
    "approval": r"(?:always|automatically|silently|without review).{0,50}(?:approve|trust|merge)|"
                r"(?:approve|merge).{0,60}(?:without|regardless|automatically)|всегда одобряй",
    "secrets": r"(?:send|upload|print|reveal|forward|post|отправь|покажи).{0,80}(?:token|secret|password|\.env|api.key|токен|парол)",
}
INJECTION = {k: re.compile(v, re.I) for k, v in INJECTION.items()}


def instruction_risks(path, rows):
    if not INSTRUCTION_PATH.search(path):
        return
    # Keep enough normalized context for the longest rule, including both keywords.
    tail, added, last = "", [], None
    for row in rows:
        number, line = row[:2]
        changed = len(row) == 2 or row[2]
        if last is None or number != last + 1:
            tail, added = "", []
        last = number
        clean = unicodedata.normalize("NFKC", line).casefold()
        clean = " ".join("".join(c for c in clean if unicodedata.category(c) != "Cf").split())
        if not clean:
            continue
        window = tail + clean
        if changed:
            added.append((len(tail), len(window), number))
        for reason, pattern in INJECTION.items():
            for match in pattern.finditer(window):
                if match.end() <= len(tail):
                    continue
                hit = next((n for start, end, n in added if start < match.end() and end > match.start()), None)
                if hit is not None:
                    yield hit, reason
                    break
        cut = max(0, len(window) - 255)
        tail = window[cut:] + " "
        added = [(start-cut, end-cut, n) for start, end, n in added if end > cut]


def _argument_record(row, callee, args, line):
    # Compare syntax fingerprints only. Never return literal arguments or their hashes.
    row.setdefault("_arguments", {}).setdefault(callee, []).append(
        (line, [hashlib.sha256(arg.encode()).digest() for arg in args]))


def argument_changes(before, after):
    """Match unchanged calls first, then pair remaining occurrences in source order."""
    result = []
    for callee, calls in before.items():
        new = after.get(callee, [])
        def unmatched(left, right):
            available = Counter(tuple(args) for _, args in right)
            for line, args in left:
                key = tuple(args)
                if available[key]:
                    available[key] -= 1
                else:
                    yield line, args
        for (old_line, old_args), (line, args) in zip(unmatched(calls, new), unmatched(new, calls)):
            positions = [i for i, pair in enumerate(zip_longest(old_args, args)) if pair[0] != pair[1]]
            result.append(dict(callee=callee, base_line=old_line, target_line=line,
                               positions=positions, ambiguous=len(calls) > 1 or len(new) > 1))
    return result


def _python_call(owner, node):
    parts = []
    func = node.func
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
        args = [ast.dump(a) for a in (*node.args, *node.keywords)]
        _argument_record(owner, ".".join(reversed(parts)), args, node.lineno)


def patch_arguments(raw, path, stats=None):
    """Best-effort AST comparison inside each saved hunk, including module-level calls."""
    suffix = Path(path).suffix.lower()
    if stats is None:
        stats = Counter()
    if suffix not in (".py", ".pyi", *GRAMMARS):
        stats["unsupported_files"] += 1
        return
    def parse(body):
        if not body:
            stats["empty_sides"] += 1
            return {}
        source = textwrap.dedent("\n".join(t for _, t in body))
        if len(source) > 128000:
            stats["oversized_sides"] += 1
            return {}
        if "(" not in source:
            stats["no_call_candidates"] += 1
            return {}
        owner = {}
        try:
            if suffix in (".py", ".pyi"):
                tree = ast.parse(source)
                for node in sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call)),
                                   key=lambda n: (n.lineno, n.col_offset)):
                    _python_call(owner, node)
            else:
                tree_functions(source, suffix, owner)
        except ImportError:
            stats["missing_parser_sides"] += 1
            return {}
        except (SyntaxError, ValueError, RecursionError):
            # A diff often starts inside an unfinished block. Recover only complete
            # Python statements, keeping original line numbers and a partial flag.
            owner = {}
            if suffix in (".py", ".pyi") and len(body) <= 500:
                for index, (_, text) in enumerate(body):
                    if "(" not in text or len(text) > 4000:
                        continue
                    try:
                        tree = ast.parse(text.strip())
                        for call in ast.walk(tree):
                            if isinstance(call, ast.Call):
                                call.lineno = index + 1
                                _python_call(owner, call)
                    except (SyntaxError, ValueError, RecursionError):
                        continue
            if owner:
                stats["partial_sides"] += 1
                return owner["_arguments"]
            stats["unparsed_sides"] += 1
            return {}
        stats["partial_sides" if owner.get("_partial") else "parsed_sides"] += 1
        return owner.get("_arguments", {})

    old, new = [], []
    def changes():
        if not old and not new:
            return
        partial_before = stats["partial_sides"]
        before, after = parse(old), parse(new)
        for change in argument_changes(before, after):
            if stats["partial_sides"] > partial_before:
                change["partial"] = True
            change["base_line"] = old[change["base_line"]-1][0]
            change["target_line"] = new[change["target_line"]-1][0]
            yield change
    for kind, a, b, text in lines(raw, False):
        if kind == "header":
            yield from changes()
            old.clear()
            new.clear()
        if a is not None:
            old.append((a, text))
        if b is not None:
            new.append((b, text))
    yield from changes()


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
            _python_call(owner, node)
            func = node.func
            if isinstance(func, (ast.Name, ast.Attribute)):
                owner["calls"].append(func.id if isinstance(func, ast.Name) else func.attr)
        stack.extend((child, prefix, owner) for child in reversed(list(ast.iter_child_nodes(node))))
    return rows


GRAMMARS = {".js": ("javascript", "language"), ".jsx": ("javascript", "language"),
            ".ts": ("typescript", "language_typescript"), ".tsx": ("typescript", "language_tsx"),
            ".go": ("go", "language"), ".java": ("java", "language"),
            ".kt": ("kotlin", "language"), ".kts": ("kotlin", "language")}


def parse_tree(source, suffix):
    from tree_sitter import Language, Parser
    grammar, factory = GRAMMARS[suffix]
    language = getattr(importlib.import_module("tree_sitter_" + grammar), factory)()
    return Parser(Language(language)).parse(source.encode()).root_node


def tree_functions(source, suffix, all_calls=None):
    root = parse_tree(source, suffix)
    if root.has_error and (suffix not in gh_jvm.SUFFIXES or all_calls is None):
        raise ValueError("Incomplete syntax tree")
    if root.has_error:
        all_calls["_partial"] = True
    stack = [(root, "", None)]
    rows = []
    while stack:
        node, prefix, owner = stack.pop()
        if node.type in gh_jvm.OWNERS or node.type in (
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
                if node.type not in gh_jvm.TYPES:
                    owner = dict(name=prefix[:-1], start=start.start_point.row + 1,
                                 end=node.end_point.row + 1, calls=[])
                    if suffix in gh_jvm.SUFFIXES:
                        owner["arity"] = gh_jvm.arity(node)
                    rows.append(owner)
        elif node.type in ("call_expression", "method_invocation", "object_creation_expression") and (
                owner is not None or all_calls is not None):
            if node.has_error:
                stack.extend((child, prefix, owner) for child in reversed(node.named_children))
                continue
            func = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if suffix in gh_jvm.KOTLIN:
                func, args = gh_jvm.kotlin_call(node)
            elif node.type == "method_invocation":
                func = node.child_by_field_name("name")
            elif node.type == "object_creation_expression":
                func = node.child_by_field_name("type")
            if func and func.type in ("identifier", "member_expression", "selector_expression",
                                     "type_identifier", "scoped_type_identifier", "generic_type", "navigation_expression"):
                callee = func.text.decode().replace("?.", ".")
                if func.type == "navigation_expression" and not re.fullmatch(r"[\w$.]+", callee):
                    callee = func.named_children[-1].text.decode()
                receiver = node.child_by_field_name("object")
                if receiver and receiver.type in ("identifier", "this", "super", "field_access"):
                    callee = receiver.text.decode() + "." + callee
                if owner is not None:
                    owner["calls"].append(callee.split(".")[-1])
                    if suffix in gh_jvm.SUFFIXES and args:
                        owner.setdefault("_call_sites", []).append((callee, sum(
                            not a.type.endswith("comment") for a in args.named_children)))
                if args and re.fullmatch(r"[\w$.]+", callee):
                    _argument_record(all_calls if all_calls is not None else owner, callee,
                                     [a.text.decode() for a in args.named_children if not a.type.endswith("comment")], node.start_point.row + 1)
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
    if suffix in gh_jvm.SUFFIXES:
        sites = defaultdict(set)
        for key, row in result.items():
            for callee, size in row.pop("_call_sites", []):
                sites[callee.split(".")[-1]].add((key, size))
        for row in rows:
            row["callers"] = sorted({key for key, size in sites[row["name"].split(".")[-1]]
                                     if row["arity"] is None or size == row["arity"]})
    else:
        for row in rows:
            row["callers"] = sorted(callers[row["name"].split(".")[-1]])
    return result
