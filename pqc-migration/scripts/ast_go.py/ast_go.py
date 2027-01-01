"""Stdlib-only, scope-aware config_source tracking for Go source files.

Go has no stdlib parser in Python, so this module works on the source text the
way a reviewer would: it follows assignments inside a function body and records
whether a value came from a configuration read or from a literal written into
the code. ``scan_repo.py`` uses the result to label crypto, JWT and TLS findings
that would otherwise all fall back to the single-line heuristic.

The rules are deliberately conservative. Whenever an origin cannot be
established, or a variable is written in more than one branch, the value is
left unresolved instead of being guessed as configuration.
"""

import re

_CONFIG_CALL_RX = re.compile(
    r"\b(?:os\.Getenv|os\.LookupEnv)\s*\("  # allowlist: text matching, not reading the environment
    r"|\b(?:viper|config|cfg|conf|settings|env|opts|options)\.\w+\s*\("
    r"|\bflag\.(?:String|Int|Int64|Bool|Duration|Float64)\s*\("
)

_LITERAL_RX = re.compile(r'^(?:"(?:\\.|[^"\\])*"|`[^`]*`|\d+(?:\.\d+)?\b)')

_ASSIGN_RX = re.compile(
    r"^\s*(?:var\s+)?([A-Za-z_]\w*)(?:\s+[^=]*?)?\s*(?::=|=)(?!=)\s*(.+)$"
)

_CALL_RX = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(")

_IDENT_RX = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\b")

_BLOCK_OPEN_RX = re.compile(r"\b(?:if|for|switch|select)\b")

_FUNC_RX = re.compile(r"^\s*func\b")

_KEYWORDS = {
    "break", "case", "chan", "const", "continue", "default", "defer", "else",
    "fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
    "map", "package", "range", "return", "select", "struct", "switch", "type",
    "var", "true", "false", "nil", "len", "cap", "make", "new", "append",
}

_STRING_RX = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`|\'(?:\\.|[^\'\\])*\'')


def _strip_comment(line):
    """Drop a trailing // comment, leaving string literals intact."""
    out = []
    in_str = None
    i = 0
    while i < len(line):
        ch = line[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and in_str == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _mask_strings(code):
    """Replace string literal contents with placeholders so brace counting is safe."""
    return _STRING_RX.sub('""', code)


def _expr_origin(expr, origins):
    """Classify an expression as 'config', 'hardcoded', or 'unknown'."""
    text = expr.strip()
    if not text:
        return "unknown"
    if _CONFIG_CALL_RX.search(text):
        return "config"
    if _LITERAL_RX.match(text):
        return "hardcoded"
    first = _IDENT_RX.search(text)
    if not first:
        return "unknown"
    name = first.group(1)
    if name in origins:
        return origins[name]
    head = name.split(".", 1)[0]
    if head in origins:
        return origins[head]
    if name not in _KEYWORDS and "." in name and name.split(".", 1)[0] not in _KEYWORDS:
        # Package-qualified constant such as tls.VersionTLS12 or crypto.SHA256.
        return "hardcoded"
    return "unknown"


def _argument_origin(text, origins):
    """Origin of the value a call is driven by: prefer a resolved config read."""
    found = "unknown"
    for match in _IDENT_RX.finditer(text):
        name = match.group(1)
        origin = origins.get(name) or origins.get(name.split(".", 1)[0])
        if origin == "config":
            return "config"
        if origin == "hardcoded" and found == "unknown":
            found = "hardcoded"
    if found == "unknown" and _LITERAL_RX.match(text.strip()):
        return "hardcoded"
    return found


def analyze_go_with_config(source):
    """Return (parsed_ok, line_config_sources) for a Go source file.

    ``line_config_sources`` maps a 1-based line number to 'config' or
    'hardcoded' when a call on that line is driven by a value whose origin was
    resolved. Lines with no reliable origin are left out.
    """
    lines = source.splitlines()
    line_sources = {}
    origins = {}
    func_depth = None
    depth = 0
    conditional_depth = None
    pending = ""
    pending_start = 0
    pending_conditional = False

    def flush(text, start_line, in_conditional):
        if not text.strip():
            return
        masked = _mask_strings(text)
        assign = _ASSIGN_RX.match(text)
        if assign:
            name, rhs = assign.group(1), assign.group(2)
            origin = "unknown" if in_conditional else _expr_origin(rhs, origins)
            previous = origins.get(name)
            if previous is not None and previous != origin:
                origins[name] = "unknown"
            else:
                origins[name] = origin
        for call in _CALL_RX.finditer(masked):
            callee = call.group(1)
            if callee in _KEYWORDS:
                continue
            start = call.end()
            depth_inner = 1
            i = start
            while i < len(masked) and depth_inner:
                if masked[i] == "(":
                    depth_inner += 1
                elif masked[i] == ")":
                    depth_inner -= 1
                i += 1
            args = text[start:i - 1] if i > start else ""
            origin = _argument_origin(args, origins)
            if origin == "unknown" and _CONFIG_CALL_RX.search(args):
                origin = "config"
            if origin in ("config", "hardcoded"):
                prev = line_sources.get(start_line)
                if prev == "config" or (prev is None) or (prev == "hardcoded" and origin == "config"):
                    line_sources[start_line] = "config" if "config" in (prev, origin) else origin

    for lineno, raw in enumerate(lines, 1):
        code = _strip_comment(raw)
        masked = _mask_strings(code)
        if not pending and not code.strip():
            continue
        if not pending:
            pending_start = lineno
            pending_conditional = False
        pending += " " + code
        opens = masked.count("{") - masked.count("}")
        parens = masked.count("(") - masked.count(")")
        if _BLOCK_OPEN_RX.search(masked):
            pending_conditional = True
        if parens > 0:
            continue
        in_conditional = pending_conditional or (
            conditional_depth is not None and depth > conditional_depth
        )
        flush(pending, pending_start, in_conditional)
        pending = ""
        depth += opens
        if _FUNC_RX.match(code):
            func_depth = depth
            origins = {}
            conditional_depth = None
        elif _BLOCK_OPEN_RX.search(masked) and "{" in masked:
            if conditional_depth is None or depth > conditional_depth:
                conditional_depth = depth - 1 if "{" in masked else conditional_depth
        if "}" in masked and func_depth is not None and depth <= func_depth:
            origins = {}
            func_depth = None
            conditional_depth = None
    return True, line_sources
