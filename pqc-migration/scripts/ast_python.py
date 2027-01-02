#!/usr/bin/env python3
"""Stdlib AST analyzer for Python files: resolves aliases, skips docstrings, collects import->call edges, and tracks per-scope config_source."""
import ast
import io
import re
import tokenize

_IMPORT_RULES = {
    "Crypto.PublicKey.RSA": ("rsa-keygen", "Crypto.PublicKey.RSA"),
    "Crypto.PublicKey.ECC": ("ecc-keygen", "Crypto.PublicKey.ECC"),
    "Crypto.PublicKey.DSA": ("dsa-keygen", "Crypto.PublicKey.DSA"),
    "Crypto.Signature.pkcs1_15": ("rsa-sign", "Crypto.Signature.pkcs1_15"),
    "Crypto.Signature.pss": ("rsa-sign", "Crypto.Signature.pss"),
    "Crypto.Cipher.PKCS1_OAEP": ("rsa-encrypt", "Crypto.Cipher.PKCS1_OAEP"),
    "Crypto.Cipher.PKCS1_v1_5": ("rsa-encrypt", "Crypto.Cipher.PKCS1_v1_5"),
    "Cryptodome.PublicKey.RSA": ("rsa-keygen", "Cryptodome.PublicKey.RSA"),
    "Cryptodome.PublicKey.ECC": ("ecc-keygen", "Cryptodome.PublicKey.ECC"),
    "Cryptodome.PublicKey.DSA": ("dsa-keygen", "Cryptodome.PublicKey.DSA"),
    "Cryptodome.Signature.pkcs1_15": ("rsa-sign", "Cryptodome.Signature.pkcs1_15"),
    "Cryptodome.Signature.pss": ("rsa-sign", "Cryptodome.Signature.pss"),
    "Cryptodome.Cipher.PKCS1_OAEP": ("rsa-encrypt", "Cryptodome.Cipher.PKCS1_OAEP"),
    "Cryptodome.Cipher.PKCS1_v1_5": ("rsa-encrypt", "Cryptodome.Cipher.PKCS1_v1_5"),
}

_ATTR_CALL_RULES = {
    ("cryptography.hazmat.primitives.asymmetric.rsa", "generate_private_key"): "rsa-keygen",
    ("cryptography.hazmat.primitives.asymmetric.ec", "generate_private_key"): "ecc-keygen",
    ("cryptography.hazmat.primitives.asymmetric.ec", "ECDH"): "kex-ecdh",
    ("cryptography.hazmat.primitives.asymmetric.dsa", "generate_private_key"): "dsa-keygen",
    ("cryptography.hazmat.primitives.asymmetric.dsa", "generate_parameters"): "dsa-keygen",
    ("cryptography.hazmat.primitives.asymmetric.ed25519", "Ed25519PrivateKey"): "ecc-keygen",
    ("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey", "generate"): "ecc-keygen",
    ("cryptography.hazmat.primitives.asymmetric.ed448.Ed448PrivateKey", "generate"): "ecc-keygen",
    ("cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey", "generate"): "kex-ecdh",
    ("cryptography.hazmat.primitives.asymmetric.x448.X448PrivateKey", "generate"): "kex-ecdh",
    ("cryptography.hazmat.primitives.asymmetric.x448.X448PrivateKey", "from_private_bytes"): "kex-ecdh",
    ("cryptography.hazmat.primitives.asymmetric.padding", "OAEP"): "rsa-encrypt",
    ("cryptography.hazmat.primitives.asymmetric.padding", "PSS"): "rsa-sign",
    ("Crypto.PublicKey.RSA", "generate"): "rsa-keygen",
    ("Crypto.PublicKey.ECC", "generate"): "ecc-keygen",
    ("Crypto.PublicKey.DSA", "generate"): "dsa-keygen",
    ("Crypto.Signature.pkcs1_15", "new"): "rsa-sign",
    ("Crypto.Signature.pss", "new"): "rsa-sign",
    ("Crypto.Cipher.PKCS1_OAEP", "new"): "rsa-encrypt",
    ("Crypto.Cipher.PKCS1_v1_5", "new"): "rsa-encrypt",
    ("Cryptodome.PublicKey.RSA", "generate"): "rsa-keygen",
    ("Cryptodome.PublicKey.ECC", "generate"): "ecc-keygen",
    ("Cryptodome.PublicKey.DSA", "generate"): "dsa-keygen",
    ("Cryptodome.Signature.pkcs1_15", "new"): "rsa-sign",
    ("Cryptodome.Signature.pss", "new"): "rsa-sign",
    ("Cryptodome.Cipher.PKCS1_OAEP", "new"): "rsa-encrypt",
    ("Cryptodome.Cipher.PKCS1_v1_5", "new"): "rsa-encrypt",
    ("ssl", "PROTOCOL_TLSv1_2"): "tls-protocols",
    ("ssl", "PROTOCOL_TLSv1_1"): "tls-protocols",
    ("ssl", "PROTOCOL_TLSv1"): "tls-protocols",
    ("ssl.TLSVersion", "TLSv1_2"): "tls-protocols",
    ("ssl.TLSVersion", "TLSv1_1"): "tls-protocols",
    ("ssl.TLSVersion", "TLSv1"): "tls-protocols",
}


def _resolve_dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_dotted(node.value)
        if parent:
            return f"{parent}.{node.attr}"
    return None


_TRIVIA_TOKENS = frozenset({
    tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
    tokenize.COMMENT, tokenize.ENDMARKER,
})


def _collect_string_only_lines(tree, source):
    """Return the lines that hold nothing but docstring or multiline string text."""
    standalone = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            standalone.add((node.value.lineno, node.value.col_offset))

    string_lines = set()
    code_lines = set()
    for tok in tokenize.generate_tokens(io.StringIO(source, newline=None).readline):
        if tok.type in _TRIVIA_TOKENS or tok.string in ("", ";"):
            continue
        (start, col), (end, _) = tok.start, tok.end
        # Before Python 3.12 an f-string is one STRING token and may hold real code.
        is_text = tok.type == tokenize.STRING and "f" not in re.match(r"[A-Za-z]*", tok.string).group().lower()
        if is_text and (start != end or (start, col) in standalone):
            string_lines.update(range(start, end + 1))
        else:
            code_lines.update({start, end})
    return string_lines - code_lines


_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _record_scope_imports(stmts, aliases, hits, edges, seen_hits, seen_edges):
    """Collect import aliases and import-level hits for direct statements in a single scope."""
    stack = list(reversed(stmts))
    while stack:
        node = stack.pop()
        if isinstance(node, _SCOPE_NODES):
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    aliases[alias.name] = alias.name
                if alias.name in _IMPORT_RULES:
                    rid, target = _IMPORT_RULES[alias.name]
                    key = (rid, node.lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        hits.append((rid, node.lineno, target))
                    edge = (alias.name, target, rid, node.lineno)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        edges.append(edge)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                full = f"{node.module}.{alias.name}"
                aliases[local] = full
                if full in _IMPORT_RULES:
                    rid, target = _IMPORT_RULES[full]
                    key = (rid, node.lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        hits.append((rid, node.lineno, target))
                    edge = (node.module, alias.name, rid, node.lineno)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        edges.append(edge)
        else:
            stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _expand_dotted(dotted, aliases):
    parts = dotted.split(".")
    if parts[0] in aliases:
        base = aliases[parts[0]]
        return ".".join([base] + parts[1:])
    return dotted


_FIXED_ALG_RULES = {
    "rsa-keygen", "ecc-keygen", "dsa-keygen", "kex-ecdh", "rsa-encrypt", "rsa-sign",
}
_HARDCODED_TLS_ATTRS = {
    ("ssl", "PROTOCOL_TLSv1_2"),
    ("ssl", "PROTOCOL_TLSv1_1"),
    ("ssl", "PROTOCOL_TLSv1"),
    ("ssl", "OP_NO_TLSv1_3"),
    ("ssl.TLSVersion", "TLSv1_2"),
    ("ssl.TLSVersion", "TLSv1_1"),
    ("ssl.TLSVersion", "TLSv1"),
}
_ALG_KWARGS = frozenset({
    "algorithm", "algorithms", "alg", "algs", "curve",
    "min_version", "minimum_version", "protocol", "ssl_version",
})
_CONFIG_OBJ_BASES = frozenset({"config", "cfg", "settings", "environ", "env", "args", "opts", "options"})  # allowlist: AST name matching, not reading env
_CONFIG_ATTR_PARENTS = frozenset({"settings", "config", "cfg", "args", "opts", "options"})
_CONFIG_GETTER_NAMES = frozenset({"getenv", "get_env", "get_option", "get_config"})
_ALG_VAR_NAME_RX = re.compile(r"(?i)(?:^|_)(?:alg|algorithm|algorithms|curve|kex|tls_?ver|min_?ver|protocol|cipher)(?:$|_)")
_TLS_VERSION_ATTRS = frozenset({"minimum_version", "maximum_version", "protocol"})


def _is_config_receiver(node):
    """Return True for config/settings/env names or attributes (e.g. app.config, self.settings)."""
    if isinstance(node, ast.Name):
        return node.id.lower() in _CONFIG_OBJ_BASES
    if isinstance(node, ast.Attribute):
        return node.attr.lower() in _CONFIG_OBJ_BASES
    return False


def _expr_origin(node, origins, aliases):
    """Classify an expression AST node as 'config', 'hardcoded', or 'unknown'."""
    if isinstance(node, ast.Name):
        return origins.get(node.id, "unknown")
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or node.value is None:
            return "unknown"
        if isinstance(node.value, (str, int)):
            return "hardcoded"
        return "unknown"
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        if not node.elts:
            return "unknown"
        sub = [_expr_origin(e, origins, aliases) for e in node.elts]
        if "config" in sub:
            return "config"
        if all(s == "hardcoded" for s in sub):
            return "hardcoded"
        return "unknown"
    if isinstance(node, ast.BoolOp):
        sub = [_expr_origin(v, origins, aliases) for v in node.values]
        if "config" in sub:
            return "config"
        if all(s == "hardcoded" for s in sub):
            return "hardcoded"
        return "unknown"
    if isinstance(node, ast.IfExp):
        sub = (_expr_origin(node.body, origins, aliases), _expr_origin(node.orelse, origins, aliases))
        if "config" in sub:
            return "config"
        if all(s == "hardcoded" for s in sub):
            return "hardcoded"
        return "unknown"
    if isinstance(node, ast.Dict):
        if not node.values:
            return "unknown"
        sub = [_expr_origin(v, origins, aliases) for v in node.values]
        if "config" in sub:
            return "config"
        if all(s == "hardcoded" for s in sub):
            return "hardcoded"
        return "unknown"
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Name) and node.value.id in origins:
            return origins[node.value.id]
        dotted = _resolve_dotted(node.value)
        if dotted:
            expanded = _expand_dotted(dotted, aliases)
            if expanded == "os.environ":  # allowlist: AST name matching, not reading env
                return "config"
        if _is_config_receiver(node.value):
            return "config"
        return "unknown"
    if isinstance(node, ast.Attribute):
        dotted = _resolve_dotted(node)
        if dotted:
            expanded = _expand_dotted(dotted, aliases)
            if "." in expanded:
                mod_part, attr_part = expanded.rsplit(".", 1)
                if (mod_part, attr_part) in _HARDCODED_TLS_ATTRS:
                    return "hardcoded"
        if isinstance(node.value, ast.Name) and node.value.id.lower() in _CONFIG_ATTR_PARENTS:
            return "config"
        if (
            isinstance(node.value, ast.Attribute)
            and node.value.attr.lower() in _CONFIG_ATTR_PARENTS
        ):
            return "config"
        return "unknown"
    if isinstance(node, ast.Call):
        dotted = _resolve_dotted(node.func)
        if dotted:
            expanded = _expand_dotted(dotted, aliases)
            if expanded in ("os.getenv", "os.environ.get", "environ.get"):  # allowlist: AST name matching, not reading env
                return "config"
            tail = expanded.rsplit(".", 1)[-1].lower()
            if tail in _CONFIG_GETTER_NAMES:
                return "config"
            if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
                if _is_config_receiver(node.func.value):
                    return "config"
        return "unknown"
    return "unknown"


def _record_config_source(line_sources, lineno, source_kind):
    """Store line-level config_source without letting 'unknown' erase a known result."""
    if lineno is None or source_kind not in ("config", "hardcoded"):
        return
    prev = line_sources.get(lineno)
    if prev is None:
        line_sources[lineno] = source_kind
    elif prev != source_kind and prev == "hardcoded" and source_kind == "config":
        line_sources[lineno] = "config"


def _inspect_call_config_source(node, aliases, origins, line_sources):
    """Record config_source for algorithm-parameterized calls (e.g. jwt.encode)."""
    dotted = _resolve_dotted(node.func)
    expanded = _expand_dotted(dotted, aliases) if dotted else ""
    for kw in node.keywords:
        if kw.arg and kw.arg.lower() in _ALG_KWARGS:
            _record_config_source(line_sources, node.lineno, _expr_origin(kw.value, origins, aliases))
            return
    if expanded.endswith((".encode", ".decode")) and len(node.args) >= 3:
        tail_mod = expanded.rsplit(".", 1)[0].lower()
        if tail_mod.endswith("jwt") or tail_mod == "jwt":
            _record_config_source(line_sources, node.lineno, _expr_origin(node.args[2], origins, aliases))


_PKCS1V15_MODULE = "cryptography.hazmat.primitives.asymmetric.padding"
_PKCS1V15_METHOD_RULES = {
    "encrypt": "rsa-encrypt",
    "decrypt": "rsa-encrypt",
    "sign": "rsa-sign",
    "verify": "rsa-sign",
}


def _pkcs1v15_rule_for_call(node, aliases):
    """PKCS1v15 padding is used for both RSA encryption and signing, so the
    enclosing method decides the rule: encrypt/decrypt -> rsa-encrypt,
    sign/verify -> rsa-sign. Returns the rule id or None."""
    if not isinstance(node.func, ast.Attribute):
        return None
    rid = _PKCS1V15_METHOD_RULES.get(node.func.attr)
    if not rid:
        return None
    # Only a direct argument counts: PKCS1v15() nested inside another call
    # (e.g. encrypt(make(padding.PKCS1v15()))) is not this method's padding.
    for arg in list(node.args) + [kw.value for kw in node.keywords]:
        if isinstance(arg, ast.Call):
            dotted = _resolve_dotted(arg.func)
            if dotted and _expand_dotted(dotted, aliases) == _PKCS1V15_MODULE + ".PKCS1v15":
                return rid
    return None


def _walk_scope(stmts, parent_aliases, hits, edges, seen_hits, seen_edges, parent_origins=None, line_sources=None):
    """Analyze a scope with its own copy of aliases and variable origins so siblings do not collide."""
    aliases = dict(parent_aliases)
    origins = dict(parent_origins) if parent_origins else {}
    if line_sources is None:
        line_sources = {}
    _record_scope_imports(stmts, aliases, hits, edges, seen_hits, seen_edges)

    def _visit_expr(expr_node):
        stack = [expr_node]
        while stack:
            node = stack.pop()
            if isinstance(node, _SCOPE_NODES):
                child_body = [node.body] if isinstance(node, ast.Lambda) else list(node.body)
                _walk_scope(child_body, aliases, hits, edges, seen_hits, seen_edges, origins, line_sources)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for sub in node.decorator_list:
                        _visit_expr(sub)
                    for sub in node.args.defaults:
                        _visit_expr(sub)
                    for sub in node.args.kw_defaults:
                        if sub is not None:
                            _visit_expr(sub)
                elif isinstance(node, ast.ClassDef):
                    for sub in node.decorator_list:
                        _visit_expr(sub)
                    for sub in node.bases:
                        _visit_expr(sub)
                    for kw in node.keywords:
                        _visit_expr(kw.value)
                elif isinstance(node, ast.Lambda):
                    for sub in node.args.defaults:
                        _visit_expr(sub)
                    for sub in node.args.kw_defaults:
                        if sub is not None:
                            _visit_expr(sub)
                continue
            if isinstance(node, ast.Call):
                dotted = _resolve_dotted(node.func)
                _inspect_call_config_source(node, aliases, origins, line_sources)
            elif isinstance(node, ast.Attribute):
                dotted = _resolve_dotted(node)
            else:
                dotted = None
            if isinstance(node, ast.Call):
                pkcs1_rid = _pkcs1v15_rule_for_call(node, aliases)
                if pkcs1_rid:
                    key = (pkcs1_rid, node.lineno)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        hits.append((pkcs1_rid, node.lineno, _PKCS1V15_MODULE + ".PKCS1v15"))
                    edge = (_PKCS1V15_MODULE, "PKCS1v15", pkcs1_rid, node.lineno)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        edges.append(edge)
            if dotted:
                expanded = _expand_dotted(dotted, aliases)
                if "." in expanded:
                    mod_part, attr_part = expanded.rsplit(".", 1)
                    rid = _ATTR_CALL_RULES.get((mod_part, attr_part))
                    if rid:
                        key = (rid, node.lineno)
                        if key not in seen_hits:
                            seen_hits.add(key)
                            hits.append((rid, node.lineno, expanded))
                        edge = (mod_part, attr_part, rid, node.lineno)
                        if edge not in seen_edges:
                            seen_edges.add(edge)
                            edges.append(edge)
                        if rid in _FIXED_ALG_RULES:
                            _record_config_source(line_sources, node.lineno, "hardcoded")
                        elif rid == "tls-protocols":
                            _record_config_source(line_sources, node.lineno, "hardcoded")
            stack.extend(reversed(list(ast.iter_child_nodes(node))))

    def _walk_stmts(stmt_list, cur_origins):
        nonlocal origins
        saved_origins = origins
        origins = cur_origins
        try:
            for stmt in stmt_list:
                if isinstance(stmt, _SCOPE_NODES):
                    child_body = [stmt.body] if isinstance(stmt, ast.Lambda) else list(stmt.body)
                    _walk_scope(child_body, aliases, hits, edges, seen_hits, seen_edges, origins, line_sources)
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for sub in stmt.decorator_list:
                            _visit_expr(sub)
                        for sub in stmt.args.defaults:
                            _visit_expr(sub)
                        for sub in stmt.args.kw_defaults:
                            if sub is not None:
                                _visit_expr(sub)
                    elif isinstance(stmt, ast.ClassDef):
                        for sub in stmt.decorator_list:
                            _visit_expr(sub)
                        for sub in stmt.bases:
                            _visit_expr(sub)
                        for kw in stmt.keywords:
                            _visit_expr(kw.value)
                    continue
                if isinstance(stmt, ast.Assign):
                    _visit_expr(stmt.value)
                    rhs_origin = _expr_origin(stmt.value, origins, aliases)
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            origins[target.id] = rhs_origin
                            if _ALG_VAR_NAME_RX.search(target.id):
                                _record_config_source(line_sources, stmt.lineno, rhs_origin)
                        elif isinstance(target, ast.Attribute) and target.attr in _TLS_VERSION_ATTRS:
                            _visit_expr(target.value)
                            _record_config_source(line_sources, stmt.lineno, rhs_origin)
                        else:
                            _visit_expr(target)
                elif isinstance(stmt, ast.AnnAssign):
                    if stmt.value is not None:
                        _visit_expr(stmt.value)
                        rhs_origin = _expr_origin(stmt.value, origins, aliases)
                        if isinstance(stmt.target, ast.Name):
                            origins[stmt.target.id] = rhs_origin
                            if _ALG_VAR_NAME_RX.search(stmt.target.id):
                                _record_config_source(line_sources, stmt.lineno, rhs_origin)
                        elif isinstance(stmt.target, ast.Attribute) and stmt.target.attr in _TLS_VERSION_ATTRS:
                            _visit_expr(stmt.target.value)
                            _record_config_source(line_sources, stmt.lineno, rhs_origin)
                elif isinstance(stmt, ast.AugAssign):
                    _visit_expr(stmt.value)
                    _visit_expr(stmt.target)
                    if isinstance(stmt.target, ast.Attribute) and stmt.target.attr == "options":
                        _record_config_source(line_sources, stmt.lineno, _expr_origin(stmt.value, origins, aliases))
                elif isinstance(stmt, ast.If):
                    _visit_expr(stmt.test)
                    body_orig = dict(origins)
                    else_orig = dict(origins)
                    _walk_stmts(stmt.body, body_orig)
                    _walk_stmts(stmt.orelse, else_orig)
                    for k in set(body_orig) | set(else_orig):
                        bv = body_orig.get(k, "unknown")
                        ev = else_orig.get(k, "unknown")
                        if bv == ev:
                            origins[k] = bv
                        else:
                            origins[k] = "unknown"
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    _visit_expr(stmt.iter)
                    pre = dict(origins)
                    body_orig = dict(origins)
                    else_orig = dict(origins)
                    _walk_stmts(stmt.body, body_orig)
                    _walk_stmts(stmt.orelse, else_orig)
                    for k in (set(body_orig) | set(else_orig)):
                        vals = {pre.get(k, "unknown"), body_orig.get(k, "unknown"), else_orig.get(k, "unknown")}
                        if len(vals) > 1:
                            origins[k] = "unknown"
                elif isinstance(stmt, ast.While):
                    _visit_expr(stmt.test)
                    pre = dict(origins)
                    body_orig = dict(origins)
                    else_orig = dict(origins)
                    _walk_stmts(stmt.body, body_orig)
                    _walk_stmts(stmt.orelse, else_orig)
                    for k in (set(body_orig) | set(else_orig)):
                        vals = {pre.get(k, "unknown"), body_orig.get(k, "unknown"), else_orig.get(k, "unknown")}
                        if len(vals) > 1:
                            origins[k] = "unknown"
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        _visit_expr(item.context_expr)
                    _walk_stmts(stmt.body, origins)
                elif isinstance(stmt, ast.Try):
                    pre = dict(origins)
                    branches = [dict(origins)]
                    _walk_stmts(stmt.body, branches[0])
                    for h in stmt.handlers:
                        h_orig = dict(origins)
                        _walk_stmts(h.body, h_orig)
                        branches.append(h_orig)
                    else_orig = dict(origins)
                    _walk_stmts(stmt.orelse, else_orig)
                    branches.append(else_orig)
                    final_orig = dict(origins)
                    _walk_stmts(stmt.finalbody, final_orig)
                    branches.append(final_orig)
                    all_keys = set().union(*branches)
                    for k in all_keys:
                        vals = {pre.get(k, "unknown")} | {b.get(k, "unknown") for b in branches}
                        if len(vals) > 1:
                            origins[k] = "unknown"
                elif not isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    for child in ast.iter_child_nodes(stmt):
                        if isinstance(child, ast.expr):
                            _visit_expr(child)
        finally:
            origins = saved_origins

    _walk_stmts(stmts, origins)


def analyze_python_with_config(source):
    """Parse Python source with stdlib ast and return cross-line config_source hints.

    Returns (parsed_ok, string_lines, hits, edges, line_config_sources).
    """
    try:
        tree = ast.parse(source)
        hits = []
        edges = []
        seen_hits = set()
        seen_edges = set()
        line_sources = {}
        _walk_scope(list(tree.body), {}, hits, edges, seen_hits, seen_edges, {}, line_sources)
        string_lines = _collect_string_only_lines(tree, source)
    except (SyntaxError, RecursionError, ValueError, MemoryError, tokenize.TokenError):
        return False, set(), [], [], {}

    hits.sort(key=lambda item: (item[1], item[0]))
    edges.sort(key=lambda item: (item[3], item[2], item[0], item[1]))
    return True, string_lines, hits, edges, line_sources


def analyze_python(source):
    """Parse Python source with stdlib ast.

    Returns (parsed_ok, string_lines, hits, edges):
      - parsed_ok: bool (False on SyntaxError/RecursionError/ValueError/MemoryError, caller should fall back to regex)
      - string_lines: set of 1-based line numbers belonging to standalone string/docstring statements
      - hits: list of (rule_id, lineno, target_expr)
      - edges: list of (imported_module, symbol, rule_id, lineno)
    """
    ok, string_lines, hits, edges, _ = analyze_python_with_config(source)
    return ok, string_lines, hits, edges
