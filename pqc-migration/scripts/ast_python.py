#!/usr/bin/env python3
"""Stdlib AST analyzer for Python files: resolves aliases, skips docstrings, and collects import->call edges."""
import ast

_IMPORT_RULES = {
    "Crypto.PublicKey.RSA": ("rsa-keygen", "Crypto.PublicKey.RSA"),
    "Crypto.PublicKey.ECC": ("ecc-keygen", "Crypto.PublicKey.ECC"),
    "Crypto.Signature.pkcs1_15": ("rsa-sign", "Crypto.Signature.pkcs1_15"),
    "Crypto.Signature.pss": ("rsa-sign", "Crypto.Signature.pss"),
    "Crypto.Cipher.PKCS1_OAEP": ("rsa-encrypt", "Crypto.Cipher.PKCS1_OAEP"),
    "Crypto.Cipher.PKCS1_v1_5": ("rsa-encrypt", "Crypto.Cipher.PKCS1_v1_5"),
    "Cryptodome.PublicKey.RSA": ("rsa-keygen", "Cryptodome.PublicKey.RSA"),
    "Cryptodome.PublicKey.ECC": ("ecc-keygen", "Cryptodome.PublicKey.ECC"),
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
    ("cryptography.hazmat.primitives.asymmetric.padding", "OAEP"): "rsa-encrypt",
    ("cryptography.hazmat.primitives.asymmetric.padding", "PSS"): "rsa-sign",
    ("Crypto.PublicKey.RSA", "generate"): "rsa-keygen",
    ("Crypto.PublicKey.ECC", "generate"): "ecc-keygen",
    ("Crypto.Signature.pkcs1_15", "new"): "rsa-sign",
    ("Crypto.Signature.pss", "new"): "rsa-sign",
    ("Crypto.Cipher.PKCS1_OAEP", "new"): "rsa-encrypt",
    ("Crypto.Cipher.PKCS1_v1_5", "new"): "rsa-encrypt",
    ("Cryptodome.PublicKey.RSA", "generate"): "rsa-keygen",
    ("Cryptodome.PublicKey.ECC", "generate"): "ecc-keygen",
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


def _collect_string_only_lines(tree):
    string_lines = set()
    code_lines = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            start = getattr(node.value, "lineno", None)
            end = getattr(node.value, "end_lineno", start)
            if start is not None and end is not None:
                for ln in range(start, end + 1):
                    string_lines.add(ln)
        elif isinstance(node, ast.stmt) and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            ln = getattr(node, "lineno", None)
            if ln is not None:
                code_lines.add(ln)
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
        elif isinstance(node, ast.ImportFrom) and node.module:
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


def _walk_scope(stmts, parent_aliases, hits, edges, seen_hits, seen_edges):
    """Analyze a scope with its own copy of aliases so sibling functions do not collide."""
    aliases = dict(parent_aliases)
    _record_scope_imports(stmts, aliases, hits, edges, seen_hits, seen_edges)

    stack = list(reversed(stmts))
    while stack:
        node = stack.pop()
        if isinstance(node, _SCOPE_NODES):
            child_body = [node.body] if isinstance(node, ast.Lambda) else list(node.body)
            _walk_scope(child_body, aliases, hits, edges, seen_hits, seen_edges)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Decorators and defaults are evaluated in the enclosing scope.
                stack.extend(node.decorator_list)
                stack.extend(node.args.defaults)
                stack.extend(d for d in node.args.kw_defaults if d is not None)
            elif isinstance(node, ast.ClassDef):
                stack.extend(node.decorator_list)
                stack.extend(node.bases)
                stack.extend(kw.value for kw in node.keywords)
            elif isinstance(node, ast.Lambda):
                stack.extend(node.args.defaults)
                stack.extend(d for d in node.args.kw_defaults if d is not None)
            continue
        if isinstance(node, ast.Call):
            dotted = _resolve_dotted(node.func)
        elif isinstance(node, ast.Attribute):
            dotted = _resolve_dotted(node)
        else:
            dotted = None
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
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def analyze_python(source):
    """Parse Python source with stdlib ast.

    Returns (parsed_ok, string_lines, hits, edges):
      - parsed_ok: bool (False on SyntaxError/RecursionError/ValueError/MemoryError, caller should fall back to regex)
      - string_lines: set of 1-based line numbers belonging to standalone string/docstring statements
      - hits: list of (rule_id, lineno, target_expr)
      - edges: list of (imported_module, symbol, rule_id, lineno)
    """
    try:
        tree = ast.parse(source)
        hits = []
        edges = []
        seen_hits = set()
        seen_edges = set()
        _walk_scope(list(tree.body), {}, hits, edges, seen_hits, seen_edges)
        string_lines = _collect_string_only_lines(tree)
    except (SyntaxError, RecursionError, ValueError, MemoryError):
        return False, set(), [], []

    hits.sort(key=lambda item: (item[1], item[0]))
    edges.sort(key=lambda item: (item[3], item[2], item[0], item[1]))
    return True, string_lines, hits, edges
