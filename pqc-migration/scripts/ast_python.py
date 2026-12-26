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
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            start = getattr(node.value, "lineno", None)
            end = getattr(node.value, "end_lineno", start)
            if start is not None and end is not None:
                for ln in range(start, end + 1):
                    lines.add(ln)
    return lines


def analyze_python(source):
    """Parse Python source with stdlib ast.

    Returns (parsed_ok, string_lines, hits, edges):
      - parsed_ok: bool (False on SyntaxError, caller should fall back to regex)
      - string_lines: set of 1-based line numbers belonging to standalone string/docstring statements
      - hits: list of (rule_id, lineno, target_expr)
      - edges: list of (imported_module, symbol, rule_id, lineno)
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False, set(), [], []

    aliases = {}
    hits = []
    edges = []
    seen_hits = set()
    seen_edges = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.asname:
                    aliases[local] = alias.name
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

    def _expand_dotted(dotted):
        parts = dotted.split(".")
        if parts[0] in aliases:
            base = aliases[parts[0]]
            return ".".join([base] + parts[1:])
        return dotted

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            dotted = _resolve_dotted(node.func)
        elif isinstance(node, ast.Attribute):
            dotted = _resolve_dotted(node)
        else:
            continue
        if not dotted:
            continue
        expanded = _expand_dotted(dotted)
        if "." not in expanded:
            continue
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

    string_lines = _collect_string_only_lines(tree)
    hits.sort(key=lambda item: (item[1], item[0]))
    edges.sort(key=lambda item: (item[3], item[2], item[0], item[1]))
    return True, string_lines, hits, edges
