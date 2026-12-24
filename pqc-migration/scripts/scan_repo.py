#!/usr/bin/env python3
"""Scan a repository for quantum-vulnerable cryptography (RSA, ECC, DH).

Heuristic, regex-based, stdlib only. Findings are LEADS for review, not proof.

Usage:
    python scan_repo.py <repo_path> [--json] [--full] [--max-per-rule N]
                        [--fail-on LEVEL] [--exclude GLOB ...]
                        [--ignore-file PATH]

Severity reflects "harvest now, decrypt later" (HNDL) risk:
    HIGH   - key exchange / encryption: recorded traffic or data can be broken later
    MEDIUM - signatures / certs: only breakable once a quantum computer exists
    LOW    - config or library hints worth checking
    INFO   - context (key files, crypto libraries, PQC already present, or downweighted)
"""
import argparse
import fnmatch
import json
import os
import re
import sys
from collections import defaultdict

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "dist", "build", "vendor",
    "__pycache__", ".idea", ".gradle", "target", ".next", ".tox", "site-packages",
    "Pods", ".dart_tool", ".terraform", ".pytest_cache", ".mypy_cache", ".ruff_cache",
}
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "go.sum", "Cargo.lock", "composer.lock", "Gemfile.lock", "uv.lock",
    "pqc-report-full.md",
}
MAX_BYTES = 1_000_000
MAX_LINE_LEN = 2000
SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

MANIFESTS = ["package.json", "requirements*.txt", "pyproject.toml", "Pipfile",
             "setup.py", "setup.cfg",
             "go.mod", "pom.xml", "build.gradle*", "Cargo.toml", "Gemfile",
             "composer.json", "*.csproj", "Directory.Packages.props"]
DOCKER_FILES = ["Dockerfile*", "*.dockerfile", "Containerfile*", "docker-compose*.yml", "docker-compose*.yaml"]

# (id, category, severity, regex, note, optional filename globs)
RULES = [
    # ---- Key exchange (HNDL: highest priority) ----
    ("kex-ecdh", "key-exchange", "HIGH",
     r"(\b(?:createECDH|createDiffieHellman|ECDH|ECDiffieHellman|X25519|x25519|x25519_dalek|dh\.generate_parameters|KeyAgreement\.getInstance)\b|crypto/ecdh|\becdh\.(?:P256|P384|P521)\(\)|\bcrypto\.diffieHellman\b)",
     "Classical key agreement. Use a hybrid (X25519MLKEM768) or ML-KEM instead.", None),
    ("tls-groups", "key-exchange", "HIGH",
     r"(ssl_ecdh_curve|ssl_conf_command\s+Groups|SSLOpenSSLConfCmd\s+Groups|ecdhCurve|ecdh_curves|CurvePreferences|curvePreferences|supported_groups|^\s*curves\s+[A-Za-z0-9:_-]+|\bcurves\s+(?:X25519|P-256|P-384|P-521|prime256v1|secp\d+r\d|ffdhe\d+|X448)\b)",
     "TLS group/curve config. Make sure X25519MLKEM768 is listed first (needs TLS 1.3 + OpenSSL 3.5+/BoringSSL/Go 1.24+).", None),
    ("tls-protocols", "key-exchange", "HIGH",
     r"(ssl_protocols[^;\n]*|(min_?version|MinVersion|tls_minimum_protocol_version|minProtocolVersion|ssl-min-ver)[^\n]*TLS[^\n]*|MaxVersion\s*[:=]\s*[^\n]*(?:VersionTLS1[012]\b|TLSv?1[._][012]\b|Tls1[012]\b|TLS1_[012]\b)|ssl_min_version[^\n]*|nginx\.ingress\.kubernetes\.io/ssl-protocols[^\n]*|protocols\s+tls1\.[012]\b|TLSv1\.[012]\b|TLSv1_[012]\b|TLSv1\.2\b|TLS1_(?:[12]_)?VERSION\b|\bSslProtocols\.Tls1[012]?\b|\brustls::version::TLS1[012]\b)",
     "TLS version config without TLS 1.3. Hybrid PQ key exchange only works on TLS 1.3: enable it.", None),

    ("tls-policy", "key-exchange", "LOW",
     r"\b(ssl_policy|(?<!content_)security_policy|ELBSecurityPolicy|SslPolicy|minimum_protocol_version|MinimumProtocolVersion|minimum_tls_version|min_tls_version|tlsMinVersion|ssl-default-bind-options|nginx\.ingress\.kubernetes\.io/ssl-ciphers)\b",
     "Managed or proxy TLS policy. Check whether a post-quantum policy / TLS 1.3 hybrid group is enabled.", None),

    ("old-runtime", "key-exchange", "LOW",
     r"^\s*FROM\s+(?:--platform=\S+\s+)?(?:node:(?:[6-9]|1[0-9]|20)\b|python:(?:2\.|3\.(?:[6-9]|10|11)\b)|golang:1\.(?:[0-9]|1[0-9]|2[0-3])\b|ruby:2\b|php:7\b)",
     "Older container base image likely ships OpenSSL < 3.5 (no ML-KEM TLS). Pin a runtime with OpenSSL 3.5+.", DOCKER_FILES),

    # ---- Encryption with asymmetric keys (HNDL) ----
    ("rsa-encrypt", "encryption", "HIGH",
     r"(\bpublicEncrypt|\bprivateDecrypt|RSA/ECB|RSA/NONE|Cipher\.getInstance\(\s*[\"']RSA|\bPKCS1_OAEP|\bPKCS1_v1_5|\bpadding\.OAEP\b|\bRSAEncryptionPadding\b|\bEncryptOAEP|\bDecryptOAEP|\bEncryptPKCS1v15|\bOAEPWith|"
     r"\bRSA_public_encrypt|\bRSA_private_decrypt|\brsa\.encrypt|\brsa\.decrypt|\bJSEncrypt|RSA-OAEP|RSA1_5|RSA-OAEP-256|\bopenssl_public_encrypt|\bopenssl_private_decrypt|\.public_encrypt\b|\.private_decrypt\b|\bPkcs1v15Encrypt|Oaep::new)",
     "RSA used to encrypt data or wrap keys. Harvestable. Move to hybrid KEM (ML-KEM + AES-256-GCM, e.g. HPKE).", None),
    ("pgp-encrypt", "encryption", "HIGH",
     r"(\bopenpgp\.Encrypt|\bopenpgp\.ReadMessage|go-crypto/openpgp|\bopenpgpjs\b|\bPGPainless\b|org\.bouncycastle\.openpgp|\bpython-gnupg\b|\bgnupg\.GPG\b|\bgpg\s+(?:-e|--encrypt|-d|--decrypt)\b)",
     "OpenPGP/GPG encryption uses classical RSA/ECC keys. Harvestable. Plan migration to ML-KEM or PQ age.", None),

    # ---- Key generation (RSA / ECC / DSA) ----
    ("rsa-keygen", "key-generation", "MEDIUM",
     r"(rsa\.generate_private_key|RSA\.generate|rsa\.GenerateKey|generateKeyPair(Sync)?\(\s*[\"']rsa|KeyPairGenerator\.getInstance\(\s*[\"']RSA|openssl\s+genrsa|openssl\s+genpkey[^\n]*?-algorithm\s+(?i:RSA)\b|-newkey\s+rsa|rsa:\d{3,4}|ssh-keygen[^\n]*-t\s+rsa|NodeRSA|node-rsa|RSA_generate_key|RSACryptoServiceProvider|RSA\.Create|openssl_pkey_new|OpenSSL::PKey::RSA|RsaPrivateKey::new|RsaKeyPairGenerator)",
     "RSA key generation. Inventory what the key protects and plan a PQ replacement (see references).", None),
    ("ecc-keygen", "key-generation", "MEDIUM",
     r"(\bCrypto\.PublicKey\.ECC\b|\bfrom\s+Crypto\.PublicKey\s+import\s+ECC\b|"
     r"ec\.generate_private_key|ecdsa\.GenerateKey|elliptic\.P(256|384|521)|KeyPairGenerator\.getInstance\(\s*[\"'](?:EC|Ed25519|Ed448|EdDSA)|"
     r"\bECGenParameterSpec\b|ed25519\.GenerateKey|Ed25519PrivateKey|generateKeyPair(Sync)?\(\s*[\"'](ec|ed25519)|openssl\s+ecparam|openssl\s+genpkey[^\n]*?-algorithm\s+(?i:EC|ED25519|X25519)\b|OpenSSL::PKey::EC\.(?:generate|new)\s*\(|ECDsa\.Create|p256::|p384::|SigningKey::random|ssh-keygen[^\n]*-t\s+(ecdsa|ed25519))",
     "Elliptic-curve keys are also broken by Shor's algorithm. Treat like RSA.", None),
    ("dsa-keygen", "key-generation", "MEDIUM",
     r"(?:\bdsa\s*\.\s*generate_(?:private_key|parameters)\s*\("
     r"|(?<![\w$])KeyPairGenerator\s*\.\s*getInstance\s*\(\s*\"(?i:DSA)\"(?=\s*(?:[,)]|$))"
     r"|\bnew\s+(?:System\s*\.\s*Security\s*\.\s*Cryptography\s*\.\s*)?DSACryptoServiceProvider\s*\("
     r"|\bDSA\s*\.\s*Create\s*\("
     r"|(?<![\w$])generateKeyPair(?:Sync)?\s*\(\s*(?:'dsa'|\"dsa\")(?=\s*(?:[,)]|$))"
     # Skip dsaparam option values before looking for a generation argument.
     r"|(?<![\w.-])openssl\s+(?:gendsa|dsaparam"
     r"(?:\s+-(?:(?:in|out|inform|outform|rand|writerand|engine|provider(?:-path)?|provparam|propquery)\s+"
     r"(?:\"(?:\\.|[^\"\\])*\"|'[^']*'|(?:\\.|[^\s;&|<>()\"'`#\\])+)"
     r"|noout|text|verbose|quiet|C))*"
     r"\s+(?:-genkey|[0-9]+|\"[0-9]+\"|'[0-9]+'))(?=$|[\s;&|<>()\"'`]))",
     "DSA key or parameter generation. Inventory the signing use and plan a post-quantum replacement.", None),

    # ---- Signatures ----
    ("jwt-sig", "signature", "MEDIUM",
     r"\b(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA)\b",
     "JWT/JOSE signature algorithm. Short-lived auth tokens: lower urgency. Keep the algorithm configurable.", None),
    ("rsa-sign", "signature", "MEDIUM",
     r"(SignPKCS1v15|VerifyPKCS1v15|SignPSS|VerifyPSS|\bpadding\.PSS\b|SHA\d+withRSA|SHA\d+withECDSA|createSign\(|createVerify\(|RSA_sign|rsa\.sign|rsa\.verify|\becdsa\.(?:Sign(?:ASN1)?|Verify(?:ASN1)?)\(|\bx509\.(?:(?:SHA(?:1|256|384|512)|MD5)WithRSA(?:PSS)?|ECDSAWithSHA(?:1|256|384|512)|DSAWithSHA(?:1|256)|PureEd25519)\b|\bed25519\.(?:Sign|Verify)\(|"
     r"Crypto\.Signature\.(?:pkcs1_15|pss)\b|from\s+Crypto\.Signature\s+import\s+(?:[^\n#]*,\s*)?(?:pkcs1_15|pss)\b|ssh-rsa(?!\s+AAAA)|ecdsa-sha2(?!-\S+\s+AAAA)(?!\s+AAAA))",
     "Classical signing/verification. Long-lived signatures (code, firmware, documents) are higher priority.", None),
    ("codesign", "signature", "MEDIUM",
     r"(gpg\s+(?:--(?:sign|detach-sign|clearsign)|-s\b)|cosign\s+(?:sign|attest)\b|signtool|jarsigner|codesign\s|minisign|openssl\s+dgst\s+-sign)",
     "Code/artifact signing. Long-lived: plan ML-DSA / SLH-DSA (or hybrid) as tooling matures.", None),

    # ---- Key / cert material ----
    ("key-files", "key-material", "INFO",
     r"(-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----|-----BEGIN CERTIFICATE-----|ssh-rsa AAAA|ecdsa-sha2-nistp\d+ AAAA|ssh-ed25519 AAAA)",
     "Key or certificate file in repo. Check algorithm with `openssl x509 -noout -text`. Private keys should not be committed.", None),

    # ---- Libraries ----
    ("crypto-libs", "library", "INFO",
     r"(?i)(?<![\w.-])[\"']?(?:[\w./-]{0,64}(?:crypto|jwt|jose|jwk|pgp|gpg|ssl|tls|\brsa|ecdsa|x509)[\w./-]{0,64}|jsonwebtoken|node-forge|ring|p256|p384|k256|elliptic|tweetnacl|ed25519-dalek)[\"']?\s*(?:[:=<>~^\"']|\sv\d)",
     "Crypto library dependency. Check whether the pinned version has ML-KEM/ML-DSA support.", MANIFESTS),

    # ---- PQC already present (good news) ----
    ("pqc-present", "pqc-present", "INFO",
     r"(ML-?KEM|MLKEM|Kyber|ML-?DSA|Dilithium|SLH-?DSA|SPHINCS|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519|ssh-mldsa44-ed25519|liboqs|oqs-provider|crypto/mlkem|crypto/mldsa|crypto/hpke|pqcrypto|\bHQC\b)",
     "Post-quantum crypto already referenced here.", None),
]

PQ_LINE = re.compile(r"ML-?KEM|MLKEM|Kyber|\bHQC\b", re.IGNORECASE)
TLS13_LINE = re.compile(r"TLSv?1[._]3|TLS13|\b1\.3\b|tls1\.3", re.IGNORECASE)
PQ_SUPPRESS = {"kex-ecdh", "tls-groups", "ecc-keygen"}
COMMENT_LINE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|;)")
INLINE_COMMENT = re.compile(r"(?:^|\s)(?:#|//).*$|/\*.*?(?:\*/|$)")
DOC_EXTS = (".md", ".rst", ".txt", ".1", ".ronn", ".html", ".adoc")

COMPILED = [(i, c, s, re.compile(p, re.IGNORECASE if i in {"tls-protocols", "old-runtime", "pqc-present"} else 0), n, g)
            for i, c, s, p, n, g in RULES]

_SECRET_PATTERNS = [
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\b(pass(?:phrase|out)?\s*[:=]\s*)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|AUTH_KEY)\b\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----).*"), r"\1 [content hidden]"),
    (re.compile(r"(ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp\d+)\s+AAAA\S+"), r"\1 [content hidden]"),
]


def redact_secrets(text: str) -> str:
    """Redact common credentials and inline private-key material from a snippet."""
    for rx, repl in _SECRET_PATTERNS:
        text = rx.sub(repl, text)
    return text


def is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def load_gitignore(directory: str, base_rel: str = ""):
    """Load .gitignore rules from directory, preserving order and ! negations."""
    gi = os.path.join(directory, ".gitignore")
    rules = []
    if os.path.islink(gi) or not os.path.isfile(gi):
        return rules
    try:
        with open(gi, encoding="utf-8-sig", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                negated = line.startswith("!")
                if negated:
                    line = line[1:]
                dir_only = line.endswith("/")
                if dir_only:
                    line = line[:-1]
                anchored = "/" in line
                pat = line.lstrip("/")
                if not pat:
                    continue
                rules.append((base_rel, negated, dir_only, anchored, pat))
    except OSError:
        pass
    return rules


def _match_gitignore_rule(rel_sub: str, name: str, is_dir: bool, dir_only: bool, anchored: bool, pat: str) -> bool:
    if dir_only:
        if is_dir:
            if anchored:
                return fnmatch.fnmatch(rel_sub, pat)
            return fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_sub, pat)
        if anchored:
            return rel_sub.startswith(pat + "/")
        return any(fnmatch.fnmatch(seg, pat) for seg in rel_sub.split("/")[:-1])
    if pat.startswith("**/"):
        tail = pat[3:]
        return fnmatch.fnmatch(rel_sub, tail) or fnmatch.fnmatch(name, tail)
    if anchored:
        return fnmatch.fnmatch(rel_sub, pat)
    return fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_sub, pat)


def is_gitignored(rel_posix: str, name: str, is_dir: bool, rules) -> bool:
    ignored = False
    for base_rel, negated, dir_only, anchored, pat in rules:
        if base_rel:
            prefix = base_rel + "/"
            if not rel_posix.startswith(prefix):
                continue
            rel_sub = rel_posix[len(prefix):]
        else:
            rel_sub = rel_posix
        if _match_gitignore_rule(rel_sub, name, is_dir, dir_only, anchored, pat):
            ignored = not negated
    return ignored


def load_pqcignore(root: str, ignore_file=None):
    """Load .pqcignore rules requiring '<pattern> # <reason>' on every rule line."""
    is_repo_local = ignore_file is None
    path = ignore_file if ignore_file else os.path.join(root, ".pqcignore")
    if not os.path.isfile(path):
        if ignore_file:
            return [], [f"ignore file not found: {path}"], False
        return [], [], False
    rules = []
    errors = []
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            for lineno, raw in enumerate(f, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "#" not in line:
                    errors.append(f"{path}:{lineno}: missing required '# <reason>'")
                    continue
                pat_part, reason_part = line.split("#", 1)
                pat = pat_part.strip().lstrip("/")
                reason = reason_part.strip()
                if not pat:
                    errors.append(f"{path}:{lineno}: empty pattern before '#'")
                    continue
                if not reason:
                    errors.append(f"{path}:{lineno}: empty reason after '#' (reason is required)")
                    continue
                rules.append((pat, reason))
    except OSError as exc:
        errors.append(f"{path}: {exc}")
    return rules, errors, is_repo_local


def match_pqcignore(rel_posix: str, name: str, rules):
    """Return matching (pattern, reason) from .pqcignore rules, or None."""
    parts = rel_posix.split("/")[:-1]
    for pat, reason in rules:
        clean = pat.rstrip("/")
        if pat.endswith("/"):
            if rel_posix == clean or rel_posix.startswith(clean + "/"):
                return pat, reason
            if "/" not in clean and any(fnmatch.fnmatch(seg, clean) for seg in parts):
                return pat, reason
        elif fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
            return pat, reason
    return None


def classify_path(rel: str) -> str:
    """Classify relative path into vendored, tests, docs, infra, or src."""
    norm = rel.replace("\\", "/")
    orig_base = norm.rsplit("/", 1)[-1]
    p = norm.lower()
    parts = p.split("/")
    base = parts[-1]
    if any(seg in ("vendor", "node_modules", "third_party") for seg in parts[:-1]):
        return "vendored"
    if (any(seg in ("test", "tests", "__tests__", "__mocks__", "__snapshots__", "cypress",
                    "spec", "fixtures", "__fixtures__", "e2e", "testdata") for seg in parts[:-1])
            or base.endswith(("_test.go", "_test.py", ".test.js", ".test.jsx", ".test.ts", ".test.tsx",
                              ".spec.js", ".spec.jsx", ".spec.ts", ".spec.tsx",
                              ".cy.js", ".cy.jsx", ".cy.ts", ".cy.tsx"))
            or orig_base.endswith(("Test.java", "Tests.java", "Test.cs", "Tests.cs"))
            or base.startswith("test_")):
        return "tests"
    if (any(seg in ("doc", "docs", "rfcs", "examples", "migrations") for seg in parts[:-1])
            or base.startswith(("changelog", "readme", "license", "contributing"))
            or base.endswith(DOC_EXTS)):
        return "docs"
    if (base.startswith(("dockerfile", "containerfile", "docker-compose", "caddyfile", "haproxy"))
            or any(seg in (".github", ".gitlab", "helm", "k8s", "kubernetes", "terraform", "deploy", "infra", "nginx", "envoy") for seg in parts[:-1])
            or base.endswith((".tf", ".tfvars", ".conf", ".hcl"))):
        return "infra"
    return "src"


def _in_excluded_dir(rel_posix: str, clean: str) -> bool:
    """True if a directory named/pathed by `clean` (from a 'dir/' pattern) contains rel_posix.

    Mirrors is_gitignored: a bare name matches a directory component at any depth,
    a pattern with '/' is anchored to the scan root.
    """
    if rel_posix.startswith(clean + "/"):
        return True
    dir_parts = rel_posix.split("/")[:-1]
    if "/" in clean:
        return False
    return any(fnmatch.fnmatch(part, clean) for part in dir_parts)


def _strip_dot_slash(pattern):
    """Drop leading ``./`` (and ``.\\`` on Windows) so ``--exclude ./a.py`` matches ``a.py``."""
    while pattern.startswith(("./", ".\\")):
        pattern = pattern[2:]
    return pattern


def _record_skip(skipped, reason):
    if skipped is not None:
        skipped[reason] = skipped.get(reason, 0) + 1


def iter_files(root, excludes, self_dir, pqcignore_rules=None, pqcignore_hits=None, skipped=None):
    excludes = [_strip_dot_slash(g) for g in excludes]
    gi_by_dir = {"": load_gitignore(root, "")}
    pqcignore_rules = pqcignore_rules or []
    root_real = os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _err: _record_skip(skipped, "permission_error")):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        if rel_dir == ".":
            rel_dir = ""
        if rel_dir not in gi_by_dir:
            gi_by_dir[rel_dir] = load_gitignore(dirpath, rel_dir)
        active_gi = list(gi_by_dir[""])
        if rel_dir:
            prefix = ""
            for part in rel_dir.split("/"):
                prefix = f"{prefix}/{part}" if prefix else part
                active_gi.extend(gi_by_dir.get(prefix, ()))
        kept_dirs = []
        for d in dirnames:
            d_path = os.path.join(dirpath, d)
            if d in SKIP_DIRS or os.path.abspath(d_path) == self_dir:
                continue
            if os.path.islink(d_path):
                _record_skip(skipped, "symlink")
                continue
            d_rel = f"{rel_dir}/{d}" if rel_dir else d
            if is_gitignored(d_rel, d, True, active_gi):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in filenames:
            if fn in SKIP_FILES:
                continue
            path = os.path.join(dirpath, fn)
            if os.path.islink(path):
                _record_skip(skipped, "symlink")
                continue
            try:
                if os.path.commonpath([root_real, os.path.realpath(path)]) != root_real:
                    _record_skip(skipped, "symlink")
                    continue
            except ValueError:
                _record_skip(skipped, "symlink")
                continue
            rel = os.path.relpath(path, root)
            rel_posix = rel.replace("\\", "/")
            if is_gitignored(rel_posix, fn, False, active_gi):
                continue
            matched = match_pqcignore(rel_posix, fn, pqcignore_rules)
            if matched is not None:
                if pqcignore_hits is not None:
                    pqcignore_hits.append((rel_posix, matched[0], matched[1]))
                continue
            if any(
                fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(fn, g)
                or (g.endswith("/") and _in_excluded_dir(rel_posix, g.rstrip("/")))
                for g in excludes
            ):
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    _record_skip(skipped, "oversized")
                    continue
            except OSError:
                _record_skip(skipped, "permission_error")
                continue
            yield path, rel, fn


def scan(root, excludes, pqcignore_rules=None, pqcignore_hits=None, long_line_skips=None, skipped=None):
    self_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # Dedupe by (rule, file): keep first hit and track occurrence count
    deduped = {}
    files_scanned = 0
    for path, rel, fn in iter_files(root, excludes, self_dir, pqcignore_rules, pqcignore_hits, skipped):
        try:
            with open(path, "rb") as f:
                head = f.read(2048)
                is_utf16_bom = head.startswith((b"\xff\xfe", b"\xfe\xff"))
                if not is_utf16_bom and is_binary(head):
                    _record_skip(skipped, "utf16_or_binary")
                    continue
                f.seek(0)
                raw = f.read()
                text = raw.decode("utf-16" if is_utf16_bom else "utf-8-sig", errors="replace")
        except OSError:
            _record_skip(skipped, "permission_error")
            continue
        files_scanned += 1
        path_type = classify_path(rel)
        py_parsed, py_string_lines, py_ast_hits = False, set(), []
        if fn.endswith(".py"):
            scripts_dir = os.path.dirname(os.path.abspath(__file__))
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            import ast_python
            py_parsed, py_string_lines, py_ast_hits, _ = ast_python.analyze_python(text)
        file_lines = text.splitlines()
        for lineno, line in enumerate(file_lines, 1):
            if len(line) > MAX_LINE_LEN:
                _record_skip(skipped, "long_lines")
                if long_line_skips is not None:
                    long_line_skips.append(rel.replace("\\", "/"))
                continue
            if py_parsed and lineno in py_string_lines:
                continue
            line_code = INLINE_COMMENT.sub("", line)
            line_is_pq = bool(PQ_LINE.search(line_code))
            if not line_is_pq and line_code.rstrip().endswith(":") and lineno < len(file_lines):
                nxt = INLINE_COMMENT.sub("", file_lines[lineno])
                if nxt.lstrip().startswith("-") and PQ_LINE.search(nxt):
                    line_is_pq = True
            line_has_tls13 = bool(TLS13_LINE.search(line_code))
            is_comment = bool(COMMENT_LINE.match(line))
            for rid, cat, sev, rx, note, globs in COMPILED:
                if globs and not any(fnmatch.fnmatch(fn, g) for g in globs):
                    continue
                if rx.search(line):
                    cur_rid, cur_sev, cur_note = rid, sev, note
                    if line_is_pq and cur_rid in PQ_SUPPRESS:
                        if cur_rid == "tls-groups":
                            cur_sev, cur_note, cur_rid = "INFO", "Post-quantum hybrid group configured: good.", "tls-groups-pq"
                        else:
                            continue
                    if cur_rid == "tls-protocols" and line_has_tls13:
                        continue

                    # Confidence & downweighting for tests/docs/vendored/comments
                    if path_type in ("tests", "docs", "vendored"):
                        confidence = "low"
                        if cur_rid not in ("pqc-present", "tls-groups-pq", "key-files"):
                            cur_sev = "INFO"
                    elif is_comment and cur_rid not in ("pqc-present", "tls-groups-pq"):
                        confidence = "low"
                        cur_sev = "INFO"
                    elif cur_sev in ("HIGH", "MEDIUM"):
                        confidence = "high"
                    else:
                        confidence = "medium"

                    snippet = redact_secrets(line.strip())
                    if cur_rid == "key-files":
                        snippet = snippet[:30] + " [content hidden]"

                    key = (cur_rid, rel)
                    if key not in deduped:
                        deduped[key] = {
                            "rule": cur_rid,
                            "category": cat,
                            "severity": cur_sev,
                            "confidence": confidence,
                            "path_type": path_type,
                            "file": rel.replace("\\", "/"),
                            "line": lineno,
                            "lines": [lineno],
                            "count": 1,
                            "snippet": snippet[:140],
                            "note": cur_note,
                        }
                    else:
                        deduped[key]["count"] += 1
                        if lineno not in deduped[key]["lines"]:
                            deduped[key]["lines"].append(lineno)
                        # Upgrade if a non-comment line is seen later in the same src/infra file
                        if deduped[key]["confidence"] == "low" and confidence != "low":
                            deduped[key]["confidence"] = confidence
                            deduped[key]["severity"] = cur_sev
                            deduped[key]["line"] = lineno
                            deduped[key]["snippet"] = snippet[:140]
        if py_parsed and py_ast_hits:
            rules_by_id = {r[0]: r for r in RULES}
            for ast_rid, ast_lineno, _ in py_ast_hits:
                if ast_rid not in rules_by_id:
                    continue
                _, cat, cur_sev, _, cur_note, _ = rules_by_id[ast_rid]
                if path_type in ("tests", "docs", "vendored"):
                    confidence = "low"
                    if ast_rid not in ("pqc-present", "tls-groups-pq", "key-files"):
                        cur_sev = "INFO"
                elif cur_sev in ("HIGH", "MEDIUM"):
                    confidence = "high"
                else:
                    confidence = "medium"
                raw_ln = file_lines[ast_lineno - 1].strip() if 1 <= ast_lineno <= len(file_lines) else ""
                snippet = redact_secrets(raw_ln)
                key = (ast_rid, rel)
                if key not in deduped:
                    deduped[key] = {
                        "rule": ast_rid,
                        "category": cat,
                        "severity": cur_sev,
                        "confidence": confidence,
                        "path_type": path_type,
                        "file": rel.replace("\\", "/"),
                        "line": ast_lineno,
                        "lines": [ast_lineno],
                        "count": 1,
                        "snippet": snippet[:140],
                        "note": cur_note,
                    }
                else:
                    if ast_lineno not in deduped[key]["lines"]:
                        deduped[key]["lines"].append(ast_lineno)
                        deduped[key]["lines"].sort()
                        deduped[key]["count"] += 1
    return list(deduped.values()), files_scanned


def summarize_pqcignore(pqcignore_hits):
    grouped = defaultdict(list)
    for rel_posix, pat, reason in pqcignore_hits or []:
        grouped[(pat, reason)].append(rel_posix)
    return [{"pattern": pat, "reason": reason, "files": sorted(files)} for (pat, reason), files in sorted(grouped.items())]


def render_summary(findings, files_scanned, pqcignore_hits=None, is_repo_local=False, long_line_skips=None, skipped_counts=None):
    """Compact summary grouped by rule and path type (<= 60 lines)."""
    actionable = [f for f in findings if f["confidence"] != "low" and f["severity"] != "INFO"]
    info_high = [f for f in findings if f["confidence"] != "low" and f["severity"] == "INFO"]
    skipped = [f for f in findings if f["confidence"] == "low"]

    sev_counts = defaultdict(int)
    for f in findings:
        sev_counts[f["severity"]] += 1

    out = [
        "# PQC readiness scan",
        "",
        f"Files scanned: {files_scanned}  |  Unique findings: {len(findings)}  |  "
        + "  ".join(f"{s}: {sev_counts.get(s, 0)}" for s in SEV_ORDER),
        "",
    ]
    if not actionable:
        out.append("No high/medium-confidence vulnerable crypto patterns in src/infra.")
        out.append("")

    by_rule = defaultdict(list)
    for f in actionable + info_high:
        by_rule[f["rule"]].append(f)

    rules_sorted = sorted(by_rule, key=lambda r: (SEV_ORDER[by_rule[r][0]["severity"]], r))
    for rid in rules_sorted[:15]:
        items = by_rule[rid]
        first = items[0]
        paths = defaultdict(int)
        for it in items:
            paths[it["path_type"]] += 1
        pt_str = ", ".join(f"{k}:{v}" for k, v in sorted(paths.items()))
        top = ", ".join(f"`{it['file']}:{it['line']}`" for it in items[:3])
        extra = f" (+{len(items) - 3} more)" if len(items) > 3 else ""
        out.append(f"- **[{first['severity']}] {rid}** ({pt_str}): {top}{extra}")

    if len(rules_sorted) > 15:
        out.append(f"- ... and {len(rules_sorted) - 15} more rules (use `--full` or `--json`)")

    if skipped:
        skip_paths = defaultdict(int)
        for f in skipped:
            skip_paths[f["path_type"]] += 1
        sp_str = ", ".join(f"{k}:{v}" for k, v in sorted(skip_paths.items()))
        out += ["", f"Downweighted (low confidence — {sp_str}): {len(skipped)} hit(s). Use `--full` or `--json` for details."]

    ignored = summarize_pqcignore(pqcignore_hits)
    if ignored:
        total_suppressed = sum(len(g["files"]) for g in ignored)
        desc = "; ".join(f"`{g['pattern']}` ({len(g['files'])} file(s): {g['reason']})" for g in ignored[:5])
        extra = f" (+{len(ignored) - 5} more)" if len(ignored) > 5 else ""
        src_note = " [repo-local ignore file applied]" if is_repo_local else ""
        out += ["", f"{total_suppressed} file(s) suppressed by .pqcignore (reasons listed){src_note}: {desc}{extra}"]
    elif is_repo_local:
        out += ["", "0 file(s) suppressed by .pqcignore [repo-local ignore file applied]."]

    if long_line_skips:
        uniq = sorted(set(long_line_skips))
        sample = ", ".join(f"`{f}`" for f in uniq[:3])
        extra = f" (+{len(uniq) - 3} more)" if len(uniq) > 3 else ""
        out += ["", f"Skipped {len(long_line_skips)} line(s) > {MAX_LINE_LEN} chars across {len(uniq)} file(s): {sample}{extra}."]

    if skipped_counts:
        details = ", ".join(f"{k}: {v}" for k, v in sorted(skipped_counts.items()))
        out += ["", f"NOT CHECKED: Skipped {sum(skipped_counts.values())} item(s) ({details})."]

    out += ["", "_Heuristic scan: review each hit in context before acting._"]
    return "\n".join(out)


def inline_code(text):
    """Wrap text in a Markdown code span that survives backticks in the text."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def render_markdown(findings, files_scanned, max_per_rule, pqcignore_hits=None, is_repo_local=False, long_line_skips=None, skipped_counts=None):
    by_rule = defaultdict(list)
    for f in findings:
        by_rule[f["rule"]].append(f)
    sev_counts = defaultdict(int)
    for f in findings:
        sev_counts[f["severity"]] += 1

    out = ["# PQC readiness scan", "",
           f"Files scanned: {files_scanned}  |  Findings: {len(findings)}  |  "
           + "  ".join(f"{s}: {sev_counts.get(s, 0)}" for s in SEV_ORDER), ""]
    if sev_counts.get("HIGH", 0) == 0 and sev_counts.get("MEDIUM", 0) == 0:
        out += ["No quantum-vulnerable crypto patterns found by the scanner. "
                "That does not prove there are none (dynamic config, other languages, "
                "infrastructure outside the repo).", ""]

    rules_sorted = sorted(by_rule, key=lambda r: (SEV_ORDER[by_rule[r][0]["severity"]], r))
    for rid in rules_sorted:
        items = by_rule[rid]
        first = items[0]
        out.append(f"## [{first['severity']}] {rid} ({first['category']}): {len(items)} file(s)")
        out.append(f"_{first['note']}_")
        out.append("")
        shown = items if max_per_rule is None else items[:max_per_rule]
        for it in shown:
            lines_list = it.get("lines") or [it["line"]]
            loc = f"{it['file']}:{','.join(str(x) for x in lines_list)}"
            cnt = f" (x{it['count']})" if it.get("count", 1) > 1 else ""
            out.append(f"- `{loc}` [{it['confidence']}/{it['path_type']}]{cnt}: {inline_code(it['snippet'])}")
        if max_per_rule is not None and len(items) > max_per_rule:
            out.append(f"- ... and {len(items) - max_per_rule} more (use --full or --json for all)")
        out.append("")
    ignored = summarize_pqcignore(pqcignore_hits)
    if ignored or is_repo_local:
        total_suppressed = sum(len(g["files"]) for g in ignored)
        src_note = " (repo-local ignore file applied)" if is_repo_local else ""
        out.append(f"## Suppressed by .pqcignore{src_note}: {total_suppressed} file(s)")
        for g in ignored:
            out.append(f"- `{g['pattern']}` ({len(g['files'])} file(s)): {g['reason']}")
        out.append("")
    if long_line_skips:
        uniq = sorted(set(long_line_skips))
        out.append(f"## Skipped long lines (> {MAX_LINE_LEN} chars): {len(long_line_skips)} line(s) across {len(uniq)} file(s)")
        for f in uniq[:10]:
            out.append(f"- `{f}`")
        if len(uniq) > 10:
            out.append(f"- ... and {len(uniq) - 10} more")
        out.append("")
    if skipped_counts:
        out.append(f"## Not checked (skipped inputs): {sum(skipped_counts.values())} item(s)")
        for reason, count in sorted(skipped_counts.items()):
            out.append(f"- `{reason}`: {count}")
        out.append("")
    out.append("_Heuristic scan: review each hit in context before acting._")
    return "\n".join(out)


SARIF_LEVELS = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def render_sarif(findings):
    """Render findings as a SARIF 2.1.0 document."""
    rules_meta = []
    for rid, cat, sev, _, note, _ in RULES:
        rules_meta.append({
            "id": rid,
            "name": rid,
            "shortDescription": {"text": f"[{cat}] {rid}"},
            "fullDescription": {"text": note},
            "defaultConfiguration": {"level": SARIF_LEVELS.get(sev, "note")},
        })
    results = []
    for f in findings:
        msg = f"{f['note']} (matched: {f['snippet']})" if f.get("snippet") else f["note"]
        results.append({
            "ruleId": f["rule"],
            "level": SARIF_LEVELS.get(f["severity"], "note"),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f["file"].replace("\\", "/"),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {"startLine": f["line"]},
                },
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pqc-migration-scan",
                    "informationUri": "https://github.com/sujalmallick/pqc-migration-skill",
                    "rules": rules_meta,
                },
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def main():
    for stream in (sys.stdout, sys.stderr):
        try:  # Windows consoles default to a legacy codepage
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="path to repository root")
    output_mode = ap.add_mutually_exclusive_group()
    output_mode.add_argument("--json", action="store_true", help="output JSON instead of markdown")
    output_mode.add_argument("--full", action="store_true", help="show full per-rule file list in markdown")
    output_mode.add_argument("--sarif", action="store_true", help="output SARIF 2.1.0 JSON instead of markdown")
    output_mode.add_argument("--cbom", action="store_true", help="output CycloneDX 1.6 CBOM JSON instead of markdown")
    output_mode.add_argument("--graph", action="store_true", help="output cryptographic dependency graph and risk scores")
    ap.add_argument("--graph-format", choices=["json", "mermaid"], default="json",
                    help="format for --graph output (default: json)")
    ap.add_argument("--max-per-rule", type=int, default=None,
                    help="cap hits shown per rule in --full markdown (default: unlimited)")
    ap.add_argument("--exclude", action="append", default=[], help="glob to skip (repeatable)")
    ap.add_argument("--ignore-file", help="path to .pqcignore file (default: <repo>/.pqcignore)")
    ap.add_argument("--fail-on", type=str.upper, choices=["HIGH", "MEDIUM", "LOW"],
                    help="exit 1 if any finding at or above this severity (for CI)")
    args = ap.parse_args()

    if args.max_per_rule is not None and args.max_per_rule <= 0:
        ap.error("--max-per-rule must be >= 1")
    if args.max_per_rule is not None and not args.full:
        ap.error("--max-per-rule requires --full")

    root = os.path.abspath(args.repo)
    if not os.path.isdir(root):
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    pqcignore_rules, pqcignore_errors, is_repo_local = load_pqcignore(root, args.ignore_file)
    if pqcignore_errors:
        for err in pqcignore_errors:
            print(f"error: .pqcignore: {err}", file=sys.stderr)
        return 2

    pqcignore_hits = []
    long_line_skips = []
    skipped_counts = {}
    findings, n = scan(root, args.exclude, pqcignore_rules, pqcignore_hits, long_line_skips, skipped_counts)
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["rule"], f["file"], f["line"]))

    if args.json:
        payload = {"schema_version": 1, "files_scanned": n, "findings": findings}
        if is_repo_local:
            payload["pqcignore_source"] = "repo-local ignore file applied"
        ignored = summarize_pqcignore(pqcignore_hits)
        if ignored:
            payload["pqcignore_applied"] = ignored
        if long_line_skips:
            payload["skipped_long_lines"] = {
                "count": len(long_line_skips),
                "max_line_len": MAX_LINE_LEN,
                "files": sorted(set(long_line_skips)),
            }
        if skipped_counts:
            payload["skipped"] = dict(sorted(skipped_counts.items()))
        print(json.dumps(payload, indent=2))
    elif args.sarif:
        print(render_sarif(findings))
    elif args.cbom:
        scripts_dir = os.path.dirname(os.path.abspath(__file__))
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import cbom
        print(json.dumps(cbom.build_cbom(findings, root, n), indent=2))
    elif args.graph:
        scripts_dir = os.path.dirname(os.path.abspath(__file__))
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import graph
        graph_data = graph.build_graph(findings, root, n)
        if args.graph_format == "mermaid":
            print(graph.render_mermaid(graph_data))
        else:
            print(json.dumps(graph_data, indent=2))
    elif args.full:
        print(render_markdown(findings, n, args.max_per_rule, pqcignore_hits, is_repo_local, long_line_skips, skipped_counts))
    else:
        print(render_summary(findings, n, pqcignore_hits, is_repo_local, long_line_skips, skipped_counts))

    if args.fail_on:
        limit = SEV_ORDER[args.fail_on]
        if any(SEV_ORDER[f["severity"]] <= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
