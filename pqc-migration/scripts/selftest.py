#!/usr/bin/env python3
"""Self-test for the pqc-migration scripts. Run this first on a new machine/agent.

    python selftest.py

Builds a throwaway fixture repo, checks that known RSA/ECC patterns ARE found, that
already-migrated or harmless patterns are NOT flagged, and that the TLS output parser
handles both old and new OpenSSL formats. Exits 0 if everything passes.
"""
import json
import os
import socket  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
import subprocess  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
import sys
import tempfile
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cert_inspect  # noqa: E402
import check_tls  # noqa: E402
import scan_repo  # noqa: E402
import summarize_tls_logs  # noqa: E402

# (relative path, file content, rules that MUST appear, rules that must NOT appear)
CASES = [
    ("go/keys.go", 'k, _ := rsa.GenerateKey(rand.Reader, 2048)\nrsa.EncryptOAEP(h, r, &k.PublicKey, m, nil)\n'
                   'ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n',
     {"rsa-keygen", "rsa-encrypt", "ecc-keygen"}, set()),
    ("java/Keys.java", 'KeyPairGenerator.getInstance("RSA");\nSignature.getInstance("SHA256withRSA");\n'
                       'KeyAgreement.getInstance("ECDH");\n',
     {"rsa-keygen", "rsa-sign", "kex-ecdh"}, set()),
    ("cs/Keys.cs", 'var r = new RSACryptoServiceProvider(2048);\n', {"rsa-keygen"}, set()),
    ("php/enc.php", 'openssl_public_encrypt($d, $out, $pub);\n', {"rsa-encrypt"}, set()),
    ("rb/keys.rb", 'key = OpenSSL::PKey::RSA.new(2048)\nct = key.public_encrypt(data)\npt = key.private_decrypt(ct)\n',
     {"rsa-keygen", "rsa-encrypt"}, set()),
    ("rs/keys.rs", 'let k = RsaPrivateKey::new(&mut rng, 2048)?;\n', {"rsa-keygen"}, set()),
    ("js/jwt.js", "jwt.sign(p, k, { algorithm: 'ES256' });\njwt.sign(p, k, { algorithm: 'RS256' });\n",
     {"jwt-sig"}, set()),
    ("sh/gen.sh", 'ssh-keygen -t ed25519\nopenssl genrsa -out k.pem 2048\n', {"ecc-keygen", "rsa-keygen"}, set()),
    ("sh/genpkey.sh", 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048\n'
                      'openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256\n'
                      'openssl genpkey -algorithm ED25519\n',
     {"rsa-keygen", "ecc-keygen"}, set()),
    ("sh/genpkey.ok", 'openssl genpkey -algorithm X448\nopenssl genpkey -algorithm ML-KEM-768\n',
     set(), {"rsa-keygen", "ecc-keygen"}),
    ("sh/genpkey-lower-rsa.sh", 'openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048\n',
     {"rsa-keygen"}, {"ecc-keygen"}),
    ("sh/genpkey-lower-ecc.sh", 'openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256\n'
                                'openssl genpkey -algorithm ed25519\n'
                                'openssl genpkey -algorithm x25519\n',
     {"ecc-keygen"}, {"rsa-keygen"}),
    ("sh/genpkey-lower.ok", 'openssl genpkey -algorithm x448\nopenssl genpkey -algorithm ml-kem-768\n',
     set(), {"rsa-keygen", "ecc-keygen"}),
    ("sh/sign.sh", 'gpg --detach-sign release.tar.gz\ngpg --clearsign notes.txt\ngpg -s file.bin\n',
     {"codesign"}, set()),
    ("sh/verify.sh", 'gpg --verify release.tar.gz.asc\ngpg --status-fd 1 -k\n',
     set(), {"codesign"}),
    ("deploy/old.conf", 'ssl_protocols TLSv1.2;\n', {"tls-protocols"}, set()),
    ("infra/lb.tf", 'ssl_policy = "ELBSecurityPolicy-2016-08"\n', {"tls-policy"}, set()),
    ("infra/Dockerfile", 'FROM python:3.11.6-slim\n', {"old-runtime"}, set()),
    ("infra/Dockerfile.node8", 'FROM node:8-alpine\n', {"old-runtime"}, set()),
    ("infra/Dockerfile.ok", 'FROM node:24-alpine\n', set(), {"old-runtime"}),
    ("infra/Dockerfile.go19", 'FROM golang:1.9-alpine\n', {"old-runtime"}, set()),
    ("infra/Dockerfile.go", 'FROM golang:1.23-alpine\n', {"old-runtime"}, set()),
    ("infra/Dockerfile.go24", 'FROM golang:1.24-alpine\n', set(), {"old-runtime"}),
    ("infra/Dockerfile.ruby2", 'FROM ruby:2.7-alpine\n', {"old-runtime"}, set()),
    ("infra/Dockerfile.ruby3", 'FROM ruby:3.3-alpine\n', set(), {"old-runtime"}),
    ("infra/Dockerfile.php7", 'FROM php:7.4-fpm\n', {"old-runtime"}, set()),
    ("infra/Dockerfile.php8", 'FROM php:8.3-fpm\n', set(), {"old-runtime"}),
    ("k8s/ingress.yaml", '  nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.2"\n', {"tls-protocols"}, set()),
    ("infra/Caddyfile", 'protocols tls1.2\n', {"tls-protocols"}, set()),
    ("infra/haproxy.cfg", 'ssl-default-bind-options ssl-min-ver TLSv1.2\ncurves X25519:P-256\n',
     {"tls-protocols", "tls-policy", "tls-groups"}, set()),
    ("infra/envoy.yaml", 'tls_minimum_protocol_version: TLSv1_2\necdh_curves: X25519\n',
     {"tls-protocols", "tls-groups"}, set()),
    ("certs/server.pem", '-----BEGIN RSA PRIVATE KEY-----\nSUPERSECRETKEYMATERIAL\n-----END RSA PRIVATE KEY-----\n',
     {"key-files"}, set()),
    ("certs/pkcs8.pem", '-----BEGIN PRIVATE KEY-----\nSUPERSECRET_PKCS8\n-----END PRIVATE KEY-----\n',
     {"key-files"}, set()),
    ("certs/encrypted-pkcs8.pem", '-----BEGIN ENCRYPTED PRIVATE KEY-----\nSUPERSECRET_ENCRYPTED_PKCS8\n-----END ENCRYPTED PRIVATE KEY-----\n',
     {"key-files"}, set()),
    ("certs/openssh.key", '-----BEGIN OPENSSH PRIVATE KEY-----\nSUPERSECRET_OPENSSH\n-----END OPENSSH PRIVATE KEY-----\n',
     {"key-files"}, set()),
    ("certs/ed25519.pub", 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISyntheticPublicKey test@example.invalid\n',
     {"key-files"}, set()),
    ("certs/unrelated.pem", '-----BEGIN MESSAGE-----\nsynthetic message\n-----END MESSAGE-----\n',
     set(), {"key-files"}),
    ("docs/ssh-config.txt", 'Host example\n  IdentityFile ~/.ssh/id_ed25519\n  # ssh-ed25519 is a key type\n',
     set(), {"key-files"}),
    ("requirements.txt", 'cryptography==42.0.0\n', {"crypto-libs"}, set()),
    ("Pipfile", 'cryptography = "==42.0.0"\n', {"crypto-libs"}, set()),
    ("Directory.Packages.props", '<PackageVersion Include="jose-jwt" Version="4.1.0" />\n', {"crypto-libs"}, set()),
    ("pyproject.toml", 'dependencies = [\n  "jwcrypto >= 1.5.0",\n]\n', {"crypto-libs"}, set()),
    ("go/pgp.go", 'openpgp.Encrypt(w, entities, nil, nil, nil)\n', {"pgp-encrypt"}, set()),
    ("adv/csp.tf", 'routing_http_response_content_security_policy_header_value = null\n', set(), {"tls-policy"}),
    ("tests/test_jwt.py", "alg = 'RS256'\n", {"jwt-sig"}, set()),
    ("examples/enc.py", "rsa.encrypt(msg, pub)\n", {"rsa-encrypt"}, set()),
    ("docs/notes.md", "We moved off RSA-OAEP and RS256.\n", {"rsa-encrypt", "jwt-sig"}, set()),
    ("app/migrations/0001_init.py", "choices=[('RS256', 'RSA')]\n", {"jwt-sig"}, set()),
    ("adv/config.json", '{"jwt_alg": "RS256"}\n', {"jwt-sig"}, set()),
    ("adv/config.yml", 'alg: "RS256"\n', {"jwt-sig"}, set()),
    ("adv/urls.py", 'u = "https://example.com/#RS256"\n', {"jwt-sig"}, set()),
    ("adv/nginx.conf", 'ssl_protocols TLSv1.2; # legacy\n', {"tls-protocols"}, set()),
    # ---- negatives: must NOT be flagged ----
    (".gitignore", "ignored_dir/\n*.ignored\n", set(), set()),
    ("ignored_dir/secret.js", "jwt.sign(p, k, { algorithm: 'RS256' });\n", set(), {"jwt-sig"}),
    ("deploy/good.conf", 'ssl_protocols TLSv1.2 TLSv1.3;\n', set(), {"tls-protocols"}),
    ("deploy/pq.conf", 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n',
     {"tls-groups-pq"}, {"kex-ecdh", "tls-groups", "ecc-keygen"}),
    ("py/safe.py", 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM.generate_key(256)\n',
     set(), {"rsa-keygen", "rsa-encrypt", "ecc-keygen", "kex-ecdh"}),
    ("lock/requirements-dev.txt", 'ursa==1.0\n', set(), {"crypto-libs"}),
    ("node_modules/x/a.js", "algorithm: 'RS256'\n", set(), {"jwt-sig"}),
    ("web/package.json", '{"dependencies": {"crypto-js": "4.2.0"}}\n', {"crypto-libs"}, set()),
]

SAMPLE_NEW = ("Negotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
              "    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_256_GCM_SHA384\n")
SAMPLE_OLD = "Server Temp Key: X25519, 253 bits\n    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_128_GCM_SHA256\n"

failures = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def main():
    with tempfile.TemporaryDirectory() as root:
        for rel, content, _, _ in CASES:
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)

        findings, scanned = scan_repo.scan(root, [])
        by_file = {}
        for f in findings:
            by_file.setdefault(f["file"].replace("\\", "/"), []).append(f)

        for rel, _, must, must_not in CASES:
            if rel == ".gitignore":
                continue
            got = {f["rule"] for f in by_file.get(rel, [])}
            check(f"{rel}: expected {sorted(must) or 'nothing flagged'}",
                  must <= got and not (must_not & got),
                  f"got {sorted(got)}, forbidden hit {sorted(must_not & got)}")

        # Check confidence, downweighting, dedupe, adversarial cases, and compact summary
        test_hits = by_file.get("tests/test_jwt.py", [])
        check("tests/ downweighted to low/INFO",
              bool(test_hits) and all(h["confidence"] == "low" and h["severity"] == "INFO" for h in test_hits))
        ex_hits = by_file.get("examples/enc.py", [])
        check("examples/ downweighted to low/INFO",
              bool(ex_hits) and all(h["confidence"] == "low" and h["severity"] == "INFO" for h in ex_hits))
        doc_hits = by_file.get("docs/notes.md", [])
        check("docs/ downweighted to low/INFO",
              bool(doc_hits) and all(h["confidence"] == "low" and h["severity"] == "INFO" for h in doc_hits))
        for adv_f in ("adv/config.json", "adv/config.yml", "adv/urls.py", "adv/nginx.conf"):
            ah = by_file.get(adv_f, [])
            check(f"adversarial {adv_f} not hidden", bool(ah) and all(h["confidence"] == "high" for h in ah))

        js_hits = by_file.get("js/jwt.js", [])
        check("dedupe counts repeated hits and records all lines",
              len(js_hits) == 1 and js_hits[0]["count"] == 2 and js_hits[0]["lines"] == [1, 2])

        full_md = scan_repo.render_markdown(findings, scanned, 50)
        check("--full lists every deduped line number", "js/jwt.js:1,2" in full_md)
        check("--full includes downweighted tests/examples/docs",
              "tests/test_jwt.py:1" in full_md and "examples/enc.py:1" in full_md and "docs/notes.md:1" in full_md)

        summary = scan_repo.render_summary(findings, scanned)
        check("summary includes downweighted count", "Downweighted (low confidence" in summary)
        check("default summary under 60 lines", len(summary.splitlines()) < 60, f"lines={len(summary.splitlines())}")

        check("private key contents are never printed",
              "SUPERSECRET" not in repr(findings) and
              "SUPERSECRET" not in scan_repo.render_markdown(findings, scanned, 50) and
              "SUPERSECRET" not in summary)
        check("node_modules skipped", not any("node_modules" in f["file"] for f in findings))

    # ---- --exclude trailing-slash directory check ----
    with tempfile.TemporaryDirectory() as ex_td:
        for sub in (os.path.join("fixtures"), os.path.join("sub", "fixtures")):
            os.makedirs(os.path.join(ex_td, sub))
            with open(os.path.join(ex_td, sub, "a.py"), "w", encoding="utf-8") as f:
                f.write("jwt.sign(p, k, { algorithm: 'RS256' })\n")
        with open(os.path.join(ex_td, "keep.py"), "w", encoding="utf-8") as f:
            f.write("jwt.sign(p, k, { algorithm: 'RS256' })\n")
        ex_findings, _ = scan_repo.scan(ex_td, ["fixtures/"])
        ex_files = {f["file"] for f in ex_findings}
        check("--exclude 'fixtures/' skips the directory at any depth",
              ex_files == {"keep.py"}, str(sorted(ex_files)))

    # ---- tooling caches and uv.lock skipped ----
    with tempfile.TemporaryDirectory() as cache_td:
        trigger = (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "rsa.generate_private_key(65537, 2048)\n"
        )
        for rel in (
            os.path.join(".pytest_cache", "cached.py"),
            os.path.join(".mypy_cache", "cached.py"),
            os.path.join(".ruff_cache", "cached.py"),
            "uv.lock",
            os.path.join("src", "app.py"),
        ):
            path = os.path.join(cache_td, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(trigger)
        cache_findings, _ = scan_repo.scan(cache_td, [])
        cache_files = [f["file"].replace("\\", "/") for f in cache_findings]
        check(
            "tooling caches (.pytest_cache, .mypy_cache, .ruff_cache) and uv.lock skipped",
            not any(
                skip in fp
                for fp in cache_files
                for skip in (".pytest_cache", ".mypy_cache", ".ruff_cache", "uv.lock")
            ) and any(fp == "src/app.py" for fp in cache_files),
            str(cache_files),
        )
    # ---- symlink outside scan root check ----
    with tempfile.TemporaryDirectory() as outer_td:
        outside_file = os.path.join(outer_td, "outside_secret.py")
        with open(outside_file, "w", encoding="utf-8") as f:
            f.write("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n")
        scan_root = os.path.join(outer_td, "repo")
        os.makedirs(scan_root)
        link_path = os.path.join(scan_root, "linked.py")
        try:
            os.symlink(outside_file, link_path)
            sym_findings, _ = scan_repo.scan(scan_root, [])
            check("file symlink pointing outside root is skipped",
                  not any(f["file"] == "linked.py" for f in sym_findings), str(sym_findings))
        except (OSError, NotImplementedError) as exc:
            print(f"SKIP symlink test (symlink creation unavailable: {exc})")

    # ---- crypto-libs ReDoS bound check ----
    import time as _time
    crypto_libs_rx = next(rx for rid, _, _, rx, _, _ in scan_repo.COMPILED if rid == "crypto-libs")
    adv_line = ("crypto" * 333)[:2000]
    t0 = _time.perf_counter()
    crypto_libs_rx.search(adv_line)
    elapsed_ms = (_time.perf_counter() - t0) * 1000.0
    check("crypto-libs regex finishes 2000-char adversarial line under 50 ms", elapsed_ms < 50.0, f"{elapsed_ms:.2f} ms")

    # ---- Issue #2: inline comment mentioning TLSv1.3 must not suppress tls-protocols ----
    with tempfile.TemporaryDirectory() as td2:
        with open(os.path.join(td2, "nginx.conf"), "w", encoding="utf-8") as f:
            f.write("ssl_protocols TLSv1.2; # TODO: upgrade to TLSv1.3\n")
        f2, _ = scan_repo.scan(td2, [])
        check("inline comment mentioning TLSv1.3 does not suppress tls-protocols",
              any(x["rule"] == "tls-protocols" for x in f2), str(f2))

    # ---- Issue #3: inline comment mentioning ML-KEM must not downgrade tls-groups ----
    with tempfile.TemporaryDirectory() as td3:
        with open(os.path.join(td3, "nginx.conf"), "w", encoding="utf-8") as f:
            f.write("ssl_ecdh_curve X25519; # TODO: ML-KEM\n")
        f3, _ = scan_repo.scan(td3, [])
        check("inline comment mentioning ML-KEM keeps tls-groups HIGH",
              any(x["rule"] == "tls-groups" and x["severity"] == "HIGH" for x in f3), str(f3))

    new = check_tls.parse_handshake(SAMPLE_NEW)
    check("TLS parser: OpenSSL 3.5 format", new.get("group") == "X25519MLKEM768" and new.get("protocol") == "TLSv1.3")
    old = check_tls.parse_handshake(SAMPLE_OLD)
    check("TLS parser: older OpenSSL format", old.get("group") == "X25519" and old.get("protocol") == "TLSv1.3")

    # ---- Task 2: target parsing checks (offline) ----
    target_ok = (
        check_tls.parse_target("example.com") == ("example.com", 443)
        and check_tls.parse_target("example.com:8443") == ("example.com", 8443)
        and check_tls.parse_target("https://example.com:8443/api/v1?x=1") == ("example.com", 8443)
        and check_tls.parse_target("https://example.com/path") == ("example.com", 443)
        and check_tls.parse_target("[::1]") == ("::1", 443)
        and check_tls.parse_target("[::1]:8443") == ("::1", 8443)
        and check_tls.parse_target("https://[::1]:8443/health?a=b") == ("::1", 8443)
    )
    check("TLS target parser: host, URL, path/query, IPv6", target_ok)

    bad_targets_ok = True
    for bad in ("", "example.com:abc", "example.com:0", "example.com:70000", "https://:443"):
        try:
            check_tls.parse_target(bad)
            bad_targets_ok = False
        except ValueError:
            pass
    check("TLS target parser: rejects bad ports/empty host", bad_targets_ok)

    for bare_ipv6 in ("::1", "2001:db8::1", "::1:8443",
                      "https://::1/health", "https://2001:db8::1:8443/health"):
        try:
            check_tls.parse_target(bare_ipv6)
            ipv6_error = ""
        except ValueError as exc:
            ipv6_error = str(exc)
        check(f"TLS target parser: bracket hint for {bare_ipv6}",
              "IPv6" in ipv6_error and "[::1]" in ipv6_error, ipv6_error)

    cli = subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        [sys.executable, os.path.join(HERE, "check_tls.py"), "::1"],
        capture_output=True, text=True, timeout=10,
    )
    check("TLS target CLI: bare IPv6 is a usage error with a bracket hint",
          cli.returncode == 2 and "[::1]" in cli.stderr and not cli.stdout,
          f"exit={cli.returncode}, stderr={cli.stderr!r}")

    bad_host_chars_ok = True
    for bad in ("-help", "https://-evil:443", "bad host:443", "bad\nhost:443"):
        try:
            check_tls.parse_target(bad)
            bad_host_chars_ok = False
        except ValueError:
            pass
    check("TLS target parser: rejects leading-dash, whitespace, and control chars in host", bad_host_chars_ok)

    # ---- Task 2: ERROR verdict when openssl is missing from PATH ----
    old_path = os.environ.get("PATH", "")  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
    try:
        os.environ["PATH"] = ""  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        err_res = check_tls.check("example.com", 443)
        check("check_tls: ERROR verdict when openssl missing from PATH",
              err_res.get("verdict") == "ERROR", f"got {err_res}")
    finally:
        os.environ["PATH"] = old_path  # allowlist: selftest harness runs local CLI scripts and loopback fixtures

    # ---- Issue #37: process/transport errors do not prove TLS 1.3 rejection ----
    version_alert = ("00D342F001000000:error:0A00042E:SSL routines:ssl3_read_bytes:"
                     "tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:921:SSL alert number 70\n")
    probe_failures = [
        ("timeout", 124, "timeout", "ERROR"),
        ("connection refused", 1, "BIO_connect:Connection refused\nconnect:errno=111\n", "ERROR"),
        ("Windows connection refused", 1, "connect:errno=10061\n", "ERROR"),
        ("DNS failure", 1, "BIO_lookup_ex:system lib:Name or service not known\n", "ERROR"),
        ("connection reset", 1, "write:errno=104\n", "ERROR"),
        ("unexpected EOF", 1, "error:0A000126:SSL routines:ssl3_read_n:unexpected eof while reading\n", "ERROR"),
        ("unknown failure", 1, "handshake failed", "ERROR"),
        ("empty output", 0, "", "ERROR"),
        ("missing executable", 127, "openssl not found", "ERROR"),
        ("peer text is not a diagnostic", 1, "subject=CN=unsupported protocol\n", "ERROR"),
        ("protocol alert", 1, version_alert, "NO_TLS13"),
        ("unsupported protocol", 1,
         "1234:error:ABCD:SSL routines:ssl_choose_client_version:unsupported protocol:file.c:1:\n", "NO_TLS13"),
        ("timeout takes precedence", 124, version_alert, "ERROR"),
    ]

    def mocked_tls_check(version, responses):
        with mock.patch.object(check_tls.shutil, "which", return_value="openssl"):
            with mock.patch.object(check_tls, "openssl_version", return_value=(version, "OpenSSL test")):
                with mock.patch.object(check_tls, "handshake", side_effect=responses) as probe:
                    result = check_tls.check("example.invalid", 443)
                    check("TLS mocked probe count", probe.call_count == len(responses))
                    return result

    for version in ((3, 5, 0), (3, 0, 0)):
        for label, rc, output, expected in probe_failures:
            responses = [(1, "PQ group handshake rejected")] if version >= (3, 5, 0) else []
            result = mocked_tls_check(version, responses + [(rc, output)])
            check(f"TLS failure ({version}, {label})", result["verdict"] == expected, str(result))

    for label, version, responses, expected in [
        ("PQ success", (3, 5, 0), [(0, SAMPLE_NEW)], "PQ_KEY_EXCHANGE_OK"),
        ("PQ fallback success", (3, 5, 0), [(1, "unexpected eof while reading"), (0, SAMPLE_NEW)], "PQ_KEY_EXCHANGE_OK"),
        ("classical fallback", (3, 5, 0), [(1, "PQ group rejected"), (0, SAMPLE_OLD)], "CLASSICAL_ONLY"),
        ("older client success", (3, 0, 0), [(0, SAMPLE_OLD)], "UNTESTABLE_LOCALLY"),
        ("negotiated despite nonzero status", (3, 0, 0), [(1, SAMPLE_OLD)], "UNTESTABLE_LOCALLY"),
    ]:
        result = mocked_tls_check(version, responses)
        check("TLS success control: " + label, result["verdict"] == expected, str(result))

    if check_tls.shutil.which("openssl"):
        # Reserve a port without listening, avoiding a race with another listener.
        with socket.socket() as closed_port:  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
            closed_port.bind(("127.0.0.1", 0))
            port = closed_port.getsockname()[1]
            proc = subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                [sys.executable, os.path.join(HERE, "check_tls.py"), f"127.0.0.1:{port}", "--allow-private", "--json"],
                capture_output=True, text=True, timeout=45)
            result = json.loads(proc.stdout)
            check("TLS CLI: non-listening loopback port is ERROR",
                  proc.returncode == 1 and result["verdict"] == "ERROR", str(result))
    else:
        print("SKIP TLS CLI closed-port check (OpenSSL not installed)")

    # ---- Task 2: live OpenSSL 3.5+ s_server handshake tests (skip if < 3.5) ----
    ver, ver_str = check_tls.openssl_version()
    if ver is not None and ver >= (3, 5, 0):
        with tempfile.TemporaryDirectory() as td:
            cert, key = os.path.join(td, "c.pem"), os.path.join(td, "k.pem")
            subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-keyout", key, "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=localhost"],
                check=True, capture_output=True,
            )
            srv_cases = [
                ("PQ_KEY_EXCHANGE_OK", 18543, ["-tls1_3", "-groups", "X25519MLKEM768"], {"X25519MLKEM768"}),
                ("CLASSICAL_ONLY (X25519)", 18544, ["-tls1_3", "-groups", "X25519"], {"X25519"}),
                ("CLASSICAL_ONLY (rejects PQ -> P-256)", 18546, ["-tls1_3", "-groups", "P-256"], {"ECDH", "P-256", "prime256v1"}),
                ("NO_TLS13", 18545, ["-no_tls1_3"], None),
            ]
            for label, port, flags, expected_groups in srv_cases:
                expected_verdict = label.split()[0]
                srv = subprocess.Popen(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                    ["openssl", "s_server", "-accept", str(port), "-cert", cert, "-key", key, "-www"] + flags,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                )
                time.sleep(0.4)
                try:
                    r = check_tls.check("127.0.0.1", port)
                    ok = r.get("verdict") == expected_verdict and (
                        expected_groups is None or r.get("group") in expected_groups
                    )
                    check(f"live s_server ({label})", ok,
                          f"got verdict={r.get('verdict')} group={r.get('group')}")
                finally:
                    srv.terminate()
                    srv.wait(timeout=5)
    else:
        print(f"SKIP live s_server PQ handshake tests (local OpenSSL {ver_str or 'not found'} < 3.5.0)")

    # ---- Task 1: slash commands & install_commands.py checks ----
    skill_dir = os.path.dirname(HERE)
    cmd_root = os.path.join(skill_dir, "commands")
    has_commands = os.path.isdir(cmd_root)
    blocks = ["VERDICT", "DO NOW", "PLAN LATER", "KEEP FLEXIBLE", "SKIPPED", "VERIFY", "NOT CHECKED"]

    if has_commands:
        cmd_files = []
        for dp, _, fns in os.walk(cmd_root):
            for fn in fns:
                if fn.endswith((".md", ".toml")):
                    cmd_files.append(os.path.join(dp, fn))
        all_ref_ok = bool(cmd_files)
        for cf in cmd_files:
            txt = open(cf, encoding="utf-8").read()
            if "SKILL.md" not in txt or not (
                "scripts/scan_repo.py" in txt or "scripts/check_tls.py" in txt or "expand" in os.path.basename(cf)
            ):
                all_ref_ok = False
        check("command files reference SKILL.md and target script", all_ref_ok, f"count={len(cmd_files)}")

        expand_files = [cf for cf in cmd_files if "expand" in os.path.basename(cf)]
        expand_ok = len(expand_files) == 9
        for ef in expand_files:
            txt = open(ef, encoding="utf-8").read()
            if not all(b in txt for b in blocks):
                expand_ok = False
        check("expand commands list all 7 report blocks consistently", expand_ok, f"files={len(expand_files)}")
    else:
        print("SKIP slash command file checks (commands/ not present in installed skill folder)")

    openai_yaml_path = os.path.join(skill_dir, "agents", "openai.yaml")
    claude_cmd_path = os.path.join(skill_dir, "commands", "claude", "pqc-scan.md")
    if os.path.isfile(openai_yaml_path) and os.path.isfile(claude_cmd_path):
        openai_yaml_txt = open(openai_yaml_path, encoding="utf-8").read()
        claude_cmd_txt = open(claude_cmd_path, encoding="utf-8").read()
        manual_ok = (
            "allow_implicit_invocation: false" in openai_yaml_txt
            and "argument-hint:" in claude_cmd_txt
        )
        check("agent-specific manual/hint options remain in openai.yaml and Claude commands", manual_ok)
    elif has_commands:
        check("agent-specific manual/hint options remain in openai.yaml and Claude commands", False,
              "missing agents/openai.yaml or commands/claude/pqc-scan.md")
    else:
        print("SKIP agent-specific manual/hint options check (agents/openai.yaml and commands/ not present in installed skill folder)")

    inst_script = os.path.join(HERE, "install_commands.py")
    with tempfile.TemporaryDirectory() as tmpdest:
        dest_file = os.path.join(tmpdest, "project.txt")
        with open(dest_file, "w", encoding="utf-8") as f:
            f.write("existing file")
        invalid = subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
            [sys.executable, inst_script, "--agent", "claude", "--dest", dest_file],
            capture_output=True, text=True, encoding="utf-8",
        )
        check("installer rejects a file as the project directory",
              invalid.returncode == 2 and invalid.stderr.strip() == f"error: {dest_file} is not a directory",
              invalid.stdout + invalid.stderr)

        if has_commands:
            res = subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                [sys.executable, inst_script, "--agent", "all", "--dest", tmpdest, "--dry-run"],
                capture_output=True, text=True,
            )
            expected_dirs = [".claude", ".codex", ".gemini", ".agents", ".cursor", ".github", ".windsurf", ".clinerules", ".roo", ".opencode"]
            dry_ok = res.returncode == 0 and all(d in res.stdout for d in expected_dirs)
            check("install_commands.py --dry-run works for all 10 agents", dry_ok, res.stdout + res.stderr)
        else:
            print("SKIP install_commands.py --dry-run all-agents check (commands/ not present in installed skill folder)")

        agy_res = subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
            [sys.executable, inst_script, "--agent", "antigravity", "--dest", tmpdest],
            capture_output=True, text=True,
        )
        agy_ok = (
            agy_res.returncode == 0
            and os.path.isfile(os.path.join(tmpdest, ".agents", "skills", "pqc-migration", "SKILL.md"))
            and os.path.isfile(os.path.join(tmpdest, ".agents", "skills", "pqc-migration", "scripts", "scan_repo.py"))
            and os.path.isfile(os.path.join(tmpdest, ".agents", "skills", "pqc-migration", "references", "lang", "go.md"))
        )
        check("install_commands.py --agent antigravity installs full skill bundle to .agents/skills/pqc-migration", agy_ok, agy_res.stdout)

        codex_metadata = os.path.join(HERE, "..", "agents", "openai.yaml")
        dry_run_agent = "codex" if os.path.isfile(codex_metadata) else "antigravity"

        codex_res = subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
            [sys.executable, inst_script, "--agent", dry_run_agent,
             "--dest", tmpdest, "--dry-run"],
            capture_output=True, text=True,
        )
        codex_lang_ok = (
            codex_res.returncode == 0
            and "references/lang/go.md" in codex_res.stdout.replace("\\", "/")
        )
        check(
            f"install_commands.py --agent {dry_run_agent} --dry-run includes references/lang/go.md",
            codex_lang_ok,
            codex_res.stdout + codex_res.stderr,
        )

        if has_commands:
            g_res = subprocess.run(  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                [sys.executable, inst_script, "--agent", "gemini", "--dest", tmpdest],
                capture_output=True, text=True,
            )
            no_gemini_skill = (
                g_res.returncode == 0
                and ".gemini/skills" not in g_res.stdout.replace("\\", "/")
                and not os.path.exists(os.path.join(tmpdest, ".gemini", "skills"))
                and os.path.isfile(os.path.join(tmpdest, ".gemini", "commands", "pqc", "scan.toml"))
            )
            check("install_commands.py never installs skill folder into .gemini/skills", no_gemini_skill, g_res.stdout)

            # ---- Issue #11: command-only installs remind about pqc-migration/ skill folder ----
            cmd_only_note_ok = (
                "pqc-migration/" in g_res.stdout
                and "SKILL.md" in g_res.stdout
                and "command-only" not in codex_res.stdout
            )
            check("install_commands.py reminds non-skill-mode agents about pqc-migration/ prerequisite", cmd_only_note_ok, g_res.stdout)
        else:
            print("SKIP install_commands.py gemini and command-only reminder checks (commands/ not present in installed skill folder)")

        agent_setup_txt = open(os.path.join(skill_dir, "references", "agent-setup.md"), encoding="utf-8").read()
        check("agent-setup.md documents command-only pqc-migration/ skill-folder prerequisite",
              "command-only" in agent_setup_txt and "pqc-migration/" in agent_setup_txt)

    # ---- Item 2: 7-block minimal report format check ----
    sample_report = "\n".join([
        "VERDICT: 1 urgent fix, 1 to plan, 1 to keep flexible.",
        "",
        "DO NOW",
        "- nginx.conf:12 | ECDHE (X25519) -> ssl_ecdh_curve X25519MLKEM768:X25519 (OpenSSL 3.5+) | stop recorded traffic decryption",
        "- Dockerfile:1 | node:18 -> node:22.20-alpine (OpenSSL 3.5+) | enable hybrid PQ TLS",
        "",
        "PLAN LATER",
        "- release.sh:8 | cosign ECDSA -> ML-DSA-65 | once signing tools support it",
        "",
        "KEEP FLEXIBLE",
        "- src/token.service.js:25 | HS256 -> read JWT alg from config | make future swap easy",
        "",
        "SKIPPED: 12 harmless hits (tests, docs, password hashing).",
        "",
        "VERIFY",
        "- python scripts/check_tls.py yourdomain.com",
        "",
        "NOT CHECKED: TLS at your CDN/LB and cloud-managed keys.",
        "",
        'Say "expand DO NOW" (or any block) for details, exact diffs, or file locations.',
    ])
    rep_lines = sample_report.splitlines()
    positions = [sample_report.index(b) for b in blocks]
    do_now_section = sample_report.split("DO NOW\n", 1)[1].split("\n\nPLAN LATER", 1)[0]
    do_now_items = [ln for ln in do_now_section.splitlines() if ln.startswith("- ")]
    pipe_ok = all(ln.count("|") == 2 and "->" in ln for ln in do_now_items)
    report_ok = (positions == sorted(positions) and len(do_now_items) <= 5 and pipe_ok and len(rep_lines) <= 40)
    check("7-block fixture report has blocks in order, <=5 DO NOW (pipe format), <=40 lines", report_ok)

    # ---- Stage 1: coverage checklist, pqc-report-full.md, and Claude.ai frontmatter keys ----
    skill_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    skill_text = open(os.path.join(skill_root, "SKILL.md"), encoding="utf-8").read()
    required_cats = [
        "TLS termination", "app JWT/signing", "encryption/key wrapping", "SSH/PGP",
        "certificates", "CI/release signing", "Helm and Kubernetes values", "cert-manager", "third-party",
    ]
    check("SKILL.md contains all 9 coverage checklist categories", all(c in skill_text for c in required_cats))
    has_report_file = ("pqc-report-full.md" in skill_text and "findings in pqc-report-full.md" in skill_text)
    check("SKILL.md specifies pqc-report-full.md and summary line", has_report_file)
    check("SKILL.md forbids guessing unverified version support",
          "Don't guess version support" in skill_text and "(verify)" in skill_text and "6 months" in skill_text)
    check("SKILL.md has safety rules, Gotchas, --help note, and DO NOW grouping",
          "Never edit project files unless asked" in skill_text
          and "single allowed" in skill_text
          and "outside the repo" in skill_text
          and ".gitignore" in skill_text
          and "Never probe a host the user did not name" in skill_text
          and "## Gotchas" in skill_text
          and "--help" in skill_text
          and "group related files on one line instead of dropping urgent categories" in skill_text)

    import re as _re_fm
    fm_block = skill_text.split("---\n", 2)[1] if "---\n" in skill_text else skill_text.split("---\r\n", 2)[1]
    fm_map = {}
    for ln in fm_block.splitlines():
        if ":" in ln and not ln.startswith(" "):
            k, v = ln.split(":", 1)
            fm_map[k.strip()] = v.strip()
    allowed_spec_keys = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
    fm_name = fm_map.get("name", "")
    fm_desc = fm_map.get("description", "")
    spec_ok = (
        set(fm_map.keys()) <= allowed_spec_keys
        and fm_name == "pqc-migration"
        and bool(_re_fm.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", fm_name))
        and 1 <= len(fm_desc) <= 1024
        and "<" not in fm_desc and ">" not in fm_desc
        and "disable-model-invocation" not in fm_map
        and "argument-hint" not in fm_map
    )
    check("SKILL.md frontmatter passes Agent Skills spec validation", spec_ok, str(fm_map.keys()))

    claude_ai_pkg = os.path.join(os.path.dirname(skill_root), "pqc-migration-claude-ai.skill")
    allowed_ai_keys = {"name", "description", "license", "allowed-tools", "metadata", "compatibility"}
    if os.path.isfile(claude_ai_pkg):
        import re, zipfile
        with zipfile.ZipFile(claude_ai_pkg) as zf:
            names = set(zf.namelist())
            ai_skill = zf.read("pqc-migration/SKILL.md").decode("utf-8")
        fm_lines = ai_skill.split("---\n", 2)[1].splitlines()
        fm_keys = {ln.split(":", 1)[0].strip() for ln in fm_lines if ":" in ln and not ln.startswith(" ")}
        check("Claude.ai package frontmatter uses only allowed keys", fm_keys <= allowed_ai_keys and "name" in fm_keys, str(fm_keys))
        refs = re.findall(r"(?:scripts|references)/[A-Za-z0-9_./-]+", ai_skill)
        missing_refs = [r for r in refs if f"pqc-migration/{r}" not in names]
        no_agent_dirs = not any(n.startswith(("pqc-migration/commands/", "pqc-migration/agents/")) for n in names)
        check("Claude.ai package has no dangling references or other-agent dirs", not missing_refs and no_agent_dirs, f"missing={missing_refs}")
    else:
        print("SKIP Claude.ai package frontmatter check (pqc-migration-claude-ai.skill not built yet)")

    # ---- Stage 3a: .pqcignore with required reasons ----
    scan_script = os.path.join(skill_root, "scripts", "scan_repo.py")
    with tempfile.TemporaryDirectory() as ig_dir:
        with open(os.path.join(ig_dir, "keep.py"), "w", encoding="utf-8") as f:
            f.write("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        with open(os.path.join(ig_dir, "suppressed.py"), "w", encoding="utf-8") as f:
            f.write("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        ig_path = os.path.join(ig_dir, ".pqcignore")

        # 1. Valid .pqcignore with reason (default summary + --json + scope check)
        with open(os.path.join(ig_dir, "keep_test_helper.go"), "w", encoding="utf-8") as f:
            f.write("package p\nimport \"crypto/rsa\"\nfunc g() { rsa.GenerateKey(nil, 2048) }\n")
        with open(os.path.join(ig_dir, "unit_test.go"), "w", encoding="utf-8") as f:
            f.write("package p\nimport \"crypto/rsa\"\nfunc TestG() { rsa.GenerateKey(nil, 2048) }\n")
        os.makedirs(os.path.join(ig_dir, "src", "legacy"), exist_ok=True)
        with open(os.path.join(ig_dir, "src", "legacy", "old.py"), "w", encoding="utf-8") as f:
            f.write("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        with open(ig_path, "w", encoding="utf-8") as f:
            f.write("# comment line\nsuppressed.py # decommissioned 2026-Q3\n*_test.go # unit tests\nlegacy/ # legacy dir\n")
        p_ok = subprocess.run([sys.executable, scan_script, ig_dir, "--json"], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        d_ok = json.loads(p_ok.stdout) if p_ok.returncode == 0 else {}
        files_found = {x["file"] for x in d_ok.get("findings", [])}
        applied = d_ok.get("pqcignore_applied", [])
        check(
            ".pqcignore with reason suppresses only matching files and records reason",
            p_ok.returncode == 0
            and "keep.py" in files_found
            and "keep_test_helper.go" in files_found
            and "suppressed.py" not in files_found
            and "unit_test.go" not in files_found
            and "src/legacy/old.py" not in files_found
            and d_ok.get("pqcignore_source") == "repo-local ignore file applied"
            and any(a["pattern"] == "suppressed.py" and "decommissioned 2026-Q3" in a["reason"] for a in applied),
            f"rc={p_ok.returncode} files={files_found} applied={applied}",
        )
        p_def = subprocess.run([sys.executable, scan_script, ig_dir], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        check(
            "Default summary prints suppressed count, reasons, and repo-local note",
            p_def.returncode == 0
            and "3 file(s) suppressed by .pqcignore (reasons listed) [repo-local ignore file applied]" in p_def.stdout
            and "decommissioned 2026-Q3" in p_def.stdout,
            p_def.stdout,
        )

        # 2. Missing '# <reason>' must fail with rc=2
        with open(ig_path, "w", encoding="utf-8") as f:
            f.write("suppressed.py\n")
        p_nohash = subprocess.run([sys.executable, scan_script, ig_dir, "--json"], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        check(".pqcignore without '# <reason>' fails (rc=2)", p_nohash.returncode == 2 and "missing required" in p_nohash.stderr, f"rc={p_nohash.returncode}")

        # 3. Empty reason after '#' must fail with rc=2
        with open(ig_path, "w", encoding="utf-8") as f:
            f.write("suppressed.py #   \n")
        p_empty = subprocess.run([sys.executable, scan_script, ig_dir, "--json"], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        check(".pqcignore with empty reason after '#' fails (rc=2)", p_empty.returncode == 2 and "empty reason" in p_empty.stderr, f"rc={p_empty.returncode}")

    # ---- Stage 3b: per-language reference files ----
    import re
    expected_langs = ["go.md", "python.md", "node.md", "java.md", "dotnet.md", "rust.md", "mobile.md", "other.md"]
    lang_dir = os.path.join(skill_root, "references", "lang")
    all_exist = all(os.path.isfile(os.path.join(lang_dir, lf)) for lf in expected_langs)
    skill_text_3b = open(os.path.join(skill_root, "SKILL.md"), encoding="utf-8").read()
    all_reffd = all(f"references/lang/{lf}" in skill_text_3b for lf in expected_langs)
    lang_refs = re.findall(r"references/lang/[A-Za-z0-9_.-]+", skill_text_3b)
    dangling_lang = [r for r in lang_refs if not os.path.isfile(os.path.join(skill_root, r))]
    check("All 8 per-language reference files exist, are referenced in SKILL.md, with no dangling refs", all_exist and all_reffd and not dangling_lang, f"dangling={dangling_lang}")

    # ---- Issue #7: skipped lines > MAX_LINE_LEN are reported, not silently dropped ----
    with tempfile.TemporaryDirectory() as ll_dir:
        with open(os.path.join(ll_dir, "bundle.min.js"), "w", encoding="utf-8") as f:
            f.write("x" * 2050 + "\n")
        p_ll_json = subprocess.run([sys.executable, scan_script, ll_dir, "--json"], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        d_ll = json.loads(p_ll_json.stdout) if p_ll_json.returncode == 0 else {}
        sll = d_ll.get("skipped_long_lines", {})
        p_ll_sum = subprocess.run([sys.executable, scan_script, ll_dir], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        check(
            "Skipped lines > 2000 chars are reported in --json and summary",
            p_ll_json.returncode == 0
            and sll.get("count") == 1
            and "bundle.min.js" in sll.get("files", [])
            and "Skipped 1 line(s) > 2000 chars" in p_ll_sum.stdout,
            f"json={sll} sum={p_ll_sum.stdout!r}",
        )

    # ---- Issues #35, #36, #38, #8, #9: scanner rules, CLI flags, and installer gaps ----
    with tempfile.TemporaryDirectory() as fix_dir:
        with open(os.path.join(fix_dir, "tls_cap.go"), "w", encoding="utf-8") as f:
            f.write('package p\nvar c = &tls.Config{MaxVersion: tls.VersionTLS12}\n')
        with open(os.path.join(fix_dir, "tls_crd_schema.yaml"), "w", encoding="utf-8") as f:
            f.write("description: MaxVersion defines the maximum TLS version that Traefik will accept.\n")
        with open(os.path.join(fix_dir, "tls_default_const.go"), "w", encoding="utf-8") as f:
            f.write("package p\nfunc f(c *tls.Config) { c.MaxVersion = DefaultTLSOptions.MaxVersion }\n")
        with open(os.path.join(fix_dir, "kex.cs"), "w", encoding="utf-8") as f:
            f.write("using System.Security.Cryptography;\nvar e = ECDiffieHellman.Create();\n")
        for idx in range(10):
            with open(os.path.join(fix_dir, f"rsa_{idx}.py"), "w", encoding="utf-8") as f:
                f.write("from Crypto.PublicKey import RSA\nRSA.generate(2048)\n")
        with open(os.path.join(fix_dir, "excluded.py"), "w", encoding="utf-8") as f:
            f.write("RSA.generate(2048)\n")

        p_fix = subprocess.run([sys.executable, scan_script, fix_dir, "--json"], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        d_fix = json.loads(p_fix.stdout) if p_fix.returncode == 0 else {}
        by_file_rule = {(x["file"], x["rule"]): x["severity"] for x in d_fix.get("findings", [])}
        check("Issue #35: Go MaxVersion TLS 1.2 hits tls-protocols (HIGH) and ignores schema/default const",
              by_file_rule.get(("tls_cap.go", "tls-protocols")) == "HIGH"
              and ("tls_crd_schema.yaml", "tls-protocols") not in by_file_rule
              and ("tls_default_const.go", "tls-protocols") not in by_file_rule,
              str(by_file_rule))
        check("Issue #36: .NET ECDiffieHellman hits kex-ecdh (HIGH), not ecc-keygen",
              by_file_rule.get(("kex.cs", "kex-ecdh")) == "HIGH" and ("kex.cs", "ecc-keygen") not in by_file_rule,
              str(by_file_rule))

        # The certificate inspector, the TLS log summarizer and the config_source
        # hint are offline too, and the skill runs without them being exercised
        # anywhere else.
        check("cert_inspect: malformed DER is refused",
              cert_inspect.parse_der_certificate(b"\x30\x02\x00\x00") is None)
        check("cert_inspect: a PEM block that is not a certificate inspects to nothing",
              cert_inspect.inspect_pem_certificates(
                  "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n") == [])

        tls_lines = [
            '203.0.113.7 - - "GET /private?token=abc HTTP/1.1" 200 curve=0x11ec',
            '203.0.113.8 - - "GET /private?token=abc HTTP/1.1" 200 curve=X25519',
            '203.0.113.9 - - "GET /private?token=abc HTTP/1.1" 200 curve=-',
        ]
        tls_summary = summarize_tls_logs.summarize_lines(tls_lines)
        tls_md = summarize_tls_logs.render_markdown(tls_summary)
        check("summarize_tls_logs: a hex-NID, a named group and '-' count once each",
              tls_summary["total_connections"] == 3
              and tls_summary["pq_hybrid"]["count"] == 1
              and tls_summary["classical"]["count"] == 1
              and tls_summary["unknown"]["count"] == 1,
              str(tls_summary["groups"]))
        check("summarize_tls_logs: the summary echoes no address and no request line",
              "203.0.113" not in tls_md and "token=abc" not in tls_md)

        cfg_sources = {}
        for f in findings:
            cfg_sources.setdefault(f["file"].replace("\\", "/"), []).append(f.get("config_source"))
        check("config_source: a configuration file reads config",
              cfg_sources.get("adv/nginx.conf") == ["config"], str(cfg_sources.get("adv/nginx.conf")))
        check("config_source: a literal algorithm in code reads hardcoded",
              cfg_sources.get("js/jwt.js") == ["hardcoded"], str(cfg_sources.get("js/jwt.js")))
        check("config_source: a dependency manifest reads unknown",
              cfg_sources.get("web/package.json") == ["unknown"], str(cfg_sources.get("web/package.json")))

        p_full = subprocess.run([sys.executable, scan_script, fix_dir, "--full"], capture_output=True, text=True)  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
        check("Issue #38: --full shows all >8 hits without truncation",
              p_full.returncode == 0 and "rsa_9.py" in p_full.stdout and "... and " not in p_full.stdout,
              p_full.stdout)

        p_cap2 = subprocess.run([sys.executable, scan_script, fix_dir, "--full", "--max-per-rule", "2"],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                                capture_output=True, text=True)
        check("Issue #38: --max-per-rule 2 caps --full output",
              p_cap2.returncode == 0 and "... and 9 more" in p_cap2.stdout, p_cap2.stdout)

        for bad_n in ("0", "-1"):
            p_bad = subprocess.run([sys.executable, scan_script, fix_dir, "--max-per-rule", bad_n],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                                   capture_output=True, text=True)
            check(f"Issue #8: --max-per-rule {bad_n} rejected (rc=2)",
                  p_bad.returncode == 2 and "must be >= 1" in p_bad.stderr, f"rc={p_bad.returncode}")

        p_exc = subprocess.run([sys.executable, scan_script, fix_dir, "--exclude", "excluded.py", "--json"],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                               capture_output=True, text=True)
        d_exc = json.loads(p_exc.stdout) if p_exc.returncode == 0 else {}
        check("Issue #9: --exclude omits matching file",
              not any(x["file"] == "excluded.py" for x in d_exc.get("findings", [])), str(d_exc.get("findings")))

        p_fail_hi = subprocess.run([sys.executable, scan_script, fix_dir, "--fail-on", "HIGH"],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                                   capture_output=True, text=True)
        check("Issue #9: --fail-on HIGH exits 1 when HIGH findings exist", p_fail_hi.returncode == 1)

        with open(os.path.join(fix_dir, ".pqcignore"), "w", encoding="utf-8") as f:
            f.write("rsa_*.py # local ignore\n")
        trusted_ig = os.path.join(fix_dir, "trusted.ignore")
        with open(trusted_ig, "w", encoding="utf-8") as f:
            f.write("excluded.py # trusted ignore\n")
        p_tig = subprocess.run([sys.executable, scan_script, fix_dir, "--ignore-file", trusted_ig, "--json"],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                               capture_output=True, text=True)
        d_tig = json.loads(p_tig.stdout) if p_tig.returncode == 0 else {}
        tig_files = {x["file"] for x in d_tig.get("findings", [])}
        check("Issue #9: --ignore-file overrides repo-local .pqcignore",
              "excluded.py" not in tig_files and "rsa_0.py" in tig_files and "pqcignore_source" not in d_tig,
              f"files={len(tig_files)} src={d_tig.get('pqcignore_source')}")

    install_script = os.path.join(skill_root, "scripts", "install_commands.py")
    with tempfile.TemporaryDirectory() as inst_dir:
        if os.path.isfile(os.path.join(skill_root, "agents", "openai.yaml")):
            p_c1 = subprocess.run([sys.executable, install_script, "--agent", "codex", "--dest", inst_dir],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                                  capture_output=True, text=True)
            codex_py = os.path.join(inst_dir, ".codex", "skills", "pqc-migration", "references", "lang", "python.md")
            check("Issue #9: codex install copies references/lang/python.md",
                  p_c1.returncode == 0 and os.path.isfile(codex_py), p_c1.stdout + p_c1.stderr)
        else:
            print("SKIP Issue #9: codex install check (agents/openai.yaml not present in installed skill folder)")

        if os.path.isdir(os.path.join(skill_root, "commands")):
            p_cl1 = subprocess.run([sys.executable, install_script, "--agent", "claude", "--dest", inst_dir],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                                   capture_output=True, text=True)
            cl_scan = os.path.join(inst_dir, ".claude", "commands", "pqc-scan.md")
            with open(cl_scan, "w", encoding="utf-8") as f:
                f.write("CUSTOM")
            p_skip = subprocess.run([sys.executable, install_script, "--agent", "claude", "--dest", inst_dir],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                                    capture_output=True, text=True)
            with open(cl_scan, encoding="utf-8") as f:
                kept_custom = f.read() == "CUSTOM"
            p_force = subprocess.run([sys.executable, install_script, "--agent", "claude", "--dest", inst_dir, "--force"],  # allowlist: selftest harness runs local CLI scripts and loopback fixtures
                                     capture_output=True, text=True)
            with open(cl_scan, encoding="utf-8") as f:
                overwritten = f.read() != "CUSTOM"
            check("Issue #9: install_commands.py skips existing without --force and overwrites with --force",
                  p_cl1.returncode == 0 and p_skip.returncode == 0 and kept_custom and p_force.returncode == 0 and overwritten,
                  f"kept={kept_custom} overwritten={overwritten}")
        else:
            print("SKIP Issue #9: install_commands.py claude overwrite check (commands/ not present in installed skill folder)")

    print()
    if failures:
        print(f"{len(failures)} check(s) FAILED: " + "; ".join(failures))
        return 1
    print("All self-tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
