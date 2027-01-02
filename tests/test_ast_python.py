import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan_repo.py")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import ast_python  # noqa: E402


class TestAstPython(unittest.TestCase):
    def test_detects_aliased_imports_and_extracts_edges(self):
        src = (
            "from cryptography.hazmat.primitives.asymmetric import ec as curve_mod, rsa as r_mod\n"
            "import ssl as tls_lib\n"
            "k1 = r_mod.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "k2 = curve_mod.generate_private_key(curve_mod.SECP256R1())\n"
            "v = tls_lib.PROTOCOL_TLSv1_2\n"
        )
        ok, _, hits, edges = ast_python.analyze_python(src)
        self.assertTrue(ok)
        hit_rules = {rid for rid, _, _ in hits}
        self.assertEqual(hit_rules, {"rsa-keygen", "ecc-keygen", "tls-protocols"})
        self.assertTrue(any(e[0].endswith(".rsa") and e[1] == "generate_private_key" for e in edges))

    def test_call_and_attribute_visits_emit_one_edge_per_call(self):
        src = (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        )
        ok, _, hits, edges = ast_python.analyze_python(src)
        self.assertTrue(ok)
        self.assertEqual(len(hits), 1)
        self.assertEqual(len(edges), 1)
        self.assertEqual(
            edges[0],
            ("cryptography.hazmat.primitives.asymmetric.rsa", "generate_private_key", "rsa-keygen", 2),
        )

    def test_pkcs1v15_rule_depends_on_enclosing_method(self):
        src = (
            "from cryptography.hazmat.primitives import hashes\n"
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "ct = pub.encrypt(msg, padding.PKCS1v15())\n"
            "pt = priv.decrypt(ct, padding.PKCS1v15())\n"
            "sig = priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())\n"
            "pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())\n"
        )
        ok, _, hits, edges = ast_python.analyze_python(src)
        self.assertTrue(ok)
        by_line = {lineno: rid for rid, lineno, _ in hits}
        self.assertEqual(by_line[3], "rsa-encrypt")
        self.assertEqual(by_line[4], "rsa-encrypt")
        self.assertEqual(by_line[5], "rsa-sign")
        self.assertEqual(by_line[6], "rsa-sign")
        self.assertTrue(any(e[1] == "PKCS1v15" and e[2] == "rsa-encrypt" for e in edges))

    def test_pkcs1v15_nested_in_another_call_is_not_direct_padding(self):
        src = (
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "ct = pub.encrypt(msg, make(padding.PKCS1v15()))\n"
        )
        ok, _, hits, _ = ast_python.analyze_python(src)
        self.assertTrue(ok)
        self.assertNotIn("rsa-encrypt", {rid for rid, _, _ in hits})

    def test_skips_docstring_false_positives_and_falls_back_on_syntax_error(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "docs_only.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    '"""Example usage:\n'
                    "key = RSA.generate(2048)\n"
                    "ec.generate_private_key()\n"
                    '"""\n'
                    "def ok():\n"
                    "    return 1\n"
                )
            with open(os.path.join(d, "aliased.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
                    "key = r.generate_private_key(public_exponent=65537, key_size=2048)\n"
                )
            with open(os.path.join(d, "legacy_py2.py"), "w", encoding="utf-8") as fh:
                fh.write("print 'RSA.generate(2048)'\nRSA.generate(2048)\n")

            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            findings = json.loads(proc.stdout)["findings"]
            by_file = {}
            for f in findings:
                by_file.setdefault(f["file"], set()).add(f["rule"])
            self.assertNotIn("docs_only.py", by_file)
            self.assertIn("rsa-keygen", by_file.get("aliased.py", set()))
            self.assertIn("rsa-keygen", by_file.get("legacy_py2.py", set()))

    def test_detects_ed25519_private_key_generate_and_redact_safety(self):
        src = (
            "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
            "k = Ed25519PrivateKey.generate()\n"
        )
        ok, _, hits, _ = ast_python.analyze_python(src)
        self.assertTrue(ok)
        self.assertIn("ecc-keygen", {rid for rid, _, _ in hits})

        if SCRIPTS_DIR not in sys.path:
            sys.path.insert(0, SCRIPTS_DIR)
        import scan_repo
        go_line = 'token := jwt.NewWithClaims(jwt.GetSigningMethod("RS256"), claims)'
        self.assertEqual(scan_repo.redact_secrets(go_line), go_line)
        self.assertIn("[REDACTED]", scan_repo.redact_secrets('API_TOKEN = "supersecret123"'))

    def test_recursion_error_and_null_byte_fall_back_gracefully(self):
        from unittest import mock

        for exc_cls in (RecursionError, ValueError, MemoryError):
            with mock.patch.object(ast_python.ast, "parse", side_effect=exc_cls("boom")):
                ok, lines, hits, edges = ast_python.analyze_python("x = 1")
                self.assertFalse(ok)
                self.assertEqual((lines, hits, edges), (set(), [], []))

        ok_nul, _, _, _ = ast_python.analyze_python("x = 1\x00y = 2")
        self.assertFalse(ok_nul)

        deep = "x = 1" + "+1" * 10000
        # Python 3.8 may parse flat BinOp chains without raising, while 3.13 raises RecursionError.
        ok_deep, _, _, _ = ast_python.analyze_python(deep)
        self.assertIsInstance(ok_deep, bool)

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "deep.py"), "w", encoding="utf-8") as fh:
                fh.write(deep + "\nrsa.generate_private_key(65537, 2048)\n")
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            findings = json.loads(proc.stdout)["findings"]
            self.assertIn(("rsa-keygen", "deep.py"), {(f["rule"], f["file"]) for f in findings})

    def test_sibling_functions_do_not_collide_aliases(self):
        src = (
            "def f1():\n"
            "    from cryptography.hazmat.primitives.asymmetric import rsa as k\n"
            "    return k.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "def f2():\n"
            "    from cryptography.hazmat.primitives.asymmetric import ec as k\n"
            "    return k.generate_private_key(k.SECP256R1())\n"
        )
        ok, _, hits, _ = ast_python.analyze_python(src)
        self.assertTrue(ok)
        by_line = {ln: rid for rid, ln, _ in hits}
        self.assertEqual(by_line.get(3), "rsa-keygen")
        self.assertEqual(by_line.get(6), "ecc-keygen")

    def test_comment_before_aliased_ast_call_upgrades_severity(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "alias_upgrade.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "# rsa.generate_private_key example\n"
                    "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
                    "k = r.generate_private_key(public_exponent=65537, key_size=2048)\n"
                )
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            findings = [f for f in json.loads(proc.stdout)["findings"] if f["rule"] == "rsa-keygen"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["confidence"], "high")
            self.assertEqual(findings[0]["severity"], "MEDIUM")
            self.assertEqual(findings[0]["line"], 3)

    def test_ast_tls12_with_tls13_on_same_line_is_not_readded(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "tls_pair.py"), "w", encoding="utf-8") as fh:
                fh.write("import ssl\nPROTOS = (ssl.PROTOCOL_TLSv1_2, ssl.PROTOCOL_TLSv1_3)\n")
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            findings = json.loads(proc.stdout)["findings"]
            self.assertEqual([f for f in findings if f["rule"] == "tls-protocols"], [])

    def test_alias_override_follows_source_order_and_supports_cryptodome(self):
        src = (
            "def f():\n"
            "    from cryptography.hazmat.primitives.asymmetric import rsa as k\n"
            "    from cryptography.hazmat.primitives.asymmetric import ec as k\n"
            "    return k.generate_private_key(k.SECP256R1())\n"
        )
        ok, _, hits, _ = ast_python.analyze_python(src)
        self.assertTrue(ok)
        self.assertEqual([(rid, ln) for rid, ln, _ in hits], [("ecc-keygen", 4)])

        dom = "from Cryptodome.PublicKey import ECC\nk = ECC.generate(curve='P-256')\n"
        ok_d, _, hits_d, _ = ast_python.analyze_python(dom)
        self.assertTrue(ok_d)
        self.assertIn("ecc-keygen", {rid for rid, _, _ in hits_d})

    def test_semicolon_statement_with_trailing_string_is_not_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semi.py"), "w", encoding="utf-8") as fh:
                fh.write('alg = "RS256"; "note"\n')
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rules = {(f["rule"], f["file"]) for f in json.loads(proc.stdout)["findings"]}
            self.assertIn(("jwt-sig", "semi.py"), rules)

    def test_cross_line_config_source_tracking_and_scope_isolation(self):
        src = (
            "import os, jwt, ssl\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "def from_env(payload, key):\n"
            "    alg = os.getenv('JWT_ALG')\n"
            "    return jwt.encode(payload, key, algorithm=alg)\n"
            "def from_literal(payload, key):\n"
            "    alg = 'RS256'\n"
            "    return jwt.encode(payload, key, alg)\n"
            "def from_config_dict(payload, key, app):\n"
            "    chosen = app.config['JWT_ALGORITHM']\n"
            "    return jwt.decode(payload, key, algorithms=[chosen])\n"
            "def fixed_keygen(settings):\n"
            "    return rsa.generate_private_key(65537, key_size=settings.KEY_SIZE)\n"
            "def branch_conflict(payload, key, flag):\n"
            "    if flag:\n"
            "        alg = os.getenv('JWT_ALG')\n"
            "    else:\n"
            "        alg = 'RS256'\n"
            "    return jwt.encode(payload, key, algorithm=alg)\n"
            "def tls_ctx(ctx, settings):\n"
            "    ver = settings.TLS_MIN_VERSION\n"
            "    ctx.minimum_version = ver\n"
            "    ctx.options |= ssl.OP_NO_TLSv1_3\n"
        )
        ok, _, _, _, cfg = ast_python.analyze_python_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(cfg.get(4), "config")
        self.assertEqual(cfg.get(5), "config")
        self.assertEqual(cfg.get(7), "hardcoded")
        self.assertEqual(cfg.get(8), "hardcoded")
        self.assertEqual(cfg.get(11), "config")
        self.assertEqual(cfg.get(13), "hardcoded")
        self.assertNotIn(19, cfg)  # conflicting if/else stays unknown
        self.assertEqual(cfg.get(22), "config")
        self.assertEqual(cfg.get(23), "hardcoded")

        # End-to-end via scan_repo.py: line 5 gets 'config' even though line 5 has no env call.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "env_jwt.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "import os, jwt\n"
                    "def sign(payload, key):\n"
                    "    alg = os.getenv('JWT_ALG') or 'RS256'\n"
                    "    return jwt.encode(payload, key, algorithm=alg)\n"
                )
            with open(os.path.join(d, "lit_jwt.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "import jwt\n"
                    "def sign(payload, key):\n"
                    "    alg = 'RS256'\n"
                    "    return jwt.encode(payload, key, algorithm=alg)\n"
                )
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            by_file = {
                f["file"]: f["config_source"]
                for f in json.loads(proc.stdout)["findings"]
                if f["rule"] == "jwt-sig"
            }
            self.assertEqual(by_file["env_jwt.py"], "config")
            self.assertEqual(by_file["lit_jwt.py"], "hardcoded")

    def test_sibling_function_config_origin_does_not_leak(self):
        src = (
            "import os, jwt\n"
            "def f1(p, k):\n"
            "    alg = os.getenv('JWT_ALG')\n"
            "    return jwt.encode(p, k, algorithm=alg)\n"
            "def f2(p, k, alg):\n"
            "    return jwt.encode(p, k, algorithm=alg)\n"
        )
        ok, _, _, _, cfg = ast_python.analyze_python_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(cfg.get(4), "config")
        self.assertNotIn(6, cfg)

    def test_dict_literal_loop_try_and_mixed_line_edge_cases(self):
        src = (
            "import os, jwt\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "def dict_lit(p, k):\n"
            "    opts = {'alg': 'RS256'}\n"
            "    return jwt.encode(p, k, algorithm=opts['alg'])\n"
            "def loop_mut(p, k, items):\n"
            "    alg = 'RS256'\n"
            "    for _ in items:\n"
            "        alg = os.getenv('X')\n"
            "    return jwt.encode(p, k, algorithm=alg)\n"
            "def try_mut(p, k):\n"
            "    alg = os.getenv('JWT_ALG')\n"
            "    try:\n"
            "        alg = 'RS256'\n"
            "    except Exception:\n"
            "        pass\n"
            "    return jwt.encode(p, k, algorithm=alg)\n"
        )
        ok, _, _, _, cfg = ast_python.analyze_python_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(cfg.get(5), "hardcoded")
        self.assertNotIn(10, cfg)
        self.assertNotIn(17, cfg)

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "mixed.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "import jwt\n"
                    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                    "def f(settings):\n"
                    "    return rsa.generate_private_key(65537, key_size=settings.KEY_SIZE), jwt.encode({}, 'k', algorithm=settings.ALG or 'RS256')\n"
                )
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            by_rule = {f["rule"]: f["config_source"] for f in json.loads(proc.stdout)["findings"]}
            self.assertEqual(by_rule.get("rsa-keygen"), "hardcoded")
            self.assertEqual(by_rule.get("jwt-sig"), "config")

    def test_relative_imports_are_local_modules(self):
        src = (
            "from .ssl import PROTOCOL_TLSv1_2\n"
            "from ..Crypto.PublicKey import RSA\n"
            "v = PROTOCOL_TLSv1_2\n"
        )
        ok, _, hits, edges = ast_python.analyze_python(src)
        self.assertTrue(ok)
        self.assertEqual(hits, [])
        self.assertEqual(edges, [])

    def test_only_pure_string_lines_are_suppressed(self):
        cases = [
            ('def f(alg="RS256"): "doc"\n', set()),
            ('x = (\n    "RS256"\n); "doc"\n', set()),
            ('HELP = """\nrsa.generate_private_key(65537, 2048)\n"""\n', {2, 3}),
            ('def f():\n    """Docstring."""  # note\n    return 1\n', {2}),
            ('HELP = """\ntext\n""" + ssl.PROTOCOL_TLSv1\n', {2}),
            ('x = f"""\n{ssl.PROTOCOL_TLSv1}\n"""\n', set()),
        ]
        for src, expected in cases:
            with self.subTest(src=src):
                ok, lines, _, _ = ast_python.analyze_python(src)
                self.assertTrue(ok)
                self.assertEqual(lines, expected)

    def test_detects_pycryptodome_dsa(self):
        for pkg in ("Crypto", "Cryptodome"):
            with self.subTest(pkg=pkg):
                src = "from %s.PublicKey import DSA\nk = DSA.generate(2048)\n" % pkg
                ok, _, hits, _ = ast_python.analyze_python(src)
                self.assertTrue(ok)
                self.assertEqual([(h[0], h[1]) for h in hits], [("dsa-keygen", 1), ("dsa-keygen", 2)])

    def test_detects_x448_private_key_loaded_from_bytes(self):
        src = (
            "from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey\n"
            "k = X448PrivateKey.from_private_bytes(data)\n"
        )
        ok, _, hits, _ = ast_python.analyze_python(src)
        self.assertTrue(ok)
        self.assertEqual([(h[0], h[1]) for h in hits], [("kex-ecdh", 2)])


if __name__ == "__main__":
    unittest.main()
