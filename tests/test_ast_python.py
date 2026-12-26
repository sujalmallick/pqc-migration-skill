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


if __name__ == "__main__":
    unittest.main()
