import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
FIXTURES_DIR = os.path.join(ROOT, "tests", "fixtures", "rules")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import scan_repo  # noqa: E402


class TestRules(unittest.TestCase):
    def test_every_rule_has_pos_and_neg_fixtures(self):
        for rid, _, _, _, _, _ in scan_repo.RULES:
            pos_dir = os.path.join(FIXTURES_DIR, rid, "pos")
            neg_dir = os.path.join(FIXTURES_DIR, rid, "neg")
            self.assertTrue(os.path.isdir(pos_dir), f"Missing pos/ fixtures for rule {rid}")
            self.assertTrue(os.path.isdir(neg_dir), f"Missing neg/ fixtures for rule {rid}")
            pos_files = [f for f in os.listdir(pos_dir) if os.path.isfile(os.path.join(pos_dir, f))]
            neg_files = [f for f in os.listdir(neg_dir) if os.path.isfile(os.path.join(neg_dir, f))]
            self.assertTrue(pos_files, f"Empty pos/ fixtures for rule {rid}")
            self.assertTrue(neg_files, f"Empty neg/ fixtures for rule {rid}")

            findings_pos, _ = scan_repo.scan(pos_dir, [])
            got_pos = {f["rule"] for f in findings_pos}
            self.assertIn(rid, got_pos, f"pos/ fixture for {rid} did not trigger {rid}; got {got_pos}")

            findings_neg, _ = scan_repo.scan(neg_dir, [])
            got_neg = {f["rule"] for f in findings_neg}
            self.assertNotIn(rid, got_neg, f"neg/ fixture for {rid} unexpectedly triggered {rid}")

    def test_old_runtime_matches_from_with_platform_flag(self):
        import tempfile
        cases = (
            ("FROM --platform=linux/amd64 python:3.11-slim\n", True),
            ("FROM --platform=linux/amd64 python:3.13-slim\n", False),
        )
        for content, expect in cases:
            with tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "Dockerfile"), "w", encoding="utf-8") as fh:
                    fh.write(content)
                findings, _ = scan_repo.scan(tmp, [])
                got = {f["rule"] for f in findings}
                if expect:
                    self.assertIn("old-runtime", got, f"--platform FROM not flagged; got {got}")
                else:
                    self.assertNotIn("old-runtime", got, f"--platform FROM wrongly flagged; got {got}")

    def test_old_runtime_scans_dockerfile_extension(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "app.dockerfile"), "w", encoding="utf-8") as fh:
                fh.write("FROM python:3.8-slim\n")
            findings, _ = scan_repo.scan(tmp, [])
            got = {(f["file"], f["rule"]) for f in findings}
            self.assertIn(("app.dockerfile", "old-runtime"), got,
                          f"*.dockerfile not scanned for old-runtime; got {got}")

    def test_crypto_libs_rust_node_and_no_redos(self):
        import time
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "crypto-libs", "pos"), [])
        by_file = {f["file"]: f for f in pos_findings if f["rule"] == "crypto-libs"}
        self.assertEqual(by_file["Cargo.toml"]["lines"], [2, 3, 4, 5, 6])
        self.assertEqual(by_file["package.json"]["lines"], [3, 4])

        crypto_rx = next(rx for rid, _, _, rx, _, _ in scan_repo.COMPILED if rid == "crypto-libs")
        for line in ('ring = "0.17"', 'p256 = "0.13"', 'p384 = "0.13"', 'ed25519-dalek = "2.1"',
                     'jsonwebtoken = "9.3"', '"node-forge": "^1.3.1"'):
            self.assertIsNotNone(crypto_rx.search(line), f"missed: {line}")
        for line in ('spring = "1.0"', 'string = "1.0"', 'ring-buffer = "1.0"'):
            self.assertIsNone(crypto_rx.search(line), f"false positive: {line}")

        long_line = "a" * 1950 + ' = "1.0"'
        t0 = time.monotonic()
        crypto_rx.search(long_line)
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_kex_ecdh_matches_rust_x25519_dalek(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "pos"), [])
        rs_rules = [f["rule"] for f in pos_findings if f["file"] == "kex.rs"]
        self.assertIn("kex-ecdh", rs_rules,
                      f"x25519_dalek import not flagged as kex-ecdh; kex.rs got {rs_rules}")
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "neg"), [])
        self.assertNotIn("kem.rs", [f["file"] for f in neg_findings if f["rule"] == "kex-ecdh"])

    def test_rsa_sign_skips_public_key_lines(self):
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "neg"), [])
        for fn in ("id_rsa.pub", "id_ecdsa.pub"):
            pub_rules = [f["rule"] for f in neg_findings if f["file"] == fn]
            self.assertEqual(pub_rules, ["key-files"], f"{fn} got unexpected rules: {pub_rules}")

    def test_rsa_sign_matches_java_edwards_signature(self):
        sign_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "pos"), [])
        ed_rules = [f["rule"] for f in sign_pos if f["file"] == "Ed.java"]
        self.assertIn("rsa-sign", ed_rules,
                      f"Signature.getInstance(\"Ed25519\") not flagged as rsa-sign; Ed.java got {ed_rules}")

    def test_python_padding_oaep_pss_and_cosign_attest(self):
        enc_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-encrypt", "pos"), [])
        self.assertIn("rsa-encrypt", [f["rule"] for f in enc_pos if f["file"] == "py_oaep.py"])
        sign_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "pos"), [])
        self.assertIn("rsa-sign", [f["rule"] for f in sign_pos if f["file"] == "py_pss.py"])
        cs_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "codesign", "pos"), [])
        self.assertIn("codesign", [f["rule"] for f in cs_pos if f["file"] == "cosign_attest.sh"])
        cs_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "codesign", "neg"), [])
        self.assertNotIn("codesign", [f["rule"] for f in cs_neg if f["file"] == "cosign_verify.sh"])

    def test_ecc_keygen_matches_ruby_openssl_constructors(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "pos"), [])
        ruby = next(f for f in pos_findings if f["rule"] == "ecc-keygen" and f["file"] == "openssl.rb")
        self.assertEqual(ruby["lines"], [1, 2])

        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "neg"), [])
        ruby_rules = [f["rule"] for f in neg_findings if f["file"] == "openssl.rb"]
        self.assertNotIn("ecc-keygen", ruby_rules)


if __name__ == "__main__":
    unittest.main()
