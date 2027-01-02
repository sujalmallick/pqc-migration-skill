import json
import os
import subprocess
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

    def test_dsa_keygen_json_findings(self):
        pos_dir = os.path.join(FIXTURES_DIR, "dsa-keygen", "pos")
        proc = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS_DIR, "scan_repo.py"), pos_dir, "--json"],
            capture_output=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["schema_version"], 1)
        cases = (
            ("dsa.py", [1, 2], "HIGH", "high"),
            ("Dsa.java", [1, 2], "HIGH", "high"),
            ("Dsa.cs", [1, 2], "HIGH", "high"),
            ("dsa.js", [1, 2], "HIGH", "high"),
            ("gen.sh", [1, 2, 3, 4, 5], "HIGH", "high"),
            ("comment.py", [1], "INFO", "low"),
            ("guide.md", [1], "INFO", "low"),
        )
        self.assertEqual(report["files_scanned"], len(cases))
        for filename, lines, severity, confidence in cases:
            with self.subTest(file=filename):
                findings = [f for f in report["findings"] if f["file"] == filename]
                self.assertEqual(len(findings), 1, findings)
                finding = findings[0]
                self.assertEqual(finding["rule"], "dsa-keygen")
                self.assertEqual(finding["category"], "key-generation")
                self.assertEqual(finding["severity"], severity)
                self.assertEqual(finding["confidence"], confidence)
                self.assertEqual(finding["line"], lines[0])
                self.assertEqual(finding["lines"], lines)
                self.assertEqual(finding["count"], len(lines))

    def test_dsa_keygen_ignores_unrelated_apis_and_names(self):
        neg_dir = os.path.join(FIXTURES_DIR, "dsa-keygen", "neg")
        findings, scanned = scan_repo.scan(neg_dir, [])
        self.assertEqual(scanned, 7)
        self.assertNotIn("dsa-keygen", {f["rule"] for f in findings})

    def test_dsa_private_key_marker_is_key_material(self):
        fixtures = os.path.join(FIXTURES_DIR, "key-files", "pos")
        findings, _ = scan_repo.scan(fixtures, [])
        dsa_findings = [f for f in findings if f["file"] == "dsa.pem"]
        self.assertEqual(len(dsa_findings), 1)
        finding = dsa_findings[0]
        self.assertEqual(finding["rule"], "key-files")
        self.assertEqual(finding["category"], "key-material")
        self.assertEqual(finding["severity"], "INFO")
        self.assertTrue(finding["snippet"].endswith(" [content hidden]"))

    def test_pem_in_assigned_multiline_python_string_is_flagged_and_redacted(self):
        import tempfile
        src = (
            'PEM = """\n'
            '-----BEGIN RSA PRIVATE KEY-----\n'
            'SUPERSECRETKEYMATERIAL\n'
            '-----END RSA PRIVATE KEY-----\n'
            '"""\n'
            'HELP = """\n'
            'rsa.generate_private_key(65537, 2048)\n'
            '"""\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "settings.py"), "w", encoding="utf-8") as fh:
                fh.write(src)
            findings, scanned = scan_repo.scan(tmp, [])
        self.assertEqual(scanned, 1)
        key_findings = [f for f in findings if f["rule"] == "key-files"]
        self.assertEqual(len(key_findings), 1)
        self.assertEqual(key_findings[0]["line"], 2)
        self.assertTrue(key_findings[0]["snippet"].endswith(" [content hidden]"))
        self.assertNotIn("SUPERSECRETKEYMATERIAL", key_findings[0]["snippet"])
        self.assertNotIn("rsa-keygen", {f["rule"] for f in findings})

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
        self.assertEqual(by_file["Cargo.toml"]["lines"], [2, 3, 4, 5, 6, 7])
        self.assertEqual(by_file["package.json"]["lines"], [3, 4, 5, 6])
        self.assertEqual(by_file["Podfile"]["lines"], [4, 5])
        self.assertEqual(by_file["Package.swift"]["lines"], [7])

        crypto_rx = next(rx for rid, _, _, rx, _, _ in scan_repo.COMPILED if rid == "crypto-libs")
        for line in ('ring = "0.17"', 'p256 = "0.13"', 'p384 = "0.13"', 'ed25519-dalek = "2.1"',
                     'jsonwebtoken = "9.3"', '"node-forge": "^1.3.1"',
                    'k256 = "0.13"', '"elliptic": "^6.5.4"', '"tweetnacl": "^1.0.3"'):
            self.assertIsNotNone(crypto_rx.search(line), f"missed: {line}")
        for line in ('spring = "1.0"', 'string = "1.0"', 'ring-buffer = "1.0"',
                    'my-k256-utils = "1.0"', '"elliptic-curve-docs": "^1.0.0"',
                     '"my-tweetnacl-utils": "^1.0.0"'):
            self.assertIsNone(crypto_rx.search(line), f"false positive: {line}")

        long_line = "a" * 1950 + ' = "1.0"'
        t0 = time.monotonic()
        crypto_rx.search(long_line)
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_package_json_inline_deps_and_brace_in_string(self):
        import tempfile
        cases = {
            "inline": '{"dependencies": {"elliptic": "^6.5.4", "tweetnacl": "^1.0.3"}}',
            "inline_section": '{\n  "dependencies": { "elliptic": "^6.5.4" }\n}',
            "brace_in_string": (
                '{\n  "dependencies": {\n    "a": "{",\n'
                '    "elliptic": "^6.5.4"\n  },\n'
                '  "scripts": { "tweetnacl": "echo hi" }\n}'
            ),
        }
        for name, content in cases.items():
            with tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "package.json"), "w", encoding="utf-8") as fh:
                    fh.write(content)
                findings, _ = scan_repo.scan(tmp, [])
                got = [f for f in findings if f["rule"] == "crypto-libs"]
                self.assertTrue(got, f"{name}: inline elliptic missed; got {findings}")
                if name == "brace_in_string":
                    # "scripts" entry must not leak in as a dependency finding.
                    self.assertEqual(got[0]["lines"], [4])

    def test_kex_ecdh_matches_rust_x25519_dalek(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "pos"), [])
        rs_rules = [f["rule"] for f in pos_findings if f["file"] == "kex.rs"]
        self.assertIn("kex-ecdh", rs_rules,
                      f"x25519_dalek import not flagged as kex-ecdh; kex.rs got {rs_rules}")
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "neg"), [])
        self.assertNotIn("kem.rs", [f["file"] for f in neg_findings if f["rule"] == "kex-ecdh"])

    def test_kex_ecdh_matches_node_diffie_hellman(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "pos"), [])
        js_lines = sorted(n for f in pos_findings
                          if f["file"] == "dh_node.js" and f["rule"] == "kex-ecdh" for n in f["lines"])
        self.assertEqual(js_lines, [3, 4],
                         f"crypto.createDiffieHellman / crypto.diffieHellman not flagged; dh_node.js got lines {js_lines}")
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "neg"), [])
        self.assertNotIn("hash_node.js", [f["file"] for f in neg_findings if f["rule"] == "kex-ecdh"])

    def test_kex_ecdh_matches_dotnet_ecdh_subclasses(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "pos"), [])
        cs = next(f for f in pos_findings if f["file"] == "kex.cs" and f["rule"] == "kex-ecdh")
        self.assertEqual((cs["severity"], cs["path_type"], cs["lines"]), ("HIGH", "src", [7, 8]),
                         "ECDiffieHellmanCng / ECDiffieHellmanOpenSsl not flagged as kex-ecdh")
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "neg"), [])
        self.assertNotIn("kem.cs", [f["file"] for f in neg_findings if f["rule"] == "kex-ecdh"])

    def test_rsa_sign_skips_public_key_lines(self):
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "neg"), [])
        for fn in ("id_rsa.pub", "id_ecdsa.pub"):
            pub_rules = [f["rule"] for f in neg_findings if f["file"] == fn]
            self.assertEqual(pub_rules, ["key-files"], f"{fn} got unexpected rules: {pub_rules}")

    def test_python_padding_oaep_pss_and_cosign_attest(self):
        enc_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-encrypt", "pos"), [])
        self.assertIn("rsa-encrypt", [f["rule"] for f in enc_pos if f["file"] == "py_oaep.py"])
        sign_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "pos"), [])
        self.assertIn("rsa-sign", [f["rule"] for f in sign_pos if f["file"] == "py_pss.py"])
        cs_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "codesign", "pos"), [])
        self.assertIn("codesign", [f["rule"] for f in cs_pos if f["file"] == "cosign_attest.sh"])
        cs_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "codesign", "neg"), [])
        self.assertNotIn("codesign", [f["rule"] for f in cs_neg if f["file"] == "cosign_verify.sh"])

    def test_rsa_sign_matches_pycryptodome_signature_modules(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "pos"), [])
        self.assertIn("rsa-sign", [f["rule"] for f in pos_findings if f["file"] == "py_pycryptodome.py"])
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "neg"), [])
        self.assertNotIn("rsa-sign", [f["rule"] for f in neg_findings if f["file"] == "py_pycryptodome_hash.py"])

    def test_ecc_keygen_matches_ruby_openssl_constructors(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "pos"), [])
        ruby = next(f for f in pos_findings if f["rule"] == "ecc-keygen" and f["file"] == "openssl.rb")
        self.assertEqual(ruby["lines"], [1, 2])

        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "neg"), [])
        ruby_rules = [f["rule"] for f in neg_findings if f["file"] == "openssl.rb"]
        self.assertNotIn("ecc-keygen", ruby_rules)

    def test_csharp_tls_and_rsa_padding(self):
        tls_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "pos"), [])
        self.assertIn("tls-protocols", [f["rule"] for f in tls_pos if f["file"] == "TlsConfig.cs"])
        tls_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "neg"), [])
        self.assertNotIn("tls-protocols", [f["rule"] for f in tls_neg if f["file"] == "Tls13Only.cs"])
        enc_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-encrypt", "pos"), [])
        self.assertIn("rsa-encrypt", [f["rule"] for f in enc_pos if f["file"] == "RsaPadding.cs"])
        enc_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-encrypt", "neg"), [])
        self.assertNotIn("rsa-encrypt", [f["rule"] for f in enc_neg if f["file"] == "AesGcmOnly.cs"])

    def test_java_edwards_keypair_generator(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "pos"), [])
        java = next(f for f in pos_findings if f["rule"] == "ecc-keygen" and f["file"] == "EdwardsKeys.java")
        self.assertEqual(java["lines"], [5, 6, 7])
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "neg"), [])
        self.assertNotIn("ecc-keygen", [f["rule"] for f in neg_findings if f["file"] == "MlDsaKeys.java"])

    def test_old_runtime_matches_eol_ruby_and_php(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "old-runtime", "pos"), [])
        by_file = {f["file"]: f for f in pos_findings if f["rule"] == "old-runtime"}
        self.assertIn("Dockerfile.ruby", by_file)
        self.assertEqual(by_file["Dockerfile.ruby"]["lines"], [1, 2])
        self.assertIn("Dockerfile.php", by_file)
        self.assertEqual(by_file["Dockerfile.php"]["lines"], [1, 2])

        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "old-runtime", "neg"), [])
        neg_files = {f["file"] for f in neg_findings if f["rule"] == "old-runtime"}
        self.assertNotIn("Dockerfile.ruby", neg_files)
        self.assertNotIn("Dockerfile.php", neg_files)

    def test_java_ec_gen_parameter_spec(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "pos"), [])
        self.assertIn("ecc-keygen", [f["rule"] for f in pos_findings if f["file"] == "EcSpec.java"])
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "ecc-keygen", "neg"), [])
        self.assertNotIn("ecc-keygen", [f["rule"] for f in neg_findings if f["file"] == "KemSpec.java"])

    def test_rust_rustls_tls12(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "pos"), [])
        self.assertIn("tls-protocols", [f["rule"] for f in pos_findings if f["file"] == "rustls_tls12.rs"])
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "neg"), [])
        self.assertNotIn("tls-protocols", [f["rule"] for f in neg_findings if f["file"] == "rustls_tls13.rs"])

    def test_go_ecdsa_and_ed25519_sign(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "pos"), [])
        go = next(f for f in pos_findings if f["rule"] == "rsa-sign" and f["file"] == "go_ecdsa_ed25519.go")
        self.assertEqual(go["lines"], [10, 11, 12])
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "neg"), [])
        self.assertNotIn("rsa-sign", [f["rule"] for f in neg_findings if f["file"] == "go_hmac.go"])

    def test_traefik_tlsoption_curve_preferences_and_helm_tpl(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-groups", "pos"), [])
        self.assertIn("tls-groups", [f["rule"] for f in pos_findings if f["file"] == "traefik_tlsoption.yaml"])
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-groups", "neg"), [])
        self.assertNotIn("tls-groups", [f["rule"] for f in neg_findings if f["file"] == "traefik_pq.yaml"])
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "_tls.tpl"), "w", encoding="utf-8") as fh:
                fh.write("curvePreferences:\n  - CurveP256\n")
            tpl_findings, _ = scan_repo.scan(tmp, [])
            self.assertIn("tls-groups", [f["rule"] for f in tpl_findings if f["file"] == "_tls.tpl"])

    def test_tls_groups_matches_nginx_ssl_dhparam(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-groups", "pos"), [])
        dh = next(f for f in pos_findings if f["rule"] == "tls-groups" and f["file"] == "nginx_dhparam.conf")
        self.assertEqual((dh["severity"], dh["confidence"], dh["lines"]), ("HIGH", "high", [3]))
        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-groups", "neg"), [])
        self.assertNotIn("nginx_dhparam.conf", [f["file"] for f in neg_findings if f["rule"] == "tls-groups"])
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "nginx.conf"), "w", encoding="utf-8") as fh:
                fh.write("# ssl_dhparam /etc/nginx/dhparam.pem;\n")
            commented, _ = scan_repo.scan(tmp, [])
            dh = next(f for f in commented if f["rule"] == "tls-groups")
            self.assertEqual((dh["severity"], dh["confidence"]), ("INFO", "low"))

    def test_pqc_present_2026_tokens(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "pqc-present", "pos"), [])
        pq_2026 = next(f for f in pos_findings if f["rule"] == "pqc-present" and f["file"] == "pq_2026.go")
        self.assertEqual(pq_2026["lines"], [2, 3, 4, 5, 6, 7, 8])

        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "pqc-present", "neg"), [])
        self.assertNotIn("pqc-present", [f["rule"] for f in neg_findings])

    def test_backup_upload_rule_is_info_lead(self):
        pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "backup-upload", "pos"), [])
        by_file = {f["file"]: f for f in pos_findings if f["rule"] == "backup-upload"}
        self.assertEqual(by_file["backup.sh"]["severity"], "INFO")
        self.assertEqual(by_file["backup.sh"]["category"], "backup")
        self.assertEqual(by_file["backup.sh"]["lines"], [2, 3, 4])
        self.assertEqual(by_file["storage_sdk.py"]["lines"], [2, 5])
        self.assertEqual(by_file["blob.ts"]["lines"], [1, 2])

        neg_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "backup-upload", "neg"), [])
        self.assertNotIn("backup-upload", [f["rule"] for f in neg_findings])

    def test_ios_and_rn_rules_and_tls_pinning(self):
        import tempfile
        for rid, fname in (
            ("kex-ecdh", "KeyAgree.swift"),
            ("rsa-encrypt", "SecKeyEnc.swift"),
            ("ecc-keygen", "KeyGen.swift"),
            ("pqc-present", "PostQuantum.swift"),
        ):
            pos_findings, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, rid, "pos"), [])
            self.assertTrue(
                any(f["rule"] == rid and f["file"] == fname for f in pos_findings),
                f"{fname} did not trigger {rid}; got {pos_findings}",
            )

        pin_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-pinning", "pos"), [])
        by_file = {f["file"]: f for f in pin_pos if f["rule"] == "tls-pinning"}
        self.assertEqual(by_file["api.ts"]["severity"], "INFO")
        self.assertEqual(by_file["AppDelegate.swift"]["severity"], "INFO")
        pin_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-pinning", "neg"), [])
        self.assertNotIn("tls-pinning", [f["rule"] for f in pin_neg])

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "package.json"), "w", encoding="utf-8") as fh:
                fh.write('{\n  "dependencies": {\n    "react-native-keychain": "^9.0.0",\n    "expo-secure-store": "~14.0.0"\n  }\n}\n')
            with open(os.path.join(td, "Podfile"), "w", encoding="utf-8") as fh:
                fh.write("target 'App' do\n  pod 'TrustKit', '~> 3.0'\nend\n")
            findings, _ = scan_repo.scan(td, [])
            lib_files = {f["file"]: f["lines"] for f in findings if f["rule"] == "crypto-libs"}
            self.assertEqual(lib_files["package.json"], [3, 4])
            self.assertEqual(lib_files["Podfile"], [2])

    def test_android_tls_and_pinning_rules(self):
        pin_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-pinning", "pos"), [])
        by_file = {f["file"]: f for f in pin_pos if f["rule"] == "tls-pinning"}
        self.assertEqual(by_file["OkHttpPin.kt"]["severity"], "INFO")
        self.assertEqual(by_file["network_security_config.xml"]["severity"], "INFO")
        self.assertEqual(by_file["network_security_config.xml"]["lines"], [5])

        proto_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "pos"), [])
        self.assertTrue(
            any(f["rule"] == "tls-protocols" and f["file"] == "OkHttpLegacy.kt" and f["severity"] == "HIGH"
                for f in proto_pos),
            proto_pos,
        )
        proto_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "neg"), [])
        self.assertFalse(
            any(f["rule"] == "tls-protocols" and f["file"] == "OkHttpModern.kt" for f in proto_neg),
            proto_neg,
        )

    def test_traefik_schema_and_crd_false_positives(self):
        import tempfile
        self.assertEqual(scan_repo.classify_path("traefik/values.schema.json"), "docs")
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "values.schema.json"), "w", encoding="utf-8") as fh:
                fh.write('{\n  "properties": {\n    "curvePreferences": { "type": "array" }\n  }\n}\n')
            findings, _ = scan_repo.scan(td, [])
            schema_hits = [f for f in findings if f["file"] == "values.schema.json"]
            self.assertTrue(schema_hits)
            self.assertTrue(all(f["severity"] == "INFO" and f["confidence"] == "low" for f in schema_hits))
        proto_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "neg"), [])
        self.assertFalse(
            any(f["rule"] == "tls-protocols" and f["file"] == "traefik_schema_prose.yaml" for f in proto_neg),
            proto_neg,
        )
        proto_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "pos"), [])
        self.assertTrue(
            any(f["rule"] == "tls-protocols" and f["file"] == "traefik_min_tls12.yaml" and f["severity"] == "HIGH"
                for f in proto_pos),
            proto_pos,
        )

    def test_python_manifests_and_tls13_disable_flags(self):
        lib_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "crypto-libs", "pos"), [])
        lib_files = {f["file"] for f in lib_pos if f["rule"] == "crypto-libs"}
        self.assertIn("requirements.in", lib_files)
        self.assertIn("packages.config", lib_files)

        lib_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "crypto-libs", "neg"), [])
        self.assertNotIn("crypto-libs", [f["rule"] for f in lib_neg])

        proto_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "pos"), [])
        high_files = {f["file"] for f in proto_pos if f["rule"] == "tls-protocols" and f["severity"] == "HIGH"}
        for expected in ("disable_tls13.py", "disable_tls13.c", "haproxy_no_tlsv13.cfg", "native_tls12.rs"):
            self.assertIn(expected, high_files, f"missing HIGH tls-protocols for {expected}")

        proto_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-protocols", "neg"), [])
        self.assertFalse(
            any(f["rule"] == "tls-protocols" and f["file"] == "native_tls13.rs" for f in proto_neg),
            proto_neg,
        )

    def test_kmp_manifests_and_mobile_pinning_delegates(self):
        lib_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "crypto-libs", "pos"), [])
        lib_files = {f["file"] for f in lib_pos if f["rule"] == "crypto-libs"}
        self.assertIn("libs.versions.toml", lib_files)

        pin_pos, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-pinning", "pos"), [])
        pin_files = {f["file"] for f in pin_pos if f["rule"] == "tls-pinning"}
        self.assertIn("trust_anchors.xml", pin_files)
        self.assertIn("PinDelegate.swift", pin_files)

        pin_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "tls-pinning", "neg"), [])
        self.assertNotIn("tls-pinning", [f["rule"] for f in pin_neg])

    def test_go_algo_display_maps_and_cli_usage_suppressed(self):
        import tempfile
        kex_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "kex-ecdh", "neg"), [])
        self.assertFalse(any(f["rule"] == "kex-ecdh" and f["file"] == "go_display_map.go" for f in kex_neg))

        sign_neg, _ = scan_repo.scan(os.path.join(FIXTURES_DIR, "rsa-sign", "neg"), [])
        self.assertFalse(any(f["rule"] == "rsa-sign" and f["file"] == "go_display_map.go" for f in sign_neg))

        # Positive control: real protocol constants / calls are still detected.
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "x25519.go"), "w", encoding="utf-8") as fh:
                fh.write('package p\nconst x25519Label = "age-encryption.org/v1/X25519"\n')
            pos, _ = scan_repo.scan(td, [])
            self.assertTrue(any(f["rule"] == "kex-ecdh" and f["severity"] == "HIGH" for f in pos), pos)

    def test_rule_keywords_in_sync_with_rules_and_prefilter(self):
        rule_ids = {rid for rid, _, _, _, _, _ in scan_repo.RULES}
        kw_ids = set(scan_repo._RULE_KEYWORDS.keys())
        self.assertEqual(rule_ids, kw_ids, f"RULES vs _RULE_KEYWORDS mismatch: missing={rule_ids - kw_ids}, extra={kw_ids - rule_ids}")

        compiled_by_id = {rid: rx for rid, _, _, rx, _, _ in scan_repo.COMPILED}
        for rid, kws in scan_repo._RULE_KEYWORDS.items():
            self.assertTrue(kws, f"Empty keyword tuple for rule {rid}")
            for kw in kws:
                self.assertIsInstance(kw, str)
                self.assertTrue(kw, f"Empty keyword in {rid}")
                self.assertEqual(kw, kw.lower(), f"Keyword {kw!r} in {rid} must be lowercase")

        # Representative positive sample per rule must pass both prefilter and regex.
        samples = {
            "kex-ecdh": "crypto.createECDH('prime256v1')",
            "deprecated-dh": "ike=aes256-sha256-modp2048s256!",
            "pairing-ecc": "from py_ecc.bls import G2ProofOfPossession",
            "tls-groups": "ssl_ecdh_curve X25519;",
            "tls-protocols": "ssl_protocols TLSv1.2;",
            "tls-policy": "ssl_policy ELBSecurityPolicy-2016-08",
            "old-runtime": "FROM python:3.11-slim",
            "rsa-encrypt": "crypto.publicEncrypt(pub, buf)",
            "pgp-encrypt": "gpg --encrypt file.txt",
            "rsa-keygen": "rsa.generate_private_key(65537, 2048)",
            "ecc-keygen": "ec.generate_private_key(ec.SECP256R1())",
            "dsa-keygen": "dsa.generate_private_key(2048)",
            "dsa-sign": "Signature.getInstance(\"SHA256withDSA\")",
            "jwt-sig": "jwt.sign(p, k, { algorithm: 'RS256' })",
            "rsa-sign": "crypto.createSign('SHA256')",
            "codesign": "cosign sign myimage:latest",
            "key-files": "-----BEGIN RSA PRIVATE KEY-----",
            "crypto-libs": 'jsonwebtoken = "9.0.0"',
            "tls-pinning": "CertificatePinner.Builder()",
            "backup-upload": "pg_dump mydb > dump.sql",
            "pqc-present": "ssl_ecdh_curve X25519MLKEM768:X25519;",
        }
        self.assertEqual(set(samples.keys()), rule_ids)

        for rid, sample in samples.items():
            with self.subTest(rule=rid, sample=sample):
                kws = scan_repo._RULE_KEYWORDS[rid]
                low = sample.lower()
                self.assertTrue(any(kw in low for kw in kws), f"{rid} prefilter missed sample {sample!r}")
                self.assertIsNotNone(compiled_by_id[rid].search(sample), f"{rid} regex missed sample {sample!r}")

        # Every matching line across pos/ fixtures must pass its rule's keyword prefilter.
        for rid in sorted(rule_ids):
            pos_dir = os.path.join(FIXTURES_DIR, rid, "pos")
            rx = compiled_by_id[rid]
            kws = scan_repo._RULE_KEYWORDS[rid]
            for fn in sorted(os.listdir(pos_dir)):
                fpath = os.path.join(pos_dir, fn)
                if not os.path.isfile(fpath):
                    continue
                with open(fpath, encoding="utf-8", errors="replace") as fh:
                    for lineno, line in enumerate(fh, 1):
                        if rx.search(line):
                            low = line.lower()
                            self.assertTrue(
                                any(kw in low for kw in kws),
                                f"{rid} prefilter skipped regex-matching line {rid}/pos/{fn}:{lineno}: {line.strip()!r}",
                            )

    def test_round2_php_python_ffdhe_recall_and_rust_import(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "sign.php"), "w", encoding="utf-8") as fh:
                fh.write(
                    "<?php\n"
                    "openssl_sign($data, $sig, $priv);\n"
                    "openssl_verify($data, $sig, $pub);\n"
                    "sodium_crypto_sign_detached($msg, $sk);\n"
                    "sodium_crypto_sign_verify_detached($sig, $msg, $pk);\n"
                )
            with open(os.path.join(td, "oauth.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "from cryptography.hazmat.primitives.asymmetric import padding\n"
                    "sig = key.sign(data, padding.PKCS1v15(), hashes.SHA256())\n"
                )
            with open(os.path.join(td, "entry.sh"), "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/bin/sh\n"
                    "openssl dhparam -out /etc/dhparam.pem 2048\n"
                    "curl -fsSL https://example.invalid/ffdhe3072.pem -o /etc/ffdhe.pem\n"
                )
            with open(os.path.join(td, "ec_import.rs"), "w", encoding="utf-8") as fh:
                fh.write("use p256::ecdsa::{SigningKey, Signature};\n")
            with open(os.path.join(td, "ec_gen.rs"), "w", encoding="utf-8") as fh:
                fh.write(
                    "use p256::ecdsa::SigningKey;\n"
                    "let k = SigningKey::random(&mut OsRng);\n"
                )

            findings, _ = scan_repo.scan(td, [])
            by_rf = {(f["rule"], f["file"]): f for f in findings}

            self.assertIn(("rsa-sign", "sign.php"), by_rf)
            self.assertEqual(by_rf[("rsa-sign", "sign.php")]["severity"], "MEDIUM")
            self.assertEqual(by_rf[("rsa-sign", "sign.php")]["lines"], [2, 3, 4, 5])

            self.assertIn(("rsa-sign", "oauth.py"), by_rf)
            self.assertEqual(by_rf[("rsa-sign", "oauth.py")]["severity"], "MEDIUM")
            self.assertEqual(by_rf[("rsa-sign", "oauth.py")]["lines"], [2])

            self.assertIn(("kex-ecdh", "entry.sh"), by_rf)
            self.assertEqual(by_rf[("kex-ecdh", "entry.sh")]["severity"], "HIGH")
            self.assertEqual(by_rf[("kex-ecdh", "entry.sh")]["lines"], [2, 3])

            self.assertNotIn(("ecc-keygen", "ec_import.rs"), by_rf)
            self.assertIn(("ecc-keygen", "ec_gen.rs"), by_rf)
            self.assertEqual(by_rf[("ecc-keygen", "ec_gen.rs")]["lines"], [2])

            # Ensure every new positive line also satisfies the keyword prefilter.
            for rid, sample in (
                ("rsa-sign", "openssl_sign($d, $s, $k);"),
                ("rsa-sign", "openssl_verify($d, $s, $k);"),
                ("rsa-sign", "sodium_crypto_sign_detached($m, $k);"),
                ("rsa-sign", "sodium_crypto_sign_verify_detached($s, $m, $k);"),
                ("rsa-sign", "key.sign(data, padding.PKCS1v15(), hashes.SHA256())"),
                ("kex-ecdh", "openssl dhparam -out dh.pem 2048"),
                ("kex-ecdh", "group = ffdhe4096"),
            ):
                kws = scan_repo._RULE_KEYWORDS[rid]
                self.assertTrue(any(kw in sample.lower() for kw in kws), f"{rid} prefilter missed {sample!r}")

    def test_usg_dec2026_rules_and_curve_tiers(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "sub384.py"), "w", encoding="utf-8") as fh:
                fh.write("ec.generate_private_key(ec.SECP256R1())\n")
            with open(os.path.join(d, "p384.py"), "w", encoding="utf-8") as fh:
                fh.write("ec.generate_private_key(ec.SECP384R1())\n")
            with open(os.path.join(d, "k256_import.rs"), "w", encoding="utf-8") as fh:
                fh.write("use k256::ecdsa::SigningKey;\n")
            with open(os.path.join(d, "k256_gen.rs"), "w", encoding="utf-8") as fh:
                fh.write("let sk = k256::ecdsa::SigningKey::random(&mut OsRng);\n")
            with open(os.path.join(d, "authorized_keys"), "w", encoding="utf-8") as fh:
                fh.write("ssh-dss AAAAB3NzaC1kc3MAAACBAPexample user@host\n")
            with open(os.path.join(d, "dsa_key.py"), "w", encoding="utf-8") as fh:
                fh.write("dsa.generate_private_key(2048)\n")
            findings, _ = scan_repo.scan(d, [])
            by_rf = {(f["rule"], f["file"]): f for f in findings}
            self.assertEqual(by_rf[("dsa-keygen", "dsa_key.py")]["severity"], "HIGH")
            self.assertIn("deprecated NOW", by_rf[("ecc-keygen", "sub384.py")]["note"])
            self.assertIn("interim-acceptable through 2028", by_rf[("ecc-keygen", "p384.py")]["note"])
            self.assertNotIn(("ecc-keygen", "k256_import.rs"), by_rf)
            self.assertIn(("ecc-keygen", "k256_gen.rs"), by_rf)
            self.assertIn(("key-files", "authorized_keys"), by_rf)
            self.assertNotIn(("dsa-sign", "authorized_keys"), by_rf)


if __name__ == "__main__":
    unittest.main()
