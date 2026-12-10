import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_SCRIPT = os.path.join(ROOT, "pqc-migration", "scripts", "scan_repo.py")


class TestScannerCLI(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, SCAN_SCRIPT] + list(args),
            capture_output=True, text=True, timeout=30,
        )

    def test_json_full_exclude_and_fail_on(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")
            with open(os.path.join(d, "b.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_protocols TLSv1.2;\n")

            r_json = self._run(d, "--json")
            self.assertEqual(r_json.returncode, 0)
            data = json.loads(r_json.stdout)
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["files_scanned"], 2)

            r_full = self._run(d, "--full")
            self.assertEqual(r_full.returncode, 0)
            self.assertIn("a.js:1", r_full.stdout)

            r_exc = self._run(d, "--exclude", "b.conf", "--json")
            self.assertEqual(r_exc.returncode, 0)
            exc_files = {f["file"] for f in json.loads(r_exc.stdout)["findings"]}
            self.assertEqual(exc_files, {"a.js"})

            r_hi = self._run(d, "--fail-on", "HIGH")
            self.assertEqual(r_hi.returncode, 1)
            r_hi_exc = self._run(d, "--exclude", "b.conf", "--fail-on", "HIGH")
            self.assertEqual(r_hi_exc.returncode, 0)
            r_med_exc = self._run(d, "--exclude", "b.conf", "--fail-on", "MEDIUM")
            self.assertEqual(r_med_exc.returncode, 1)

    def test_exclude_with_leading_dot_slash(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key()\n")
            r_pos = self._run(d, "--exclude", "./a.py", "--json")
            self.assertEqual(r_pos.returncode, 0)
            pos = json.loads(r_pos.stdout)
            self.assertEqual(pos["files_scanned"], 0)
            self.assertEqual(pos["findings"], [])
            r_neg = self._run(d, "--exclude", "./other.py", "--json")
            neg = json.loads(r_neg.stdout)
            self.assertEqual(neg["files_scanned"], 1)
            self.assertEqual({f["file"] for f in neg["findings"]}, {"a.py"})

    def test_max_per_rule_invalid_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in ("0", "-1"):
                r = self._run(d, "--max-per-rule", bad)
                self.assertEqual(r.returncode, 2)

    def test_json_and_full_together_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")

            r_both = self._run(d, "--json", "--full")
            self.assertEqual(r_both.returncode, 2)
            self.assertIn("not allowed with argument", r_both.stderr)

            r_json = self._run(d, "--json")
            self.assertEqual(r_json.returncode, 0, r_json.stderr)

            r_full = self._run(d, "--full")
            self.assertEqual(r_full.returncode, 0, r_full.stderr)

    def test_max_per_rule_requires_full(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")
            r_alone = self._run(d, "--max-per-rule", "1")
            self.assertEqual(r_alone.returncode, 2)
            self.assertIn("--max-per-rule requires --full", r_alone.stderr)
            r_full = self._run(d, "--full", "--max-per-rule", "1")
            self.assertEqual(r_full.returncode, 0)

    def test_pqcignore_gitignore_and_ignore_file(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".gitignore"), "w", encoding="utf-8") as fh:
                fh.write("ignored.py\n")
            with open(os.path.join(d, "ignored.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            with open(os.path.join(d, "keep.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            with open(os.path.join(d, "skip.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")

            with open(os.path.join(d, ".pqcignore"), "w", encoding="utf-8") as fh:
                fh.write("skip.py\n")
            r_bad = self._run(d)
            self.assertEqual(r_bad.returncode, 2)

            with open(os.path.join(d, ".pqcignore"), "w", encoding="utf-8") as fh:
                fh.write("skip.py # legacy module\n")
            r_ok = self._run(d, "--json")
            self.assertEqual(r_ok.returncode, 0)
            files = {f["file"] for f in json.loads(r_ok.stdout)["findings"]}
            self.assertEqual(files, {"keep.py"})

            ext_ig = os.path.join(d, "trusted.pqcignore")
            with open(ext_ig, "w", encoding="utf-8") as fh:
                fh.write("keep.py # trusted ci policy\n")
            r_ext = self._run(d, "--ignore-file", ext_ig, "--json")
            self.assertEqual(r_ext.returncode, 0)
            ext_data = json.loads(r_ext.stdout)
            self.assertNotIn("pqcignore_source", ext_data)
            self.assertEqual({f["file"] for f in ext_data["findings"]}, {"skip.py"})

    def test_inline_block_comment_does_not_suppress_tls_protocols(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.go"), "w", encoding="utf-8") as fh:
                fh.write("MinVersion: tls.VersionTLS12, /* TODO: TLSv1.3 */\n")
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            self.assertIn(
                ("tls-protocols", "app.go", 1),
                {(f["rule"], f["file"], f["line"]) for f in findings},
            )

    def test_inline_block_comment_pq_todo_does_not_downgrade_tls_groups(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "nginx.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_ecdh_curve X25519:prime256v1; /* TODO: ML-KEM */\n")
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            rules = {(f["rule"], f["file"], f["line"]) for f in findings}
            self.assertIn(("tls-groups", "nginx.conf", 1), rules)
            self.assertNotIn(("tls-groups-pq", "nginx.conf", 1), rules)

    def test_tls13_min_version_has_no_tls_protocols_finding(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.go"), "w", encoding="utf-8") as fh:
                fh.write("MinVersion: tls.VersionTLS13\n")
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            self.assertEqual([f for f in findings if f["rule"] == "tls-protocols"], [])

    def test_full_markdown_backtick_snippet_uses_longer_fence(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "bt.js"), "w", encoding="utf-8") as fh:
                fh.write("const tok = jwt.sign(p, k, { algorithm: `RS256` });\n")
            r = self._run(d, "--full")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(
                "``const tok = jwt.sign(p, k, { algorithm: `RS256` });``",
                r.stdout,
            )

    def test_full_markdown_plain_snippet_keeps_single_backticks(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")
            r = self._run(d, "--full")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("`jwt.sign(p, k, { algorithm: 'RS256' });`", r.stdout)
            self.assertNotIn("``jwt.sign", r.stdout)

    def test_secret_redaction_in_full_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "deploy.sh"), "w", encoding="utf-8") as fh:
                fh.write("openssl genrsa -passout pass:SuperSecretPass123 2048\n")
                fh.write('curl -H "Authorization: Bearer sk_live_51AbcDefSecretToken999" https://api.example.com --tlsv1.2\n')
            with open(os.path.join(d, "app.env"), "w", encoding="utf-8") as fh:
                fh.write('JWT_SIGNING_SECRET="my-super-secret-jwt-key-value" # RS256\n')

            for args in (("--full",), ("--json",)):
                r = self._run(d, *args)
                self.assertEqual(r.returncode, 0, r.stderr)
                for secret in ("SuperSecretPass123", "sk_live_51AbcDefSecretToken999", "my-super-secret-jwt-key-value"):
                    self.assertNotIn(secret, r.stdout)
                self.assertIn("[REDACTED]", r.stdout)

    def test_gitignore_negation_and_nested_gitignore(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sub"), exist_ok=True)
            os.makedirs(os.path.join(d, "other"), exist_ok=True)
            with open(os.path.join(d, ".gitignore"), "w", encoding="utf-8") as fh:
                fh.write("*.pem\n!keep.pem\n")
            with open(os.path.join(d, "keep.pem"), "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN RSA PRIVATE KEY-----\n")
            with open(os.path.join(d, "drop.pem"), "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN RSA PRIVATE KEY-----\n")
            with open(os.path.join(d, "sub", ".gitignore"), "w", encoding="utf-8") as fh:
                fh.write("ignored_nested.py\n!sub_keep.pem\n")
            with open(os.path.join(d, "sub", "ignored_nested.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key()\n")
            with open(os.path.join(d, "sub", "sub_keep.pem"), "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN RSA PRIVATE KEY-----\n")
            with open(os.path.join(d, "other", "ignored_nested.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key()\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            files = {f["file"] for f in json.loads(r.stdout)["findings"]}
            self.assertIn("keep.pem", files)
            self.assertIn("sub/sub_keep.pem", files)
            self.assertIn("other/ignored_nested.py", files)
            self.assertNotIn("drop.pem", files)
            self.assertNotIn("sub/ignored_nested.py", files)


if __name__ == "__main__":
    unittest.main()
