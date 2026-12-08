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

    def test_max_per_rule_invalid_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in ("0", "-1"):
                r = self._run(d, "--max-per-rule", bad)
                self.assertEqual(r.returncode, 2)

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


if __name__ == "__main__":
    unittest.main()
