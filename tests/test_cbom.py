import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan_repo.py")
SAMPLE_REPO = os.path.join(ROOT, "tests", "fixtures", "sample_repo")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import cbom  # noqa: E402


class TestCBOM(unittest.TestCase):
    def test_extracts_lockfile_crypto_dependencies_and_pqc_status(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "name": "app",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "app", "version": "1.0.0"},
                        "node_modules/jsonwebtoken": {"version": "9.0.2"},
                        "node_modules/lodash": {"version": "4.17.21"},
                    },
                }, fh)
            with open(os.path.join(d, "Cargo.lock"), "w", encoding="utf-8") as fh:
                fh.write(
                    '[[package]]\nname = "p256"\nversion = "0.13.2"\n'
                    '[[package]]\nname = "serde"\nversion = "1.0.200"\n'
                )
            with open(os.path.join(d, "go.sum"), "w", encoding="utf-8") as fh:
                fh.write(
                    "github.com/cloudflare/circl v1.5.0 h1:abc=\n"
                    "github.com/cloudflare/circl v1.5.0/go.mod h1:def=\n"
                )
            with open(os.path.join(d, "uv.lock"), "w", encoding="utf-8") as fh:
                fh.write('[[package]]\nname = "cryptography"\nversion = "44.0.1"\n')

            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_name = {x["name"]: x for x in deps}
            self.assertEqual(set(by_name), {"jsonwebtoken", "p256", "github.com/cloudflare/circl", "cryptography"})
            self.assertEqual(by_name["jsonwebtoken"]["pqc_status"], "classical_only")
            self.assertEqual(by_name["p256"]["pqc_status"], "classical_only")
            self.assertEqual(by_name["github.com/cloudflare/circl"]["pqc_status"], "pqc_ready")
            self.assertEqual(by_name["cryptography"]["pqc_status"], "pqc_ready")
            self.assertEqual(by_name["jsonwebtoken"]["purl"], "pkg:npm/jsonwebtoken@9.0.2")

    def test_cli_cbom_output_is_deterministic_cyclonedx_16(self):
        r1 = subprocess.run(
            [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--cbom"],
            capture_output=True, text=True, timeout=30,
        )
        r2 = subprocess.run(
            [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--cbom"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r1.stdout, r2.stdout)
        doc = json.loads(r1.stdout)
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.6")
        self.assertGreater(len(doc["components"]), 0)
        for comp in doc["components"]:
            if comp["type"] == "cryptographic-asset":
                self.assertIn("cryptoProperties", comp)
                loc = comp["evidence"]["occurrences"][0]["location"]
                self.assertNotIn("\\", loc)
                self.assertFalse(os.path.isabs(loc))


if __name__ == "__main__":
    unittest.main()
