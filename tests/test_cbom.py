import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan_repo.py")
SAMPLE_REPO = os.path.join(ROOT, "tests", "fixtures", "sample_repo")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import cbom  # noqa: E402
import scan_repo  # noqa: E402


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
                fh.write(
                    '[[package]]\nname = "cryptography"\nversion = "51.0.1"\n'
                    '[[package]]\nname = "pyjwt"\nversion = "2.15.1"\n'
                    '[[package]]\nname = "dkimpy"\nversion = "1.1.8"\n'
                    '[[package]]\nname = "certifi"\nversion = "2026.10.19"\n'
                    '[[package]]\nname = "pydantic"\nversion = "2.13.5"\n'
                )

            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_name = {x["name"]: x for x in deps}
            self.assertEqual(
                set(by_name),
                {"jsonwebtoken", "p256", "github.com/cloudflare/circl", "cryptography", "pyjwt", "dkimpy", "certifi"},
            )
            self.assertEqual(by_name["jsonwebtoken"]["pqc_status"], "classical_only")
            self.assertEqual(by_name["p256"]["pqc_status"], "classical_only")
            self.assertEqual(by_name["github.com/cloudflare/circl"]["pqc_status"], "pqc_ready")
            self.assertEqual(by_name["cryptography"]["pqc_status"], "pqc_ready")
            self.assertEqual(by_name["pyjwt"]["pqc_status"], "check_version")
            self.assertEqual(by_name["dkimpy"]["pqc_status"], "check_version")
            self.assertEqual(by_name["certifi"]["pqc_status"], "check_version")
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
        self.assertIn("dependencies", doc)
        self.assertEqual(len(doc["dependencies"]), len(doc["components"]))
        self.assertGreater(len(doc["components"]), 0)
        for comp in doc["components"]:
            if comp["type"] == "cryptographic-asset":
                self.assertIn("cryptoProperties", comp)
                if comp["cryptoProperties"]["assetType"] != "algorithm":
                    self.assertNotIn("algorithmProperties", comp["cryptoProperties"])
                loc = comp["evidence"]["occurrences"][0]["location"]
                self.assertNotIn("\\", loc)
                self.assertFalse(os.path.isabs(loc))

    def test_pqc_status_boundaries_go_sum_dedup_and_mldsa_primitive(self):
        self.assertEqual(cbom.classify_pqc_status("coqscript", "1.0.0"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("golang.org/x/crypto", "v0.32.0"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("rustls-post-quantum", "0.3.0"), "pqc_ready")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "go.sum"), "w", encoding="utf-8") as fh:
                fh.write(
                    "golang.org/x/crypto v0.0.0-20181203 h1:a=\n"
                    "golang.org/x/crypto v0.32.0 h1:b=\n"
                    "golang.org/x/crypto v0.32.0/go.mod h1:c=\n"
                )
            with open(os.path.join(d, "Cargo.lock"), "w", encoding="utf-8") as fh:
                fh.write(
                    '[[package]]\nname = "aws-lc-rs"\nversion = "1.20.0"\n'
                    '[[package]]\nname = "graviola"\nversion = "0.4.6"\n'
                    '[[package]]\nname = "rcgen"\nversion = "0.14.11"\n'
                    '[[package]]\nname = "rustls-post-quantum"\nversion = "0.3.0"\n'
                )
            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_name = {}
            for x in deps:
                by_name.setdefault(x["name"], []).append(x["version"])
            self.assertEqual(by_name["golang.org/x/crypto"], ["v0.32.0"])
            self.assertIn("aws-lc-rs", by_name)
            self.assertIn("graviola", by_name)
            self.assertIn("rcgen", by_name)
            self.assertIn("rustls-post-quantum", by_name)
            doc = cbom.build_cbom(
                [{
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "src",
                    "file": "pkg/sign.go",
                    "line": 10,
                    "snippet": "crypto/mldsa ML-DSA-65",
                }],
                d,
                1,
            )
            asset = [c for c in doc["components"] if c["type"] == "cryptographic-asset"][0]
            self.assertEqual(asset["cryptoProperties"]["algorithmProperties"]["primitive"], "signature")
            self.assertEqual(asset["name"], "ML-DSA-65")

    def test_backup_upload_is_not_reported_as_an_algorithm(self):
        doc = cbom.build_cbom(
            [{
                "rule": "backup-upload",
                "category": "backup",
                "severity": "INFO",
                "confidence": "low",
                "path_type": "src",
                "file": "scripts/backup.sh",
                "line": 3,
                "snippet": "pg_dump app | aws s3 cp - s3://bucket/app.sql",
            }],
            SAMPLE_REPO,
            1,
        )
        assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["cryptoProperties"]["assetType"], "related-crypto-material")
        self.assertNotIn("algorithmProperties", assets[0]["cryptoProperties"])

    def test_every_scanner_rule_has_a_primitive_mapping(self):
        rule_ids = {rule[0] for rule in scan_repo.RULES} | {"tls-groups-pq"}
        self.assertEqual(sorted(rule_ids - set(cbom.PRIMITIVE_MAP)), [])

    def test_extracts_yarn_pnpm_pipfile_and_gemfile_locks(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "yarn.lock"), "w", encoding="utf-8") as fh:
                fh.write(
                    '# yarn lockfile v1\n\n'
                    'jsonwebtoken@^9.0.0:\n'
                    '  version "9.0.2"\n\n'
                    '"jose@npm:^4.13.1":\n'
                    '  version: 4.15.9\n\n'
                    'lodash@^4.17.21:\n'
                    '  version "4.17.21"\n'
                )
            with open(os.path.join(d, "pnpm-lock.yaml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "lockfileVersion: '9.0'\n"
                    "packages:\n"
                    "  node-forge@1.3.1:\n"
                    "    resolution: {integrity: sha512-abc}\n"
                    "  '@panva/hkdf@1.2.1':\n"
                    "    resolution: {integrity: sha512-def}\n"
                    "  express@4.19.2:\n"
                    "    resolution: {integrity: sha512-ghi}\n"
                )
            with open(os.path.join(d, "Pipfile.lock"), "w", encoding="utf-8") as fh:
                json.dump({
                    "default": {"cryptography": {"version": "==51.0.2"}, "flask": {"version": "==3.0.0"}},
                    "develop": {"pyjwt": {"version": "==2.10.1"}},
                }, fh)
            with open(os.path.join(d, "Gemfile.lock"), "w", encoding="utf-8") as fh:
                fh.write(
                    "GEM\n"
                    "  remote: https://rubygems.org/\n"
                    "  specs:\n"
                    "    openssl (3.5.0)\n"
                    "    rack (3.1.0)\n"
                )

            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_name = {x["name"]: x for x in deps}
            self.assertEqual(
                set(by_name),
                {"jsonwebtoken", "jose", "node-forge", "cryptography", "pyjwt", "openssl"},
            )
            self.assertEqual(by_name["jsonwebtoken"]["version"], "9.0.2")
            self.assertEqual(by_name["jose"]["version"], "4.15.9")
            self.assertEqual(by_name["node-forge"]["pqc_status"], "classical_only")
            self.assertEqual(by_name["cryptography"]["pqc_status"], "pqc_ready")
            self.assertEqual(by_name["pyjwt"]["version"], "2.10.1")
            self.assertEqual(by_name["openssl"]["pqc_status"], "check_version")
            self.assertEqual(by_name["openssl"]["purl"], "pkg:gem/openssl@3.5.0")

    def test_pqc_status_rejects_prerelease_wrong_packages_and_old_circl(self):
        self.assertEqual(cbom.classify_pqc_status("cryptography", "44.0.0"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("cryptography", "44.0.0a1"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("cryptography", "51.0.0a1"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("cryptography", "51.0.0"), "pqc_ready")
        self.assertEqual(cbom.classify_pqc_status("pyopenssl", "25.0.0"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("openssl", "3.5.0", "gem"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("cloudflare/circl", "1.0.0"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("my-circl-demo", "0.0.1"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("github.com/cloudflare/circl", "v1.5.0", "golang"), "pqc_ready")
        self.assertLess(cbom._parse_ver_tuple("1.2.3-rc1"), cbom._parse_ver_tuple("1.2.3"))
        self.assertEqual(cbom._parse_ver_tuple("1.2.3+build"), cbom._parse_ver_tuple("1.2.3"))

    def test_malformed_and_oversized_lockfiles_are_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "package-lock.json"), "w", encoding="utf-8") as fh:
                fh.write("[]")
            with open(os.path.join(d, "composer.lock"), "w", encoding="utf-8") as fh:
                fh.write('{"packages": 123}')
            with open(os.path.join(d, "Pipfile.lock"), "w", encoding="utf-8") as fh:
                fh.write("[]")
            self.assertEqual(cbom.extract_lockfile_deps(d, {".git"}), [])
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "packages": {
                        "node_modules/jsonwebtoken": {"version": "9.0.2"},
                    },
                }, fh)
            with mock.patch.object(cbom, "MAX_BYTES", 16):
                self.assertEqual(cbom.extract_lockfile_deps(d, {".git"}), [])
            self.assertEqual(len(cbom.extract_lockfile_deps(d, {".git"})), 1)

    def test_crypto_pkg_boundaries_scoped_purl_yarn_berry_and_go_sum_ordering(self):
        for name in ("pgpool", "ringbuffer", "p2560", "oqsomething"):
            self.assertFalse(cbom._is_crypto_pkg(name), name)
        for name in ("openssl", "jsonwebtoken", "github.com/cloudflare/circl", "aws-lc-rs"):
            self.assertTrue(cbom._is_crypto_pkg(name), name)
        self.assertEqual(cbom._make_purl("npm", "@panva/jose", "5.0.1"), "pkg:npm/%40panva/jose@5.0.1")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "yarn.lock"), "w", encoding="utf-8") as fh:
                fh.write(
                    '__metadata:\n'
                    '  version: 8\n\n'
                    '"@panva/jose@npm:^5.0.0":\n'
                    "  version: '5.0.1'\n\n"
                    "'jsonwebtoken@npm:^9.0.0':\n"
                    '  version: "9.0.2"\n'
                )
            with open(os.path.join(d, "go.sum"), "w", encoding="utf-8") as fh:
                fh.write(
                    "github.com/cloudflare/circl v1.2.3 h1:a=\n"
                    "github.com/cloudflare/circl v1.2.3-rc1 h1:b=\n"
                )
            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_name = {x["name"]: x for x in deps}
            self.assertEqual(by_name["@panva/jose"]["version"], "5.0.1")
            self.assertEqual(by_name["@panva/jose"]["purl"], "pkg:npm/%40panva/jose@5.0.1")
            self.assertEqual(by_name["jsonwebtoken"]["version"], "9.0.2")
            self.assertEqual(by_name["github.com/cloudflare/circl"]["version"], "v1.2.3")


if __name__ == "__main__":
    unittest.main()
