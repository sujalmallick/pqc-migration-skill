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

    def test_large_lockfile_above_1mb_is_parsed(self):
        self.assertGreaterEqual(cbom.MAX_BYTES, 10_000_000)
        with tempfile.TemporaryDirectory() as d:
            padding = "x" * 1_100_000
            with open(os.path.join(d, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "packages": {
                        "node_modules/jsonwebtoken": {"version": "9.0.2"},
                        "node_modules/unrelated-pad": {"version": "1.0.0", "description": padding},
                    },
                }, fh)
            deps = cbom.extract_lockfile_deps(d, {".git"})
            self.assertEqual(len(deps), 1)
            self.assertEqual(deps[0]["name"], "jsonwebtoken")
            self.assertEqual(deps[0]["version"], "9.0.2")

    def test_backup_upload_excluded_from_crypto_assets(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [
                {
                    "rule": "backup-upload",
                    "category": "backup",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "infra",
                    "file": "scripts/backup.sh",
                    "line": 4,
                    "snippet": "pg_dump mydb > dump.sql && aws s3 cp dump.sql s3://bucket/",
                },
                {
                    "rule": "rsa-encrypt",
                    "category": "encryption",
                    "severity": "HIGH",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "app.py",
                    "line": 12,
                    "snippet": "padding.OAEP(...)",
                },
            ]
            doc = cbom.build_cbom(findings, d, 2)
            crypto_assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
            self.assertEqual(len(crypto_assets), 1)
            self.assertEqual(crypto_assets[0]["name"], "rsa-encrypt")
            self.assertEqual(crypto_assets[0]["bom-ref"], "crypto-1-rsa-encrypt")
            self.assertEqual(len(doc["dependencies"]), len(doc["components"]))
            meta_props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
            self.assertEqual(meta_props["pqc:crypto_assets"], "1")
            self.assertEqual(meta_props["pqc:operational_leads_excluded"], "1")

            clean_doc = cbom.build_cbom([findings[1]], d, 1)
            clean_meta = {p["name"]: p["value"] for p in clean_doc["metadata"]["properties"]}
            self.assertNotIn("pqc:operational_leads_excluded", clean_meta)

    def test_keygen_primitives_are_unknown_without_usage_context(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [
                {
                    "rule": "rsa-keygen",
                    "category": "key-generation",
                    "severity": "MEDIUM",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "keys.py",
                    "line": 3,
                    "snippet": "rsa.generate_private_key(...)",
                },
                {
                    "rule": "ecc-keygen",
                    "category": "key-generation",
                    "severity": "MEDIUM",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "keys.py",
                    "line": 8,
                    "snippet": "ec.generate_private_key(...)",
                },
                {
                    "rule": "dsa-keygen",
                    "category": "key-generation",
                    "severity": "MEDIUM",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "keys.py",
                    "line": 12,
                    "snippet": "dsa.generate_private_key(...)",
                },
            ]
            doc = cbom.build_cbom(findings, d, 1)
            by_name = {c["name"]: c for c in doc["components"] if c["type"] == "cryptographic-asset"}
            self.assertEqual(by_name["rsa-keygen"]["cryptoProperties"]["algorithmProperties"]["primitive"], "unknown")
            self.assertEqual(by_name["ecc-keygen"]["cryptoProperties"]["algorithmProperties"]["primitive"], "unknown")
            self.assertEqual(by_name["dsa-keygen"]["cryptoProperties"]["algorithmProperties"]["primitive"], "signature")

    def test_low_confidence_and_non_prod_pqc_hits_not_marked_pqc(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "low",
                    "path_type": "src",
                    "file": "app.py",
                    "line": 1,
                    "snippet": "# TODO: migrate to ML-KEM later",
                },
                {
                    "rule": "tls-groups-pq",
                    "category": "key-exchange",
                    "severity": "INFO",
                    "confidence": "low",
                    "path_type": "infra",
                    "file": "nginx.conf",
                    "line": 2,
                    "snippet": "# ssl_ecdh_curve X25519MLKEM768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "docs",
                    "file": "docs/roadmap.md",
                    "line": 5,
                    "snippet": "We plan to adopt ML-KEM-768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "tests",
                    "file": "tests/test_pq.py",
                    "line": 4,
                    "snippet": "ML-KEM-768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "vendored",
                    "file": "vendor/lib/kem.py",
                    "line": 4,
                    "snippet": "ML-KEM-768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "src",
                    "file": "kem.py",
                    "line": 9,
                    "snippet": "use_kem('ML-KEM-768')",
                },
                {
                    "rule": "tls-groups-pq",
                    "category": "key-exchange",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "infra",
                    "file": "prod.conf",
                    "line": 3,
                    "snippet": "ssl_ecdh_curve X25519MLKEM768:X25519;",
                },
            ]
            doc = cbom.build_cbom(findings, d, 7)
            assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
            statuses = [
                (
                    a["evidence"]["occurrences"][0]["location"],
                    {p["name"]: p["value"] for p in a["properties"]}["pqc:migration_status"],
                )
                for a in assets
            ]
            self.assertEqual(statuses, [
                ("app.py", "needs-review"),
                ("nginx.conf", "needs-review"),
                ("docs/roadmap.md", "needs-review"),
                ("tests/test_pq.py", "needs-review"),
                ("vendor/lib/kem.py", "needs-review"),
                ("kem.py", "pqc"),
                ("prod.conf", "pqc"),
            ])

    def test_extract_lockfile_deps_respects_lockfiles_filter_and_reuses_preextracted(self):
        with tempfile.TemporaryDirectory() as d:
            kept_dir = os.path.join(d, "kept")
            ignored_dir = os.path.join(d, "ignored")
            os.makedirs(kept_dir)
            os.makedirs(ignored_dir)
            with open(os.path.join(kept_dir, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "packages": {"node_modules/jsonwebtoken": {"version": "9.0.2"}},
                }, fh)
            with open(os.path.join(ignored_dir, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "packages": {"node_modules/node-forge": {"version": "1.3.1"}},
                }, fh)
            with open(os.path.join(d, "not-a-lockfile.txt"), "w", encoding="utf-8") as fh:
                fh.write("ignored")

            with mock.patch("os.walk", side_effect=AssertionError("os.walk must not be called")):
                deps = cbom.extract_lockfile_deps(
                    d,
                    {".git", "skipme"},
                    lockfiles=[
                        "./kept/package-lock.json",
                        "kept/package-lock.json",
                        "../escape/package-lock.json",
                        os.path.join(d, "ignored", "package-lock.json"),
                        "skipme/package-lock.json",
                        "not-a-lockfile.txt",
                    ],
                )
            self.assertEqual([x["name"] for x in deps], ["jsonwebtoken"])

            with mock.patch.object(cbom, "extract_lockfile_deps", side_effect=AssertionError("must reuse lockfile_deps")):
                doc = cbom.build_cbom([], d, 1, lockfile_deps=deps)
            libs = [c for c in doc["components"] if c["type"] == "library"]
            self.assertEqual([c["name"] for c in libs], ["jsonwebtoken"])

            with mock.patch("os.walk", side_effect=AssertionError("os.walk must not be called")):
                doc2 = cbom.build_cbom([], d, 1, lockfiles=["kept/package-lock.json"])
            libs2 = [c for c in doc2["components"] if c["type"] == "library"]
            self.assertEqual([c["name"] for c in libs2], ["jsonwebtoken"])

            # Default behavior (lockfiles=None) still walks repo_root.
            all_deps = cbom.extract_lockfile_deps(d, {".git"})
            self.assertEqual(sorted(x["name"] for x in all_deps), ["jsonwebtoken", "node-forge"])

    def test_extracts_maven_pom_xml_and_blocks_dtd_entities(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pom.xml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
                    '  <groupId>io.jsonwebtoken</groupId>\n'
                    '  <artifactId>jjwt-parent</artifactId>\n'
                    '  <version>0.12.6</version>\n'
                    '  <properties>\n'
                    '    <bc.version>1.78.1</bc.version>\n'
                    '  </properties>\n'
                    '  <dependencyManagement>\n'
                    '    <dependencies>\n'
                    '      <dependency>\n'
                    '        <groupId>${project.groupId}</groupId>\n'
                    '        <artifactId>jjwt-api</artifactId>\n'
                    '        <version>${project.version}</version>\n'
                    '      </dependency>\n'
                    '    </dependencies>\n'
                    '  </dependencyManagement>\n'
                    '  <dependencies>\n'
                    '    <dependency>\n'
                    '      <groupId>org.bouncycastle</groupId>\n'
                    '      <artifactId>bcprov-jdk18on</artifactId>\n'
                    '      <version>${bc.version}</version>\n'
                    '    </dependency>\n'
                    '    <dependency>\n'
                    '      <groupId>com.auth0</groupId>\n'
                    '      <artifactId>java-jwt</artifactId>\n'
                    '      <version>4.4.0</version>\n'
                    '    </dependency>\n'
                    '    <dependency>\n'
                    '      <groupId>org.example</groupId>\n'
                    '      <artifactId>crypto-unresolved</artifactId>\n'
                    '      <version>${missing.version}</version>\n'
                    '    </dependency>\n'
                    '    <dependency>\n'
                    '      <groupId>org.slf4j</groupId>\n'
                    '      <artifactId>slf4j-api</artifactId>\n'
                    '      <version>2.0.9</version>\n'
                    '    </dependency>\n'
                    '  </dependencies>\n'
                    '</project>\n'
                )
            sub_xxe = os.path.join(d, "xxe")
            os.makedirs(sub_xxe)
            with open(os.path.join(sub_xxe, "pom.xml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '<?xml version="1.0"?>\n'
                    '<!DOCTYPE foo [<!ENTITY xxe "9.9.9">]>\n'
                    '<project><dependencies><dependency>'
                    '<groupId>com.auth0</groupId><artifactId>java-jwt</artifactId>'
                    '<version>&xxe;</version>'
                    '</dependency></dependencies></project>\n'
                )
            sub_entity = os.path.join(d, "entity")
            os.makedirs(sub_entity)
            with open(os.path.join(sub_entity, "pom.xml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '<!ENTITY bad SYSTEM "file:///etc/passwd">\n'
                    '<project><dependencies><dependency>'
                    '<groupId>com.auth0</groupId><artifactId>java-jwt</artifactId>'
                    '<version>1.0.0</version>'
                    '</dependency></dependencies></project>\n'
                )

            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_name = {x["name"]: x for x in deps}
            self.assertEqual(
                set(by_name),
                {"io.jsonwebtoken/jjwt-api", "org.bouncycastle/bcprov-jdk18on", "com.auth0/java-jwt"},
            )
            self.assertEqual(by_name["io.jsonwebtoken/jjwt-api"]["ecosystem"], "maven")
            self.assertEqual(by_name["io.jsonwebtoken/jjwt-api"]["version"], "0.12.6")
            self.assertEqual(
                by_name["io.jsonwebtoken/jjwt-api"]["purl"],
                "pkg:maven/io.jsonwebtoken/jjwt-api@0.12.6",
            )
            self.assertEqual(by_name["org.bouncycastle/bcprov-jdk18on"]["version"], "1.78.1")
            self.assertEqual(
                by_name["org.bouncycastle/bcprov-jdk18on"]["purl"],
                "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
            )
            self.assertEqual(by_name["com.auth0/java-jwt"]["version"], "4.4.0")
            self.assertEqual(by_name["com.auth0/java-jwt"]["lockfile"], "pom.xml")

            # Also works when passed via explicit lockfiles list.
            filtered = cbom.extract_lockfile_deps(d, {".git"}, lockfiles=["pom.xml"])
            self.assertEqual(len(filtered), 3)

    def test_cbom_occurrences_emit_primary_upgraded_line_first(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [{
                "rule": "pqc-present",
                "category": "pqc-present",
                "severity": "INFO",
                "confidence": "medium",
                "path_type": "src",
                "file": "src/lib/jws_algorithms.ts",
                "line": 66,
                "lines": [64, 66, 70],
                "snippet": "ML-DSA-65",
            }]
            doc = cbom.build_cbom(findings, d, 1)
            asset = [c for c in doc["components"] if c["type"] == "cryptographic-asset"][0]
            self.assertEqual(
                [o["line"] for o in asset["evidence"]["occurrences"]],
                [66, 64, 70],
            )

    def test_usg_dec2026_primitives_and_pairing_lockfile_deps(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "Cargo.lock"), "w", encoding="utf-8") as fh:
                fh.write('[[package]]\nname = "blst"\nversion = "0.3.13"\n\n'
                         '[[package]]\nname = "ark-bn254"\nversion = "0.4.0"\n')
            findings = [
                {"rule": "pairing-ecc", "category": "key-exchange", "severity": "HIGH",
                 "confidence": "high", "path_type": "src", "file": "sig.rs", "line": 1},
                {"rule": "deprecated-dh", "category": "key-exchange", "severity": "HIGH",
                 "confidence": "high", "path_type": "infra", "file": "ipsec.conf", "line": 2},
                {"rule": "dsa-sign", "category": "signature", "severity": "HIGH",
                 "confidence": "high", "path_type": "src", "file": "Verify.java", "line": 3},
            ]
            doc = cbom.build_cbom(findings, d, 3)
            by_name = {c["name"]: c for c in doc["components"]}
            self.assertEqual(by_name["pairing-ecc"]["cryptoProperties"]["algorithmProperties"]["primitive"], "other")
            self.assertEqual(by_name["deprecated-dh"]["cryptoProperties"]["algorithmProperties"]["primitive"], "key-agree")
            self.assertEqual(by_name["dsa-sign"]["cryptoProperties"]["algorithmProperties"]["primitive"], "signature")
            self.assertIn("blst", by_name)
            self.assertIn("ark-bn254", by_name)
            for p in ("blst", "ark-bn254"):
                props = {x["name"]: x["value"] for x in by_name[p]["properties"]}
                self.assertEqual(props["pqc:pqc_status"], "classical_only")

    def test_extracts_nuget_gradle_and_swift_lockfiles(self):
        with tempfile.TemporaryDirectory() as d:
            # NuGet packages.lock.json (multi-TFM, direct, transitive, project skipped, non-crypto skipped)
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0"},
                            "jose-jwt": {"type": "Transitive", "resolved": "4.1.0"},
                            "Cryptography": {"type": "Direct", "resolved": "55.0.0"},
                            "Local.Crypto.Project": {"type": "Project", "resolved": "1.0.0"},
                            "Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.3"},
                        },
                        "net9.0": {
                            "BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0"},
                            "System.IdentityModel.Tokens.Jwt": {"type": "Transitive", "resolved": "8.0.1"},
                        },
                    },
                }, fh)

            # Gradle gradle.lockfile (comments, empty=, crypto, non-crypto)
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write(
                    "# This is a Gradle generated file for dependency locking.\n"
                    "org.bouncycastle:bcprov-jdk18on:1.78.1=compileClasspath,runtimeClasspath\n"
                    "com.nimbusds:nimbus-jose-jwt:9.40=runtimeClasspath\n"
                    "org.conscrypt:conscrypt-android:2.5.2=runtimeClasspath\n"
                    "org.apache.commons:commons-lang3:3.14.0=compileClasspath\n"
                    "empty=annotationProcessor\n"
                )

            # Swift Package.resolved v1, v2, and v3
            os.makedirs(os.path.join(d, "v1"))
            with open(os.path.join(d, "v1", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "object": {
                        "pins": [
                            {
                                "package": "swift-crypto",
                                "repositoryURL": "https://github.com/apple/swift-crypto.git",
                                "state": {"branch": None, "revision": "abc123", "version": "3.10.0"},
                            },
                            {
                                "package": "swift-argument-parser",
                                "repositoryURL": "https://github.com/apple/swift-argument-parser.git",
                                "state": {"revision": "def456", "version": "1.5.0"},
                            },
                        ]
                    },
                    "version": 1,
                }, fh)

            os.makedirs(os.path.join(d, "v2"))
            with open(os.path.join(d, "v2", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "pins": [
                        {
                            "identity": "cryptoswift",
                            "kind": "remoteSourceControl",
                            "location": "https://github.com/krzyzanowskim/CryptoSwift.git",
                            "state": {"revision": "111aaa", "version": "1.8.3"},
                        },
                        {
                            "identity": "liboqs",
                            "kind": "remoteSourceControl",
                            "location": "git@github.com:open-quantum-safe/liboqs.git",
                            "state": {"revision": "deadbeef1234", "version": None},
                        },
                    ],
                    "version": 2,
                }, fh)

            os.makedirs(os.path.join(d, "v3"))
            with open(os.path.join(d, "v3", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "originHash": "0123456789abcdef",
                    "pins": [
                        {
                            "identity": "local-crypto-kit",
                            "kind": "registry",
                            "location": "relative/path/only",
                            "state": {"version": "2.0.0"},
                        }
                    ],
                    "version": 3,
                }, fh)

            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_purl = {x["purl"]: x for x in deps}

            # NuGet assertions
            self.assertEqual(by_purl["pkg:nuget/BouncyCastle.Cryptography@2.4.0"]["ecosystem"], "nuget")
            self.assertEqual(by_purl["pkg:nuget/BouncyCastle.Cryptography@2.4.0"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:nuget/jose-jwt@4.1.0"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:nuget/System.IdentityModel.Tokens.Jwt@8.0.1"]["pqc_status"], "check_version")
            # Cross-ecosystem guard: NuGet Cryptography must NOT be marked pqc_ready (that rule is PyPI-only).
            self.assertEqual(by_purl["pkg:nuget/Cryptography@55.0.0"]["pqc_status"], "check_version")
            self.assertNotIn("pkg:nuget/Local.Crypto.Project@1.0.0", by_purl)
            self.assertNotIn("pkg:nuget/Newtonsoft.Json@13.0.3", by_purl)
            self.assertEqual(
                sum(1 for x in deps if x["purl"] == "pkg:nuget/BouncyCastle.Cryptography@2.4.0"),
                1,
            )

            # Gradle assertions
            self.assertEqual(by_purl["pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:maven/com.nimbusds/nimbus-jose-jwt@9.40"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:maven/org.conscrypt/conscrypt-android@2.5.2"]["pqc_status"], "check_version")
            self.assertNotIn("pkg:maven/org.apache.commons/commons-lang3@3.14.0", by_purl)

            # Swift assertions
            self.assertEqual(by_purl["pkg:swift/github.com/apple/swift-crypto@3.10.0"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:swift/github.com/krzyzanowskim/CryptoSwift@1.8.3"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:swift/github.com/open-quantum-safe/liboqs@deadbeef1234"]["pqc_status"], "pqc_ready")
            self.assertEqual(by_purl["pkg:swift/local-crypto-kit@2.0.0"]["pqc_status"], "check_version")
            self.assertNotIn("pkg:swift/github.com/apple/swift-argument-parser@1.5.0", by_purl)

    def test_malformed_and_oversized_nuget_gradle_swift_lockfiles_skipped_safely(self):
        with tempfile.TemporaryDirectory() as d:
            # Malformed JSON & wrong container types
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                fh.write("{not valid json")
            os.makedirs(os.path.join(d, "bad_containers"))
            with open(os.path.join(d, "bad_containers", "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "dependencies": {
                        "net8.0": {
                            "BouncyCastle.Cryptography": {"type": "Direct", "resolved": 123},
                            "jose-jwt": {"type": "Direct", "resolved": True},
                            "System.Security.Cryptography": "not-a-dict",
                            "bad name crypto": {"type": "Direct", "resolved": "1.0.0"},
                        },
                        "net9.0": ["not-a-dict"],
                    }
                }, fh)
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write(
                    "only:two=compileClasspath\n"
                    "../evil:crypto:1.0.0=runtimeClasspath\n"
                    "org.bouncycastle:bcprov-jdk18on:=runtimeClasspath\n"
                    "bad group:crypto-lib:1.0.0=runtimeClasspath\n"
                )
            with open(os.path.join(d, "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({"pins": "not-a-list", "version": 2}, fh)
            os.makedirs(os.path.join(d, "bad_v1"))
            with open(os.path.join(d, "bad_v1", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({"object": [], "version": 1}, fh)
            os.makedirs(os.path.join(d, "bad_pin"))
            with open(os.path.join(d, "bad_pin", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "pins": [
                        {"identity": "swift-crypto", "location": "https://github.com/apple/swift-crypto.git", "state": None},
                        {"identity": "swift-crypto", "location": "https://github.com/apple/swift-crypto.git", "state": {}},
                        {"identity": "swift-crypto", "location": "https://github.com/apple/swift-crypto.git", "state": {"version": "1 2"}},
                    ],
                    "version": 2,
                }, fh)

            self.assertEqual(cbom.extract_lockfile_deps(d, {".git"}), [])

        # Oversized lockfiles (> MAX_BYTES) are skipped safely.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({"dependencies": {"net8.0": {"jose-jwt": {"type": "Direct", "resolved": "4.1.0"}}}}, fh)
            with mock.patch.object(cbom, "MAX_BYTES", 16):
                self.assertEqual(cbom.extract_lockfile_deps(d, {".git"}), [])

    def test_cli_cbom_collects_nuget_gradle_swift_via_filtered_walk(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".pqcignore"), "w", encoding="utf-8") as fh:
                fh.write("ignored/ # test fixture exclusion\n")
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "version": 1,
                    "dependencies": {
                        "net8.0": {"BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0"}}
                    },
                }, fh)
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write("org.bouncycastle:bcprov-jdk18on:1.78.1=runtimeClasspath\n")
            with open(os.path.join(d, "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "pins": [{
                        "identity": "swift-crypto",
                        "location": "https://github.com/apple/swift-crypto.git",
                        "state": {"version": "3.10.0"},
                    }],
                    "version": 2,
                }, fh)
            os.makedirs(os.path.join(d, "ignored"))
            with open(os.path.join(d, "ignored", "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "version": 1,
                    "dependencies": {
                        "net8.0": {"jose-jwt": {"type": "Direct", "resolved": "4.1.0"}}
                    },
                }, fh)

            r1 = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--cbom"],
                capture_output=True, text=True, timeout=30,
            )
            r2 = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--cbom"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["bomFormat"], "CycloneDX")
            self.assertEqual(doc["specVersion"], "1.6")
            crypto_assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
            self.assertEqual(crypto_assets, [])
            purls = {c["purl"] for c in doc["components"] if c["type"] == "library"}
            self.assertEqual(
                purls,
                {
                    "pkg:nuget/BouncyCastle.Cryptography@2.4.0",
                    "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
                    "pkg:swift/github.com/apple/swift-crypto@3.10.0",
                },
            )

    def test_rejects_malformed_purl_characters_in_nuget_gradle_swift(self):
        bad_values = [
            "1.0/2",
            "1.0?q=1",
            "1.0#frag",
            "1.0@extra",
            "1.0\x00",
            "1.0\x1f",
            "1.0\x7f",
        ]
        bad_identities = [
            "crypto/pkg",
            "crypto?x=1",
            "crypto#frag",
            "crypto@1",
            "crypto\x00",
            "crypto\x1f",
            "crypto\x7f",
            ".",
            "..",
        ]
        with tempfile.TemporaryDirectory() as d:
            # NuGet: reject malformed versions and package names; keep valid semver with - and +.
            nuget_pkgs = {
                "BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0-rc.1+build.42"},
            }
            for idx, bad_ver in enumerate(bad_values):
                nuget_pkgs[f"jose-jwt-{idx}"] = {"type": "Direct", "resolved": bad_ver}
            for bad_name in ("crypto/evil", "crypto?x", "crypto#f", "crypto@1", "crypto\x00"):
                nuget_pkgs[bad_name] = {"type": "Direct", "resolved": "1.0.0"}
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({"version": 1, "dependencies": {"net8.0": nuget_pkgs}}, fh)

            # Gradle: reject malformed versions and coordinates; keep valid semver with - and +.
            gradle_lines = [
                "org.bouncycastle:bcprov-jdk18on:1.78.1-rc.1+build.2=runtimeClasspath",
            ]
            for bad_ver in bad_values:
                gradle_lines.append(f"com.nimbusds:nimbus-jose-jwt:{bad_ver}=runtimeClasspath")
            for bad_coord in ("org.crypto/bad:lib", "org.crypto:lib?x", "org.crypto:lib#h", "org.crypto:lib@a", "org.crypto:lib\x7f"):
                gradle_lines.append(f"{bad_coord}:1.0.0=runtimeClasspath")
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(gradle_lines) + "\n")

            # Swift v2: reject malformed fallback_identity, state.version, and state.revision.
            v2_pins = [
                {
                    "identity": "local-crypto-kit",
                    "kind": "registry",
                    "location": "relative/path/only",
                    "state": {"version": "3.10.0-rc.1+build.9"},
                },
            ]
            for bad_ident in bad_identities:
                v2_pins.append({
                    "identity": bad_ident,
                    "location": "not-a-url",
                    "state": {"version": "1.0.0"},
                })
            for bad_ver in bad_values:
                v2_pins.append({
                    "identity": "swift-crypto",
                    "location": "https://github.com/apple/swift-crypto.git",
                    "state": {"version": bad_ver},
                })
                v2_pins.append({
                    "identity": "swift-crypto",
                    "location": "https://github.com/apple/swift-crypto.git",
                    "state": {"revision": bad_ver},
                })
            with open(os.path.join(d, "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({"pins": v2_pins, "version": 2}, fh)

            # Swift v1: reject malformed package fallback identity when repositoryURL is not a URL.
            os.makedirs(os.path.join(d, "v1"))
            with open(os.path.join(d, "v1", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "object": {
                        "pins": [
                            {
                                "package": bad_ident,
                                "repositoryURL": "not-a-url",
                                "state": {"version": "1.0.0"},
                            }
                            for bad_ident in bad_identities
                        ]
                    },
                    "version": 1,
                }, fh)

            deps = cbom.extract_lockfile_deps(d, {".git"})
            purls = {x["purl"] for x in deps}
            self.assertEqual(
                purls,
                {
                    "pkg:nuget/BouncyCastle.Cryptography@2.4.0-rc.1+build.42",
                    "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1-rc.1+build.2",
                    "pkg:swift/local-crypto-kit@3.10.0-rc.1+build.9",
                },
            )


if __name__ == "__main__":
    unittest.main()


class TestCBOM383AccuracyFixes(unittest.TestCase):
    """Regressions for the cbom.py accuracy and parser bugs in #383."""

    def test_pqc_ready_requires_the_real_package_identity(self):
        self.assertEqual(cbom.classify_pqc_status("@evil/ml-kem", "0.0.1", "npm"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("github.com/random/circl", "1.4.0", "golang"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("pqcrypto", "0.1.0", "pypi"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("ml-kem", "0.2.0", "npm"), "check_version")
        self.assertEqual(cbom.classify_pqc_status("ml-kem", "0.2.0", "cargo"), "pqc_ready")
        self.assertEqual(cbom.classify_pqc_status("github.com/cloudflare/circl", "v1.4.0", "golang"), "pqc_ready")
        self.assertEqual(cbom.classify_pqc_status("pqcrypto", "0.3.4", "pypi"), "pqc_ready")

    def test_post_release_keeps_the_release_status(self):
        self.assertEqual(cbom.classify_pqc_status("cryptography", "51.0.0.post1", "pypi"), "pqc_ready")
        self.assertEqual(cbom.classify_pqc_status("cryptography", "51.0.0a1", "pypi"), "check_version")

    def test_pnpm_v6_slash_keys_are_parsed(self):
        raw = (
            "lockfileVersion: 5.4\n"
            "packages:\n"
            "  /jsonwebtoken/9.0.2:\n"
            "    resolution: {integrity: sha512-x}\n"
            "  /@panva/jose/5.0.1:\n"
            "    resolution: {integrity: sha512-y}\n"
            "  /lodash/4.17.21:\n"
            "    resolution: {integrity: sha512-z}\n"
        )
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pnpm-lock.yaml"), "w", encoding="utf-8") as fh:
                fh.write(raw)
            deps = cbom.extract_lockfile_deps(d, {".git"})
            got = {(x["name"], x["version"]) for x in deps}
            self.assertEqual(got, {("jsonwebtoken", "9.0.2"), ("@panva/jose", "5.0.1")})

    def test_npm_lockfile_v1_nested_dependencies_are_parsed(self):
        data = {
            "lockfileVersion": 1,
            "dependencies": {
                "express": {
                    "version": "4.18.2",
                    "dependencies": {
                        "jsonwebtoken": {
                            "version": "9.0.2",
                            "dependencies": {"node-forge": {"version": "1.3.1"}},
                        },
                    },
                },
            },
        }
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            deps = cbom.extract_lockfile_deps(d, {".git"})
            got = {(x["name"], x["version"]) for x in deps}
            self.assertIn(("jsonwebtoken", "9.0.2"), got)
            self.assertIn(("node-forge", "1.3.1"), got)
            self.assertNotIn("express", {name for name, _ in got})

    def test_cargo_lock_single_quoted_values_are_parsed(self):
        raw = (
            "[[package]]\n"
            "name = 'rsa'\n"
            "version = '0.9.6'\n"
            "source = 'registry+https://github.com/rust-lang/crates.io-index'\n"
        )
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "Cargo.lock"), "w", encoding="utf-8") as fh:
                fh.write(raw)
            deps = cbom.extract_lockfile_deps(d, {".git"})
            self.assertEqual([(x["name"], x["version"]) for x in deps], [("rsa", "0.9.6")])

    def test_go_sum_prefers_module_line_over_go_mod_marker(self):
        raw = (
            "github.com/cloudflare/circl v1.3.7/go.mod h1:a=\n"
            "github.com/cloudflare/circl v1.4.0/go.mod h1:b=\n"
        )
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "go.sum"), "w", encoding="utf-8") as fh:
                fh.write(raw + "github.com/cloudflare/circl v1.3.7 h1:c=\n")
            deps = cbom.extract_lockfile_deps(d, {".git"})
            self.assertEqual(deps[0]["version"], "v1.3.7")

    def test_pypi_purl_is_normalised(self):
        self.assertEqual(cbom._make_purl("pypi", "PyCryptodome", "3.20.0"), "pkg:pypi/pycryptodome@3.20.0")
        self.assertEqual(cbom._make_purl("pypi", "py_crypto_dome", "1.0"), "pkg:pypi/py-crypto-dome@1.0")

    def test_ring_counts_only_as_its_own_package(self):
        self.assertTrue(cbom._is_crypto_pkg("ring"))
        self.assertTrue(cbom._is_crypto_pkg("github.com/foo/ring"))
        self.assertFalse(cbom._is_crypto_pkg("ring-buffer"))
        self.assertTrue(cbom._is_crypto_pkg("pycryptodomex"))
        self.assertTrue(cbom._is_crypto_pkg("asyncssh"))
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

    def test_large_lockfile_above_1mb_is_parsed(self):
        self.assertGreaterEqual(cbom.MAX_BYTES, 10_000_000)
        with tempfile.TemporaryDirectory() as d:
            padding = "x" * 1_100_000
            with open(os.path.join(d, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "packages": {
                        "node_modules/jsonwebtoken": {"version": "9.0.2"},
                        "node_modules/unrelated-pad": {"version": "1.0.0", "description": padding},
                    },
                }, fh)
            deps = cbom.extract_lockfile_deps(d, {".git"})
            self.assertEqual(len(deps), 1)
            self.assertEqual(deps[0]["name"], "jsonwebtoken")
            self.assertEqual(deps[0]["version"], "9.0.2")

    def test_backup_upload_excluded_from_crypto_assets(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [
                {
                    "rule": "backup-upload",
                    "category": "backup",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "infra",
                    "file": "scripts/backup.sh",
                    "line": 4,
                    "snippet": "pg_dump mydb > dump.sql && aws s3 cp dump.sql s3://bucket/",
                },
                {
                    "rule": "rsa-encrypt",
                    "category": "encryption",
                    "severity": "HIGH",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "app.py",
                    "line": 12,
                    "snippet": "padding.OAEP(...)",
                },
            ]
            doc = cbom.build_cbom(findings, d, 2)
            crypto_assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
            self.assertEqual(len(crypto_assets), 1)
            self.assertEqual(crypto_assets[0]["name"], "rsa-encrypt")
            self.assertEqual(crypto_assets[0]["bom-ref"], "crypto-1-rsa-encrypt")
            self.assertEqual(len(doc["dependencies"]), len(doc["components"]))
            meta_props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
            self.assertEqual(meta_props["pqc:crypto_assets"], "1")
            self.assertEqual(meta_props["pqc:operational_leads_excluded"], "1")

            clean_doc = cbom.build_cbom([findings[1]], d, 1)
            clean_meta = {p["name"]: p["value"] for p in clean_doc["metadata"]["properties"]}
            self.assertNotIn("pqc:operational_leads_excluded", clean_meta)

    def test_keygen_primitives_are_unknown_without_usage_context(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [
                {
                    "rule": "rsa-keygen",
                    "category": "key-generation",
                    "severity": "MEDIUM",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "keys.py",
                    "line": 3,
                    "snippet": "rsa.generate_private_key(...)",
                },
                {
                    "rule": "ecc-keygen",
                    "category": "key-generation",
                    "severity": "MEDIUM",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "keys.py",
                    "line": 8,
                    "snippet": "ec.generate_private_key(...)",
                },
                {
                    "rule": "dsa-keygen",
                    "category": "key-generation",
                    "severity": "MEDIUM",
                    "confidence": "high",
                    "path_type": "src",
                    "file": "keys.py",
                    "line": 12,
                    "snippet": "dsa.generate_private_key(...)",
                },
            ]
            doc = cbom.build_cbom(findings, d, 1)
            by_name = {c["name"]: c for c in doc["components"] if c["type"] == "cryptographic-asset"}
            self.assertEqual(by_name["rsa-keygen"]["cryptoProperties"]["algorithmProperties"]["primitive"], "unknown")
            self.assertEqual(by_name["ecc-keygen"]["cryptoProperties"]["algorithmProperties"]["primitive"], "unknown")
            self.assertEqual(by_name["dsa-keygen"]["cryptoProperties"]["algorithmProperties"]["primitive"], "signature")

    def test_low_confidence_and_non_prod_pqc_hits_not_marked_pqc(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "low",
                    "path_type": "src",
                    "file": "app.py",
                    "line": 1,
                    "snippet": "# TODO: migrate to ML-KEM later",
                },
                {
                    "rule": "tls-groups-pq",
                    "category": "key-exchange",
                    "severity": "INFO",
                    "confidence": "low",
                    "path_type": "infra",
                    "file": "nginx.conf",
                    "line": 2,
                    "snippet": "# ssl_ecdh_curve X25519MLKEM768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "docs",
                    "file": "docs/roadmap.md",
                    "line": 5,
                    "snippet": "We plan to adopt ML-KEM-768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "tests",
                    "file": "tests/test_pq.py",
                    "line": 4,
                    "snippet": "ML-KEM-768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "vendored",
                    "file": "vendor/lib/kem.py",
                    "line": 4,
                    "snippet": "ML-KEM-768",
                },
                {
                    "rule": "pqc-present",
                    "category": "pqc-present",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "src",
                    "file": "kem.py",
                    "line": 9,
                    "snippet": "use_kem('ML-KEM-768')",
                },
                {
                    "rule": "tls-groups-pq",
                    "category": "key-exchange",
                    "severity": "INFO",
                    "confidence": "medium",
                    "path_type": "infra",
                    "file": "prod.conf",
                    "line": 3,
                    "snippet": "ssl_ecdh_curve X25519MLKEM768:X25519;",
                },
            ]
            doc = cbom.build_cbom(findings, d, 7)
            assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
            statuses = [
                (
                    a["evidence"]["occurrences"][0]["location"],
                    {p["name"]: p["value"] for p in a["properties"]}["pqc:migration_status"],
                )
                for a in assets
            ]
            self.assertEqual(statuses, [
                ("app.py", "needs-review"),
                ("nginx.conf", "needs-review"),
                ("docs/roadmap.md", "needs-review"),
                ("tests/test_pq.py", "needs-review"),
                ("vendor/lib/kem.py", "needs-review"),
                ("kem.py", "pqc"),
                ("prod.conf", "pqc"),
            ])

    def test_extract_lockfile_deps_respects_lockfiles_filter_and_reuses_preextracted(self):
        with tempfile.TemporaryDirectory() as d:
            kept_dir = os.path.join(d, "kept")
            ignored_dir = os.path.join(d, "ignored")
            os.makedirs(kept_dir)
            os.makedirs(ignored_dir)
            with open(os.path.join(kept_dir, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "packages": {"node_modules/jsonwebtoken": {"version": "9.0.2"}},
                }, fh)
            with open(os.path.join(ignored_dir, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "packages": {"node_modules/node-forge": {"version": "1.3.1"}},
                }, fh)
            with open(os.path.join(d, "not-a-lockfile.txt"), "w", encoding="utf-8") as fh:
                fh.write("ignored")

            with mock.patch("os.walk", side_effect=AssertionError("os.walk must not be called")):
                deps = cbom.extract_lockfile_deps(
                    d,
                    {".git", "skipme"},
                    lockfiles=[
                        "./kept/package-lock.json",
                        "kept/package-lock.json",
                        "../escape/package-lock.json",
                        os.path.join(d, "ignored", "package-lock.json"),
                        "skipme/package-lock.json",
                        "not-a-lockfile.txt",
                    ],
                )
            self.assertEqual([x["name"] for x in deps], ["jsonwebtoken"])

            with mock.patch.object(cbom, "extract_lockfile_deps", side_effect=AssertionError("must reuse lockfile_deps")):
                doc = cbom.build_cbom([], d, 1, lockfile_deps=deps)
            libs = [c for c in doc["components"] if c["type"] == "library"]
            self.assertEqual([c["name"] for c in libs], ["jsonwebtoken"])

            with mock.patch("os.walk", side_effect=AssertionError("os.walk must not be called")):
                doc2 = cbom.build_cbom([], d, 1, lockfiles=["kept/package-lock.json"])
            libs2 = [c for c in doc2["components"] if c["type"] == "library"]
            self.assertEqual([c["name"] for c in libs2], ["jsonwebtoken"])

            # Default behavior (lockfiles=None) still walks repo_root.
            all_deps = cbom.extract_lockfile_deps(d, {".git"})
            self.assertEqual(sorted(x["name"] for x in all_deps), ["jsonwebtoken", "node-forge"])

    def test_extracts_maven_pom_xml_and_blocks_dtd_entities(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pom.xml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
                    '  <groupId>io.jsonwebtoken</groupId>\n'
                    '  <artifactId>jjwt-parent</artifactId>\n'
                    '  <version>0.12.6</version>\n'
                    '  <properties>\n'
                    '    <bc.version>1.78.1</bc.version>\n'
                    '  </properties>\n'
                    '  <dependencyManagement>\n'
                    '    <dependencies>\n'
                    '      <dependency>\n'
                    '        <groupId>${project.groupId}</groupId>\n'
                    '        <artifactId>jjwt-api</artifactId>\n'
                    '        <version>${project.version}</version>\n'
                    '      </dependency>\n'
                    '    </dependencies>\n'
                    '  </dependencyManagement>\n'
                    '  <dependencies>\n'
                    '    <dependency>\n'
                    '      <groupId>org.bouncycastle</groupId>\n'
                    '      <artifactId>bcprov-jdk18on</artifactId>\n'
                    '      <version>${bc.version}</version>\n'
                    '    </dependency>\n'
                    '    <dependency>\n'
                    '      <groupId>com.auth0</groupId>\n'
                    '      <artifactId>java-jwt</artifactId>\n'
                    '      <version>4.4.0</version>\n'
                    '    </dependency>\n'
                    '    <dependency>\n'
                    '      <groupId>org.example</groupId>\n'
                    '      <artifactId>crypto-unresolved</artifactId>\n'
                    '      <version>${missing.version}</version>\n'
                    '    </dependency>\n'
                    '    <dependency>\n'
                    '      <groupId>org.slf4j</groupId>\n'
                    '      <artifactId>slf4j-api</artifactId>\n'
                    '      <version>2.0.9</version>\n'
                    '    </dependency>\n'
                    '  </dependencies>\n'
                    '</project>\n'
                )
            sub_xxe = os.path.join(d, "xxe")
            os.makedirs(sub_xxe)
            with open(os.path.join(sub_xxe, "pom.xml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '<?xml version="1.0"?>\n'
                    '<!DOCTYPE foo [<!ENTITY xxe "9.9.9">]>\n'
                    '<project><dependencies><dependency>'
                    '<groupId>com.auth0</groupId><artifactId>java-jwt</artifactId>'
                    '<version>&xxe;</version>'
                    '</dependency></dependencies></project>\n'
                )
            sub_entity = os.path.join(d, "entity")
            os.makedirs(sub_entity)
            with open(os.path.join(sub_entity, "pom.xml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '<!ENTITY bad SYSTEM "file:///etc/passwd">\n'
                    '<project><dependencies><dependency>'
                    '<groupId>com.auth0</groupId><artifactId>java-jwt</artifactId>'
                    '<version>1.0.0</version>'
                    '</dependency></dependencies></project>\n'
                )

            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_name = {x["name"]: x for x in deps}
            self.assertEqual(
                set(by_name),
                {"io.jsonwebtoken/jjwt-api", "org.bouncycastle/bcprov-jdk18on", "com.auth0/java-jwt"},
            )
            self.assertEqual(by_name["io.jsonwebtoken/jjwt-api"]["ecosystem"], "maven")
            self.assertEqual(by_name["io.jsonwebtoken/jjwt-api"]["version"], "0.12.6")
            self.assertEqual(
                by_name["io.jsonwebtoken/jjwt-api"]["purl"],
                "pkg:maven/io.jsonwebtoken/jjwt-api@0.12.6",
            )
            self.assertEqual(by_name["org.bouncycastle/bcprov-jdk18on"]["version"], "1.78.1")
            self.assertEqual(
                by_name["org.bouncycastle/bcprov-jdk18on"]["purl"],
                "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
            )
            self.assertEqual(by_name["com.auth0/java-jwt"]["version"], "4.4.0")
            self.assertEqual(by_name["com.auth0/java-jwt"]["lockfile"], "pom.xml")

            # Also works when passed via explicit lockfiles list.
            filtered = cbom.extract_lockfile_deps(d, {".git"}, lockfiles=["pom.xml"])
            self.assertEqual(len(filtered), 3)

    def test_cbom_occurrences_emit_primary_upgraded_line_first(self):
        with tempfile.TemporaryDirectory() as d:
            findings = [{
                "rule": "pqc-present",
                "category": "pqc-present",
                "severity": "INFO",
                "confidence": "medium",
                "path_type": "src",
                "file": "src/lib/jws_algorithms.ts",
                "line": 66,
                "lines": [64, 66, 70],
                "snippet": "ML-DSA-65",
            }]
            doc = cbom.build_cbom(findings, d, 1)
            asset = [c for c in doc["components"] if c["type"] == "cryptographic-asset"][0]
            self.assertEqual(
                [o["line"] for o in asset["evidence"]["occurrences"]],
                [66, 64, 70],
            )

    def test_usg_dec2026_primitives_and_pairing_lockfile_deps(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "Cargo.lock"), "w", encoding="utf-8") as fh:
                fh.write('[[package]]\nname = "blst"\nversion = "0.3.13"\n\n'
                         '[[package]]\nname = "ark-bn254"\nversion = "0.4.0"\n')
            findings = [
                {"rule": "pairing-ecc", "category": "key-exchange", "severity": "HIGH",
                 "confidence": "high", "path_type": "src", "file": "sig.rs", "line": 1},
                {"rule": "deprecated-dh", "category": "key-exchange", "severity": "HIGH",
                 "confidence": "high", "path_type": "infra", "file": "ipsec.conf", "line": 2},
                {"rule": "dsa-sign", "category": "signature", "severity": "HIGH",
                 "confidence": "high", "path_type": "src", "file": "Verify.java", "line": 3},
            ]
            doc = cbom.build_cbom(findings, d, 3)
            by_name = {c["name"]: c for c in doc["components"]}
            self.assertEqual(by_name["pairing-ecc"]["cryptoProperties"]["algorithmProperties"]["primitive"], "other")
            self.assertEqual(by_name["deprecated-dh"]["cryptoProperties"]["algorithmProperties"]["primitive"], "key-agree")
            self.assertEqual(by_name["dsa-sign"]["cryptoProperties"]["algorithmProperties"]["primitive"], "signature")
            self.assertIn("blst", by_name)
            self.assertIn("ark-bn254", by_name)
            for p in ("blst", "ark-bn254"):
                props = {x["name"]: x["value"] for x in by_name[p]["properties"]}
                self.assertEqual(props["pqc:pqc_status"], "classical_only")

    def test_extracts_nuget_gradle_and_swift_lockfiles(self):
        with tempfile.TemporaryDirectory() as d:
            # NuGet packages.lock.json (multi-TFM, direct, transitive, project skipped, non-crypto skipped)
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0"},
                            "jose-jwt": {"type": "Transitive", "resolved": "4.1.0"},
                            "Cryptography": {"type": "Direct", "resolved": "55.0.0"},
                            "Local.Crypto.Project": {"type": "Project", "resolved": "1.0.0"},
                            "Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.3"},
                        },
                        "net9.0": {
                            "BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0"},
                            "System.IdentityModel.Tokens.Jwt": {"type": "Transitive", "resolved": "8.0.1"},
                        },
                    },
                }, fh)

            # Gradle gradle.lockfile (comments, empty=, crypto, non-crypto)
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write(
                    "# This is a Gradle generated file for dependency locking.\n"
                    "org.bouncycastle:bcprov-jdk18on:1.78.1=compileClasspath,runtimeClasspath\n"
                    "com.nimbusds:nimbus-jose-jwt:9.40=runtimeClasspath\n"
                    "org.conscrypt:conscrypt-android:2.5.2=runtimeClasspath\n"
                    "org.apache.commons:commons-lang3:3.14.0=compileClasspath\n"
                    "empty=annotationProcessor\n"
                )

            # Swift Package.resolved v1, v2, and v3
            os.makedirs(os.path.join(d, "v1"))
            with open(os.path.join(d, "v1", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "object": {
                        "pins": [
                            {
                                "package": "swift-crypto",
                                "repositoryURL": "https://github.com/apple/swift-crypto.git",
                                "state": {"branch": None, "revision": "abc123", "version": "3.10.0"},
                            },
                            {
                                "package": "swift-argument-parser",
                                "repositoryURL": "https://github.com/apple/swift-argument-parser.git",
                                "state": {"revision": "def456", "version": "1.5.0"},
                            },
                        ]
                    },
                    "version": 1,
                }, fh)

            os.makedirs(os.path.join(d, "v2"))
            with open(os.path.join(d, "v2", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "pins": [
                        {
                            "identity": "cryptoswift",
                            "kind": "remoteSourceControl",
                            "location": "https://github.com/krzyzanowskim/CryptoSwift.git",
                            "state": {"revision": "111aaa", "version": "1.8.3"},
                        },
                        {
                            "identity": "liboqs",
                            "kind": "remoteSourceControl",
                            "location": "git@github.com:open-quantum-safe/liboqs.git",
                            "state": {"revision": "deadbeef1234", "version": None},
                        },
                    ],
                    "version": 2,
                }, fh)

            os.makedirs(os.path.join(d, "v3"))
            with open(os.path.join(d, "v3", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "originHash": "0123456789abcdef",
                    "pins": [
                        {
                            "identity": "local-crypto-kit",
                            "kind": "registry",
                            "location": "relative/path/only",
                            "state": {"version": "2.0.0"},
                        }
                    ],
                    "version": 3,
                }, fh)

            deps = cbom.extract_lockfile_deps(d, {".git"})
            by_purl = {x["purl"]: x for x in deps}

            # NuGet assertions
            self.assertEqual(by_purl["pkg:nuget/BouncyCastle.Cryptography@2.4.0"]["ecosystem"], "nuget")
            self.assertEqual(by_purl["pkg:nuget/BouncyCastle.Cryptography@2.4.0"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:nuget/jose-jwt@4.1.0"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:nuget/System.IdentityModel.Tokens.Jwt@8.0.1"]["pqc_status"], "check_version")
            # Cross-ecosystem guard: NuGet Cryptography must NOT be marked pqc_ready (that rule is PyPI-only).
            self.assertEqual(by_purl["pkg:nuget/Cryptography@55.0.0"]["pqc_status"], "check_version")
            self.assertNotIn("pkg:nuget/Local.Crypto.Project@1.0.0", by_purl)
            self.assertNotIn("pkg:nuget/Newtonsoft.Json@13.0.3", by_purl)
            self.assertEqual(
                sum(1 for x in deps if x["purl"] == "pkg:nuget/BouncyCastle.Cryptography@2.4.0"),
                1,
            )

            # Gradle assertions
            self.assertEqual(by_purl["pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:maven/com.nimbusds/nimbus-jose-jwt@9.40"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:maven/org.conscrypt/conscrypt-android@2.5.2"]["pqc_status"], "check_version")
            self.assertNotIn("pkg:maven/org.apache.commons/commons-lang3@3.14.0", by_purl)

            # Swift assertions
            self.assertEqual(by_purl["pkg:swift/github.com/apple/swift-crypto@3.10.0"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:swift/github.com/krzyzanowskim/CryptoSwift@1.8.3"]["pqc_status"], "check_version")
            self.assertEqual(by_purl["pkg:swift/github.com/open-quantum-safe/liboqs@deadbeef1234"]["pqc_status"], "pqc_ready")
            self.assertEqual(by_purl["pkg:swift/local-crypto-kit@2.0.0"]["pqc_status"], "check_version")
            self.assertNotIn("pkg:swift/github.com/apple/swift-argument-parser@1.5.0", by_purl)

    def test_malformed_and_oversized_nuget_gradle_swift_lockfiles_skipped_safely(self):
        with tempfile.TemporaryDirectory() as d:
            # Malformed JSON & wrong container types
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                fh.write("{not valid json")
            os.makedirs(os.path.join(d, "bad_containers"))
            with open(os.path.join(d, "bad_containers", "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "dependencies": {
                        "net8.0": {
                            "BouncyCastle.Cryptography": {"type": "Direct", "resolved": 123},
                            "jose-jwt": {"type": "Direct", "resolved": True},
                            "System.Security.Cryptography": "not-a-dict",
                            "bad name crypto": {"type": "Direct", "resolved": "1.0.0"},
                        },
                        "net9.0": ["not-a-dict"],
                    }
                }, fh)
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write(
                    "only:two=compileClasspath\n"
                    "../evil:crypto:1.0.0=runtimeClasspath\n"
                    "org.bouncycastle:bcprov-jdk18on:=runtimeClasspath\n"
                    "bad group:crypto-lib:1.0.0=runtimeClasspath\n"
                )
            with open(os.path.join(d, "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({"pins": "not-a-list", "version": 2}, fh)
            os.makedirs(os.path.join(d, "bad_v1"))
            with open(os.path.join(d, "bad_v1", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({"object": [], "version": 1}, fh)
            os.makedirs(os.path.join(d, "bad_pin"))
            with open(os.path.join(d, "bad_pin", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "pins": [
                        {"identity": "swift-crypto", "location": "https://github.com/apple/swift-crypto.git", "state": None},
                        {"identity": "swift-crypto", "location": "https://github.com/apple/swift-crypto.git", "state": {}},
                        {"identity": "swift-crypto", "location": "https://github.com/apple/swift-crypto.git", "state": {"version": "1 2"}},
                    ],
                    "version": 2,
                }, fh)

            self.assertEqual(cbom.extract_lockfile_deps(d, {".git"}), [])

        # Oversized lockfiles (> MAX_BYTES) are skipped safely.
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({"dependencies": {"net8.0": {"jose-jwt": {"type": "Direct", "resolved": "4.1.0"}}}}, fh)
            with mock.patch.object(cbom, "MAX_BYTES", 16):
                self.assertEqual(cbom.extract_lockfile_deps(d, {".git"}), [])

    def test_cli_cbom_collects_nuget_gradle_swift_via_filtered_walk(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".pqcignore"), "w", encoding="utf-8") as fh:
                fh.write("ignored/ # test fixture exclusion\n")
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "version": 1,
                    "dependencies": {
                        "net8.0": {"BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0"}}
                    },
                }, fh)
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write("org.bouncycastle:bcprov-jdk18on:1.78.1=runtimeClasspath\n")
            with open(os.path.join(d, "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "pins": [{
                        "identity": "swift-crypto",
                        "location": "https://github.com/apple/swift-crypto.git",
                        "state": {"version": "3.10.0"},
                    }],
                    "version": 2,
                }, fh)
            os.makedirs(os.path.join(d, "ignored"))
            with open(os.path.join(d, "ignored", "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "version": 1,
                    "dependencies": {
                        "net8.0": {"jose-jwt": {"type": "Direct", "resolved": "4.1.0"}}
                    },
                }, fh)

            r1 = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--cbom"],
                capture_output=True, text=True, timeout=30,
            )
            r2 = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--cbom"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["bomFormat"], "CycloneDX")
            self.assertEqual(doc["specVersion"], "1.6")
            crypto_assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
            self.assertEqual(crypto_assets, [])
            purls = {c["purl"] for c in doc["components"] if c["type"] == "library"}
            self.assertEqual(
                purls,
                {
                    "pkg:nuget/BouncyCastle.Cryptography@2.4.0",
                    "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
                    "pkg:swift/github.com/apple/swift-crypto@3.10.0",
                },
            )

    def test_rejects_malformed_purl_characters_in_nuget_gradle_swift(self):
        bad_values = [
            "1.0/2",
            "1.0?q=1",
            "1.0#frag",
            "1.0@extra",
            "1.0\x00",
            "1.0\x1f",
            "1.0\x7f",
        ]
        bad_identities = [
            "crypto/pkg",
            "crypto?x=1",
            "crypto#frag",
            "crypto@1",
            "crypto\x00",
            "crypto\x1f",
            "crypto\x7f",
            ".",
            "..",
        ]
        with tempfile.TemporaryDirectory() as d:
            # NuGet: reject malformed versions and package names; keep valid semver with - and +.
            nuget_pkgs = {
                "BouncyCastle.Cryptography": {"type": "Direct", "resolved": "2.4.0-rc.1+build.42"},
            }
            for idx, bad_ver in enumerate(bad_values):
                nuget_pkgs[f"jose-jwt-{idx}"] = {"type": "Direct", "resolved": bad_ver}
            for bad_name in ("crypto/evil", "crypto?x", "crypto#f", "crypto@1", "crypto\x00"):
                nuget_pkgs[bad_name] = {"type": "Direct", "resolved": "1.0.0"}
            with open(os.path.join(d, "packages.lock.json"), "w", encoding="utf-8") as fh:
                json.dump({"version": 1, "dependencies": {"net8.0": nuget_pkgs}}, fh)

            # Gradle: reject malformed versions and coordinates; keep valid semver with - and +.
            gradle_lines = [
                "org.bouncycastle:bcprov-jdk18on:1.78.1-rc.1+build.2=runtimeClasspath",
            ]
            for bad_ver in bad_values:
                gradle_lines.append(f"com.nimbusds:nimbus-jose-jwt:{bad_ver}=runtimeClasspath")
            for bad_coord in ("org.crypto/bad:lib", "org.crypto:lib?x", "org.crypto:lib#h", "org.crypto:lib@a", "org.crypto:lib\x7f"):
                gradle_lines.append(f"{bad_coord}:1.0.0=runtimeClasspath")
            with open(os.path.join(d, "gradle.lockfile"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(gradle_lines) + "\n")

            # Swift v2: reject malformed fallback_identity, state.version, and state.revision.
            v2_pins = [
                {
                    "identity": "local-crypto-kit",
                    "kind": "registry",
                    "location": "relative/path/only",
                    "state": {"version": "3.10.0-rc.1+build.9"},
                },
            ]
            for bad_ident in bad_identities:
                v2_pins.append({
                    "identity": bad_ident,
                    "location": "not-a-url",
                    "state": {"version": "1.0.0"},
                })
            for bad_ver in bad_values:
                v2_pins.append({
                    "identity": "swift-crypto",
                    "location": "https://github.com/apple/swift-crypto.git",
                    "state": {"version": bad_ver},
                })
                v2_pins.append({
                    "identity": "swift-crypto",
                    "location": "https://github.com/apple/swift-crypto.git",
                    "state": {"revision": bad_ver},
                })
            with open(os.path.join(d, "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({"pins": v2_pins, "version": 2}, fh)

            # Swift v1: reject malformed package fallback identity when repositoryURL is not a URL.
            os.makedirs(os.path.join(d, "v1"))
            with open(os.path.join(d, "v1", "Package.resolved"), "w", encoding="utf-8") as fh:
                json.dump({
                    "object": {
                        "pins": [
                            {
                                "package": bad_ident,
                                "repositoryURL": "not-a-url",
                                "state": {"version": "1.0.0"},
                            }
                            for bad_ident in bad_identities
                        ]
                    },
                    "version": 1,
                }, fh)

            deps = cbom.extract_lockfile_deps(d, {".git"})
            purls = {x["purl"] for x in deps}
            self.assertEqual(
                purls,
                {
                    "pkg:nuget/BouncyCastle.Cryptography@2.4.0-rc.1+build.42",
                    "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1-rc.1+build.2",
                    "pkg:swift/local-crypto-kit@3.10.0-rc.1+build.9",
                },
            )


if __name__ == "__main__":
    unittest.main()
