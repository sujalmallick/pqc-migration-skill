import json
import os
import subprocess
import sys
import csv
import io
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

    def test_inventory_outputs_share_default_skipped_directories(self):
        with tempfile.TemporaryDirectory() as d:
            for index, subdir in enumerate(("src", "nested/dist", "build", ".pytest_cache"), 1):
                folder = os.path.join(d, subdir)
                os.makedirs(folder)
                with open(os.path.join(folder, "app.js"), "w", encoding="utf-8") as fh:
                    fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")
                with open(os.path.join(folder, "package-lock.json"), "w", encoding="utf-8") as fh:
                    json.dump({
                        "lockfileVersion": 3,
                        "packages": {"node_modules/jsonwebtoken": {"version": f"9.0.{index}"}},
                    }, fh)

            scan = self._run(d, "--json")
            self.assertEqual(scan.returncode, 0, scan.stderr)
            self.assertEqual({f["file"] for f in json.loads(scan.stdout)["findings"]}, {"src/app.js"})

            bom = self._run(d, "--cbom")
            self.assertEqual(bom.returncode, 0, bom.stderr)
            libraries = [c for c in json.loads(bom.stdout)["components"] if c["type"] == "library"]
            self.assertEqual([c["purl"] for c in libraries], ["pkg:npm/jsonwebtoken@9.0.1"])
            properties = {p["name"]: p["value"] for p in libraries[0]["properties"]}
            self.assertEqual(properties["pqc:lockfile"], "src/package-lock.json")

            graph = self._run(d, "--graph")
            self.assertEqual(graph.returncode, 0, graph.stderr)
            nodes = json.loads(graph.stdout)["nodes"]
            self.assertEqual([n["label"] for n in nodes if n["kind"] == "lockfile"], ["src/package-lock.json"])
            self.assertEqual([n["id"] for n in nodes if n["kind"] == "library"], ["lib:npm:jsonwebtoken@9.0.1"])

    def test_skips_coverage_and_framework_cache_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            samples = {
                "coverage/lcov-report/app.js.html": "jwt.sign(p, k, { algorithm: 'RS256' });\n",
                "htmlcov/auth_py.html": "rsa.generate_private_key(65537, 2048)\n",
                ".nuxt/app.js": "jwt.sign(p, k, { algorithm: 'RS256' });\n",
                ".svelte-kit/output/server.js": "jwt.sign(p, k, { algorithm: 'RS256' });\n",
                ".turbo/cache/build.js": "jwt.sign(p, k, { algorithm: 'RS256' });\n",
                "src/app.py": "rsa.generate_private_key(65537, 2048)\n",
            }
            for rel, content in samples.items():
                path = os.path.join(d, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertEqual(data["files_scanned"], 1)
            self.assertEqual({f["file"] for f in data["findings"]}, {"src/app.py"})

    def test_fail_on_accepts_lowercase_and_mixed_case(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")
            with open(os.path.join(d, "b.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_protocols TLSv1.2;\n")

            self.assertEqual(self._run(d, "--fail-on", "high").returncode, 1)
            self.assertEqual(self._run(d, "--fail-on", "Medium").returncode, 1)
            r_hi_exc = self._run(d, "--exclude", "b.conf", "--fail-on", "high")
            self.assertEqual(r_hi_exc.returncode, 0)
            r_med_exc = self._run(d, "--exclude", "b.conf", "--fail-on", "medium")
            self.assertEqual(r_med_exc.returncode, 1)

    def test_fail_on_rejects_unknown_value(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")

            r_bad = self._run(d, "--fail-on", "critical")
            self.assertEqual(r_bad.returncode, 2)
            self.assertIn("invalid choice", r_bad.stderr)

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

    def test_exclude_trailing_slash_directory(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "fixtures"))
            with open(os.path.join(d, "fixtures", "a.py"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' })\n")
            with open(os.path.join(d, "keep.py"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' })\n")

            r = self._run(d, "--exclude", "fixtures/", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            files = {f["file"] for f in json.loads(r.stdout)["findings"]}
            self.assertEqual(files, {"keep.py"})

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

    def test_utf8_bom_dockerfile_and_pqcignore(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "Dockerfile"), "w", encoding="utf-8-sig") as fh:
                fh.write("FROM node:18-alpine\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            self.assertTrue(
                any(f["file"] == "Dockerfile" and f["rule"] == "old-runtime" for f in findings)
            )

    def test_utf8_bom_pqcignore_suppresses_rule(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ignored.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            with open(os.path.join(d, "keep.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            with open(os.path.join(d, ".pqcignore"), "w", encoding="utf-8-sig") as fh:
                fh.write("ignored.py # test reason\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            files = {f["file"] for f in json.loads(r.stdout)["findings"]}
            self.assertEqual(files, {"keep.py"})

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

    def test_go_tls13_comment_does_not_downgrade_tls12_finding(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "go12.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "package p\n"
                    'import "crypto/tls"\n'
                    "var cfg = &tls.Config{\n"
                    "    MinVersion: tls.VersionTLS12,\n"
                    "    // TODO: VersionTLS13\n"
                    "}\n"
                )

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            tls_findings = [
                f for f in findings
                if f["rule"] == "tls-protocols" and f["file"] == "go12.go"
            ]
            self.assertTrue(tls_findings, findings)
            self.assertNotEqual(tls_findings[0]["severity"], "INFO")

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

    def test_skips_generated_full_report_and_still_scans_source(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")
            report = self._run(d, "--full")
            self.assertEqual(report.returncode, 0, report.stderr)
            with open(os.path.join(d, "pqc-report-full.md"), "w", encoding="utf-8") as fh:
                fh.write(report.stdout)

            result = self._run(d, "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual({f["file"] for f in data["findings"]}, {"a.js"})
            self.assertEqual(data["files_scanned"], 1)

    def test_skips_long_lines_and_binary_files(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "long.py"), "w", encoding="utf-8") as fh:
                fh.write("RSA " + ("A" * 2500) + "\n")
            with open(os.path.join(d, "bin.dat"), "wb") as fh:
                fh.write(b"\x00\x01\x02RSA.generate(2048)\n")
            with open(os.path.join(d, "ok.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertEqual({f["file"] for f in data["findings"]}, {"ok.py"})
            self.assertIn("long.py", data["skipped_long_lines"]["files"])
            self.assertEqual(data["skipped"], {"long_lines": 1, "utf16_or_binary": 1})

    def test_skips_symlinks_and_loops(self):
        with tempfile.TemporaryDirectory() as outer:
            outside = os.path.join(outer, "outside.py")
            with open(outside, "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            repo = os.path.join(outer, "repo")
            os.makedirs(repo)
            try:
                os.symlink(outside, os.path.join(repo, "escape.py"))
                os.symlink(repo, os.path.join(repo, "loop_dir"))
            except OSError:
                self.skipTest("Symlink creation requires elevated privileges on this OS")

            r = self._run(repo, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertEqual(data["files_scanned"], 0)
            self.assertEqual(data["findings"], [])
            self.assertEqual(data["skipped"], {"symlink": 2})

    def test_reports_oversized_utf16_and_not_checked_summary(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "appsettings.json"), "wb") as fh:
                fh.write('{"Jwt": {"Alg": "RS256"}}\n'.encode("utf-16"))
            with open(os.path.join(d, "big.py"), "wb") as fh:
                fh.write(b"# " + b"x" * (1024 * 1024 + 64) + b"\n")

            r_json = self._run(d, "--json")
            self.assertEqual(r_json.returncode, 0, r_json.stderr)
            data = json.loads(r_json.stdout)
            self.assertEqual({f["file"] for f in data["findings"]}, {"appsettings.json"})
            self.assertEqual(data["skipped"], {"oversized": 1})

            r_sum = self._run(d)
            self.assertEqual(r_sum.returncode, 0, r_sum.stderr)
            self.assertIn("NOT CHECKED: Skipped 1 item(s) (oversized: 1).", r_sum.stdout)

            r_full = self._run(d, "--full")
            self.assertEqual(r_full.returncode, 0, r_full.stderr)
            self.assertIn("## Not checked (skipped inputs): 1 item(s)", r_full.stdout)

        with tempfile.TemporaryDirectory() as clean:
            with open(os.path.join(clean, "ok.py"), "w", encoding="utf-8") as fh:
                fh.write("print('hello')\n")
            c_json = self._run(clean, "--json")
            self.assertEqual(c_json.returncode, 0, c_json.stderr)
            self.assertNotIn("skipped", json.loads(c_json.stdout))
            c_sum = self._run(clean)
            self.assertEqual(c_sum.returncode, 0, c_sum.stderr)
            self.assertNotIn("NOT CHECKED:", c_sum.stdout)

    def test_classify_path_test_file_conventions(self):
        with tempfile.TemporaryDirectory() as d:
            test_files = [
                "auth_test.py",
                "Button.test.tsx",
                "Button.spec.tsx",
                "AuthTest.java",
                "CryptoTests.cs",
                "jose-util.t",
            ]
            for fn in test_files:
                with open(os.path.join(d, fn), "w", encoding="utf-8") as fh:
                    fh.write("RS256\n")
            with open(os.path.join(d, "contest.java"), "w", encoding="utf-8") as fh:
                fh.write("RS256\n")
            with open(os.path.join(d, "app.ts"), "w", encoding="utf-8") as fh:
                fh.write("RS256\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {f["file"]: f["path_type"] for f in json.loads(r.stdout)["findings"]}
            for fn in test_files:
                self.assertEqual(by_file[fn], "tests", fn)
            self.assertEqual(by_file["contest.java"], "src")
            self.assertEqual(by_file["app.ts"], "src")

    def test_classify_path_mocks_dir_is_tests(self):
        with tempfile.TemporaryDirectory() as d:
            mock_files = ["__mocks__/crypto.js", "src/__mocks__/auth.ts"]
            for rel in mock_files + ["src/auth.ts"]:
                path = os.path.join(d, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("RS256\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {f["file"].replace("\\", "/"): f["path_type"] for f in json.loads(r.stdout)["findings"]}
            for rel in mock_files:
                self.assertEqual(by_file[rel], "tests", rel)
            self.assertEqual(by_file["src/auth.ts"], "src")

    def test_classify_path_e2e_and_fixtures_are_tests(self):
        with tempfile.TemporaryDirectory() as d:
            test_files = ["e2e/auth.ts", "src/__fixtures__/cert.pem"]
            for rel in test_files + ["src/auth.ts"]:
                path = os.path.join(d, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("RS256\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {f["file"].replace("\\", "/"): f["path_type"] for f in json.loads(r.stdout)["findings"]}
            for rel in test_files:
                self.assertEqual(by_file[rel], "tests", rel)
            self.assertEqual(by_file["src/auth.ts"], "src")

    def test_classify_path_cypress_and_snapshots_are_tests(self):
        with tempfile.TemporaryDirectory() as d:
            test_files = [
                "cypress/e2e/login.cy.ts",
                "src/__snapshots__/jwt.snap",
                "login.cy.js",
                "login.cy.jsx",
                "login.cy.tsx",
            ]
            for rel in test_files + ["src/crypto/login.ts"]:
                path = os.path.join(d, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("RS256\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {f["file"].replace("\\", "/"): f["path_type"] for f in json.loads(r.stdout)["findings"]}
            for rel in test_files:
                self.assertEqual(by_file[rel], "tests", rel)
            self.assertEqual(by_file["src/crypto/login.ts"], "src")

    def test_baseline_ratchet_mode_and_abuse_cases(self):
        with tempfile.TemporaryDirectory() as d:
            baseline_path = os.path.join(d, "pqc-baseline.json")
            with open(os.path.join(d, "legacy.py"), "w", encoding="utf-8") as fh:
                fh.write("JWT_SECRET='super-secret-value' # RS256\n")

            r_write = self._run(d, "--write-baseline", baseline_path, "--json")
            self.assertEqual(r_write.returncode, 0, r_write.stderr)
            with open(baseline_path, encoding="utf-8") as fh:
                raw_baseline = fh.read()
            self.assertNotIn("super-secret-value", raw_baseline)
            bdata = json.loads(raw_baseline)
            self.assertEqual(bdata["baseline_version"], 1)
            self.assertEqual(len(bdata["fingerprints"]), 1)

            r_base = self._run(d, "--baseline", baseline_path, "--fail-on", "MEDIUM", "--json")
            self.assertEqual(r_base.returncode, 0, r_base.stderr)
            self.assertEqual(json.loads(r_base.stdout)["findings"], [])

            with open(os.path.join(d, "new.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            r_new = self._run(d, "--baseline", baseline_path, "--fail-on", "MEDIUM", "--json")
            self.assertEqual(r_new.returncode, 1)
            new_files = {f["file"] for f in json.loads(r_new.stdout)["findings"]}
            self.assertEqual(new_files, {"new.py"})

            # Both --baseline and --write-baseline together -> usage error
            r_both = self._run(d, "--baseline", baseline_path, "--write-baseline", baseline_path)
            self.assertEqual(r_both.returncode, 2)

            # Corrupt / missing baseline -> exit 2
            bad_path = os.path.join(d, "bad.json")
            with open(bad_path, "w", encoding="utf-8") as fh:
                fh.write("{not valid json")
            self.assertEqual(self._run(d, "--baseline", bad_path).returncode, 2)
            self.assertEqual(self._run(d, "--baseline", os.path.join(d, "missing.json")).returncode, 2)

    def test_out_writers_handle_oserror_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            blocker = os.path.join(d, "blocker")
            with open(blocker, "w", encoding="utf-8") as fh:
                fh.write("not a directory\n")
            blocked_path = os.path.join(blocker, "report.out")
            for flag in ("--json-out", "--sarif-out", "--cbom-out", "--graph-out"):
                r = self._run(d, flag, blocked_path)
                self.assertEqual(r.returncode, 2, f"{flag} failed: {r.stderr}")
                self.assertIn("error:", r.stderr, flag)
                self.assertNotIn("Traceback", r.stderr, flag)

    def test_diff_mode_and_ref_validation(self):
        with tempfile.TemporaryDirectory() as d:
            for bad_ref in ("--help", "-n", "main;id", "main branch", "HEAD\n"):
                r_bad = self._run(d, "--diff", bad_ref)
                self.assertEqual(r_bad.returncode, 2, f"expected exit 2 for {bad_ref!r}")

            subprocess.run(["git", "init", d], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "config", "user.email", "test@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "config", "user.name", "Test User"], check=True, capture_output=True)
            with open(os.path.join(d, "old.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            subprocess.run(["git", "-C", d, "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "commit", "-m", "base"], check=True, capture_output=True)
            base_sha = subprocess.run(
                ["git", "-C", d, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()

            with open(os.path.join(d, "changed.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            subprocess.run(["git", "-C", d, "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "commit", "-m", "change"], check=True, capture_output=True)

            r_diff = self._run(d, "--diff", base_sha, "--json")
            self.assertEqual(r_diff.returncode, 0, r_diff.stderr)
            data = json.loads(r_diff.stdout)
            self.assertEqual({f["file"] for f in data["findings"]}, {"changed.py"})


    def test_modern_lockfiles_are_skipped_but_manifests_are_scanned(self):
        lock_files = [
            "bun.lock",
            "Podfile.lock",
            "Package.resolved",
            "pubspec.lock",
            "mix.lock",
        ]
        manifest_files = [
            "package.json",
            "Podfile",
            "Package.swift",
            "pubspec.yaml",
            "mix.exs",
        ]

        with tempfile.TemporaryDirectory() as d:
            for fn in lock_files + manifest_files:
                with open(os.path.join(d, fn), "w", encoding="utf-8") as fh:
                    fh.write("RS256\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            scanned_files = {f["file"] for f in data["findings"]}
            self.assertEqual(data["files_scanned"], len(manifest_files))
            self.assertTrue(all(fn not in scanned_files for fn in lock_files))
            self.assertEqual(scanned_files, set(manifest_files))

    def test_baseline_detects_new_finding_in_already_flagged_file(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "app.py")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            baseline = os.path.join(d, "baseline.json")
            r1 = self._run(d, "--write-baseline", baseline, "--json")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = self._run(d, "--baseline", baseline, "--json")
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(json.loads(r2.stdout)["findings"], [])

            with open(src, "a", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 4096)\n")
            r3 = self._run(d, "--baseline", baseline, "--json")
            self.assertEqual(r3.returncode, 0, r3.stderr)
            findings = json.loads(r3.stdout)["findings"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["count"], 2)

    def test_diff_mode_in_git_subdirectory(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "init", "-b", "main", d], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "config", "user.name", "Test"], check=True, capture_output=True)
            sub = os.path.join(d, "services", "api")
            os.makedirs(sub, exist_ok=True)
            with open(os.path.join(sub, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("init\n")
            subprocess.run(["git", "-C", d, "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "commit", "-m", "init"], check=True, capture_output=True)

            subprocess.run(["git", "-C", d, "checkout", "-b", "feat"], check=True, capture_output=True)
            with open(os.path.join(sub, "keys.py"), "w", encoding="utf-8") as fh:
                fh.write("rsa.generate_private_key(65537, 2048)\n")
            subprocess.run(["git", "-C", d, "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "commit", "-m", "add keys"], check=True, capture_output=True)

            r = self._run(sub, "--diff", "main", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertEqual(data["files_scanned"], 1)
            self.assertEqual({f["file"] for f in data["findings"]}, {"keys.py"})

    def test_sniffler_test_map_classified_as_tests(self):
        import scan_repo
        self.assertEqual(scan_repo.classify_path(".sniffler/test-map.json"), "tests")
        self.assertEqual(scan_repo.classify_path("meta/test-map.json"), "tests")

    def test_pq_comment_does_not_suppress_ecc_keygen_or_nginx_tls_groups(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "keys.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "// TODO: consider X25519MLKEM768 for TLS\n"
                    "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n"
                )
            with open(os.path.join(d, "nginx_comment.conf"), "w", encoding="utf-8") as fh:
                fh.write(
                    "server {\n"
                    "    ssl_ecdh_curve prime256v1; # TODO: X25519MLKEM768\n"
                    "}\n"
                    "server {\n"
                    "    ssl_ecdh_curve prime256v1;#X25519MLKEM768\n"
                    "}\n"
                )
            with open(os.path.join(d, "nginx_blocks.conf"), "w", encoding="utf-8") as fh:
                fh.write(
                    "server {\n"
                    "    ssl_ecdh_curve X25519MLKEM768:X25519;\n"
                    "}\n"
                    "server {\n"
                    "    ssl_ecdh_curve prime256v1;\n"
                    "}\n"
                )
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            by_rf = {(f["rule"], f["file"]): f for f in findings}
            self.assertIn(("ecc-keygen", "keys.go"), by_rf)
            self.assertEqual(by_rf[("ecc-keygen", "keys.go")]["severity"], "MEDIUM")
            self.assertIn(("tls-groups", "nginx_comment.conf"), by_rf)
            self.assertEqual(by_rf[("tls-groups", "nginx_comment.conf")]["severity"], "HIGH")
            self.assertNotIn(("tls-groups-pq", "nginx_comment.conf"), by_rf)
            self.assertIn(("tls-groups", "nginx_blocks.conf"), by_rf)
            self.assertEqual(by_rf[("tls-groups", "nginx_blocks.conf")]["severity"], "HIGH")
            self.assertIn(("tls-groups-pq", "nginx_blocks.conf"), by_rf)

    def test_underscore_pqc_names_are_detected(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pqc.rs"), "w", encoding="utf-8") as fh:
                fh.write(
                    "use aws_lc_rs::kem::ML_KEM_768;\n"
                    "let a = ML_DSA_65;\n"
                    "let b = SLH_DSA_SHA2_128F;\n"
                )

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]

            self.assertIn("pqc-present", {f["rule"] for f in findings})
            self.assertNotIn("kex-ecdh", {f["rule"] for f in findings})

    def test_nginx_classical_first_does_not_count_as_pq_good(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "nginx.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_ecdh_curve X25519:P-256:X25519MLKEM768;\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            rules = {f["rule"] for f in findings}

            self.assertIn("tls-groups", rules)
            self.assertNotIn("tls-groups-pq", rules)

    def test_baseline_detects_swapped_second_finding_same_count(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "app.py")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write(
                    "a = rsa.generate_private_key(65537, 2048)\n"
                    "b = rsa.generate_private_key(65537, 2048)\n"
                )
            baseline = os.path.join(d, "baseline.json")
            r1 = self._run(d, "--write-baseline", baseline, "--json")
            self.assertEqual(r1.returncode, 0, r1.stderr)

            with open(src, "w", encoding="utf-8") as fh:
                fh.write(
                    "a = rsa.generate_private_key(65537, 2048)\n"
                    "b = rsa.generate_private_key(65537, 4096)\n"
                )
            r2 = self._run(d, "--baseline", baseline, "--json")
            self.assertEqual(r2.returncode, 0, r2.stderr)
            findings = json.loads(r2.stdout)["findings"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["count"], 2)

    def test_backup_upload_note_distinguishes_encryption_cue(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "plain.sh"), "w", encoding="utf-8") as fh:
                fh.write("pg_dump db | zstd > dump.sql.zst\n")
            with open(os.path.join(d, "enc.sh"), "w", encoding="utf-8") as fh:
                fh.write("aws s3 cp dump.sql.zst s3://bucket/ --sse aws:kms\n")
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {f["file"]: f for f in json.loads(r.stdout)["findings"] if f["rule"] == "backup-upload"}
            self.assertIn("no encryption cue detected", by_file["plain.sh"]["note"])
            self.assertIn("encryption cue detected", by_file["enc.sh"]["note"])
            self.assertNotIn("no encryption cue", by_file["enc.sh"]["note"])

    def test_p1_redaction_and_ed25519_key_files(self):
        import scan_repo
        self.assertEqual(scan_repo.redact_secrets('password := "supersecret123"'), "password := [REDACTED]")
        self.assertEqual(scan_repo.redact_secrets('password := [REDACTED]'), "password := [REDACTED]")
        self.assertEqual(scan_repo.redact_secrets('{"api_key": "sk_live_987654321"}'), '{"api_key": [REDACTED]}')
        self.assertEqual(scan_repo.redact_secrets('pass="my secret phrase"'), "pass=[REDACTED]")
        self.assertEqual(scan_repo.redact_secrets('passphrase="correct horse battery staple"'), "passphrase=[REDACTED]")
        self.assertEqual(scan_repo.redact_secrets('DB_PASS="hunter2"'), "DB_PASS=[REDACTED]")
        self.assertIn("[content hidden]", scan_repo.redact_secrets("-----BEGIN ED25519 PRIVATE KEY----- abc"))
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "id_ed25519"), "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN ED25519 PRIVATE KEY-----\n")
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("key-files", {f["rule"] for f in json.loads(r.stdout)["findings"]})

    def test_redacts_cloud_keys_and_url_credentials(self):
        import scan_repo
        cases = (
            (
                "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "export AWS_SECRET_ACCESS_KEY=[REDACTED]",
            ),
            ("AZURE_STORAGE_KEY=abc123def456==", "AZURE_STORAGE_KEY=[REDACTED]"),
            ('{"aws_secret_access_key": "wJalrSecret"}', '{"aws_secret_access_key": [REDACTED]}'),
            ('secret_access_key := "wJalrSecret"', "secret_access_key := [REDACTED]"),
            ("MY_ACCESS_KEY=abc123", "MY_ACCESS_KEY=[REDACTED]"),
            ("APP_SECRET_KEY=xyz789", "APP_SECRET_KEY=[REDACTED]"),
            (
                "DATABASE_URL=postgres://user:supersecret@db.local/app",
                "DATABASE_URL=postgres://user:[REDACTED]@db.local/app",
            ),
            (
                "https://user:pass123@example.com/repo.git",
                "https://user:[REDACTED]@example.com/repo.git",
            ),
            (
                "redis://:mysecret@cache.internal:6379/0",
                "redis://:[REDACTED]@cache.internal:6379/0",
            ),
            (
                "postgres://user:pass=with=eq@db.local/app",
                "postgres://user:[REDACTED]@db.local/app",
            ),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(scan_repo.redact_secrets(raw), expected)

        unchanged = (
            'token := req.Header.Get("Authorization")',
            'access_key := os.Getenv("AWS_ACCESS_KEY")',
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            "https://git@github.com/org/repo.git",
            "https://example.com/user:name@domain",
            "http://localhost:8080/foo@bar",
            "mailto:user@example.com",
            "postgres://user:[REDACTED]@db.local/app",
        )
        for line in unchanged:
            with self.subTest(unchanged=line):
                self.assertEqual(scan_repo.redact_secrets(line), line)

    def test_redacts_suffixed_escaped_basic_cli_camel_and_at_url(self):
        import scan_repo
        cases = (
            ('API_KEY_PROD = "sk-live-supersecret123"', "API_KEY_PROD = [REDACTED]"),
            ('DB_PASSWORD_HASH = "hunter2supersecret"', "DB_PASSWORD_HASH = [REDACTED]"),
            ('JWT_SECRET_V2 = "my_jwt_secret_value"', "JWT_SECRET_V2 = [REDACTED]"),
            ('OAUTH_TOKEN_VALUE = "tok_abcdef123456"', "OAUTH_TOKEN_VALUE = [REDACTED]"),
            ('PRIVATE_KEY_PEM = "rawsecretkeymaterial"', "PRIVATE_KEY_PEM = [REDACTED]"),
            (r'API_KEY="abc\"def_LEAKED_REST"', "API_KEY=[REDACTED]"),
            ('apiKey = "sk-test-12345"', "apiKey = [REDACTED]"),
            ('curl -H "Authorization: Basic dXNlcjpwYXNzd29yZA=="', 'curl -H "Authorization: Basic [REDACTED]"'),
            ('curl -H "Authorization: bearer eyJhbGciOiJIUzI1NiJ9.abcdef"', 'curl -H "Authorization: bearer [REDACTED]"'),
            ('{"jsonwebtoken": "eyJhbGciOiJSUzI1NiJ9.abcdef"}', '{"jsonwebtoken": [REDACTED]}'),
            ("gpg --passphrase mysecretpass --encrypt file.txt", "gpg --passphrase [REDACTED] --encrypt file.txt"),
            ("openssl genrsa -passout env:MY_SECRET_VAR 2048", "openssl genrsa -passout [REDACTED] 2048"),
            (
                "postgres://admin:p@ssword123@db.internal:5432/app",
                "postgres://admin:[REDACTED]@db.internal:5432/app",
            ),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(scan_repo.redact_secrets(raw), expected)

        unchanged = (
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            "MAX_TOKENS = 4096",
            '"jsonwebtoken": "^9.0.0",',
            '"jsonwebtoken": "~8.5.1"',
            "Bearer token is passed in header",
            'token := req.Header.Get("Authorization")',
            "https://git@github.com/org/repo.git",
            "https://example.com/user:name@domain",
            "postgres://admin:[REDACTED]@db.internal:5432/app",
        )
        for line in unchanged:
            with self.subTest(unchanged=line):
                self.assertEqual(scan_repo.redact_secrets(line), line)

    def test_classify_config_source_and_json_field(self):
        import scan_repo
        cases = (
            ("nginx.conf", "ssl_ecdh_curve X25519:P-256;", "tls-groups", "config"),
            ("deploy/values.yaml", "tls: TLSv1.2", "tls-protocols", "config"),
            ("Dockerfile", "FROM node:18-alpine", "old-runtime", "config"),
            ("src/jwt.js", 'const alg = process.env.JWT_ALG || "RS256";', "jwt-sig", "config"),
            ("src/auth.py", 'alg = os.getenv("JWT_ALG")', "jwt-sig", "config"),
            ("src/cfg.go", 'curve := viper.GetString("tls.curve")', "tls-groups", "config"),
            ("src/jwt.js", 'jwt.sign(payload, key, { algorithm: "RS256" })', "jwt-sig", "hardcoded"),
            ("src/app.go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)", "rsa-keygen", "hardcoded"),
            ("agessh/agessh.go", "ourPublicKey, err := curve25519.X25519(ephemeral, curve25519.Basepoint)", "kex-ecdh", "hardcoded"),
            ("src/tls.go", "MinVersion: tls.VersionTLS12, // overridable via env", "tls-protocols", "hardcoded"),
            ("src/kex.py", "k = rsa.generate_private_key(65537, settings.KEY_SIZE)", "rsa-keygen", "hardcoded"),
            ("scripts/gen.sh", "openssl genrsa -out key.pem 2048", "rsa-keygen", "hardcoded"),
            ("package.json", '"jsonwebtoken": "^9.0.0"', "crypto-libs", "unknown"),
            ("Cargo.toml", 'ring = "0.17"', "crypto-libs", "unknown"),
            ("src/kex.py", "kex = configured_group()", "kex-ecdh", "unknown"),
            ("README.md", 'Example: jwt.sign(payload, key, { algorithm: "RS256" })', "jwt-sig", "unknown"),
        )
        for rel, snippet, rule, expected in cases:
            with self.subTest(rel=rel, rule=rule, snippet=snippet):
                self.assertEqual(scan_repo.classify_config_source(rel, snippet, rule), expected)

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "nginx.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_ecdh_curve X25519:P-256;\n")
            with open(os.path.join(d, "app.go"), "w", encoding="utf-8") as fh:
                fh.write("package main\nfunc main() { rsa.GenerateKey(nil, 2048) }\n")
            with open(os.path.join(d, "env.py"), "w", encoding="utf-8") as fh:
                fh.write('import os\nalg = os.getenv("JWT_ALG") or "RS256"\n')
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {f["file"]: f["config_source"] for f in json.loads(r.stdout)["findings"]}
            self.assertEqual(by_file["nginx.conf"], "config")
            self.assertEqual(by_file["app.go"], "hardcoded")
            self.assertEqual(by_file["env.py"], "config")

    def test_pqcignore_symlink_and_size_rejected(self):
        import scan_repo
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            ext_ignore = os.path.join(outside, "evil.pqcignore")
            with open(ext_ignore, "w", encoding="utf-8") as fh:
                fh.write("*.py # hide all\n")
            link = os.path.join(d, ".pqcignore")
            try:
                os.symlink(ext_ignore, link)
            except (OSError, NotImplementedError):
                pass
            else:
                rules, errs, is_local = scan_repo.load_pqcignore(d)
                self.assertEqual(rules, [])
                self.assertTrue(errs)
                self.assertTrue(is_local)
                os.unlink(link)

            big = os.path.join(d, ".pqcignore")
            with open(big, "w", encoding="utf-8") as fh:
                fh.write("*.py # " + ("x" * (scan_repo.MAX_PQCIGNORE_BYTES + 10)) + "\n")
            rules, errs, _ = scan_repo.load_pqcignore(d)
            self.assertEqual(rules, [])
            self.assertTrue(any("exceeds" in e for e in errs))

    def test_dedupe_severity_upgrade_and_inline_string_comment(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write("module example.com/test\n\ngo 1.24.0\n")
            with open(os.path.join(d, "tls.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "package p\n"
                    "import \"crypto/tls\"\n"
                    "func cfg() *tls.Config {\n"
                    "    return &tls.Config{\n"
                    "        MinVersion: tls.VersionTLS12,\n"
                    "        MaxVersion: tls.VersionTLS12,\n"
                    "    }\n"
                    "}\n"
                )
            with open(os.path.join(d, "str.go"), "w", encoding="utf-8") as fh:
                fh.write('package p\nconst proto = "TLSv1.2 // TLSv1.3 preferred"\n')
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {f["file"]: f for f in json.loads(r.stdout)["findings"] if f["rule"] == "tls-protocols"}
            self.assertEqual(by_file["tls.go"]["severity"], "HIGH")
            self.assertEqual(by_file["tls.go"]["line"], 6)
            self.assertNotIn("str.go", by_file)

    def test_yaml_pq_order_and_go_string_literal_not_downgraded(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "bad_order.yaml"), "w", encoding="utf-8") as fh:
                fh.write("curvePreferences:\n  - X25519\n  - X25519MLKEM768\n")
            with open(os.path.join(d, "good_comment.yaml"), "w", encoding="utf-8") as fh:
                fh.write("curvePreferences:\n  # comment\n  - SecP256r1MLKEM768\n  - X25519\n")
            with open(os.path.join(d, "go_str.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "package p\n"
                    'const note = "X25519MLKEM768"\n'
                    "var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
                )
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            by_rf = {(f["rule"], f["file"]): f for f in findings}
            self.assertIn(("tls-groups", "bad_order.yaml"), by_rf)
            self.assertNotIn(("tls-groups-pq", "bad_order.yaml"), by_rf)
            self.assertIn(("tls-groups-pq", "good_comment.yaml"), by_rf)
            self.assertIn(("tls-groups", "go_str.go"), by_rf)
            self.assertNotIn(("tls-groups-pq", "go_str.go"), by_rf)

    def test_go_124_detection_uses_nearest_ancestor_go_mod(self):
        go_tls12 = (
            "package p\n"
            'import "crypto/tls"\n'
            "var c = &tls.Config{MinVersion: tls.VersionTLS12}\n"
        )
        with tempfile.TemporaryDirectory() as d:
            files = {
                "services/api/go.mod": "module example.com/api\n\ngo 1.24.0\n",
                "services/api/pkg/tls.go": go_tls12,
                "services/api/legacy/go.mod": "module example.com/api/legacy\n\ngo 1.22.0\n",
                "services/api/legacy/tls.go": go_tls12,
                "services/api/nodir/go.mod": "module example.com/api/nodir\n",
                "services/api/nodir/tls.go": go_tls12,
                "services/other/tls.go": go_tls12,
                "services/sub/nested/go.mod": "module example.com/sub/nested\n\ngo 1.25.0\n",
                "services/sub/tls.go": go_tls12,
            }
            for rel, content in files.items():
                full = os.path.join(d, *rel.split("/"))
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(content)

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_file = {
                f["file"]: f for f in json.loads(r.stdout)["findings"] if f["rule"] == "tls-protocols"
            }
            self.assertEqual(by_file["services/api/pkg/tls.go"]["severity"], "INFO")
            self.assertIn("Go 1.24+", by_file["services/api/pkg/tls.go"]["note"])
            self.assertEqual(by_file["services/api/legacy/tls.go"]["severity"], "HIGH")
            self.assertEqual(by_file["services/api/nodir/tls.go"]["severity"], "HIGH")
            self.assertEqual(by_file["services/other/tls.go"]["severity"], "HIGH")
            self.assertEqual(by_file["services/sub/tls.go"]["severity"], "HIGH")

            # Root go 1.22.0 is overridden by a 1.24+ subdirectory go.mod.
            with open(os.path.join(d, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write("module example.com/root\n\ngo 1.22.0\n")
            r_old_root = self._run(d, "--json")
            self.assertEqual(r_old_root.returncode, 0, r_old_root.stderr)
            by_file = {
                f["file"]: f for f in json.loads(r_old_root.stdout)["findings"] if f["rule"] == "tls-protocols"
            }
            self.assertEqual(by_file["services/api/pkg/tls.go"]["severity"], "INFO")
            self.assertEqual(by_file["services/other/tls.go"]["severity"], "HIGH")

            # Root go 1.24.0 applies to modules without a nearer go.mod, not to legacy/nodir overrides.
            with open(os.path.join(d, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write("module example.com/root\n\ngo 1.24.0\n")
            r_new_root = self._run(d, "--json")
            self.assertEqual(r_new_root.returncode, 0, r_new_root.stderr)
            by_file = {
                f["file"]: f for f in json.loads(r_new_root.stdout)["findings"] if f["rule"] == "tls-protocols"
            }
            self.assertEqual(by_file["services/other/tls.go"]["severity"], "INFO")
            self.assertEqual(by_file["services/api/legacy/tls.go"]["severity"], "HIGH")
            self.assertEqual(by_file["services/api/nodir/tls.go"]["severity"], "HIGH")

    def test_go_124_detection_respects_skip_dirs_and_reparse_guards(self):
        from unittest import mock
        import scan_repo

        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            with open(os.path.join(d, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write("module example.com/root\n\ngo 1.24.0\n")

            vendor_pkg = os.path.join(d, "vendor", "pkg")
            os.makedirs(vendor_pkg)
            with open(os.path.join(vendor_pkg, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write("module example.com/vendor\n\ngo 1.24.0\n")
            self.assertFalse(scan_repo._detect_go_124_plus(d, os.path.join(vendor_pkg, "tls.go")))

            # A repo root whose own directory name is in SKIP_DIRS must still resolve its modules.
            build_root = os.path.join(d, "build")
            build_api = os.path.join(build_root, "services", "api")
            os.makedirs(build_api)
            with open(os.path.join(build_api, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write("module example.com/api\n\ngo 1.24.0\n")
            self.assertTrue(scan_repo._detect_go_124_plus(build_root, os.path.join(build_api, "tls.go")))

            # Backward-compatible root-only check still inspects <root>/go.mod.
            self.assertTrue(scan_repo._detect_go_124_plus(d))
            self.assertFalse(scan_repo._detect_go_124_plus(build_root))

            # Reparse points (symlinks or NTFS junctions) on ancestor dirs or go.mod fail closed.
            api = os.path.join(d, "services", "api")
            os.makedirs(api)
            api_go_mod = os.path.join(api, "go.mod")
            with open(api_go_mod, "w", encoding="utf-8") as fh:
                fh.write("module example.com/api\n\ngo 1.24.0\n")
            api_tls = os.path.join(api, "tls.go")

            with mock.patch.object(
                scan_repo, "_is_reparse_point",
                side_effect=lambda p: os.path.normcase(p) == os.path.normcase(api),
            ):
                self.assertFalse(scan_repo._detect_go_124_plus(d, api_tls))

            with mock.patch.object(
                scan_repo, "_is_reparse_point",
                side_effect=lambda p: os.path.normcase(p) == os.path.normcase(api_go_mod),
            ):
                self.assertFalse(scan_repo._detect_go_124_plus(d, api_tls))

            # A go.mod resolving outside repo root via realpath fails closed.
            outside_go_mod = os.path.join(outside, "go.mod")
            with open(outside_go_mod, "w", encoding="utf-8") as fh:
                fh.write("module example.com/outside\n\ngo 1.24.0\n")
            real_realpath = os.path.realpath
            with mock.patch.object(
                scan_repo.os.path, "realpath",
                side_effect=lambda p: outside_go_mod if os.path.normcase(p) == os.path.normcase(api_go_mod) else real_realpath(p),
            ):
                self.assertFalse(scan_repo._detect_go_124_plus(d, api_tls))

            # Outside file_path fails closed.
            self.assertFalse(scan_repo._detect_go_124_plus(d, os.path.join(outside, "tls.go")))

            # Cache hits reuse results cleanly within the same repo root.
            cache = {}
            self.assertTrue(scan_repo._detect_go_124_plus(d, api_tls, cache))
            self.assertIn(os.path.normcase(api), cache)

    def test_classify_path_migrations_code_is_src(self):
        import scan_repo
        self.assertEqual(scan_repo.classify_path("src/migrations/001_encrypt.py"), "src")
        self.assertEqual(scan_repo.classify_path("src/migrations/README.md"), "docs")

    def test_comment_only_pqc_present_is_low_confidence(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "todo.py"), "w", encoding="utf-8") as fh:
                fh.write("# TODO: migrate to ML-KEM later\n")
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            pqc = [f for f in findings if f["rule"] == "pqc-present"]
            self.assertEqual(len(pqc), 1)
            self.assertEqual(pqc[0]["confidence"], "low")
            self.assertEqual(pqc[0]["severity"], "INFO")

            r_cbom = self._run(d, "--cbom")
            self.assertEqual(r_cbom.returncode, 0, r_cbom.stderr)
            assets = [c for c in json.loads(r_cbom.stdout)["components"] if c["type"] == "cryptographic-asset"]
            self.assertEqual(len(assets), 1)
            props = {p["name"]: p["value"] for p in assets[0]["properties"]}
            self.assertNotEqual(props.get("pqc:migration_status"), "pqc")
            self.assertEqual(props.get("pqc:migration_status"), "needs-review")

    def test_pq_suppress_non_yaml_does_not_hide_unrelated_classical_lines(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "fallback.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "def modern():\n"
                    "    return 'X25519MLKEM768'\n"
                    "\n"
                    "def legacy():\n"
                    "    return 'X25519'\n"
                )
            with open(os.path.join(d, "branch.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "package p\n"
                    "import \"crypto/tls\"\n"
                    "func cfg(pq bool) *tls.Config {\n"
                    "    if pq {\n"
                    "        return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}\n"
                    "    }\n"
                    "    return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
                    "}\n"
                )
            with open(os.path.join(d, "bad_order.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "package p\n"
                    "import \"crypto/tls\"\n"
                    "var c = &tls.Config{CurvePreferences: []tls.CurveID{\n"
                    "    tls.X25519,\n"
                    "    tls.X25519MLKEM768,\n"
                    "}}\n"
                )
            with open(os.path.join(d, "good_order.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "package p\n"
                    "import \"crypto/tls\"\n"
                    "var c = &tls.Config{CurvePreferences: []tls.CurveID{\n"
                    "    tls.X25519MLKEM768,\n"
                    "    tls.X25519,\n"
                    "}}\n"
                )
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            by_rf = {(f["rule"], f["file"]): f for f in findings}
            self.assertIn(("kex-ecdh", "fallback.py"), by_rf)
            self.assertEqual(by_rf[("kex-ecdh", "fallback.py")]["line"], 5)
            self.assertIn(("tls-groups", "branch.go"), by_rf)
            self.assertEqual(by_rf[("tls-groups", "branch.go")]["line"], 7)
            self.assertIn(("tls-groups", "bad_order.go"), by_rf)
            self.assertNotIn(("tls-groups", "good_order.go"), by_rf)
            self.assertIn(("tls-groups-pq", "good_order.go"), by_rf)

    def test_quoted_pq_mentions_do_not_suppress_classical_kex(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "quoted_todo.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    'log = "TODO: add Kyber later"; kex = "X25519"\n'
                )

            with open(os.path.join(d, "quoted_across_blanks.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    'note = "we evaluated ML-KEM last year"\n'
                    "\n"
                    'kex = "X25519"\n'
                    "\n"
                    'other = "x25519mlkem768"\n'
                )

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            by_file = {
                f["file"]: f
                for f in findings
                if f["rule"] == "kex-ecdh"
            }

            self.assertIn("quoted_todo.py", by_file)
            self.assertIn("quoted_across_blanks.py", by_file)
            self.assertEqual(by_file["quoted_todo.py"]["line"], 1)
            self.assertEqual(by_file["quoted_across_blanks.py"]["line"], 3)

    def test_unrelated_go_pq_reference_does_not_suppress_dynamic_tls_groups(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "dc.go"), "w", encoding="utf-8") as fh:
                fh.write(
                    "package p\n"
                    'import "crypto/tls"\n'
                    "var pq = tls.X25519MLKEM768\n"
                    "var defaultCurves = []tls.CurveID{tls.X25519}\n"
                    "var c = &tls.Config{CurvePreferences: defaultCurves}\n"
                )

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            self.assertIn(
                ("tls-groups", "dc.go"),
                {(f["rule"], f["file"]) for f in findings},
            )

    def test_tls_group_ordering_for_additional_directives(self):
        cases = {
            "ssl_conf.conf": "ssl_conf_command Groups X25519:P-256:X25519MLKEM768\n",
            "openssl_conf.conf": "SSLOpenSSLConfCmd Groups X25519:P-256:X25519MLKEM768\n",
            "ecdh_curve.conf": "ecdhCurve = X25519:P-256:X25519MLKEM768\n",
            "ecdh_curves.conf": "ecdh_curves X25519:P-256:X25519MLKEM768\n",
            "curves.conf": "curves X25519 P-256 X25519MLKEM768\n",
        }
        with tempfile.TemporaryDirectory() as d:
            for filename, content in cases.items():
                with open(os.path.join(d, filename), "w", encoding="utf-8") as fh:
                    fh.write(content)

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            rules_by_file = {
                filename: {
                    f["rule"] for f in findings if f["file"] == filename
                }
                for filename in cases
            }

            for filename in cases:
                with self.subTest(filename=filename):
                    self.assertIn("tls-groups", rules_by_file[filename])
                    self.assertNotIn("tls-groups-pq", rules_by_file[filename])

    def test_inventory_filter_parity_gitignore_exclude_diff(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "init", "-b", "main", d], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "config", "user.email", "t@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "config", "user.name", "Test"], check=True, capture_output=True)

            with open(os.path.join(d, ".gitignore"), "w", encoding="utf-8") as fh:
                fh.write("ignored_dir/\n")

            def _write_pkg(subdir, version):
                folder = os.path.join(d, subdir)
                os.makedirs(folder, exist_ok=True)
                with open(os.path.join(folder, "package-lock.json"), "w", encoding="utf-8") as fh:
                    json.dump({
                        "lockfileVersion": 3,
                        "packages": {"node_modules/jsonwebtoken": {"version": version}},
                    }, fh)

            _write_pkg("base_dir", "9.0.1")
            _write_pkg("ignored_dir", "9.0.2")
            subprocess.run(["git", "-C", d, "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "commit", "-m", "base"], check=True, capture_output=True)

            _write_pkg("kept_dir", "9.0.3")
            _write_pkg("excl_dir", "9.0.4")
            subprocess.run(["git", "-C", d, "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", d, "commit", "-m", "feat"], check=True, capture_output=True)

            def _cbom_purls(*extra):
                r = self._run(d, "--cbom", *extra)
                self.assertEqual(r.returncode, 0, r.stderr)
                return {c["purl"] for c in json.loads(r.stdout)["components"] if c["type"] == "library"}

            def _graph_lockfiles(*extra):
                r = self._run(d, "--graph", *extra)
                self.assertEqual(r.returncode, 0, r.stderr)
                return {n["label"] for n in json.loads(r.stdout)["nodes"] if n["kind"] == "lockfile"}

            # .gitignore hides ignored_dir (9.0.2) from both CBOM and Graph
            purls_all = _cbom_purls()
            locks_all = _graph_lockfiles()
            self.assertNotIn("pkg:npm/jsonwebtoken@9.0.2", purls_all)
            self.assertNotIn("ignored_dir/package-lock.json", locks_all)
            self.assertEqual(purls_all, {
                "pkg:npm/jsonwebtoken@9.0.1",
                "pkg:npm/jsonwebtoken@9.0.3",
                "pkg:npm/jsonwebtoken@9.0.4",
            })

            # --exclude hides excl_dir (9.0.4) from both CBOM and Graph
            purls_exc = _cbom_purls("--exclude", "excl_dir/**")
            locks_exc = _graph_lockfiles("--exclude", "excl_dir/**")
            self.assertEqual(purls_exc, {
                "pkg:npm/jsonwebtoken@9.0.1",
                "pkg:npm/jsonwebtoken@9.0.3",
            })
            self.assertEqual(locks_exc, {
                "base_dir/package-lock.json",
                "kept_dir/package-lock.json",
            })

            # --diff excludes unchanged base_dir (9.0.1) and respects --exclude too
            purls_diff = _cbom_purls("--diff", "main~1", "--exclude", "excl_dir/**")
            locks_diff = _graph_lockfiles("--diff", "main~1", "--exclude", "excl_dir/**")
            self.assertEqual(purls_diff, {"pkg:npm/jsonwebtoken@9.0.3"})
            self.assertEqual(locks_diff, {"kept_dir/package-lock.json"})

    def test_rust_cfg_test_downgraded_and_not_cbom_pqc(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "jwk.rs"), "w", encoding="utf-8") as fh:
                fh.write(
                    "pub fn prod_alg() -> &'static str {\n"
                    '    "RS256"\n'
                    "}\n"
                    "\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    #[test]\n"
                    "    fn rejects_mldsa() {\n"
                    '        let _s = r#"{ not a close } "#;\n'
                    '        assert_eq!("ML-DSA-44", "ML-DSA-44");\n'
                    '        let _alg = "ES256";\n'
                    "    }\n"
                    "}\n"
                    "\n"
                    "pub fn after_tests() -> &'static str {\n"
                    '    "PS256"\n'
                    "}\n"
                )
            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            pqc = [f for f in findings if f["rule"] == "pqc-present"]
            self.assertEqual(len(pqc), 1)
            self.assertEqual(pqc[0]["path_type"], "tests")
            self.assertEqual(pqc[0]["confidence"], "low")
            self.assertEqual(pqc[0]["severity"], "INFO")

            # Production RS256 (line 2) and PS256 after #[cfg(test)] (line 16) stay src/MEDIUM/high;
            # test ES256 (line 11) must not downgrade the whole finding.
            jwt = [f for f in findings if f["rule"] == "jwt-sig"]
            self.assertEqual(len(jwt), 1)
            self.assertEqual(jwt[0]["path_type"], "src")
            self.assertEqual(jwt[0]["confidence"], "high")
            self.assertEqual(jwt[0]["severity"], "MEDIUM")
            self.assertIn(2, jwt[0]["lines"])
            self.assertIn(16, jwt[0]["lines"])

            # Only #[cfg(test)] jwt-sig file must stay tests/low/INFO.
            with open(os.path.join(d, "header.rs"), "w", encoding="utf-8") as fh:
                fh.write(
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    fn t() {\n"
                    '        let _a = "RS256";\n'
                    "    }\n"
                    "}\n"
                )
            r2 = self._run(d, "--json")
            self.assertEqual(r2.returncode, 0, r2.stderr)
            hdr = [f for f in json.loads(r2.stdout)["findings"] if f["file"] == "header.rs" and f["rule"] == "jwt-sig"]
            self.assertEqual(len(hdr), 1)
            self.assertEqual((hdr[0]["path_type"], hdr[0]["confidence"], hdr[0]["severity"]), ("tests", "low", "INFO"))

            r_cbom = self._run(d, "--cbom")
            self.assertEqual(r_cbom.returncode, 0, r_cbom.stderr)
            pqc_assets = [
                c for c in json.loads(r_cbom.stdout)["components"]
                if c["type"] == "cryptographic-asset"
                and any(p["name"] == "pqc:migration_status" and p["value"] == "pqc" for p in c.get("properties", []))
            ]
            self.assertEqual(pqc_assets, [])

    def test_manifest_metadata_and_pytest_filterwarnings_suppressed(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pyproject.toml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "[project]\n"
                    'name = "demo"\n'
                    'keywords = ["ssl", "tls", "ml-dsa"]\n'
                    'description = "Helpers for TLSv1.2 and ML-KEM"\n'
                    'dependencies = ["cryptography>=42.0"]\n'
                    "\n"
                    "[tool.pytest.ini_options]\n"
                    "filterwarnings = [\n"
                    '    "ignore:TLSv1.1 is deprecated:DeprecationWarning",\n'
                    '    "ignore:TLSv1.2 is deprecated:DeprecationWarning",\n'
                    "]\n"
                )
            with open(os.path.join(d, "package.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "name": "demo",
                    "keywords": ["ml-dsa", "kyber", "jose"],
                    "dependencies": {"jsonwebtoken": "^9.0.0"},
                }, fh, indent=2)
                fh.write("\n")
            with open(os.path.join(d, "composer.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "name": "demo/pkg",
                    "description": "Supports openssl and ml-kem",
                    "suggest": {"paragonie/sodium_compat": "Needed for EdDSA / crypto signing"},
                    "require": {"firebase/php-jwt": "^6.10"},
                }, fh, indent=2)
                fh.write("\n")

            r = self._run(d, "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = json.loads(r.stdout)["findings"]
            by_rf = {(f["rule"], f["file"]): f for f in findings}

            # pyproject.toml: no tls-protocols, no pqc-present, crypto-libs only on dependencies line (line 5)
            self.assertNotIn(("tls-protocols", "pyproject.toml"), by_rf)
            self.assertNotIn(("pqc-present", "pyproject.toml"), by_rf)
            self.assertIn(("crypto-libs", "pyproject.toml"), by_rf)
            self.assertEqual(by_rf[("crypto-libs", "pyproject.toml")]["lines"], [5])

            # package.json: keywords must not trigger pqc-present; dependency triggers crypto-libs
            self.assertNotIn(("pqc-present", "package.json"), by_rf)
            self.assertIn(("crypto-libs", "package.json"), by_rf)

            # composer.json: suggest/description must not trigger crypto-libs or pqc-present; require still triggers crypto-libs
            self.assertNotIn(("pqc-present", "composer.json"), by_rf)
            self.assertIn(("crypto-libs", "composer.json"), by_rf)
            self.assertEqual(by_rf[("crypto-libs", "composer.json")]["count"], 1)

    def test_classify_path_test_d_and_cookbook(self):
        import scan_repo
        self.assertEqual(scan_repo.classify_path("test-d/index.test-d.ts"), "tests")
        self.assertEqual(scan_repo.classify_path("packages/app/test-d/types.ts"), "tests")
        self.assertEqual(scan_repo.classify_path("cookbook/jwt.md"), "docs")
        self.assertEqual(scan_repo.classify_path("cookbook/verify.js"), "docs")
        self.assertEqual(scan_repo.classify_path("src/migrations/001_encrypt.py"), "src")

    def test_maven_pom_xml_scanned_as_manifest_and_cbom_dep(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pom.xml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "<project>\n"
                    "  <properties><bc.version>1.78</bc.version></properties>\n"
                    "  <dependencies>\n"
                    "    <dependency>\n"
                    "      <groupId>org.bouncycastle</groupId>\n"
                    "      <artifactId>bcprov-jdk18on</artifactId>\n"
                    "      <version>${bc.version}</version>\n"
                    "    </dependency>\n"
                    "    <dependency>\n"
                    "      <groupId>io.jsonwebtoken</groupId>\n"
                    "      <artifactId>jjwt-api</artifactId>\n"
                    "      <version>0.12.6</version>\n"
                    "    </dependency>\n"
                    "  </dependencies>\n"
                    "</project>\n"
                )
            r_json = self._run(d, "--json")
            self.assertEqual(r_json.returncode, 0, r_json.stderr)
            jdata = json.loads(r_json.stdout)
            self.assertEqual(jdata["files_scanned"], 1)
            self.assertTrue(any(f["rule"] == "crypto-libs" and f["file"] == "pom.xml" for f in jdata["findings"]))

            r_cbom = self._run(d, "--cbom")
            self.assertEqual(r_cbom.returncode, 0, r_cbom.stderr)
            purls = {c["purl"] for c in json.loads(r_cbom.stdout)["components"] if c["type"] == "library"}
            self.assertIn("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78", purls)
            self.assertIn("pkg:maven/io.jsonwebtoken/jjwt-api@0.12.6", purls)

            r_exc = self._run(d, "--exclude", "pom.xml", "--cbom")
            self.assertEqual(r_exc.returncode, 0, r_exc.stderr)
            libs_exc = [c for c in json.loads(r_exc.stdout)["components"] if c["type"] == "library"]
            self.assertEqual(libs_exc, [])

    def test_universal_oss_paths_and_not_implemented_jwt_log(self):
        import scan_repo
        for p in ("testing/baseconfigs/ca.pem", "src/test_vectors/modp.c", "pkg/test-vectors/tv.go"):
            self.assertEqual(scan_repo.classify_path(p), "tests", p)
        for p in ("NEWS", "CHANGES", ".gitignore", ".chglog/config.yml",
                  ".github/ISSUE_TEMPLATE/config.yml", "man/ipsec.conf.5.in",
                  "conf/strongswan.conf.5.tail.in", "programs/pluto/libreswan.7.xml",
                  "README.pod"):
            self.assertEqual(scan_repo.classify_path(p), "docs", p)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ed.c"), "w", encoding="utf-8") as fh:
                fh.write('DBG1(DBG_LIB, "EdDSA private key decryption not implemented");\n')
            findings, _ = scan_repo.scan(d, [])
            self.assertFalse(any(f["rule"] == "jwt-sig" for f in findings), findings)

    def test_csv_output_has_deterministic_columns(self):
        expected_columns = [
            "rule", "category", "severity", "confidence", "path_type",
            "config_source", "file", "line", "count", "snippet", "note",
        ]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")

            result = self._run(d, "--csv")
            self.assertEqual(result.returncode, 0, result.stderr)

            rows = list(csv.DictReader(io.StringIO(result.stdout, newline="")))
            self.assertEqual(
                next(csv.reader(io.StringIO(result.stdout))),
                expected_columns,
            )
            self.assertTrue(rows)
            self.assertIn("app.js", rows[0]["file"])

    def test_csv_out_writes_csv_file(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.makedirs(repo)
            with open(os.path.join(repo, "app.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")

            output_path = os.path.join(d, "reports", "findings.csv")
            result = self._run(repo, "--csv-out", output_path)
            self.assertEqual(result.returncode, 0, result.stderr)

            with open(output_path, encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertTrue(rows)
            self.assertEqual(rows[0]["file"], "app.js")

    def test_csv_is_mutually_exclusive_with_json(self):
        with tempfile.TemporaryDirectory() as d:
            result = self._run(d, "--csv", "--json")
            self.assertEqual(result.returncode, 2)
            self.assertIn("not allowed with argument", result.stderr)

    def test_csv_formula_injection_escaping(self):
        from scan_repo import _csv_safe_cell

        for prefix in ("=", "+", "-", "@", "\t", "\r"):
            with self.subTest(prefix=repr(prefix)):
                value = prefix + "formula"
                self.assertEqual(_csv_safe_cell(value), "'" + value)

        self.assertEqual(_csv_safe_cell("normal text"), "normal text")
        self.assertEqual(_csv_safe_cell(None), "")
        self.assertEqual(_csv_safe_cell(123), 123)

if __name__ == "__main__":
    unittest.main()
