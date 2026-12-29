import contextlib
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(ROOT, "tools")

if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import check_report  # noqa: E402


class TestCheckReport(unittest.TestCase):
    def test_help_prints_usage_and_exits_successfully(self):
        for args in (["--help"], ["-h"], ["--full", "--help"]):
            with self.subTest(args=args):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    self.assertEqual(check_report.main(args), 0)
                self.assertIn("usage:", stdout.getvalue())
                self.assertIn("--full", stdout.getvalue())
                self.assertIn("<report.md>", stdout.getvalue())
                self.assertEqual(stderr.getvalue(), "")

    def test_good_and_bad_report_fixtures(self):
        good_path = os.path.join(ROOT, "tests", "fixtures", "reports", "good.md")
        bad_path = os.path.join(ROOT, "tests", "fixtures", "reports", "bad.md")
        self.assertEqual(check_report.main([good_path]), 0)
        self.assertEqual(check_report.main([bad_path]), 1)

        with open(bad_path, "r", encoding="utf-8") as fh:
            errs = check_report.validate_report(fh.read())
        joined = "\n".join(errs)
        self.assertIn("banned phrase", joined)
        self.assertIn("DO NOW has 6 items", joined)
        self.assertIn("out of required order", joined)

    def test_full_report_validator_catches_unsafe_keygen_secrets_and_missing_table(self):
        good_path = os.path.join(ROOT, "tests", "fixtures", "reports", "full_good.md")
        bad_path = os.path.join(ROOT, "tests", "fixtures", "reports", "full_bad.md")
        self.assertEqual(check_report.main(["--full", good_path]), 0)
        self.assertEqual(check_report.main(["--full", bad_path]), 1)

        with open(bad_path, "r", encoding="utf-8") as fh:
            errs = check_report.validate_full_report(fh.read())
        joined = "\n".join(errs)
        self.assertIn("banned phrase", joined)
        self.assertIn("unsafe non-idempotent key-gen", joined)
        self.assertIn("bearer token", joined)
        self.assertIn("credential assignment", joined)
        self.assertIn("missing action-plan table", joined)

    def test_inline_comment_guard_does_not_hide_unsafe_keygen(self):
        cases = (
            "openssl rand -base64 32 > /etc/app/backup.key # [ -e other ] check elsewhere",
            "openssl rand -base64 32 > /etc/app/backup.key # test -e /etc/app/backup.key",
            "openssl rand -base64 32 > /etc/app/backup.key [ -e /etc/app/backup.key ]",
        )
        for line in cases:
            with self.subTest(line=line):
                joined = "\n".join(check_report.validate_full_report(line))
                self.assertIn("unsafe non-idempotent key-gen", joined)

    def test_guard_before_keygen_on_same_line_still_passes(self):
        cases = (
            "[ -e /etc/app/backup.key ] || openssl rand -base64 32 > /etc/app/backup.key",
            "test -e /etc/app/backup.key || ssh-keygen -t rsa -f /etc/app/backup.key",
            "echo \"# not a comment\"; [ -e /etc/app/backup.key ] || openssl rand -base64 32 > /etc/app/backup.key",
        )
        for line in cases:
            with self.subTest(line=line):
                joined = "\n".join(check_report.validate_full_report(line))
                self.assertNotIn("unsafe non-idempotent key-gen", joined)


    def test_redacted_private_key_header_allowed_but_unredacted_rejected(self):
        allowed = (
            '"-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----"',
            '"-----BEGIN RSA PRIVATE KEY----- [content hidden] -----END RSA PRIVATE KEY-----"',
        )
        for line in allowed:
            with self.subTest(line=line):
                joined = "\n".join(check_report.validate_full_report(line))
                self.assertNotIn("private key header", joined)

        unredacted = (
            '"-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw"',
            '"-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjE="',
        )
        for line in unredacted:
            with self.subTest(line=line):
                joined = "\n".join(check_report.validate_full_report(line))
                self.assertIn("private key header", joined)

    def test_negated_quantum_safe_allowed_but_affirmative_rejected(self):
        allowed = (
            'Classical certificates remain vulnerable, so this repository is not "quantum-safe" as a whole.',
            "This app is not quantum-safe today.",
            "RSA cannot be called quantum-safe.",
            "These keys isn't quantum-safe.",
        )
        for line in allowed:
            with self.subTest(line=line):
                joined = "\n".join(check_report.validate_full_report(line))
                self.assertNotIn("banned phrase", joined)

        rejected = (
            "This repository is quantum-safe.",
            'Our TLS is not "quantum-safe" yet, though our API is quantum-safe.',
            "AES-256 is quantum-proof.",
        )
        for line in rejected:
            with self.subTest(line=line):
                joined = "\n".join(check_report.validate_full_report(line))
                self.assertIn("banned phrase", joined)

    def test_secret_and_keygen_security_checks(self):
        chat_with_secret = (
            "VERDICT: x\nDO NOW\n- a\nPLAN LATER\n- b\nKEEP FLEXIBLE\n- c\n"
            "SKIPPED: 0\nVERIFY\n- TOKEN=supersecretvalue123\nNOT CHECKED: none\n"
            "1 findings in pqc-report-full.md\n"
        )
        self.assertIn("credential assignment", "\n".join(check_report.validate_report(chat_with_secret)))
        for bad in (
            "openssl genrsa -out server.key 2048",
            "TOKEN=[REDACTED]supersecret",
            "Bearer [REDACTED]eyJhbGciOiJSUzI1NiJ9",
            "DB_PASS=s3cr3tvalue",
            "-----BEGIN ED25519 PRIVATE KEY----- abc",
        ):
            with self.subTest(bad=bad):
                self.assertTrue(check_report.validate_full_report(bad), f"expected failure for {bad!r}")
        for ok in ('TOKEN="[REDACTED]"', "TOKEN='[REDACTED]'", "password := [REDACTED]", 'token := jwt.NewWithClaims(jwt.GetSigningMethod("RS256"), claims)'):
            with self.subTest(ok=ok):
                joined = "\n".join(check_report.validate_full_report(ok))
                self.assertNotIn("credential assignment", joined)

    def test_secret_and_keygen_p1_regressions(self):
        for bad in (
            '{"api_key": "sk_live_987654321"}',
            '{"password": "my_real_password"}',
            'password := "supersecret123"',
            'pass="[REDACTED] secret phrase"',
            "[ -e key.pem ] && openssl genrsa -out key.pem 2048",
            "[ -e /etc/hosts ] ; openssl genrsa -out key.pem 2048",
            "[ -e /etc/hosts ] || openssl genrsa -out key.pem 2048",
        ):
            with self.subTest(bad=bad):
                self.assertTrue(check_report.validate_full_report(bad), f"expected failure for {bad!r}")

        for ok in (
            "ssh-keygen -f key.pub -l",
            "ssh-keygen -lf key.pub",
            "[ ! -e key.pem ] && openssl genrsa -out key.pem 2048",
            "[ -e key.pem ] || openssl genrsa -out key.pem 2048",
        ):
            with self.subTest(ok=ok):
                joined = "\n".join(check_report.validate_full_report(ok))
                self.assertNotIn("unsafe non-idempotent key-gen", joined)

        singular_chat = (
            "VERDICT\n1 finding in `pqc-report-full.md`.\n"
            "DO NOW\n- a\nPLAN LATER\n- b\nKEEP FLEXIBLE\n- c\n"
            "SKIPPED\n- d\nVERIFY\n- e\nNOT CHECKED\n- f\n"
        )
        self.assertEqual(check_report.validate_report(singular_chat), [])

        body_line_chat = (
            "VERDICT\nSKIPPED items are listed below.\n"
            "DO NOW\n- a\nPLAN LATER\n- b\nKEEP FLEXIBLE\n- c\n"
            "SKIPPED\n- d\nVERIFY\n- e\nNOT CHECKED\n- f\n"
            "1 finding in `pqc-report-full.md`.\n"
        )
        self.assertEqual(check_report.validate_report(body_line_chat), [])

    def test_cloud_keys_and_url_credentials_detected(self):
        for bad, expected_label in (
            ("export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "credential assignment"),
            ("AZURE_STORAGE_KEY=abc123def456==", "credential assignment"),
            ('{"aws_secret_access_key": "wJalrSecret"}', "credential assignment"),
            ('secret_access_key := "wJalrSecret"', "credential assignment"),
            ("MY_ACCESS_KEY=abc123", "credential assignment"),
            ("APP_SECRET_KEY=xyz789", "credential assignment"),
            ("DATABASE_URL=postgres://user:supersecret@db.local/app", "URL credentials"),
            ("https://user:pass123@example.com/repo.git", "URL credentials"),
            ("redis://:mysecret@cache.internal:6379/0", "URL credentials"),
            ("postgres://user:[REDACTED]tail@db.local/app", "URL credentials"),
        ):
            with self.subTest(bad=bad):
                errs = "\n".join(e for e in check_report.validate_full_report(bad) if "secret" in e)
                self.assertIn(expected_label, errs)

        for ok in (
            "export AWS_SECRET_ACCESS_KEY=[REDACTED]",
            'AZURE_STORAGE_KEY="[REDACTED]"',
            "DATABASE_URL=postgres://user:[REDACTED]@db.local/app",
            "https://user:[REDACTED]@example.com/repo.git",
            "https://git@github.com/org/repo.git",
            "https://example.com/user:name@domain",
            "http://localhost:8080/foo@bar",
            "mailto:user@example.com",
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            'token := req.Header.Get("Authorization")',
        ):
            with self.subTest(ok=ok):
                secret_errs = [e for e in check_report.validate_full_report(ok) if "secret" in e]
                self.assertEqual(secret_errs, [], f"unexpected secret errors for {ok!r}: {secret_errs}")

    def test_case_insensitive_bearer_basic_suffixed_cli_and_at_url(self):
        for bad, expected_label in (
            ("Authorization: bearer eyJhbGciOiJIUzI1NiJ9.abcdef", "bearer token"),
            ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "bearer token"),
            ("Bearer [REDACTED]eyJhbGciOiJSUzI1NiJ9", "bearer token"),
            ('API_KEY_PROD = "sk-live-supersecret123"', "credential assignment"),
            ('DB_PASSWORD_HASH = "hunter2supersecret"', "credential assignment"),
            ('JWT_SECRET_V2 = "my_jwt_secret_value"', "credential assignment"),
            ('OAUTH_TOKEN_VALUE = "tok_abcdef123456"', "credential assignment"),
            ('PRIVATE_KEY_PEM = "rawsecretkeymaterial"', "credential assignment"),
            ('apiKey = "sk-test-12345"', "credential assignment"),
            ('{"jsonwebtoken": "eyJhbGciOiJSUzI1NiJ9.abcdef"}', "credential assignment"),
            (r'API_KEY="abc\"def_LEAKED_REST"', "credential assignment"),
            ("gpg --passphrase mysecretpass --encrypt file.txt", "passphrase"),
            ("openssl genrsa -passout env:MY_SECRET_VAR 2048", "passphrase"),
            ("postgres://admin:p@ssword123@db.internal:5432/app", "URL credentials"),
            ("postgres://admin:[REDACTED]@ssword123@db.internal:5432/app", "URL credentials"),
        ):
            with self.subTest(bad=bad):
                errs = "\n".join(e for e in check_report.validate_full_report(bad) if "secret" in e)
                self.assertIn(expected_label, errs)

        for ok in (
            "Authorization: bearer [REDACTED]",
            "Authorization: Basic [REDACTED]",
            "gpg --passphrase [REDACTED] --encrypt file.txt",
            "openssl genrsa -passout [REDACTED] 2048",
            "postgres://admin:[REDACTED]@db.internal:5432/app",
            "MAX_TOKENS = 4096",
            '"jsonwebtoken": "^9.0.0",',
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        ):
            with self.subTest(ok=ok):
                secret_errs = [e for e in check_report.validate_full_report(ok) if "secret" in e]
                self.assertEqual(secret_errs, [], f"unexpected secret errors for {ok!r}: {secret_errs}")


if __name__ == "__main__":
    unittest.main()
