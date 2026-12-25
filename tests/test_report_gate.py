import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(ROOT, "tools")

if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import check_report  # noqa: E402


class TestCheckReport(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
