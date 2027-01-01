"""Tests for PyPI packaging metadata and CLI wrapper."""

import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import pqc_migration_cli
from pqc_migration_cli import cli


class TestPackaging(unittest.TestCase):
    def test_versions_match(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            pyproject = fh.read()
        m_toml = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(m_toml, "version missing in pyproject.toml")

        with open(os.path.join(ROOT, "pqc-migration", "SKILL.md"), encoding="utf-8") as fh:
            skill_md = fh.read()
        m_skill = re.search(r">\s*Version:\s*`([^`]+)`", skill_md)
        self.assertIsNotNone(m_skill, "version missing in pqc-migration/SKILL.md")

        with open(
            os.path.join(ROOT, "pqc-migration", "scripts", "scan_repo.py"), encoding="utf-8"
        ) as fh:
            scan_py = fh.read()
        m_scan = re.search(r'^SKILL_VERSION\s*=\s*"([^"]+)"', scan_py, re.M)
        self.assertIsNotNone(m_scan, "SKILL_VERSION missing in scan_repo.py")

        self.assertEqual(m_toml.group(1), pqc_migration_cli.__version__)
        self.assertEqual(m_toml.group(1), m_skill.group(1))
        self.assertEqual(m_toml.group(1), m_scan.group(1))

    def test_skill_root_and_scripts_dir(self):
        root = pqc_migration_cli.skill_root()
        sdir = pqc_migration_cli.scripts_dir()
        self.assertTrue(os.path.isfile(os.path.join(root, "SKILL.md")))
        self.assertTrue(os.path.isfile(os.path.join(sdir, "scan_repo.py")))
        self.assertTrue(os.path.isfile(os.path.join(sdir, "check_tls.py")))
        self.assertTrue(os.path.isfile(os.path.join(sdir, "summarize_tls_logs.py")))
        self.assertTrue(os.path.isfile(os.path.join(sdir, "install_commands.py")))
        self.assertTrue(os.path.isfile(os.path.join(sdir, "selftest.py")))

    def test_cli_help_and_empty_args(self):
        for argv in ([], ["--help"], ["-h"]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(argv)
            self.assertEqual(rc, 0)
            self.assertIn("usage: pqc-migration-skill", buf.getvalue())

    def test_cli_version(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--version"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), f"pqc-migration-skill {pqc_migration_cli.__version__}")

    def test_cli_unknown_command(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.main(["nope"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown command 'nope'", err.getvalue())

    def test_cli_scan_sample_repo(self):
        sample = os.path.join(ROOT, "tests", "fixtures", "sample_repo")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["scan", sample])
        self.assertEqual(rc, 0)
        self.assertIn("PQC readiness scan", buf.getvalue())

    def test_cli_install_dry_run(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.install_main(["--agent", "claude", "--dest", os.path.join(ROOT, "tmp_nonexistent"), "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertIn("[dry-run]", buf.getvalue())

    def test_cli_tls_logs_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "tls.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("X25519MLKEM768\nX25519\n")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    ["tls-logs", log_path, "--format", "plain", "--json"]
                )

            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertIsInstance(summary, dict)
            self.assertTrue(summary)

    def test_cli_tls_logs_console_entry_point_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "tls.log")
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("X25519MLKEM768\nX25519\n")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.tls_logs_main(
                    [log_path, "--format", "plain", "--json"]
                )

            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertIsInstance(summary, dict)

    def test_cli_tls_logs_missing_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "missing.log")
            stdout = io.StringIO()
            stderr = io.StringIO()

            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = cli.main(
                    ["tls-logs", log_path, "--format", "plain", "--json"]
                )

            self.assertNotEqual(rc, 0)
            self.assertNotIn("Traceback", stderr.getvalue())

if __name__ == "__main__":
    unittest.main()
