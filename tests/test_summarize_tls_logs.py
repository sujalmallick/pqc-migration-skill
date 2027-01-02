import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import summarize_tls_logs  # noqa: E402
from pqc_migration_cli import cli  # noqa: E402


class TestSummarizeTlsLogs(unittest.TestCase):
    def test_nginx_and_hex_nid_groups_with_no_pii_leak(self):
        lines = [
            '203.0.113.10 - Authorization: Bearer SECRET_TOK_123 "GET /api/v1/secret HTTP/2" ssl_curve=X25519MLKEM768',
            '203.0.113.11 "GET / HTTP/2" ssl_curve=0x11ec',
            '203.0.113.12 "GET / HTTP/2" ssl_curve=X25519',
            '203.0.113.13 "GET / HTTP/2" ssl_curve=0x0017',
            '203.0.113.14 "GET / HTTP/2" ssl_curve=-',
            '203.0.113.15 "GET / HTTP/2" ssl_curve=203.0.113.99:443/evil',
        ]
        summary = summarize_tls_logs.summarize_lines(lines, fmt="nginx")
        self.assertEqual(summary["total_connections"], 6)
        self.assertEqual(summary["pq_hybrid"]["count"], 2)
        self.assertEqual(summary["classical"]["count"], 2)
        self.assertEqual(summary["unknown"]["count"], 2)
        self.assertAlmostEqual(summary["pq_hybrid"]["pct"], 33.3)

        rendered = summarize_tls_logs.render_markdown(summary)
        self.assertIn("`X25519MLKEM768`", rendered)
        self.assertIn("`prime256v1`", rendered)
        self.assertNotIn("203.0.113", rendered)
        self.assertNotIn("SECRET_TOK_123", rendered)
        self.assertNotIn("/api/v1/secret", rendered)
        self.assertNotIn("evil", rendered)
        self.assertNotIn("quantum-safe", rendered.lower())

    def test_envoy_json_dot_path_and_malformed_lines(self):
        lines = [
            json.dumps({"client_ip": "198.51.100.5", "tls": {"group": "X25519MLKEM768"}}),
            json.dumps({"client_ip": "198.51.100.6", "tls": {"group": "SecP256r1MLKEM768"}}),
            json.dumps({"client_ip": "198.51.100.7", "tls": {"group": "prime256v1"}}),
            "{not valid json",
            json.dumps(["not", "a", "dict"]),
            "",
        ]
        summary = summarize_tls_logs.summarize_lines(lines, fmt="envoy", field="tls.group")
        self.assertEqual(summary["total_connections"], 5)
        self.assertEqual(summary["pq_hybrid"]["count"], 2)
        self.assertEqual(summary["classical"]["count"], 1)
        self.assertEqual(summary["unknown"]["count"], 2)
        out = json.dumps(summary)
        self.assertNotIn("198.51.100", out)

    def test_haproxy_plain_and_auto_formats(self):
        haproxy_lines = [
            "192.0.2.1:5000 frontend~ backend/s1 ssl_fc_curve=X25519MLKEM768",
            "192.0.2.2:5001 frontend~ backend/s1 ssl_fc_curve=secp384r1",
        ]
        s_hap = summarize_tls_logs.summarize_lines(haproxy_lines, fmt="haproxy")
        self.assertEqual(s_hap["pq_hybrid"]["count"], 1)
        self.assertEqual(s_hap["classical"]["count"], 1)

        plain_lines = ["# header comment", "X25519MLKEM768", "X25519", "unknown_vendor_curve"]
        s_plain = summarize_tls_logs.summarize_lines(plain_lines, fmt="plain")
        self.assertEqual(s_plain["total_connections"], 3)
        self.assertEqual(s_plain["pq_hybrid"]["count"], 1)
        self.assertEqual(s_plain["classical"]["count"], 1)
        self.assertEqual(s_plain["unknown"]["count"], 1)

        auto_lines = [
            json.dumps({"tls_group": "X25519MLKEM768"}),
            "203.0.113.1 ssl_curve=X25519",
            "prime256v1",
            "203.0.113.2 garbage line without group",
        ]
        s_auto = summarize_tls_logs.summarize_lines(auto_lines, fmt="auto")
        self.assertEqual(s_auto["pq_hybrid"]["count"], 1)
        self.assertEqual(s_auto["classical"]["count"], 2)
        self.assertEqual(s_auto["unknown"]["count"], 1)

    def test_colon_separated_groups_and_new_ffdhe_hex_codes(self):
        cases = [
            ("ssl_curve: X25519", "X25519"),
            ("ssl_fc_curve : secp384r1", "secp384r1"),
            ("tls_group: 0x0103", "ffdhe6144"),
            ("negotiated_group : 0x0104", "ffdhe8192"),
            ("curve: X25519MLKEM768", "X25519MLKEM768"),
            ("ssl_curve=X25519", "X25519"),
        ]

        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(
                    summarize_tls_logs.extract_group(line, fmt="nginx"),
                    expected,
                )

        unsafe_lines = [
            "203.0.113.10 curve: -",
            "203.0.113.11 curve: 203.0.113.99:443/evil",
            "203.0.113.12 curve: /private/api/path",
        ]

        for line in unsafe_lines:
            with self.subTest(line=line):
                self.assertEqual(
                    summarize_tls_logs.extract_group(line, fmt="nginx"),
                    "unknown",
                )

        summary = summarize_tls_logs.summarize_lines(
            unsafe_lines, fmt="nginx"
        )
        rendered = summarize_tls_logs.render_markdown(summary)

        self.assertEqual(summary["unknown"]["count"], 3)
        self.assertNotIn("203.0.113", rendered)
        self.assertNotIn("evil", rendered)
        self.assertNotIn("/private/api/path", rendered)

    def test_auto_format_ffdhe_classification_and_uppercase_hex(self):
        self.assertEqual(
            summarize_tls_logs.extract_group("tls_group: 0x0103", fmt="auto"),
            "ffdhe6144",
        )
        self.assertEqual(
            summarize_tls_logs.classify_group("ffdhe6144"),
            "classical",
        )
        self.assertEqual(
            summarize_tls_logs.extract_group("tls_group: 0X0103", fmt="nginx"),
            "ffdhe6144",
        )

    def test_cli_json_symlink_binary_max_bytes_and_empty_file(self):
        with tempfile.TemporaryDirectory() as d:
            empty_path = os.path.join(d, "empty.log")
            with open(empty_path, "w", encoding="utf-8") as fh:
                fh.write("")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["tls-logs", empty_path, "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["total_connections"], 0)
            self.assertEqual(parsed["pq_hybrid"]["pct"], 0.0)

            big_path = os.path.join(d, "big.log")
            with open(big_path, "w", encoding="utf-8") as fh:
                fh.write("X25519\n" * 20)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = summarize_tls_logs.main([big_path, "--max-bytes", "10"])
            self.assertEqual(rc, 2)
            self.assertIn("--max-bytes", err.getvalue())

            bin_path = os.path.join(d, "bin.log")
            with open(bin_path, "wb") as fh:
                fh.write(b"\x00\x01\x02X25519")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = summarize_tls_logs.main([bin_path])
            self.assertEqual(rc, 2)
            self.assertIn("binary", err.getvalue())

            link_path = os.path.join(d, "link.log")
            try:
                os.symlink(empty_path, link_path)
            except (OSError, NotImplementedError):
                pass
            else:
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = summarize_tls_logs.main([link_path])
                self.assertEqual(rc, 2)
                self.assertIn("symlink", err.getvalue())

    def test_read_log_safely_bounds_read_and_checks_all_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.log")

            def write(data):
                with open(path, "wb") as fh:
                    fh.write(data)

            # Positive: a file of exactly max_bytes is accepted.
            write(b"X25519\n" * 600)
            lines = summarize_tls_logs.read_log_safely(path, max_bytes=4200)
            self.assertEqual(len(lines), 600)

            # Positive: a very large limit must not be preallocated.
            lines = summarize_tls_logs.read_log_safely(path, max_bytes=10**19)
            self.assertEqual(len(lines), 600)

            # Negative: file grows after the size check (stale getsize result),
            # with limits both above and below the 2,048-byte head.
            for limit in (10, 2048, 4199):
                with self.subTest(limit=limit):
                    with mock.patch("os.path.getsize", return_value=0):
                        with self.assertRaisesRegex(ValueError, "--max-bytes"):
                            summarize_tls_logs.read_log_safely(path, max_bytes=limit)

            # Negative: NUL byte after the first 2,048 bytes.
            write(b"X25519\n" * 400 + b"\x00\n")
            with self.assertRaisesRegex(ValueError, "binary"):
                summarize_tls_logs.read_log_safely(path)

    def test_skips_overlong_lines(self):
        overlong = "A" * (summarize_tls_logs.MAX_LINE_LEN + 50) + " ssl_curve=X25519"
        summary = summarize_tls_logs.summarize_lines([overlong, "ssl_curve=X25519MLKEM768"])
        self.assertEqual(summary["skipped_long_lines"], 1)
        self.assertEqual(summary["total_connections"], 1)
        self.assertEqual(summary["pq_hybrid"]["count"], 1)


if __name__ == "__main__":
    unittest.main()
