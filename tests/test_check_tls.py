import os
import shutil
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import check_tls  # noqa: E402

PQ_OUT = (
    "Negotiated TLS1.3 group: X25519MLKEM768\n"
    "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
    "    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_256_GCM_SHA384\n"
)
CLASSICAL_OUT = (
    "Server Temp Key: X25519, 253 bits\n"
    "    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_128_GCM_SHA256\n"
)
NONE_CIPHER_OUT = "    Protocol  : TLSv1.3\n    Cipher    : (NONE)\n"
VERSION_REJECT = (
    "00D342F001000000:error:0A00042E:SSL routines:ssl3_read_bytes:"
    "tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:921:\n"
)


class TestCheckTLS(unittest.TestCase):
    def _mock_check(self, ver, responses):
        with mock.patch.object(check_tls.shutil, "which", return_value="openssl"):
            with mock.patch.object(check_tls, "openssl_version", return_value=(ver, "OpenSSL mock")):
                with mock.patch.object(check_tls, "handshake", side_effect=responses):
                    return check_tls.check("example.com", 443)

    def test_verdict_matrix(self):
        self.assertEqual(self._mock_check((3, 5, 0), [(0, PQ_OUT)])["verdict"], "PQ_KEY_EXCHANGE_OK")
        self.assertEqual(
            self._mock_check((3, 5, 0), [(1, "rejected"), (0, CLASSICAL_OUT)])["verdict"],
            "CLASSICAL_ONLY",
        )
        self.assertEqual(
            self._mock_check((3, 5, 0), [(1, "rejected"), (0, PQ_OUT)])["verdict"],
            "PQ_KEY_EXCHANGE_OK",
        )
        self.assertEqual(
            self._mock_check((3, 5, 0), [(1, "rejected"), (1, VERSION_REJECT)])["verdict"],
            "NO_TLS13",
        )
        self.assertEqual(
            self._mock_check((3, 5, 0), [(1, "rejected"), (124, "timeout")])["verdict"],
            "ERROR",
        )
        self.assertEqual(
            self._mock_check((3, 0, 13), [(0, CLASSICAL_OUT)])["verdict"],
            "UNTESTABLE_LOCALLY",
        )
        self.assertEqual(
            self._mock_check((3, 0, 13), [(1, NONE_CIPHER_OUT)])["verdict"],
            "ERROR",
        )

    def test_parse_target(self):
        self.assertEqual(check_tls.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(check_tls.parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(check_tls.parse_target("https://example.com:8443/a?b=1"), ("example.com", 8443))
        self.assertEqual(check_tls.parse_target("127.0.0.1:8443"), ("127.0.0.1", 8443))
        self.assertEqual(check_tls.parse_target("[::1]:8443"), ("::1", 8443))
        self.assertEqual(check_tls.parse_target("[fe80::1%eth0]:443"), ("fe80::1%eth0", 443))
        for bad in (
            "",
            "example.com:0",
            "example.com:70000",
            "example.com:abc",
            "example.com:",
            "[::1]:",
            "::1",
            "-help",
            "example.com;id",
            "$(id).example.com",
            "host|cat.com",
            "host&id.com",
            "`id`.example.com",
        ):
            with self.assertRaises(ValueError):
                check_tls.parse_target(bad)

    def test_parse_target_accepts_trailing_root_dot(self):
        # A trailing dot is the FQDN form of the same name: example.com. and
        # example.com reach the same host, so the parser must take both (#200).
        self.assertEqual(check_tls.parse_target("example.com."), ("example.com", 443))
        self.assertEqual(check_tls.parse_target("example.com.:8443"), ("example.com", 8443))
        self.assertEqual(check_tls.parse_target("https://example.com.:8443/a?b=1"), ("example.com", 8443))
        for bad in (".", "..", ".:8443", "*.example.com"):
            with self.assertRaises(ValueError):
                check_tls.parse_target(bad)

    def test_trailing_dot_localhost_is_private(self):
        self.assertTrue(check_tls.is_private_target("localhost."))

    def test_private_target_requires_allow_private(self):
        for priv in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1", "fe80::1%eth0", "localhost"):
            self.assertTrue(check_tls.is_private_target(priv), priv)
        for pub in ("example.com", "1.1.1.1", "2606:4700:4700::1111"):
            self.assertFalse(check_tls.is_private_target(pub), pub)

        with mock.patch.object(sys, "argv", ["check_tls.py", "127.0.0.1:8443"]):
            self.assertEqual(check_tls.main(), 2)
        with mock.patch.object(sys, "argv", ["check_tls.py", "169.254.169.254"]):
            self.assertEqual(check_tls.main(), 2)
        with mock.patch.object(sys, "argv", ["check_tls.py", "127.0.0.1:8443", "--allow-private", "--json"]):
            with mock.patch.object(check_tls, "check", return_value={"host": "127.0.0.1", "port": 8443, "verdict": "PQ_KEY_EXCHANGE_OK", "notes": []}):
                self.assertEqual(check_tls.main(), 0)

    def test_handshake_connect_target_brackets_ipv6(self):
        def connect_arg(host):
            with mock.patch.object(check_tls, "run", return_value=(0, "")) as run:
                check_tls.handshake(host, 443)
            cmd = run.call_args[0][0]
            return cmd[cmd.index("-connect") + 1]

        self.assertEqual(connect_arg("::1"), "[::1]:443")
        self.assertEqual(connect_arg("2001:db8::1"), "[2001:db8::1]:443")
        self.assertEqual(connect_arg("127.0.0.1"), "127.0.0.1:443")
        self.assertEqual(connect_arg("example.com"), "example.com:443")

    def test_live_tls_optional(self):
        if os.environ.get("PQC_LIVE") != "1":
            self.skipTest("Set PQC_LIVE=1 with OpenSSL 3.5+ on PATH to run live TLS tests")
        ver, _ = check_tls.openssl_version()
        if not shutil.which("openssl") or ver is None or ver < (3, 5, 0):
            self.skipTest("OpenSSL 3.5+ not available on PATH")
        res = check_tls.check("pq.cloudflareresearch.com", 443)
        self.assertIn(res["verdict"], ("PQ_KEY_EXCHANGE_OK", "CLASSICAL_ONLY"))


if __name__ == "__main__":
    unittest.main()
