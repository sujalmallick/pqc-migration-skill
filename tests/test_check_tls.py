import json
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
        pq_res = self._mock_check((3, 5, 0), [(0, PQ_OUT)])
        self.assertEqual(pq_res["verdict"], "PQ_KEY_EXCHANGE_OK")
        self.assertTrue(any("server capability" in n and "$ssl_curve" in n for n in pq_res["notes"]))
        self.assertEqual(
            self._mock_check((3, 5, 0), [(1, "rejected"), (0, CLASSICAL_OUT)])["verdict"],
            "CLASSICAL_ONLY",
        )
        fb_pq = self._mock_check((3, 5, 0), [(1, "rejected"), (0, PQ_OUT)])
        self.assertEqual(fb_pq["verdict"], "PQ_KEY_EXCHANGE_OK")
        self.assertTrue(any("server capability" in n for n in fb_pq["notes"]))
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
        for priv in (
            "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
            "169.254.169.254", "100.64.0.1", "::ffff:100.64.0.1",
            "::1", "fe80::1%eth0", "localhost",
        ):
            self.assertTrue(check_tls.is_private_target(priv), priv)
        for pub in ("example.com", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"):
            self.assertFalse(check_tls.is_private_target(pub), pub)

        with mock.patch.object(sys, "argv", ["check_tls.py", "127.0.0.1:8443"]):
            self.assertEqual(check_tls.main(), 2)
        with mock.patch.object(sys, "argv", ["check_tls.py", "169.254.169.254"]):
            self.assertEqual(check_tls.main(), 2)
        with mock.patch.object(sys, "argv", ["check_tls.py", "100.64.0.1"]):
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

    def test_resolved_private_ip_blocked_without_allow_private(self):
        import socket
        for resolved_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::ffff:127.0.0.1"):
            fake_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (resolved_ip, 443))]
            with mock.patch.object(check_tls.socket, "getaddrinfo", return_value=fake_info):
                with mock.patch.object(sys, "argv", ["check_tls.py", "rebind.example.com"]):
                    self.assertEqual(check_tls.main(), 2, f"expected exit 2 for {resolved_ip}")

        fake_priv = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
        with mock.patch.object(check_tls.socket, "getaddrinfo", return_value=fake_priv):
            with mock.patch.object(sys, "argv", ["check_tls.py", "internal.example.com", "--allow-private", "--json"]):
                with mock.patch.object(check_tls, "check", return_value={
                    "host": "internal.example.com", "port": 443, "verdict": "PQ_KEY_EXCHANGE_OK", "notes": []
                }) as chk:
                    self.assertEqual(check_tls.main(), 0)
                    chk.assert_called_once_with("internal.example.com", 443, connect_host="10.0.0.5")

    def test_public_resolved_ip_pinned_in_handshake(self):
        import socket
        fake_pub = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch.object(check_tls.socket, "getaddrinfo", return_value=fake_pub):
            with mock.patch.object(check_tls.shutil, "which", return_value="openssl"):
                with mock.patch.object(check_tls, "openssl_version", return_value=((3, 5, 0), "OpenSSL 3.5.0")):
                    with mock.patch.object(check_tls, "run", return_value=(0, PQ_OUT)) as run_mock:
                        with mock.patch.object(sys, "argv", ["check_tls.py", "example.com", "--json"]):
                            self.assertEqual(check_tls.main(), 0)
        cmd = run_mock.call_args[0][0]
        self.assertEqual(cmd[cmd.index("-connect") + 1], "93.184.216.34:443")
        self.assertEqual(cmd[cmd.index("-servername") + 1], "example.com")

    def test_multi_cert_chain_and_origin_flag(self):
        chain_out = (
            PQ_OUT
            + "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n"
            + "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----\n"
        )
        with mock.patch.object(check_tls.shutil, "which", return_value="openssl"):
            with mock.patch.object(check_tls, "openssl_version", return_value=((3, 5, 0), "OpenSSL 3.5.0")):
                with mock.patch.object(check_tls, "handshake", return_value=(0, chain_out)):
                    with mock.patch.object(
                        check_tls,
                        "parse_cert",
                        side_effect=[
                            {"subject": "CN=leaf.example", "cert_key_algorithm": "id-ecPublicKey", "cert_key_bits": 256},
                            {"subject": "CN=inter.ca", "cert_key_algorithm": "rsaEncryption", "cert_key_bits": 2048},
                        ],
                    ):
                        res = check_tls.check("example.com", 443)
        self.assertEqual(len(res["cert_chain"]), 2)
        self.assertEqual(res["cert_chain"][0]["subject"], "CN=leaf.example")
        self.assertEqual(res["cert_chain"][1]["subject"], "CN=inter.ca")

        import io
        buf = io.StringIO()
        with mock.patch.object(check_tls, "resolve_target_ips", return_value=(["93.184.216.34"], [])):
            with mock.patch.object(
                check_tls,
                "check",
                side_effect=[
                    {"host": "edge.example.com", "port": 443, "verdict": "PQ_KEY_EXCHANGE_OK", "notes": []},
                    {"host": "origin.example.com", "port": 8443, "verdict": "CLASSICAL_ONLY", "notes": []},
                ],
            ):
                with mock.patch.object(sys, "argv", [
                    "check_tls.py", "edge.example.com", "--origin", "origin.example.com:8443", "--json"
                ]):
                    with mock.patch.object(sys, "stdout", buf):
                        rc = check_tls.main()
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["origin"]["verdict"], "CLASSICAL_ONLY")

    def test_extra_hybrid_group_and_p256_ca_warning(self):
        secp_pq_out = (
            "Negotiated TLS1.3 group: SecP256r1MLKEM768\n"
            "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
            "    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_256_GCM_SHA384\n"
            "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n"
            "-----BEGIN CERTIFICATE-----\nP256CA\n-----END CERTIFICATE-----\n"
        )
        with mock.patch.object(check_tls.shutil, "which", return_value="openssl"):
            with mock.patch.object(check_tls, "openssl_version", return_value=((3, 5, 0), "OpenSSL 3.5.0")):
                with mock.patch.object(check_tls, "handshake", return_value=(0, secp_pq_out)) as hs:
                    with mock.patch.object(
                        check_tls,
                        "parse_cert",
                        side_effect=[
                            {"subject": "CN=leaf.example", "cert_key_algorithm": "id-ecPublicKey", "cert_key_bits": 256, "cert_curve": "prime256v1"},
                            {"subject": "CN=p256.ca", "cert_key_algorithm": "id-ecPublicKey", "cert_key_bits": 256, "cert_curve": "prime256v1"},
                        ],
                    ):
                        res = check_tls.check("example.com", 443)
        self.assertEqual(res["verdict"], "PQ_KEY_EXCHANGE_OK")
        self.assertEqual(res["group"], "SecP256r1MLKEM768")
        self.assertTrue(res.get("p256_ca_warning"))
        self.assertTrue(any("P-256 CA" in n or "P-256 key" in n for n in res["notes"]))
        self.assertIn("SecP256r1MLKEM768", hs.call_args.kwargs.get("groups", ""))

        # P-256 leaf with RSA CA must NOT set p256_ca_warning
        with mock.patch.object(check_tls.shutil, "which", return_value="openssl"):
            with mock.patch.object(check_tls, "openssl_version", return_value=((3, 5, 0), "OpenSSL 3.5.0")):
                with mock.patch.object(check_tls, "handshake", return_value=(0, secp_pq_out)):
                    with mock.patch.object(
                        check_tls,
                        "parse_cert",
                        side_effect=[
                            {"subject": "CN=leaf.example", "cert_key_algorithm": "id-ecPublicKey", "cert_key_bits": 256, "cert_curve": "prime256v1"},
                            {"subject": "CN=rsa.ca", "cert_key_algorithm": "rsaEncryption", "cert_key_bits": 2048},
                        ],
                    ):
                        res_ok = check_tls.check("example.com", 443)
        self.assertFalse(res_ok.get("p256_ca_warning"))

    def test_live_tls_optional(self):
        if os.environ.get("PQC_LIVE") != "1":
            self.skipTest("Set PQC_LIVE=1 with OpenSSL 3.5+ on PATH to run live TLS tests")
        ver, _ = check_tls.openssl_version()
        if not shutil.which("openssl") or ver is None or ver < (3, 5, 0):
            self.skipTest("OpenSSL 3.5+ not available on PATH")
        res = check_tls.check("pq.cloudflareresearch.com", 443)
        self.assertIn(res["verdict"], ("PQ_KEY_EXCHANGE_OK", "CLASSICAL_ONLY"))

    def test_ssrf_legacy_ipv4_and_dns_fail_closed(self):
        for legacy in ("127.1", "2130706433", "0x7f000001", "0177.0.0.1"):
            self.assertTrue(check_tls.is_private_target(legacy), legacy)
            with mock.patch.object(sys, "argv", ["check_tls.py", f"{legacy}:443"]):
                self.assertEqual(check_tls.main(), 2, legacy)
        with mock.patch.object(check_tls.socket, "getaddrinfo", side_effect=OSError("dns down")):
            with mock.patch.object(sys, "argv", ["check_tls.py", "unreachable.example.com"]):
                self.assertEqual(check_tls.main(), 2)
        for bad in ("http://example.com", "ftp://example.com", "127.0.0.1:443@example.com", "a..b.com"):
            with self.assertRaises(ValueError, msg=bad):
                check_tls.parse_target(bad)
        with mock.patch.object(check_tls, "run", return_value=(0, "")) as run_mock:
            check_tls.handshake("127.0.0.1", 443)
        self.assertNotIn("-servername", run_mock.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
