import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import cert_inspect  # noqa: E402
import scan_repo  # noqa: E402
import cbom  # noqa: E402


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag, content):
    return bytes([tag]) + _der_len(len(content)) + content


def _der_oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for val in parts[2:]:
        chunks = [val & 0x7F]
        val >>= 7
        while val:
            chunks.append(0x80 | (val & 0x7F))
            val >>= 7
        out.extend(reversed(chunks))
    return _der_tlv(0x06, bytes(out))


def _make_synthetic_der_cert(alg_oid, alg_params=b"", spk_payload=b"\x00", is_ca=None):
    """Build a minimal syntactically valid DER X.509v3 Certificate for unit tests."""
    version = _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
    serial = _der_tlv(0x02, b"\x01")
    sig_alg = _der_tlv(0x30, _der_oid("1.2.840.113549.1.1.11") + _der_tlv(0x05, b""))
    name = _der_tlv(0x30, b"")
    validity = _der_tlv(0x30, _der_tlv(0x17, b"260101000000Z") + _der_tlv(0x17, b"270101000000Z"))
    spki_alg = _der_tlv(0x30, _der_oid(alg_oid) + alg_params)
    spki = _der_tlv(0x30, spki_alg + _der_tlv(0x03, b"\x00" + spk_payload))
    tbs_body = version + serial + sig_alg + name + validity + name + spki
    if is_ca is not None:
        bc_inner = _der_tlv(0x30, _der_tlv(0x01, b"\xff" if is_ca else b"\x00"))
        bc_ext = _der_tlv(0x30, _der_oid("2.5.29.19") + _der_tlv(0x04, bc_inner))
        tbs_body += _der_tlv(0xA3, _der_tlv(0x30, bc_ext))
    tbs = _der_tlv(0x30, tbs_body)
    return _der_tlv(0x30, tbs + sig_alg + _der_tlv(0x03, b"\x00\x01"))


class TestCertInspect(unittest.TestCase):
    def test_synthetic_der_curves_and_tiers(self):
        # EC P-256 CA=True
        p256_ca = _make_synthetic_der_cert("1.2.840.10045.2.1", _der_oid("1.2.840.10045.3.1.7"), is_ca=True)
        info = cert_inspect.parse_der_certificate(p256_ca)
        self.assertEqual(info["algorithm"], "EC")
        self.assertEqual(info["curve"], "P-256")
        self.assertEqual(info["key_bits"], 256)
        self.assertTrue(info["is_ca"])
        self.assertEqual(info["nist_tier"], "sub384_deprecated")
        self.assertIn("P-256 CA distrust Feb/Mar 2027", info["summary"])

        # EC P-384 leaf
        p384 = _make_synthetic_der_cert("1.2.840.10045.2.1", _der_oid("1.3.132.0.34"), is_ca=False)
        info_p384 = cert_inspect.parse_der_certificate(p384)
        self.assertEqual(info_p384["curve"], "P-384")
        self.assertEqual(info_p384["key_bits"], 384)
        self.assertFalse(info_p384["is_ca"])
        self.assertEqual(info_p384["nist_tier"], "interim_p384_plus")

        # Ed25519
        ed = _make_synthetic_der_cert("1.3.101.112")
        info_ed = cert_inspect.parse_der_certificate(ed)
        self.assertEqual(info_ed["algorithm"], "Ed25519")
        self.assertEqual(info_ed["key_bits"], 256)
        self.assertEqual(info_ed["nist_tier"], "sub384_deprecated")

        # DSA 2048
        p_bytes = b"\x00" + (1 << 2047).to_bytes(256, "big")
        dsa_params = _der_tlv(0x30, _der_tlv(0x02, p_bytes))
        dsa = _make_synthetic_der_cert("1.2.840.10040.4.1", dsa_params)
        info_dsa = cert_inspect.parse_der_certificate(dsa)
        self.assertEqual(info_dsa["algorithm"], "DSA")
        self.assertEqual(info_dsa["key_bits"], 2048)
        self.assertEqual(info_dsa["nist_tier"], "immediate_mitigation")

        # RSA 1024 vs 2048
        n1024 = b"\x00" + (1 << 1023).to_bytes(128, "big")
        rsa1024 = _make_synthetic_der_cert(
            "1.2.840.113549.1.1.1",
            _der_tlv(0x05, b""),
            _der_tlv(0x30, _der_tlv(0x02, n1024) + _der_tlv(0x02, b"\x01\x00\x01")),
        )
        info_r1024 = cert_inspect.parse_der_certificate(rsa1024)
        self.assertEqual(info_r1024["algorithm"], "RSA")
        self.assertEqual(info_r1024["key_bits"], 1024)
        self.assertEqual(info_r1024["nist_tier"], "rsa_legacy_small")

        n2048 = b"\x00" + (1 << 2047).to_bytes(256, "big")
        rsa2048 = _make_synthetic_der_cert(
            "1.2.840.113549.1.1.1",
            _der_tlv(0x05, b""),
            _der_tlv(0x30, _der_tlv(0x02, n2048) + _der_tlv(0x02, b"\x01\x00\x01")),
        )
        info_r2048 = cert_inspect.parse_der_certificate(rsa2048)
        self.assertEqual(info_r2048["key_bits"], 2048)
        self.assertEqual(info_r2048["nist_tier"], "rsa_2048_plus")

        # ML-DSA-65
        mldsa = _make_synthetic_der_cert("2.16.840.1.101.3.4.3.18")
        info_pq = cert_inspect.parse_der_certificate(mldsa)
        self.assertEqual(info_pq["algorithm"], "ML-DSA-65")
        self.assertEqual(info_pq["nist_tier"], "pqc")

    def test_malformed_and_private_key_inputs_rejected_safely(self):
        for bad in (b"", b"not der", b"\x30\x80\x00\x00", b"\x30\x10\x01\x02", b"\x30" * 50, b"\x1f\x01\x00"):
            self.assertIsNone(cert_inspect.parse_der_certificate(bad))
        self.assertEqual(
            cert_inspect.inspect_pem_certificates("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
            [],
        )

    def test_scan_repo_and_cbom_handle_binary_der_and_pem_certs(self):
        p256_ca = _make_synthetic_der_cert("1.2.840.10045.2.1", _der_oid("1.2.840.10045.3.1.7"), is_ca=True)
        dsa_der = _make_synthetic_der_cert(
            "1.2.840.10040.4.1",
            _der_tlv(0x30, _der_tlv(0x02, b"\x00" + (1 << 2047).to_bytes(256, "big"))),
        )
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "certs"))
            os.makedirs(os.path.join(d, "tests"))
            # Add a null byte in DER payload via valid extension padding (already has \x00 bytes!).
            with open(os.path.join(d, "certs", "ca.der"), "wb") as fh:
                fh.write(p256_ca)
            with open(os.path.join(d, "certs", "legacy_dsa.crt"), "wb") as fh:
                fh.write(dsa_der)
            with open(os.path.join(d, "certs", "not_a_cert.der"), "wb") as fh:
                fh.write(b"\x30\x00\x00\x00\x00")
            with open(os.path.join(d, "tests", "ca.der"), "wb") as fh:
                fh.write(p256_ca)

            skipped = {}
            findings, n = scan_repo.scan(d, [], skipped=skipped)
            self.assertEqual(n, 3)  # 3 valid DER certs scanned; not_a_cert.der skipped
            self.assertEqual(skipped.get("utf16_or_binary"), 1)
            by_file = {f["file"]: f for f in findings}
            self.assertEqual(by_file["certs/ca.der"]["severity"], "MEDIUM")
            self.assertEqual(by_file["certs/ca.der"]["cert_info"]["curve"], "P-256")
            self.assertTrue(by_file["certs/ca.der"]["cert_info"]["is_ca"])
            self.assertEqual(by_file["certs/legacy_dsa.crt"]["severity"], "HIGH")
            self.assertEqual(by_file["certs/legacy_dsa.crt"]["cert_info"]["algorithm"], "DSA")
            self.assertEqual(by_file["tests/ca.der"]["severity"], "INFO")
            self.assertEqual(by_file["tests/ca.der"]["confidence"], "low")

            doc = cbom.build_cbom(findings, d, n)
            by_loc = {c["evidence"]["occurrences"][0]["location"]: c for c in doc["components"]}
            ca_comp = by_loc["certs/ca.der"]
            self.assertEqual(ca_comp["cryptoProperties"]["assetType"], "certificate")
            props = {p["name"]: p["value"] for p in ca_comp["properties"]}
            self.assertEqual(props["pqc:cert_curve"], "P-256")
            self.assertEqual(props["pqc:cert_key_bits"], "256")
            self.assertEqual(props["pqc:cert_is_ca"], "true")
            self.assertEqual(props["pqc:nist_tier"], "sub384_deprecated")
            self.assertEqual(props["pqc:migration_status"], "needs-review")

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
    def test_real_openssl_generated_pem_and_der_certs(self):
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, "k.pem")
            crt_pem = os.path.join(d, "p256.pem")
            crt_der = os.path.join(d, "p256.der")
            p384_key = os.path.join(d, "k384.pem")
            p384_pem = os.path.join(d, "p384.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-keyout", key, "-out", crt_pem, "-days", "1", "-nodes", "-subj", "/CN=p256-test"],
                check=True, capture_output=True, timeout=15,
            )
            subprocess.run(
                ["openssl", "x509", "-in", crt_pem, "-outform", "DER", "-out", crt_der],
                check=True, capture_output=True, timeout=15,
            )
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
                 "-keyout", p384_key, "-out", p384_pem, "-days", "1", "-nodes", "-subj", "/CN=p384-test"],
                check=True, capture_output=True, timeout=15,
            )
            os.remove(key)
            os.remove(p384_key)
            findings, _ = scan_repo.scan(d, [])
            by_file = {f["file"]: f for f in findings}
            self.assertEqual(by_file["p256.pem"]["cert_info"]["curve"], "P-256")
            self.assertEqual(by_file["p256.der"]["cert_info"]["curve"], "P-256")
            self.assertEqual(by_file["p256.der"]["cert_info"]["key_bits"], 256)
            self.assertEqual(by_file["p384.pem"]["cert_info"]["curve"], "P-384")
            self.assertEqual(by_file["p384.pem"]["cert_info"]["nist_tier"], "interim_p384_plus")
            # Sanity check JSON serialization
            json.dumps(findings)


class TestCertInspectCli(unittest.TestCase):
    def _run_script(self, *args):
        script = os.path.join(SCRIPTS_DIR, "cert_inspect.py")
        return subprocess.run(
            [sys.executable, script, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )

    def test_help_flag(self):
        proc = self._run_script("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("cert_path", proc.stdout)
        self.assertIn("--json", proc.stdout)

    def test_valid_der_and_pem_text_and_json_modes(self):
        import base64

        der = _make_synthetic_der_cert("1.2.840.10045.2.1", _der_oid("1.2.840.10045.3.1.7"), is_ca=True)
        b64 = base64.b64encode(der).decode("ascii")
        pem = f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"

        with tempfile.TemporaryDirectory() as d:
            der_path = os.path.join(d, "ca.der")
            pem_path = os.path.join(d, "ca.pem")
            with open(der_path, "wb") as fh:
                fh.write(der)
            with open(pem_path, "w", encoding="utf-8") as fh:
                fh.write(pem)

            txt = self._run_script(der_path)
            self.assertEqual(txt.returncode, 0)
            self.assertIn("EC P-256", txt.stdout)

            js = self._run_script("--json", pem_path)
            self.assertEqual(js.returncode, 0)
            payload = json.loads(js.stdout)
            self.assertEqual(len(payload["certificates"]), 1)
            self.assertEqual(payload["certificates"][0]["format"], "pem")
            self.assertEqual(payload["certificates"][0]["curve"], "P-256")
            self.assertTrue(payload["certificates"][0]["is_ca"])

    def test_cli_refuses_malformed_private_key_directory_missing_and_oversized(self):
        with tempfile.TemporaryDirectory() as d:
            bad_path = os.path.join(d, "bad.der")
            with open(bad_path, "wb") as fh:
                fh.write(b"not a cert")
            res_bad = self._run_script(bad_path)
            self.assertEqual(res_bad.returncode, 2)
            self.assertNotIn("Traceback", res_bad.stderr)

            key_path = os.path.join(d, "key.pem")
            with open(key_path, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
            res_key = self._run_script(key_path)
            self.assertEqual(res_key.returncode, 2)
            self.assertNotIn("AAAA", res_key.stdout)
            self.assertNotIn("AAAA", res_key.stderr)

            res_dir = self._run_script(d)
            self.assertEqual(res_dir.returncode, 2)
            self.assertNotIn("Traceback", res_dir.stderr)

            res_missing = self._run_script(os.path.join(d, "does-not-exist.pem"))
            self.assertEqual(res_missing.returncode, 2)
            self.assertNotIn("Traceback", res_missing.stderr)

            big_path = os.path.join(d, "big.der")
            with open(big_path, "wb") as fh:
                fh.seek(cert_inspect.MAX_CERT_BYTES)
                fh.write(b"\x00")
            res_big = self._run_script(big_path)
            self.assertEqual(res_big.returncode, 2)
            self.assertIn("larger than", res_big.stderr)
            self.assertNotIn("Traceback", res_big.stderr)

    def test_cli_refuses_symlink(self):
        der = _make_synthetic_der_cert("1.3.101.112")
        with tempfile.TemporaryDirectory() as d:
            real_path = os.path.join(d, "real.der")
            link_path = os.path.join(d, "link.der")
            with open(real_path, "wb") as fh:
                fh.write(der)
            try:
                os.symlink(real_path, link_path)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks not permitted in this environment")
            res = self._run_script(link_path)
            self.assertEqual(res.returncode, 2)
            self.assertIn("symlink", res.stderr)
            self.assertNotIn("Traceback", res.stderr)

    def test_pqc_migration_cli_cert_subcommand(self):
        if ROOT not in sys.path:
            sys.path.insert(0, ROOT)
        from pqc_migration_cli import cli

        der = _make_synthetic_der_cert("2.16.840.1.101.3.4.3.18")
        with tempfile.TemporaryDirectory() as d:
            cert_path = os.path.join(d, "pqc.der")
            with open(cert_path, "wb") as fh:
                fh.write(der)
            buf_out = os.path.join(d, "out.txt")
            proc = subprocess.run(
                [sys.executable, "-c",
                 "import sys; sys.path.insert(0, %r); from pqc_migration_cli import cli; sys.exit(cli.main(['cert', '--json', %r]))" % (ROOT, cert_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["certificates"][0]["algorithm"], "ML-DSA-65")
            self.assertIsNotNone(cli.cert_main)
            del buf_out


if __name__ == "__main__":
    unittest.main()
