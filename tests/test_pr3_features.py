import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan_repo.py")


class TestRecallMultiOutputAndMetadata(unittest.TestCase):
    def test_recall_rules_and_single_pass_multi_output_with_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "lib.rs"), "w", encoding="utf-8") as fh:
                fh.write("use aws_lc_rs::agreement;\nuse ring::signature;\n")
            with open(os.path.join(d, "auth.go"), "w", encoding="utf-8") as fh:
                fh.write("package auth\nfunc gen() { pki.GenerateECPrivateKey(384) }\n")
            with open(os.path.join(d, "token.ts"), "w", encoding="utf-8") as fh:
                fh.write(
                    "import { jwtVerify } from 'jose';\n"
                    "const SUPPORTED_ALGORITHM_IDS = [-8, -7, -257];\n"
                )
            with open(os.path.join(d, "blob.bin"), "wb") as fh:
                fh.write(b"\x00\x01\x02binary")

            out_dir = os.path.join(d, "_out")
            j_out = os.path.join(out_dir, "scan.json")
            c_out = os.path.join(out_dir, "cbom.json")
            g_out = os.path.join(out_dir, "graph.json")
            s_out = os.path.join(out_dir, "scan.sarif")

            proc = subprocess.run(
                [
                    sys.executable, SCAN_SCRIPT, d,
                    "--json-out", j_out,
                    "--cbom-out", c_out,
                    "--graph-out", g_out,
                    "--sarif-out", s_out,
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for p in (j_out, c_out, g_out, s_out):
                self.assertTrue(os.path.isfile(p), f"missing {p}")

            scan_doc = json.loads(open(j_out, encoding="utf-8").read())
            self.assertIn("skill_version", scan_doc)
            self.assertIn("utf16_or_binary", scan_doc.get("skipped_files", {}))
            self.assertIn("blob.bin", scan_doc["skipped_files"]["utf16_or_binary"])

            rules_by_file = {}
            for f in scan_doc["findings"]:
                rules_by_file.setdefault(f["file"], set()).add(f["rule"])
            self.assertIn("kex-ecdh", rules_by_file.get("lib.rs", set()))
            self.assertIn("rsa-sign", rules_by_file.get("lib.rs", set()))
            self.assertIn("ecc-keygen", rules_by_file.get("auth.go", set()))
            self.assertIn("jwt-sig", rules_by_file.get("token.ts", set()))

            cbom_doc = json.loads(open(c_out, encoding="utf-8").read())
            self.assertEqual(cbom_doc["metadata"]["tools"]["components"][0]["version"], scan_doc["skill_version"])

            graph_doc = json.loads(open(g_out, encoding="utf-8").read())
            self.assertEqual(graph_doc["skill_version"], scan_doc["skill_version"])


if __name__ == "__main__":
    unittest.main()
