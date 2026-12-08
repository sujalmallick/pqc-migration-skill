import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_SCRIPT = os.path.join(ROOT, "pqc-migration", "scripts", "scan_repo.py")
SAMPLE_REPO = os.path.join(ROOT, "tests", "fixtures", "sample_repo")


class TestSchema(unittest.TestCase):
    def test_json_schema_contract(self):
        proc = subprocess.run(
            [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, dict)
        self.assertIn(data.get("schema_version"), (1, 2))
        self.assertIsInstance(data.get("files_scanned"), int)
        self.assertIsInstance(data.get("findings"), list)
        self.assertGreater(len(data["findings"]), 0)

        required_types = {
            "rule": str,
            "category": str,
            "severity": str,
            "confidence": str,
            "path_type": str,
            "file": str,
            "line": int,
            "lines": list,
            "count": int,
            "snippet": str,
            "note": str,
        }
        for item in data["findings"]:
            for key, typ in required_types.items():
                self.assertIn(key, item)
                self.assertIsInstance(item[key], typ, f"{key} should be {typ}")
            self.assertTrue(all(isinstance(ln, int) for ln in item["lines"]))


if __name__ == "__main__":
    unittest.main()
