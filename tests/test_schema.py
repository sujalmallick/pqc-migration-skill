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
        self.assertEqual(data.get("schema_version"), 1)
        self.assertIsInstance(data.get("files_scanned"), int)
        self.assertIsInstance(data.get("findings"), list)
        self.assertGreater(len(data["findings"]), 0)

        required_types = {
            "rule": str,
            "category": str,
            "severity": str,
            "confidence": str,
            "path_type": str,
            "config_source": str,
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
            self.assertIn(item["config_source"], ("config", "hardcoded", "unknown"))
            self.assertTrue(all(isinstance(ln, int) for ln in item["lines"]))

    def test_sarif_schema_contract(self):
        proc = subprocess.run(
            [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--sarif", "--fail-on", "HIGH"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        sarif = json.loads(proc.stdout)
        self.assertEqual(sarif.get("version"), "2.1.0")
        self.assertIn("$schema", sarif)
        runs = sarif.get("runs")
        self.assertIsInstance(runs, list)
        self.assertEqual(len(runs), 1)
        driver = runs[0]["tool"]["driver"]
        self.assertEqual(driver["name"], "pqc-migration-scan")
        self.assertGreater(len(driver["rules"]), 0)
        results = runs[0]["results"]
        self.assertGreater(len(results), 0)
        for res in results:
            self.assertIn(res["level"], ("error", "warning", "note"))
            loc = res["locations"][0]["physicalLocation"]
            self.assertNotIn("\\", loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)


if __name__ == "__main__":
    unittest.main()
