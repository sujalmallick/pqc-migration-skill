import json
import os
import subprocess
import sys
import tempfile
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
        self.assertIsInstance(data.get("skill_version"), str)
        self.assertTrue(data["skill_version"])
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

    def test_json_stdout_and_json_out_parity(self):
        with tempfile.TemporaryDirectory() as d:
            out_path = os.path.join(d, "report.json")
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--json", "--json-out", out_path],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            stdout_data = json.loads(proc.stdout)
            with open(out_path, encoding="utf-8") as fh:
                file_data = json.load(fh)
            self.assertEqual(set(stdout_data.keys()), set(file_data.keys()))
            self.assertIn("skill_version", stdout_data)
            self.assertEqual(stdout_data, file_data)

    def test_csv_schema_contract_and_json_version_unchanged(self):
        expected_columns = [
            "rule", "category", "severity", "confidence", "path_type",
            "config_source", "file", "line", "count", "snippet", "note",
        ]
        with tempfile.TemporaryDirectory() as d:
            csv_proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--csv"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(csv_proc.returncode, 0, csv_proc.stderr)

            import csv
            import io

            reader = csv.DictReader(io.StringIO(csv_proc.stdout))
            self.assertEqual(reader.fieldnames, expected_columns)
            rows = list(reader)
            self.assertTrue(rows)

            json_proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(json_proc.returncode, 0, json_proc.stderr)
            self.assertEqual(json.loads(json_proc.stdout)["schema_version"], 1)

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
        driver_rule_ids = {r["id"] for r in driver["rules"]}
        results = runs[0]["results"]
        self.assertGreater(len(results), 0)
        for res in results:
            self.assertIn(res["ruleId"], driver_rule_ids)
            self.assertIn(res["level"], ("error", "warning", "note"))
            loc = res["locations"][0]["physicalLocation"]
            self.assertNotIn("\\", loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)

    def test_sarif_no_orphan_rule_ids_for_tls_groups_pq(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "nginx.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_ecdh_curve X25519MLKEM768:X25519;\n")
            proc = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--sarif"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            sarif = json.loads(proc.stdout)
            run = sarif["runs"][0]
            driver_rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
            result_rule_ids = [res["ruleId"] for res in run["results"]]
            self.assertIn("tls-groups-pq", result_rule_ids)
            self.assertIn("tls-groups-pq", driver_rule_ids)
            for res in run["results"]:
                self.assertIn(res["ruleId"], driver_rule_ids)


if __name__ == "__main__":
    unittest.main()
