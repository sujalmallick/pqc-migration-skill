import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan_repo.py")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import ast_go  # noqa: E402


class TestAstGoConfigSource(unittest.TestCase):
    def test_env_read_tracked_across_statements_to_call(self):
        src = (
            "package main\n"
            "func main() {\n"
            "\tbits := os.Getenv(\"KEY_BITS\")\n"
            "\tkey, err := rsa.GenerateKey(rand.Reader, bits)\n"
            "\t_ = key\n"
            "\t_ = err\n"
            "}\n"
        )
        ok, line_sources = ast_go.analyze_go_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(line_sources.get(4), "config")

    def test_literal_assignment_stays_hardcoded(self):
        src = (
            "package main\n"
            "func main() {\n"
            "\tbits := 2048\n"
            "\tkey, err := rsa.GenerateKey(rand.Reader, bits)\n"
            "\t_ = key\n"
            "\t_ = err\n"
            "}\n"
        )
        ok, line_sources = ast_go.analyze_go_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(line_sources.get(4), "hardcoded")

    def test_branch_conflict_falls_back_to_unknown(self):
        src = (
            "package main\n"
            "func main() {\n"
            "\talg := \"RS256\"\n"
            "\tif useEnv {\n"
            "\t\talg = os.Getenv(\"ALG\")\n"
            "\t}\n"
            "\ttoken := jwt.New(signMethod(alg))\n"
            "\t_ = token\n"
            "}\n"
        )
        ok, line_sources = ast_go.analyze_go_with_config(src)
        self.assertTrue(ok)
        self.assertNotIn(7, line_sources)

    def test_sibling_functions_keep_separate_origins(self):
        src = (
            "package main\n"
            "func configured() {\n"
            "\tbits := os.Getenv(\"KEY_BITS\")\n"
            "\trsa.GenerateKey(rand.Reader, bits)\n"
            "}\n"
            "func fixed() {\n"
            "\tbits := 2048\n"
            "\trsa.GenerateKey(rand.Reader, bits)\n"
            "}\n"
        )
        ok, line_sources = ast_go.analyze_go_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(line_sources.get(4), "config")
        self.assertEqual(line_sources.get(8), "hardcoded")

    def test_package_constant_argument_is_hardcoded(self):
        src = (
            "package main\n"
            "func main() {\n"
            "\tminVersion := tls.VersionTLS10\n"
            "\tcfg := newTLSConfig(minVersion)\n"
            "\t_ = cfg\n"
            "}\n"
        )
        ok, line_sources = ast_go.analyze_go_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(line_sources.get(4), "hardcoded")

    def test_viper_read_is_config(self):
        src = (
            "package main\n"
            "func main() {\n"
            "\talg := viper.GetString(\"jwt.alg\")\n"
            "\ttoken := jwt.New(signMethod(alg))\n"
            "\t_ = token\n"
            "}\n"
        )
        ok, line_sources = ast_go.analyze_go_with_config(src)
        self.assertTrue(ok)
        self.assertEqual(line_sources.get(4), "config")


class TestScanRepoGoConfigSource(unittest.TestCase):
    def _scan(self, files):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        for name, body in files.items():
            path = os.path.join(tmp, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(body)
        out = os.path.join(tmp, "recon.json")
        proc = subprocess.run(
            [sys.executable, SCAN_SCRIPT, tmp, "--json-out", out],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, encoding="utf-8") as handle:
            return json.load(handle)

    def test_go_finding_reports_config_source(self):
        body = (
            "package main\n"
            "import (\n"
            "\t\"crypto/rand\"\n"
            "\t\"crypto/rsa\"\n"
            "\t\"os\"\n"
            ")\n"
            "func main() {\n"
            "\tbits := os.Getenv(\"KEY_BITS\")\n"
            "\tkey, _ := rsa.GenerateKey(rand.Reader, bits)\n"
            "\t_ = key\n"
            "}\n"
        )
        data = self._scan({"main.go": body})
        hits = [
            hit
            for hit in data.get("findings", [])
            if hit.get("file", "").endswith("main.go") and hit.get("rule") == "rsa-keygen"
        ]
        self.assertTrue(hits, data.get("findings"))
        # A keygen call is a fixed-algorithm rule, so the config read must not
        # relabel it as swappable.
        self.assertEqual(hits[0]["config_source"], "hardcoded")


if __name__ == "__main__":
    unittest.main()
