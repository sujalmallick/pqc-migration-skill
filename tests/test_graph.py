import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan_repo.py")
SAMPLE_REPO = os.path.join(ROOT, "tests", "fixtures", "sample_repo")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import graph  # noqa: E402


class TestGraphAndRisk(unittest.TestCase):
    def test_contextual_risk_scoring_buckets(self):
        tls_hit = {"rule": "kex-ecdh", "category": "key-exchange", "severity": "HIGH",
                   "confidence": "high", "path_type": "infra", "file": "nginx.conf", "line": 2}
        jwt_hit = {"rule": "jwt-sig", "category": "signature", "severity": "MEDIUM",
                   "confidence": "high", "path_type": "src", "file": "jwt.js", "line": 1}
        test_hit = {"rule": "rsa-keygen", "category": "key-generation", "severity": "INFO",
                    "confidence": "low", "path_type": "tests", "file": "tests/test_rsa.py", "line": 3}

        s_tls = graph.score_finding(tls_hit)
        s_jwt = graph.score_finding(jwt_hit)
        s_test = graph.score_finding(test_hit)

        self.assertEqual(s_tls["bucket"], "DO NOW")
        self.assertEqual(s_tls["exposure"], "external")
        self.assertEqual(s_jwt["bucket"], "KEEP FLEXIBLE")
        self.assertEqual(s_test["bucket"], "SKIPPED")
        self.assertGreater(s_tls["risk_score"], s_jwt["risk_score"])
        self.assertGreater(s_jwt["risk_score"], s_test["risk_score"])

    def test_cli_graph_json_and_mermaid_with_lockfiles_and_python_edges(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
                    "k = r.generate_private_key(public_exponent=65537, key_size=2048)\n"
                )
            with open(os.path.join(d, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "name": "demo",
                    "lockfileVersion": 3,
                    "packages": {"node_modules/jsonwebtoken": {"version": "9.0.2"}},
                }, fh)

            r_json = subprocess.run(
                [sys.executable, SCAN_SCRIPT, d, "--graph"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_json.returncode, 0, r_json.stderr)
            g = json.loads(r_json.stdout)
            self.assertEqual(g["schema_version"], 1)
            rels = {e["relation"] for e in g["edges"]}
            self.assertEqual(rels, {"uses", "depends_on", "imports_crypto"})

            r_mmd = subprocess.run(
                [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, "--graph", "--graph-format", "mermaid"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_mmd.returncode, 0, r_mmd.stderr)
            self.assertTrue(r_mmd.stdout.startswith("flowchart LR"))
            self.assertIn("DO NOW", r_mmd.stdout)

    def test_info_skipped_github_exposure_versioned_lib_and_mermaid_escape(self):
        info_hit = {"rule": "crypto-libs", "category": "library", "severity": "INFO",
                    "confidence": "medium", "path_type": "src", "file": "package.json", "line": 1}
        ci_hit = {"rule": "codesign", "category": "signature", "severity": "MEDIUM",
                  "confidence": "high", "path_type": "infra", "file": ".github/workflows/ci.yml", "line": 10}
        self.assertEqual(graph.score_finding(info_hit)["bucket"], "SKIPPED")
        self.assertEqual(graph.score_finding(ci_hit)["exposure"], "application")

        rendered = graph.render_mermaid({
            "nodes": [{"id": "file:a.py", "label": "a.py"}],
            "edges": [{"from": "file:a.py", "to": "file:a.py", "relation": "imports_crypto", "symbol": 'foo"bar'}],
        })
        self.assertIn("foo#quot;bar", rendered)

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "go.sum"), "w", encoding="utf-8") as fh:
                fh.write("golang.org/x/crypto v0.32.0 h1:x=\n")
            g = graph.build_graph([], d, 1)
            lib_ids = [n["id"] for n in g["nodes"] if n["kind"] == "library"]
            self.assertEqual(lib_ids, ["lib:golang:golang.org/x/crypto@v0.32.0"])

    def test_graph_traversal_and_mermaid_injection_blocked(self):
        with tempfile.TemporaryDirectory() as outer:
            repo = os.path.join(outer, "repo")
            os.makedirs(repo)
            with open(os.path.join(outer, "outside.py"), "w", encoding="utf-8") as fh:
                fh.write("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n")
            edges = graph._collect_python_edges(repo, [{"file": "../outside.py"}], set())
            self.assertEqual(edges, [])

        rendered = graph.render_mermaid({
            "nodes": [
                {"id": "file:a-b.py", "label": "a-b.py"},
                {"id": "file:a_b.py", "label": 'a_b.py"]\nclick x "javascript:alert(1)"'},
            ],
            "edges": [
                {"from": "file:a-b.py", "to": "file:a_b.py", "relation": "imports_crypto", "symbol": "foo\n--> bar"},
            ],
        })
        node_lines = [ln.strip() for ln in rendered.splitlines() if ln.strip().endswith('"]')]
        self.assertEqual(len(node_lines), 2)
        node_ids = [ln.split("[", 1)[0] for ln in node_lines]
        self.assertEqual(len(set(node_ids)), 2)
        self.assertEqual(len(rendered.splitlines()), 4)
        self.assertNotIn('click x "', rendered)

    def test_mermaid_escapes_directive_and_delimiter_chars(self):
        rendered = graph.render_mermaid({
            "nodes": [{"id": "file:a%%{init:{}}%%.py", "label": "a%%{init:{}}%%;b#c.py"}],
            "edges": [],
        })
        self.assertNotIn("%%", rendered)
        self.assertNotIn("%%{", rendered)
        self.assertNotIn("{init:", rendered)
        self.assertNotIn("a%%", rendered)
        self.assertIn("&#37;&#37;&#123;init:&#123;&#125;&#125;&#37;&#37;&#59;b&#35;c.py", rendered)


    def test_tls_pinning_and_tls_groups_pq_urgency_labels(self):
        """Issue #361: these rules must not carry the confidentiality_hndl urgency."""
        pinning = {"rule": "tls-pinning", "category": "encryption", "severity": "MEDIUM",
                   "confidence": "high", "path_type": "src", "file": "app.conf", "line": 1}
        groups = {"rule": "tls-groups-pq", "category": "key-exchange", "severity": "MEDIUM",
                  "confidence": "high", "path_type": "src", "file": "nginx.conf", "line": 4}
        s_pin = graph.score_finding(pinning)
        s_grp = graph.score_finding(groups)
        self.assertEqual(s_pin["urgency"], "ca_rotation_review")
        self.assertNotEqual(s_pin["urgency"], "confidentiality_hndl")
        self.assertEqual(s_grp["urgency"], "pqc_ready")
        self.assertNotEqual(s_grp["urgency"], "confidentiality_hndl")
        self.assertEqual(s_grp["bucket"], "SKIPPED")

if __name__ == "__main__":
    unittest.main()
