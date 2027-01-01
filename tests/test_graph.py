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

    def test_backup_upload_tls_groups_pq_and_comment_pqc_present_skipped(self):
        backup_hit = {"rule": "backup-upload", "category": "backup", "severity": "INFO",
                      "confidence": "medium", "path_type": "src", "file": "scripts/backup.sh", "line": 4}
        backup_non_info = {"rule": "backup-upload", "category": "backup", "severity": "MEDIUM",
                           "confidence": "high", "path_type": "infra", "file": "deploy/backup.sh", "line": 8}
        tls_pq_hit = {"rule": "tls-groups-pq", "category": "key-exchange", "severity": "INFO",
                      "confidence": "high", "path_type": "infra", "file": "nginx.conf", "line": 5}
        pqc_comment = {"rule": "pqc-present", "category": "pqc-present", "severity": "INFO",
                       "confidence": "low", "path_type": "src", "file": "app.py", "line": 1}
        tls_hit = {"rule": "tls-groups", "category": "key-exchange", "severity": "HIGH",
                   "confidence": "high", "path_type": "infra", "file": "nginx.conf", "line": 2}
        jwt_hit = {"rule": "jwt-sig", "category": "signature", "severity": "MEDIUM",
                   "confidence": "high", "path_type": "src", "file": "jwt.js", "line": 1}

        s_backup = graph.score_finding(backup_hit)
        s_backup_hi = graph.score_finding(backup_non_info)
        s_tls_pq = graph.score_finding(tls_pq_hit)
        s_pqc_c = graph.score_finding(pqc_comment)
        s_tls = graph.score_finding(tls_hit)
        s_jwt = graph.score_finding(jwt_hit)

        self.assertEqual(s_backup["bucket"], "SKIPPED")
        self.assertEqual(s_backup["urgency"], "inventory")
        self.assertEqual(s_backup_hi["bucket"], "SKIPPED")
        self.assertEqual(s_tls_pq["bucket"], "SKIPPED")
        self.assertEqual(s_tls_pq["urgency"], "pqc_ready")
        self.assertEqual(s_pqc_c["bucket"], "SKIPPED")
        self.assertEqual(s_pqc_c["urgency"], "inventory")
        self.assertEqual(s_pqc_c["risk_score"], 5)
        self.assertGreater(s_tls["risk_score"], s_jwt["risk_score"])
        self.assertGreater(s_jwt["risk_score"], s_tls_pq["risk_score"])
        self.assertGreater(s_tls_pq["risk_score"], s_backup["risk_score"])
        self.assertGreater(s_backup["risk_score"], s_pqc_c["risk_score"])

    def test_cached_python_edges_skip_reparse_and_respect_allowed_files(self):
        from unittest import mock
        import ast_python

        findings = [
            {"rule": "rsa-keygen", "category": "key-generation", "severity": "MEDIUM",
             "confidence": "high", "path_type": "src", "file": "app.py", "line": 2},
            {"rule": "ecc-keygen", "category": "key-generation", "severity": "MEDIUM",
             "confidence": "high", "path_type": "src", "file": "other.py", "line": 3},
        ]
        cached = {
            "app.py": [("cryptography.hazmat.primitives.asymmetric.rsa", "generate_private_key", "rsa-keygen", 2)],
            "other.py": [("cryptography.hazmat.primitives.asymmetric.ec", "generate_private_key", "ecc-keygen", 3)],
        }
        with mock.patch.object(ast_python, "analyze_python", side_effect=AssertionError("must not re-parse")):
            with tempfile.TemporaryDirectory() as d:
                g = graph.build_graph(
                    findings,
                    d,
                    2,
                    lockfile_deps=[],
                    python_edges=cached,
                )
                imports = [e for e in g["edges"] if e["relation"] == "imports_crypto"]
                self.assertEqual(len(imports), 2)
                self.assertEqual(imports[0]["from"], "file:app.py")
                self.assertEqual(imports[0]["to"], "rule:rsa-keygen")
                self.assertEqual(imports[0]["symbol"], "generate_private_key")

                g_filtered = graph.build_graph(
                    findings,
                    d,
                    2,
                    lockfile_deps=[],
                    python_edges=cached,
                    allowed_files={"app.py"},
                )
                imports_filtered = [e for e in g_filtered["edges"] if e["relation"] == "imports_crypto"]
                self.assertEqual([e["from"] for e in imports_filtered], ["file:app.py"])

                g_empty = graph.build_graph(
                    findings,
                    d,
                    2,
                    lockfile_deps=[],
                    python_edges={},
                )
                self.assertEqual([e for e in g_empty["edges"] if e["relation"] == "imports_crypto"], [])

    def test_filtered_lockfiles_and_preextracted_deps(self):
        from unittest import mock
        import cbom

        with tempfile.TemporaryDirectory() as d:
            kept_dir = os.path.join(d, "kept")
            ignored_dir = os.path.join(d, "ignored_sub")
            os.makedirs(kept_dir)
            os.makedirs(ignored_dir)
            with open(os.path.join(kept_dir, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "name": "kept",
                    "lockfileVersion": 3,
                    "packages": {"node_modules/jsonwebtoken": {"version": "9.0.2"}},
                }, fh)
            with open(os.path.join(ignored_dir, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "name": "ignored",
                    "lockfileVersion": 3,
                    "packages": {"node_modules/node-forge": {"version": "1.3.1"}},
                }, fh)

            # allowed_files filters out ignored_sub/package-lock.json when lockfile_deps/lockfiles omitted
            g_allowed = graph.build_graph([], d, 1, allowed_files={"kept/package-lock.json"})
            lock_nodes = sorted(n["label"] for n in g_allowed["nodes"] if n["kind"] == "lockfile")
            lib_nodes = sorted(n["label"] for n in g_allowed["nodes"] if n["kind"] == "library")
            self.assertEqual(lock_nodes, ["kept/package-lock.json"])
            self.assertEqual(lib_nodes, ["jsonwebtoken@9.0.2"])

            # lockfiles=[] must not fall back to walking the whole repo
            with mock.patch.object(cbom, "extract_lockfile_deps", return_value=[]) as mocked_extract:
                g_none = graph.build_graph([], d, 0, lockfiles=[])
                mocked_extract.assert_called_once()
                _, kwargs = mocked_extract.call_args
                self.assertEqual(kwargs.get("lockfiles"), [])
                self.assertEqual([n for n in g_none["nodes"] if n["kind"] == "library"], [])

            # pre-extracted lockfile_deps bypasses cbom.extract_lockfile_deps entirely
            pre = [
                {
                    "ecosystem": "npm",
                    "name": "jsonwebtoken",
                    "version": "9.0.2",
                    "purl": "pkg:npm/jsonwebtoken@9.0.2",
                    "pqc_status": "classical_only",
                    "lockfile": "kept/package-lock.json",
                },
                {
                    "ecosystem": "npm",
                    "name": "node-forge",
                    "version": "1.3.1",
                    "purl": "pkg:npm/node-forge@1.3.1",
                    "pqc_status": "classical_only",
                    "lockfile": "ignored_sub/package-lock.json",
                },
            ]
            with mock.patch.object(cbom, "extract_lockfile_deps", side_effect=AssertionError("must not re-extract")):
                g_pre = graph.build_graph([], d, 1, lockfile_deps=pre, allowed_files={"kept/package-lock.json"})
            self.assertEqual(
                [n["label"] for n in g_pre["nodes"] if n["kind"] == "library"],
                ["jsonwebtoken@9.0.2"],
            )

    def test_mermaid_output_integrity(self):
        import re

        findings = [
            {"rule": "kex-ecdh", "category": "key-exchange", "severity": "HIGH",
             "confidence": "high", "path_type": "src", "file": 'src/a<b|"c">[d]`e`.py', "line": 1},
            {"rule": "pqc-present", "category": "pqc-present", "severity": "INFO",
             "confidence": "low", "path_type": "src", "file": "src/a_b_c_d_e.py", "line": 2},
        ]
        pre_deps = [{
            "ecosystem": "npm",
            "name": "jsonwebtoken",
            "version": "9.0.2",
            "purl": "pkg:npm/jsonwebtoken@9.0.2",
            "pqc_status": "classical_only",
            "lockfile": "package-lock.json",
        }]
        cached = {
            'src/a<b|"c">[d]`e`.py': [("mod|1", 'sym"2`', "kex-ecdh", 1)],
        }
        g = graph.build_graph(findings, ".", 2, lockfile_deps=pre_deps, python_edges=cached)
        mmd = graph.render_mermaid(g)
        lines = mmd.splitlines()
        self.assertEqual(lines[0], "flowchart LR")
        node_re = re.compile(r'^\s+([A-Za-z0-9_]+_[0-9a-f]{8})\["(.*)"\]$')
        edge_re = re.compile(r'^\s+([A-Za-z0-9_]+_[0-9a-f]{8}) -->\|"(.*)"\| ([A-Za-z0-9_]+_[0-9a-f]{8})$')
        node_ids = set()
        edge_count = 0
        for ln in lines[1:]:
            nm = node_re.match(ln)
            em = edge_re.match(ln)
            if nm:
                self.assertNotIn(nm.group(1), node_ids)
                node_ids.add(nm.group(1))
                self.assertNotIn('"', nm.group(2))
                self.assertNotIn("<", nm.group(2))
                self.assertNotIn(">", nm.group(2))
                self.assertNotIn("`", nm.group(2))
            elif em:
                edge_count += 1
                self.assertIn(em.group(1), node_ids)
                self.assertIn(em.group(3), node_ids)
                self.assertNotIn('"', em.group(2))
                self.assertNotIn("`", em.group(2))
            else:
                self.fail(f"unexpected Mermaid line: {ln!r}")
        self.assertEqual(len(node_ids), len(g["nodes"]))
        self.assertEqual(edge_count, len(g["edges"]))

    def test_maven_dep_and_rust_cfg_test_skipped(self):
        findings = [
            {"rule": "pqc-present", "category": "pqc-present", "severity": "INFO",
             "confidence": "low", "path_type": "tests", "file": "src/jwk.rs", "line": 783},
            {"rule": "jwt-sig", "category": "signature", "severity": "INFO",
             "confidence": "low", "path_type": "tests", "file": "src/header.rs", "line": 385},
        ]
        maven_deps = [{
            "ecosystem": "maven",
            "name": "org.bouncycastle/bcprov-jdk18on",
            "version": "1.78",
            "purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78",
            "pqc_status": "check_version",
            "lockfile": "pom.xml",
        }]
        g = graph.build_graph(findings, ".", 2, lockfile_deps=maven_deps, python_edges={})
        self.assertEqual(g["summary"]["buckets"], {"DO NOW": 0, "PLAN LATER": 0, "KEEP FLEXIBLE": 0, "SKIPPED": 2})

        uses_edges = [e for e in g["edges"] if e["relation"] == "uses"]
        for edge in uses_edges:
            self.assertEqual(edge["bucket"], "SKIPPED")
            self.assertEqual(edge["exposure"], "non_prod")
            self.assertEqual(edge["risk_score"], 0)

        lib_nodes = [n for n in g["nodes"] if n["kind"] == "library"]
        self.assertEqual(len(lib_nodes), 1)
        self.assertEqual(lib_nodes[0]["id"], "lib:maven:org.bouncycastle/bcprov-jdk18on@1.78")
        self.assertEqual(lib_nodes[0]["ecosystem"], "maven")

        dep_edges = [e for e in g["edges"] if e["relation"] == "depends_on"]
        self.assertEqual(len(dep_edges), 1)
        self.assertEqual(dep_edges[0]["from"], "file:pom.xml")
        self.assertEqual(dep_edges[0]["to"], "lib:maven:org.bouncycastle/bcprov-jdk18on@1.78")

        mmd = graph.render_mermaid(g)
        self.assertTrue(mmd.startswith("flowchart LR"))
        self.assertIn("org.bouncycastle/bcprov-jdk18on@1.78", mmd)
        self.assertIn("pom.xml", mmd)
        self.assertIn("SKIPPED (0)", mmd)

    def test_edge_ordering_is_deterministic_for_same_rule_imports(self):
        """Issue #405: same file, same rule, several imports_crypto edges."""
        findings = [
            {"rule": "rsa-keygen", "category": "key-generation", "severity": "MEDIUM",
             "confidence": "high", "path_type": "src", "file": "app.py", "line": 3},
        ]
        # Deliberately shuffled: line decides first, then module, then symbol.
        cached = {
            "app.py": [
                ("pkg.b", "beta", "rsa-keygen", 9),
                ("pkg.a", "zeta", "rsa-keygen", 3),
                ("pkg.c", "gamma", "rsa-keygen", 3),
                ("pkg.a", "alpha", "rsa-keygen", 3),
            ],
        }
        # Same lockfile and library, so only pqc_status can order these two.
        deps = [
            {"ecosystem": "npm", "name": "jsonwebtoken", "version": "9.0.2",
             "purl": "pkg:npm/jsonwebtoken@9.0.2", "pqc_status": "classical_only",
             "lockfile": "package-lock.json"},
            {"ecosystem": "npm", "name": "jsonwebtoken", "version": "9.0.2",
             "purl": "pkg:npm/jsonwebtoken@9.0.2", "pqc_status": "check_version",
             "lockfile": "package-lock.json"},
        ]
        g = graph.build_graph(findings, ".", 1, lockfile_deps=deps, python_edges=cached)
        imports = [e for e in g["edges"] if e["relation"] == "imports_crypto"]
        self.assertEqual(
            [(e["line"], e["module"], e["symbol"]) for e in imports],
            [(3, "pkg.a", "alpha"), (3, "pkg.a", "zeta"),
             (3, "pkg.c", "gamma"), (9, "pkg.b", "beta")],
        )
        dep_edges = [e for e in g["edges"] if e["relation"] == "depends_on"]
        self.assertEqual([e["pqc_status"] for e in dep_edges],
                         ["check_version", "classical_only"])

    def test_usg_dec2026_immediate_mitigation_rules_do_now(self):
        for rule, cat in (
            ("pairing-ecc", "key-exchange"),
            ("deprecated-dh", "key-exchange"),
            ("dsa-keygen", "key-generation"),
            ("dsa-sign", "signature"),
        ):
            scored = graph.score_finding({
                "rule": rule,
                "category": cat,
                "severity": "HIGH",
                "confidence": "high",
                "path_type": "src",
                "file": "app.py",
                "line": 1,
            })
            self.assertEqual(scored["urgency"], "immediate_mitigation", rule)
            self.assertEqual(scored["bucket"], "DO NOW", rule)


class TestGraphFilters(unittest.TestCase):
    """Issue #448: --graph-bucket and --graph-min-risk."""

    FINDINGS = [
        # DO NOW (100), in a file that also has a library in DEPS
        {"rule": "kex-ecdh", "category": "key-exchange", "severity": "HIGH",
         "confidence": "high", "path_type": "infra", "file": "go.mod", "line": 2},
        # KEEP FLEXIBLE (65)
        {"rule": "jwt-sig", "category": "signature", "severity": "MEDIUM",
         "confidence": "high", "path_type": "src", "file": "app.py", "line": 1},
        # PLAN LATER (90)
        {"rule": "rsa-keygen", "category": "key-generation", "severity": "HIGH",
         "confidence": "high", "path_type": "src", "file": "app.py", "line": 3},
        # SKIPPED (0)
        {"rule": "rsa-keygen", "category": "key-generation", "severity": "INFO",
         "confidence": "low", "path_type": "tests", "file": "tests/test_rsa.py", "line": 3},
    ]
    DEPS = [
        {"lockfile": "go.mod", "ecosystem": "golang", "name": "golang.org/x/crypto",
         "version": "v0.32.0", "pqc_status": "check_version"},
        {"lockfile": "web/package-lock.json", "ecosystem": "npm", "name": "jsonwebtoken",
         "version": "9.0.2", "pqc_status": "classical_only"},
    ]
    PY_EDGES = {
        "app.py": [("cryptography", "rsa", "rsa-keygen", 1), ("jwt", "encode", "jwt-sig", 2)],
        "tests/test_rsa.py": [("cryptography", "rsa", "rsa-keygen", 1)],
    }

    def build(self, **filters):
        return graph.build_graph(
            self.FINDINGS, ROOT, 4, lockfile_deps=self.DEPS, python_edges=self.PY_EDGES, **filters
        )

    def edge_set(self, g):
        return {(e["from"], e["relation"], e["to"]) for e in g["edges"]}

    def assert_consistent(self, g):
        """Every node is used by an edge, every edge has its nodes, and the summary matches."""
        linked = {e["from"] for e in g["edges"]} | {e["to"] for e in g["edges"]}
        self.assertEqual({n["id"] for n in g["nodes"]}, linked)
        self.assertEqual(g["summary"]["nodes"], len(g["nodes"]))
        self.assertEqual(g["summary"]["edges"], len(g["edges"]))
        uses = [e for e in g["edges"] if e["relation"] == "uses"]
        self.assertEqual(sum(g["summary"]["buckets"].values()), len(uses))

    def test_no_filters_keeps_everything(self):
        g = self.build()
        self.assertEqual(g, self.build(buckets=None, min_risk=None))
        self.assertEqual(g["summary"], {
            "nodes": 9,
            "edges": 9,
            "buckets": {"DO NOW": 1, "PLAN LATER": 1, "KEEP FLEXIBLE": 1, "SKIPPED": 1},
        })
        self.assertIn("file:web/package-lock.json", {n["id"] for n in g["nodes"]})

    def test_bucket_keeps_matching_findings_and_their_libraries(self):
        g = self.build(buckets={"DO NOW"})
        self.assertEqual(self.edge_set(g), {
            ("file:go.mod", "uses", "rule:kex-ecdh"),
            ("file:go.mod", "depends_on", "lib:golang:golang.org/x/crypto@v0.32.0"),
        })
        self.assertEqual(g["summary"]["buckets"],
                         {"DO NOW": 1, "PLAN LATER": 0, "KEEP FLEXIBLE": 0, "SKIPPED": 0})
        self.assert_consistent(g)

    def test_bucket_drops_other_rules_and_imports_of_the_same_file(self):
        g = self.build(buckets={"PLAN LATER"})
        self.assertEqual(self.edge_set(g), {
            ("file:app.py", "uses", "rule:rsa-keygen"),
            ("file:app.py", "imports_crypto", "rule:rsa-keygen"),
        })
        self.assert_consistent(g)

    def test_min_risk_boundaries(self):
        for min_risk, expected in ((65, 3), (66, 2), (90, 2), (91, 1), (100, 1)):
            with self.subTest(min_risk=min_risk):
                g = self.build(min_risk=min_risk)
                uses = [e for e in g["edges"] if e["relation"] == "uses"]
                self.assertEqual(len(uses), expected)
                self.assertTrue(all(e["risk_score"] >= min_risk for e in uses))
                self.assert_consistent(g)

    def test_min_risk_zero_keeps_findings_but_drops_unconnected_libraries(self):
        full, g = self.build(), self.build(min_risk=0)
        self.assertEqual(g["summary"]["buckets"], full["summary"]["buckets"])
        # web/package-lock.json has a library but no finding, so only the unfiltered graph has it.
        self.assertEqual(self.edge_set(full) - self.edge_set(g), {
            ("file:web/package-lock.json", "depends_on", "lib:npm:jsonwebtoken@9.0.2"),
        })
        self.assertEqual({n["id"] for n in full["nodes"]} - {n["id"] for n in g["nodes"]},
                         {"file:web/package-lock.json", "lib:npm:jsonwebtoken@9.0.2"})
        self.assertLessEqual(self.edge_set(g), self.edge_set(full))
        self.assert_consistent(g)

    def test_build_graph_accepts_any_iterable_of_bucket_names(self):
        expected = self.build(buckets={"DO NOW", "PLAN LATER"})
        self.assertEqual(expected["summary"]["buckets"]["PLAN LATER"], 1)
        for label, buckets in (
            ("generator", (b for b in ["DO NOW", "PLAN LATER"])),
            ("lowercase", ["do now", "plan later"]),
            ("one string", "DO NOW,PLAN LATER"),
        ):
            with self.subTest(label):
                self.assertEqual(self.build(buckets=buckets), expected)

    def test_build_graph_rejects_invalid_filters(self):
        for filters in (
            {"buckets": ["NOPE"]}, {"buckets": [""]}, {"buckets": []},
            {"min_risk": -1}, {"min_risk": 101}, {"min_risk": 150}, {"min_risk": 65.5},
            {"min_risk": True}, {"min_risk": False}, {"min_risk": "50"},
        ):
            with self.subTest(filters=filters):
                with self.assertRaises(ValueError):
                    self.build(**filters)

    def test_combined_filters_and_empty_result(self):
        g = self.build(buckets={"DO NOW", "KEEP FLEXIBLE"}, min_risk=70)
        self.assertEqual({e["to"] for e in g["edges"] if e["relation"] == "uses"}, {"rule:kex-ecdh"})

        empty = self.build(buckets={"SKIPPED"}, min_risk=50)
        self.assertEqual((empty["nodes"], empty["edges"]), ([], []))
        self.assertEqual(empty["files_scanned"], 4)
        self.assert_consistent(empty)
        self.assertEqual(graph.render_mermaid(empty), "flowchart LR")

    def test_parse_buckets(self):
        self.assertEqual(graph.parse_buckets(["do now, Plan Later", "SKIPPED"]),
                         {"DO NOW", "PLAN LATER", "SKIPPED"})
        for bad in ("NOPE", "", "DO NOW,", "DO_NOW"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    graph.parse_buckets([bad])

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, SCAN_SCRIPT, SAMPLE_REPO, *args],
            capture_output=True, text=True, encoding="utf-8", timeout=30,
        )

    def test_cli_filters_json_mermaid_and_graph_out(self):
        full = json.loads(self.run_cli("--graph").stdout)
        repeated = self.run_cli("--graph", "--graph-bucket", "DO NOW", "--graph-bucket", "keep flexible")
        combined = self.run_cli("--graph", "--graph-bucket", "do now,KEEP FLEXIBLE")
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(repeated.stdout, combined.stdout)
        g = json.loads(repeated.stdout)
        self.assertTrue(g["edges"])
        self.assertLess(len(g["edges"]), len(full["edges"]))
        self.assertLessEqual({e["bucket"] for e in g["edges"] if e["relation"] == "uses"},
                             {"DO NOW", "KEEP FLEXIBLE"})

        mermaid = self.run_cli("--graph", "--graph-format", "mermaid", "--graph-bucket", "DO NOW")
        self.assertEqual(mermaid.returncode, 0, mermaid.stderr)
        self.assertIn("DO NOW", mermaid.stdout)
        self.assertNotIn("SKIPPED", mermaid.stdout)

        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "graph.json")
            r = self.run_cli("--graph", "--graph-out", out, "--graph-min-risk", "90")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), json.loads(r.stdout))

    def test_cli_graph_out_mermaid_without_graph(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out.mmd")
            r = self.run_cli("--graph-out", out, "--graph-format", "mermaid", "--graph-bucket", "DO NOW")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out, encoding="utf-8") as fh:
                written = fh.read()
        direct = self.run_cli("--graph", "--graph-format", "mermaid", "--graph-bucket", "DO NOW")
        self.assertEqual(written.strip(), direct.stdout.strip())
        self.assertTrue(written.startswith("flowchart LR"))
        self.assertIn("DO NOW", written)
        self.assertNotIn("SKIPPED", written)

    def test_cli_min_risk_accepts_0_and_100(self):
        full = json.loads(self.run_cli("--graph").stdout)
        for min_risk in (0, 100):
            with self.subTest(min_risk=min_risk):
                r = self.run_cli("--graph", "--graph-min-risk", str(min_risk))
                self.assertEqual(r.returncode, 0, r.stderr)
                g = json.loads(r.stdout)
                uses = [e for e in g["edges"] if e["relation"] == "uses"]
                self.assertEqual(uses, [e for e in full["edges"]
                                        if e["relation"] == "uses" and e["risk_score"] >= min_risk])
                self.assertTrue(uses)
                self.assert_consistent(g)

    def test_bucket_filter_when_scripts_dir_is_not_on_path(self):
        code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import scan_repo\n"
            "sys.path.remove(sys.argv[1])\n"
            "sys.argv = ['scan_repo.py', sys.argv[2], '--graph', '--graph-bucket', 'DO NOW']\n"
            "sys.exit(scan_repo.main())\n"
        )
        r = subprocess.run(
            [sys.executable, "-c", code, SCRIPTS_DIR, SAMPLE_REPO],
            capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, self.run_cli("--graph", "--graph-bucket", "DO NOW").stdout)

    def test_cli_rejects_invalid_filters(self):
        for args, message in (
            (("--graph", "--graph-bucket", "NOPE"), "unknown bucket"),
            (("--graph", "--graph-bucket", "DO NOW,"), "unknown bucket"),
            (("--graph", "--graph-bucket", ""), "unknown bucket"),
            (("--graph", "--graph-min-risk", "-1"), "between 0 and 100"),
            (("--graph", "--graph-min-risk", "101"), "between 0 and 100"),
            (("--graph", "--graph-min-risk", "high"), "invalid int value"),
            (("--graph-bucket", "DO NOW"), "require --graph"),
            (("--json", "--graph-min-risk", "50"), "require --graph"),
        ):
            with self.subTest(args=args):
                r = self.run_cli(*args)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(r.stdout, "")
                self.assertIn(message, r.stderr)


if __name__ == "__main__":
    unittest.main()
