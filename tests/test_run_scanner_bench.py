import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH_SCRIPT = os.path.join(ROOT, "benchmarks", "run_scanner_bench.py")

_spec = importlib.util.spec_from_file_location("run_scanner_bench", BENCH_SCRIPT)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)

VALID_SHA = "27282b6f4feedd127d810e21e119d1ca61fcbadb"


def _finding(rule, file, line=1, severity="HIGH", confidence="high", snippet="s"):
    return {
        "rule": rule,
        "file": file,
        "line": line,
        "severity": severity,
        "confidence": confidence,
        "snippet": snippet,
    }


class TestManifestValidation(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.clones_dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_valid_entry_is_returned_unchanged(self):
        name, url, commit = bench._validate_entry(
            "age", "https://github.com/FiloSottile/age.git", VALID_SHA, self.clones_dir
        )
        self.assertEqual(name, "age")
        self.assertEqual(url, "https://github.com/FiloSottile/age.git")
        self.assertEqual(commit, VALID_SHA)

    def test_short_hex_commit_is_accepted(self):
        self.assertEqual(bench._validate_commit("27282b6"), "27282b6")

    def test_name_path_traversal_is_rejected(self):
        for bad in ("../escape", "a/b", "..", ".", "", "with space", "semi;colon", "-lead"):
            with self.subTest(name=bad):
                with self.assertRaises(bench.ManifestError):
                    bench._validate_name(bad, self.clones_dir)

    def test_absolute_name_is_rejected(self):
        with self.assertRaises(bench.ManifestError):
            bench._validate_name(os.path.abspath(os.path.join(self.clones_dir, "x")), self.clones_dir)

    def test_symlink_escape_is_rejected(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        link = os.path.join(self.clones_dir, "escape-link")
        try:
            os.symlink(outside.name, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this platform")
        with self.assertRaises(bench.ManifestError):
            bench._validate_name("escape-link", self.clones_dir)

    def test_non_https_urls_are_rejected(self):
        bad_urls = [
            "http://github.com/x/y.git",
            "file:///etc/passwd",
            "ext::sh -c touch% /tmp/pwned",
            "git@github.com:x/y.git",
            "ssh://git@github.com/x/y.git",
            "https://user:pw@github.com/x/y.git",
            "https://user@github.com/x/y.git",
            "https://@github.com/a/b.git",
            "https://:@github.com/a/b.git",
            "https://github.com:abc/a/b.git",
            "https://github.com:99999/a/b.git",
            "https://[::1/a/b.git",
            "https://",
            "https:///path-only",
            "https://:443/path",
            "https://evil.com\\foo",
            "https://github.com/x/y\x7f.git",
            " https://github.com/x/y.git",
            "https://github.com/x/y .git",
            "",
            None,
        ]
        for bad in bad_urls:
            with self.subTest(url=bad):
                with self.assertRaises(bench.ManifestError):
                    bench._validate_url(bad)

    def test_commit_must_be_hex(self):
        for bad in ("main", "HEAD", "-abc1234", "--upload-pack=evil", "abc123", "z" * 40, VALID_SHA + "0", 123, None):
            with self.subTest(commit=bad):
                with self.assertRaises(bench.ManifestError):
                    bench._validate_commit(bad)

    def test_clone_pinned_rejects_invalid_entry_without_network(self):
        dest, err = bench._clone_pinned(self.clones_dir, "../escape", "https://github.com/x/y.git", VALID_SHA)
        self.assertIsNone(dest)
        self.assertIn("invalid manifest entry", err)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.clones_dir), "escape")))


class TestCachedClone(unittest.TestCase):
    def test_uppercase_commit_reuses_cached_clone(self):
        with tempfile.TemporaryDirectory() as clones_dir:
            os.makedirs(os.path.join(clones_dir, "demo", ".git"))
            with mock.patch.object(bench, "_git", return_value=(VALID_SHA + "\n", None)) as git:
                dest, err = bench._clone_pinned(
                    clones_dir, "demo", "https://github.com/x/y.git", VALID_SHA.upper()
                )
            self.assertIsNone(err)
            self.assertEqual(dest, os.path.join(clones_dir, "demo"))
            git.assert_called_once()  # only rev-parse: no fetch or checkout


class TestGitHelper(unittest.TestCase):
    def test_success_returns_stdout(self):
        completed = subprocess.CompletedProcess(args=["git"], returncode=0, stdout="abc1234\n", stderr="")
        with mock.patch.object(bench.subprocess, "run", return_value=completed):
            out, err = bench._git(["git", "-C", "/tmp/clones/demo", "rev-parse", "HEAD"])
        self.assertEqual(out, "abc1234\n")
        self.assertIsNone(err)

    def test_timeout_reports_a_short_label(self):
        expired = subprocess.TimeoutExpired(cmd="git fetch", timeout=5)
        with mock.patch.object(bench.subprocess, "run", side_effect=expired):
            out, err = bench._git(
                ["git", "-C", "/tmp/clones/demo", "fetch", "--depth", "1", "origin", VALID_SHA], 5
            )
        self.assertIsNone(out)
        self.assertIn("git fetch timed out after 5s", err)
        self.assertNotIn("/tmp/clones", err)

    def test_missing_git_is_reported_not_raised(self):
        with mock.patch.object(bench.subprocess, "run", side_effect=FileNotFoundError("no git binary")):
            out, err = bench._git(["git", "init", "/tmp/clones/demo"])
        self.assertIsNone(out)
        self.assertIn("git init could not start", err)
        self.assertNotIn("/tmp/clones", err)

    def test_non_zero_exit_keeps_the_last_stderr_line(self):
        completed = subprocess.CompletedProcess(
            args=["git"],
            returncode=128,
            stdout="",
            stderr="warning: something earlier\nfatal: not a git repository\n",
        )
        with mock.patch.object(bench.subprocess, "run", return_value=completed):
            out, err = bench._git(["git", "-C", "/tmp/clones/demo", "checkout", "--force", VALID_SHA])
        self.assertIsNone(out)
        self.assertIn("git checkout exit 128", err)
        self.assertIn("fatal: not a git repository", err)
        self.assertNotIn("/tmp/clones", err)

    def test_label_strips_the_work_tree_path(self):
        self.assertEqual(bench._git_label(["git", "-C", "/tmp/x", "fetch", "origin"]), "git fetch")
        self.assertEqual(bench._git_label(["git", "init", "/tmp/x"]), "git init")
        self.assertEqual(bench._git_label(["git", "-C", "/tmp/x", "remote", "add"]), "git remote")


class TestSevCounts(unittest.TestCase):
    def test_counts_known_and_unknown_severities(self):
        findings = [
            _finding("r1", "a.py", severity="HIGH"),
            _finding("r2", "a.py", severity="HIGH"),
            _finding("r3", "a.py", severity="MEDIUM"),
            _finding("r4", "a.py", severity="LOW"),
            _finding("r5", "a.py", severity="UNKNOWN"),
            {"rule": "r6", "file": "a.py"},
        ]
        self.assertEqual(
            bench._sev_counts(findings),
            {"HIGH": 2, "MEDIUM": 1, "LOW": 1, "INFO": 1, "UNKNOWN": 1},
        )

    def test_empty_findings(self):
        self.assertEqual(bench._sev_counts([]), {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0})


class TestDiffFindings(unittest.TestCase):
    def test_added_removed_changed_are_sorted(self):
        base = [
            _finding("keep", "a.py"),
            _finding("gone", "b.py"),
            _finding("moved", "c.py", severity="LOW"),
        ]
        cand = [
            _finding("keep", "a.py"),
            _finding("moved", "c.py", severity="HIGH"),
            _finding("new1", "d.py"),
            _finding("new2", "e.py"),
        ]
        added, removed, changed = bench._diff_findings(base, cand)
        self.assertEqual([f["rule"] for f in added], ["new1", "new2"])
        self.assertEqual([f["rule"] for f in removed], ["gone"])
        self.assertEqual([(c["rule"], c["from"], c["to"]) for c in changed], [("moved", "LOW/high", "HIGH/high")])

    def test_snippets_are_truncated_to_120_chars(self):
        long_snippet = "x" * 500
        added, _, _ = bench._diff_findings([], [_finding("r", "a.py", snippet=long_snippet)])
        self.assertEqual(len(added[0]["snippet"]), 120)


class TestCLIRejectsInvalidManifest(unittest.TestCase):
    def _run(self, manifest_obj, *extra):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        baseline = os.path.join(tmp.name, "baseline.py")
        candidate = os.path.join(tmp.name, "candidate.py")
        for path in (baseline, candidate):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("print('{}')\n")
        manifest = os.path.join(tmp.name, "manifest.json")
        with open(manifest, "w", encoding="utf-8") as fh:
            json.dump(manifest_obj, fh)
        out = os.path.join(tmp.name, "out.json")
        proc = subprocess.run(
            [
                sys.executable,
                BENCH_SCRIPT,
                "--baseline-script", baseline,
                "--candidate-script", candidate,
                "--manifest", manifest,
                "--clones-dir", os.path.join(tmp.name, "clones"),
                "--out", out,
            ] + list(extra),
            capture_output=True,
            text=True,
            timeout=60,
        )
        return proc, out

    def test_invalid_entries_are_skipped_with_clean_errors(self):
        proc, out = self._run(
            [
                {"name": "../escape", "url": "https://github.com/x/y.git", "commit": VALID_SHA},
                {"name": "bad-url", "url": "file:///etc/passwd", "commit": VALID_SHA},
                {"name": "bad-commit", "url": "https://github.com/x/y.git", "commit": "--upload-pack=evil"},
                {"name": "missing-commit", "url": "https://github.com/x/y.git"},
                "not-an-object",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.stdout.count("invalid manifest entry"), 5)
        with open(out, encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual(report["repos_ok"], 0)
        self.assertEqual(report["repos_total"], 5)
        self.assertTrue(all("error" in r for r in report["repos"]))
        self.assertEqual(report["repos"][0]["name"], "../escape")
        missing = next(r for r in report["repos"] if r["name"] == "missing-commit")
        self.assertEqual(missing["commit"], "")
        self.assertNotIn("None", missing["commit"])

    def test_manifest_must_be_a_list(self):
        proc, _ = self._run({"name": "age"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("manifest must be a JSON list", proc.stderr)


if __name__ == "__main__":
    unittest.main()
