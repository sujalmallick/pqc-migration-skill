import os
import re
import textwrap
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ISSUE_LIMIT_YML = os.path.join(ROOT, ".github", "workflows", "issue-limit.yml")
PR_GUARD_YML = os.path.join(ROOT, ".github", "workflows", "wocs-pr-guard.yml")


def _load_workflow_module(yml_path, name, env_overrides=None):
    with open(yml_path, encoding="utf-8") as fh:
        text = fh.read()
    m = re.search(r"python3 - <<'PY'\n(.*?)\n\s*PY\s*$", text, re.S)
    if not m:
        raise AssertionError(f"Could not locate embedded Python script in {yml_path}")
    code = textwrap.dedent(m.group(1))
    env = {
        "GITHUB_TOKEN": "test-token",
        "GITHUB_REPOSITORY": "owner/repo",
        "MAX_OPEN_ISSUES": "3",
        "EXEMPT_USERS": "sujalmallick",
        "MAINTAINER_LOGINS": "sujalmallick",
        "WOCS_LABEL": "wocs",
        "LEVEL_LABELS": "level 1,level 2,level 3",
        "WOCS_REGISTRY_LABEL": "wocs-registry",
        "WOCS_REGISTRY_MARKER": "<!-- wocs-verified-registry -->",
        "WOCS_REGISTER_URL": "https://woc.codesocial.tech",
    }
    if env_overrides:
        env.update(env_overrides)
    mod = types.ModuleType(name)
    with mock.patch.dict(os.environ, env, clear=False):
        exec(compile(code, yml_path, "exec"), mod.__dict__)  # noqa: S102 - tests exact workflow script
    return mod


def _bot_user():
    return {"login": "github-actions[bot]", "type": "Bot"}


class TestIssueLimitHybridWocs(unittest.TestCase):
    def test_workflow_safety_concurrency_and_if_filter(self):
        with open(ISSUE_LIMIT_YML, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("concurrency:", text)
        self.assertIn("wocs-registry-write", text)
        self.assertIn("cancel-in-progress: false", text)
        self.assertIn("startsWith(github.event.comment.body, '/')", text)
        self.assertNotIn("actions/checkout", text)

    def test_command_parsing_and_strict_username_validation(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_mod")
        self.assertEqual(mod.parse_command("/claim"), ("claim", None))
        self.assertEqual(mod.parse_command("  /Assign  "), ("claim", None))
        self.assertEqual(mod.parse_command("/approve @alex-dev"), ("approve", "alex-dev"))
        self.assertEqual(mod.parse_command("/wocs-approve bob123"), ("approve", "bob123"))
        self.assertEqual(mod.parse_command("/approve ../evil"), ("approve_invalid", None))
        self.assertEqual(mod.parse_command("/approve @a--b"), ("approve_invalid", None))
        self.assertEqual(mod.parse_command("/approve @bad_name!"), ("approve_invalid", None))
        self.assertEqual(mod.parse_command("/approve @foo[bot]"), ("approve_invalid", None))
        self.assertEqual(mod.parse_command("/claim\nHi, I'd like to work on this using stdlib."), ("claim", None))
        self.assertEqual(mod.parse_command("/assign\r\nMy planned approach: ..."), ("claim", None))
        self.assertEqual(mod.parse_command("/claim extra same line"), (None, None))
        self.assertEqual(mod.parse_command("/approve @alex-dev\nextra line"), (None, None))
        self.assertEqual(mod.parse_command("can I /claim this?"), (None, None))

    def test_registry_parse_and_format(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_reg")
        body = mod.format_registry_body({"Bob", "alice"})
        self.assertIn(mod.REGISTRY_MARKER, body)
        self.assertEqual(mod.parse_registry_users(body), {"alice", "bob"})
        self.assertEqual(mod.parse_registry_users("- @alice\n"), set())

    def test_unverified_user_pending_includes_non_wocs_redirect(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_unverified")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/405":
                return {"number": 405, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if "labels=wocs-registry" in path:
                return []
            if path.startswith("/search/issues"):
                return {"total_count": 0}
            if "/comments?" in path:
                return []
            return {}

        mod.api = fake_api
        event = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "newbie", "type": "User"}, "body": "/claim"},
        }
        res = mod.handle_event(event, "issue_comment")
        self.assertEqual(res, "pending_verification")
        self.assertFalse(any(c[0] == "POST" and c[1].endswith("/assignees") for c in calls))
        comment_posts = [c[2]["body"] for c in calls if c[0] == "POST" and c[1].endswith("/comments")]
        self.assertEqual(len(comment_posts), 1)
        self.assertIn("/approve @newbie", comment_posts[0])
        self.assertIn("screenshot of your registration confirmation", comment_posts[0])
        self.assertIn("blur your email", comment_posts[0])
        self.assertIn("One-time check only", comment_posts[0])
        self.assertIn("-label%3Awocs+no%3Aassignee", comment_posts[0])

    def test_spoofed_pending_marker_ignored_and_bot_marker_deduped(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_spoof")
        calls = []

        def fake_api_spoof(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/405":
                return {"number": 405, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if "labels=wocs-registry" in path:
                return []
            if path.startswith("/search/issues"):
                return {"total_count": 0}
            if "/comments?" in path:
                return [{"user": {"login": "attacker", "type": "User"}, "body": "<!-- wocs-claim-pending:alice -->"}]
            return {}

        mod.api = fake_api_spoof
        ev = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "alice", "type": "User"}, "body": "/claim"},
        }
        self.assertEqual(mod.handle_event(ev, "issue_comment"), "pending_verification")
        self.assertTrue(any(c[0] == "POST" and c[1].endswith("/comments") for c in calls))

        calls.clear()

        def fake_api_bot(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/405":
                return {"number": 405, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if "labels=wocs-registry" in path:
                return []
            if path.startswith("/search/issues"):
                return {"total_count": 0}
            if "/comments?" in path:
                return [{"user": _bot_user(), "body": "<!-- wocs-claim-pending:alice -->\nPosted."}]
            return {}

        mod.api = fake_api_bot
        self.assertEqual(mod.handle_event(ev, "issue_comment"), "pending_already_posted")
        self.assertFalse(any(c[0] == "POST" for c in calls))

    def test_untrusted_registry_issue_ignored(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_reg_trust")

        def fake_api(method, path, payload=None):
            if "labels=wocs-registry" in path:
                return [
                    {
                        "number": 800,
                        "state": "closed",
                        "user": {"login": "attacker", "type": "User"},
                        "body": mod.format_registry_body({"evil"}),
                    },
                    {
                        "number": 900,
                        "state": "closed",
                        "user": _bot_user(),
                        "body": mod.format_registry_body({"legit"}),
                    },
                ]
            return []

        mod.api = fake_api
        self.assertEqual(mod.load_verified_users(), {"legit"})

    def test_approve_on_pr_verifies_and_syncs_labels(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_approve_pr")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if path.endswith("/collaborators/mentor1/permission"):
                return {"permission": "write"}
            if "labels=wocs-registry" in path:
                return [{"number": 900, "state": "closed", "user": _bot_user(), "body": mod.format_registry_body(set())}]
            if method == "GET" and path == "/repos/owner/repo/pulls/415":
                return {"number": 415, "user": {"login": "wakashegepromax"}, "body": "Closes #407.", "labels": []}
            if method == "GET" and path == "/repos/owner/repo/issues/407":
                return {"number": 407, "state": "open", "labels": [{"name": "wocs"}, {"name": "level 1"}]}
            if "/comments?" in path:
                return []
            return {}

        mod.api = fake_api
        ev = {
            "action": "created",
            "issue": {"number": 415, "pull_request": {"url": "https://api.github.com/repos/owner/repo/pulls/415"}},
            "comment": {"user": {"login": "mentor1", "type": "User"}, "body": "/approve @wakashegepromax"},
        }
        self.assertEqual(mod.handle_event(ev, "issue_comment"), "approved_pr")
        self.assertTrue(any(c[0] == "PATCH" and c[1].endswith("/issues/900") and "@wakashegepromax" in c[2]["body"] for c in calls))
        self.assertTrue(any(c[0] == "POST" and c[1].endswith("/issues/415/labels") and c[2]["labels"] == ["wocs", "level 1"] for c in calls))

    def test_approve_denied_for_non_maintainer_and_claim_blocked_when_closed(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_auth")

        def fake_api(method, path, payload=None):
            if path.endswith("/collaborators/stranger/permission"):
                return {"permission": "read"}
            if path.endswith("/issues/405"):
                return {"number": 405, "state": "closed", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            return {}

        mod.api = fake_api
        denied_event = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "stranger", "type": "User"}, "body": "/approve @alex"},
        }
        self.assertEqual(mod.handle_event(denied_event, "issue_comment"), "approve_denied")
        closed_event = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "alice", "type": "User"}, "body": "/claim"},
        }
        self.assertEqual(mod.handle_event(closed_event, "issue_comment"), "skip_closed_or_locked")

    def test_edited_comment_triggers_approve_and_claim(self):
        with open(ISSUE_LIMIT_YML, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("types: [created, edited]", text)

        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_edited")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/426":
                return {"number": 426, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if "labels=wocs-registry" in path:
                return [{"number": 429, "state": "closed", "user": _bot_user(), "body": mod.format_registry_body(set())}]
            if "assignee=karan" in path:
                return []
            return {}

        mod.api = fake_api
        edited_approve = {
            "action": "edited",
            "issue": {"number": 426},
            "comment": {"user": {"login": "sujalmallick", "type": "User"}, "body": "/approve @karan"},
        }
        self.assertEqual(mod.handle_event(edited_approve, "issue_comment"), "approved_assigned")
        self.assertTrue(any(c[0] == "PATCH" and c[1].endswith("/issues/429") and "@karan" in c[2]["body"] for c in calls))
        self.assertTrue(any(c[0] == "POST" and c[1].endswith("/issues/426/assignees") and c[2]["assignees"] == ["karan"] for c in calls))

        deleted_event = {
            "action": "deleted",
            "issue": {"number": 426},
            "comment": {"user": {"login": "sujalmallick", "type": "User"}, "body": "/approve @karan"},
        }
        self.assertEqual(mod.handle_event(deleted_event, "issue_comment"), "noop")


class TestWocsPrGuard(unittest.TestCase):
    def test_workflow_never_checks_out_untrusted_pr(self):
        with open(PR_GUARD_YML, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("pull_request_target", text)
        self.assertNotIn("actions/checkout", text)

    def test_unverified_drive_by_pr_holds_labels_and_redirects(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_unverified")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path.endswith("/issues/407"):
                return {"number": 407, "state": "open", "labels": [{"name": "wocs"}, {"name": "level 1"}], "assignees": []}
            if "labels=wocs-registry" in path:
                return []
            if path.startswith("/search/issues"):
                return {"total_count": 0}
            if "/comments?" in path:
                return []
            return {}

        mod.api = fake_api
        event = {
            "pull_request": {
                "number": 415,
                "merged": False,
                "user": {"login": "wakashegepromax", "type": "User"},
                "body": "Closes #407.",
                "labels": [],
            }
        }
        self.assertEqual(mod.handle_pr(event), "unverified")
        self.assertFalse(any(c[0] == "POST" and "/labels" in c[1] for c in calls))
        body = [c[2]["body"] for c in calls if c[0] == "POST" and c[1].endswith("/415/comments")][0]
        self.assertIn("https://woc.codesocial.tech", body)
        self.assertIn("-label%3Awocs+no%3Aassignee", body)
        self.assertIn("screenshot of your registration confirmation", body)
        self.assertIn("blur your email", body)
        self.assertIn("labels are paused until verified", body)
        self.assertIn("/approve @wakashegepromax", body)

    def test_verified_pr_auto_copies_wocs_and_level_label(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_copy")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path.endswith("/issues/405"):
                return {
                    "number": 405,
                    "state": "open",
                    "labels": [{"name": "wocs"}, {"name": "level 1"}],
                    "assignees": [{"login": "alex"}],
                }
            if "labels=wocs-registry" in path:
                return [{"number": 900, "state": "closed", "user": _bot_user(), "body": "<!-- wocs-verified-registry -->\n- @alex\n"}]
            if "/comments?" in path:
                return []
            return {}

        mod.api = fake_api
        event = {
            "pull_request": {
                "number": 500,
                "merged": False,
                "user": {"login": "Alex", "type": "User"},
                "body": "Summary\n\nCloses #405",
                "labels": [],
            }
        }
        self.assertEqual(mod.handle_pr(event), "ready")
        label_calls = [c[2]["labels"] for c in calls if c[0] == "POST" and c[1].endswith("/500/labels")]
        self.assertEqual(label_calls, [["wocs", "level 1"]])

    def test_warns_on_typo_label_and_assignee_mismatch(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_warn")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path.endswith("/issues/409"):
                return {
                    "number": 409,
                    "state": "open",
                    "labels": [{"name": "wocs"}, {"name": "level 2"}],
                    "assignees": [{"login": "alice"}],
                }
            if "labels=wocs-registry" in path:
                return [{"number": 900, "state": "closed", "user": _bot_user(), "body": "<!-- wocs-verified-registry -->\n- @bob\n"}]
            if "/comments?" in path:
                return []
            return {}

        mod.api = fake_api
        event = {
            "pull_request": {
                "number": 501,
                "merged": False,
                "user": {"login": "bob", "type": "User"},
                "body": "Fixes #409",
                "labels": [{"name": "WOCS"}, {"name": "level2"}],
            }
        }
        self.assertEqual(mod.handle_pr(event), "warn")
        body = [c[2]["body"] for c in calls if c[0] == "POST" and c[1].endswith("/501/comments")][0]
        self.assertIn("Invalid WOCS label spelling", body)
        self.assertIn("`WOCS`", body)
        self.assertIn("`level2`", body)
        self.assertIn("assigned to @alice, not @bob", body)

    def test_non_wocs_override_and_closed_linked_issue_ignored(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_override")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path.endswith("/issues/405"):
                return {"number": 405, "state": "closed", "labels": [{"name": "wocs"}, {"name": "level 1"}], "assignees": []}
            if "/comments?" in path:
                return []
            return {}

        mod.api = fake_api
        closed_event = {
            "pull_request": {
                "number": 502,
                "merged": False,
                "user": {"login": "dev", "type": "User"},
                "body": "Resolves #405",
                "labels": [],
            }
        }
        self.assertEqual(mod.handle_pr(closed_event), "not_wocs")

        override_event = {
            "pull_request": {
                "number": 503,
                "merged": False,
                "user": {"login": "dev", "type": "User"},
                "body": "Resolves #405",
                "labels": [{"name": "non-wocs"}],
            }
        }
        self.assertEqual(mod.handle_pr(override_event), "non_wocs_override")

    def test_spoofed_pr_guard_marker_not_overwritten(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_spoof")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if "/comments?" in path:
                return [{"id": 77, "user": {"login": "attacker", "type": "User"}, "body": "<!-- wocs-pr-guard -->"}]
            return {}

        mod.api = fake_api
        mod.upsert_comment(504, "<!-- wocs-pr-guard -->\nbody")
        self.assertFalse(any(c[0] == "PATCH" for c in calls))
        self.assertTrue(any(c[0] == "POST" and c[1].endswith("/504/comments") for c in calls))


if __name__ == "__main__":
    unittest.main()
