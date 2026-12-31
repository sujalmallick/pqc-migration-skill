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


class TestIssueLimitHybridWocs(unittest.TestCase):
    def test_workflow_safety_and_concurrency(self):
        with open(ISSUE_LIMIT_YML, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("concurrency:", text)
        self.assertIn("cancel-in-progress: false", text)
        self.assertNotIn("actions/checkout", text)

    def test_command_parsing_and_username_validation(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_mod")
        self.assertEqual(mod.parse_command("/claim"), ("claim", None))
        self.assertEqual(mod.parse_command("  /Assign  "), ("claim", None))
        self.assertEqual(mod.parse_command("/approve @alex-dev"), ("approve", "alex-dev"))
        self.assertEqual(mod.parse_command("/wocs-approve bob123"), ("approve", "bob123"))
        self.assertEqual(mod.parse_command("/approve ../evil"), ("approve_invalid", None))
        self.assertEqual(mod.parse_command("/approve @bad_name!"), ("approve_invalid", None))
        self.assertEqual(mod.parse_command("/claim\nextra text"), (None, None))
        self.assertEqual(mod.parse_command("can I /claim this?"), (None, None))

    def test_registry_parse_and_format(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_reg")
        body = mod.format_registry_body({"Bob", "alice"})
        self.assertIn(mod.REGISTRY_MARKER, body)
        self.assertEqual(mod.parse_registry_users(body), {"alice", "bob"})
        self.assertEqual(mod.parse_registry_users("- @alice\n"), set())

    def test_unverified_user_pending_on_wocs_issue(self):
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
            if path.endswith("/comments?per_page=100"):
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

    def test_unverified_user_duplicate_pending_comment_suppressed(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_dup_pending")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/405":
                return {"number": 405, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if "labels=wocs-registry" in path:
                return []
            if path.startswith("/search/issues"):
                return {"total_count": 0}
            if path.endswith("/comments?per_page=100"):
                return [{"body": "<!-- wocs-claim-pending:newbie -->\nAlready posted."}]
            return {}

        mod.api = fake_api
        event = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "newbie", "type": "User"}, "body": "/claim"},
        }
        res = mod.handle_event(event, "issue_comment")
        self.assertEqual(res, "pending_already_posted")
        self.assertFalse(any(c[0] == "POST" for c in calls))

    def test_verified_user_auto_assigned_and_non_wocs_open(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_verified")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/405":
                return {"number": 405, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if "labels=wocs-registry" in path:
                return [{"number": 999, "body": mod.format_registry_body({"veteran"})}]
            if "assignee=veteran" in path:
                return []
            return {}

        mod.api = fake_api
        event = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "Veteran", "type": "User"}, "body": "/claim"},
        }
        res = mod.handle_event(event, "issue_comment")
        self.assertEqual(res, "assigned")
        self.assertTrue(any(c[0] == "POST" and c[1].endswith("/assignees") and c[2]["assignees"] == ["Veteran"] for c in calls))

    def test_merged_wocs_pr_grants_auto_claim(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_merged")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/406":
                return {"number": 406, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if "labels=wocs-registry" in path:
                return []
            if path.startswith("/search/issues"):
                return {"total_count": 1}
            if "assignee=repeatdev" in path:
                return []
            return {}

        mod.api = fake_api
        event = {
            "action": "created",
            "issue": {"number": 406},
            "comment": {"user": {"login": "repeatdev", "type": "User"}, "body": "/claim"},
        }
        self.assertEqual(mod.handle_event(event, "issue_comment"), "assigned")

    def test_approve_denied_for_non_maintainer_and_allowed_for_mentor(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_approve")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path == "/repos/owner/repo/issues/405":
                return {"number": 405, "state": "open", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            if path.endswith("/collaborators/stranger/permission"):
                return {"permission": "read"}
            if path.endswith("/collaborators/mentor1/permission"):
                return {"permission": "write"}
            if "labels=wocs-registry" in path:
                return [{"number": 900, "body": mod.format_registry_body(set())}]
            if "assignee=alex" in path:
                return []
            return {}

        mod.api = fake_api
        denied_event = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "stranger", "type": "User"}, "body": "/approve @alex"},
        }
        self.assertEqual(mod.handle_event(denied_event, "issue_comment"), "approve_denied")

        ok_event = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "mentor1", "type": "User"}, "body": "/approve @alex"},
        }
        self.assertEqual(mod.handle_event(ok_event, "issue_comment"), "approved_assigned")
        self.assertTrue(any(c[0] == "PATCH" and c[1].endswith("/issues/900") and "@alex" in c[2]["body"] for c in calls))

    def test_closed_locked_and_bot_comments_ignored(self):
        mod = _load_workflow_module(ISSUE_LIMIT_YML, "issue_limit_closed")

        def fake_api(method, path, payload=None):
            if path.endswith("/issues/405"):
                return {"number": 405, "state": "closed", "locked": False, "assignees": [], "labels": [{"name": "wocs"}]}
            return {}

        mod.api = fake_api
        ev = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "alice", "type": "User"}, "body": "/claim"},
        }
        self.assertEqual(mod.handle_event(ev, "issue_comment"), "skip_closed_or_locked")
        ev_bot = {
            "action": "created",
            "issue": {"number": 405},
            "comment": {"user": {"login": "dependabot[bot]", "type": "Bot"}, "body": "/claim"},
        }
        self.assertEqual(mod.handle_event(ev_bot, "issue_comment"), "skip_bot")


class TestWocsPrGuard(unittest.TestCase):
    def test_workflow_never_checks_out_untrusted_pr(self):
        with open(PR_GUARD_YML, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("pull_request_target", text)
        self.assertNotIn("actions/checkout", text)

    def test_auto_copies_wocs_and_level_label(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_copy")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path.endswith("/issues/405"):
                return {
                    "number": 405,
                    "labels": [{"name": "wocs"}, {"name": "level 1"}],
                    "assignees": [{"login": "alex"}],
                }
            if method == "GET" and path.endswith("/comments?per_page=100"):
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
                    "labels": [{"name": "wocs"}, {"name": "level 2"}],
                    "assignees": [{"login": "alice"}],
                }
            if method == "GET" and path.endswith("/comments?per_page=100"):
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

    def test_non_wocs_pr_stays_silent(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_silent")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path.endswith("/issues/123"):
                return {"number": 123, "labels": [{"name": "bug"}], "assignees": []}
            return {}

        mod.api = fake_api
        event = {
            "pull_request": {
                "number": 502,
                "merged": False,
                "user": {"login": "dev", "type": "User"},
                "body": "Resolves #123",
                "labels": [{"name": "bug"}],
            }
        }
        self.assertEqual(mod.handle_pr(event), "not_wocs")
        self.assertFalse(any(c[0] in {"POST", "PATCH"} for c in calls))

    def test_conflicting_levels_not_guessed(self):
        mod = _load_workflow_module(PR_GUARD_YML, "pr_guard_conflict")
        calls = []

        def fake_api(method, path, payload=None):
            calls.append((method, path, payload))
            if method == "GET" and path.endswith("/issues/405"):
                return {"number": 405, "labels": [{"name": "wocs"}, {"name": "level 1"}], "assignees": []}
            if method == "GET" and path.endswith("/issues/409"):
                return {"number": 409, "labels": [{"name": "wocs"}, {"name": "level 2"}], "assignees": []}
            if method == "GET" and path.endswith("/comments?per_page=100"):
                return []
            return {}

        mod.api = fake_api
        event = {
            "pull_request": {
                "number": 503,
                "merged": False,
                "user": {"login": "dev", "type": "User"},
                "body": "Closes #405 and Fixes #409",
                "labels": [],
            }
        }
        self.assertEqual(mod.handle_pr(event), "warn")
        label_calls = [c[2]["labels"] for c in calls if c[0] == "POST" and c[1].endswith("/503/labels")]
        self.assertEqual(label_calls, [["wocs"]])
        body = [c[2]["body"] for c in calls if c[0] == "POST" and c[1].endswith("/503/comments")][0]
        self.assertIn("Conflicting level labels", body)


if __name__ == "__main__":
    unittest.main()
