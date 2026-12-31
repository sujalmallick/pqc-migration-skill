import os
import re
import unittest

try:
    import tomllib
except ImportError:  # Python 3.8-3.10
    tomllib = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMANDS_DIR = os.path.join(ROOT, "pqc-migration", "commands")

EXPECTED_AGENTS = (
    "antigravity",
    "claude",
    "cline",
    "copilot",
    "cursor",
    "gemini",
    "opencode",
    "roo",
    "windsurf",
)
EXPECTED_COMMANDS = ("scan", "tls", "expand")


def _command_files_for_agent(agent):
    agent_dir = os.path.join(COMMANDS_DIR, agent)
    if agent == "gemini":
        return {
            cmd: os.path.join(agent_dir, "pqc", f"{cmd}.toml")
            for cmd in EXPECTED_COMMANDS
        }
    suffix = ".prompt.md" if agent == "copilot" else ".md"
    return {
        cmd: os.path.join(agent_dir, f"pqc-{cmd}{suffix}")
        for cmd in EXPECTED_COMMANDS
    }


def _extract_frontmatter(text):
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---", 4)
    if end == -1:
        return None
    return text[4:end]


class TestCommandsLayout(unittest.TestCase):
    def test_expected_agent_directories_exist(self):
        actual = sorted(
            name
            for name in os.listdir(COMMANDS_DIR)
            if os.path.isdir(os.path.join(COMMANDS_DIR, name))
        )
        self.assertEqual(actual, sorted(EXPECTED_AGENTS))

    def test_every_agent_has_all_commands_with_content(self):
        for agent in EXPECTED_AGENTS:
            files = _command_files_for_agent(agent)
            for cmd, path in files.items():
                with self.subTest(agent=agent, command=cmd):
                    self.assertTrue(os.path.isfile(path), f"Missing {path}")
                    with open(path, "r", encoding="utf-8") as fh:
                        content = fh.read().strip()
                    self.assertTrue(content, f"Empty command file: {path}")

    def test_claude_commands_disable_model_invocation(self):
        for cmd, path in _command_files_for_agent("claude").items():
            with self.subTest(command=cmd):
                with open(path, "r", encoding="utf-8") as fh:
                    text = fh.read()
                fm = _extract_frontmatter(text)
                self.assertIsNotNone(fm, f"Missing YAML frontmatter in {path}")
                self.assertRegex(
                    fm,
                    r"(?m)^disable-model-invocation:\s*true\s*$",
                    f"Missing disable-model-invocation: true in {path}",
                )

    def test_gemini_toml_commands_parse_cleanly(self):
        for cmd, path in _command_files_for_agent("gemini").items():
            with self.subTest(command=cmd):
                with open(path, "rb") as fh:
                    raw = fh.read()
                if tomllib is not None:
                    data = tomllib.loads(raw.decode("utf-8"))
                    self.assertIn("description", data)
                    self.assertIn("prompt", data)
                    self.assertTrue(str(data["description"]).strip())
                    self.assertTrue(str(data["prompt"]).strip())
                else:
                    text = raw.decode("utf-8")
                    self.assertRegex(text, r'(?m)^description\s*=\s*".+"')
                    self.assertRegex(text, r'(?m)^prompt\s*=\s*"""')
                    self.assertGreaterEqual(text.count('"""'), 2)


if __name__ == "__main__":
    unittest.main()
