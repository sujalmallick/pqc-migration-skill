try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMANDS_ROOT = ROOT / "pqc-migration" / "commands"

COMMAND_FILES = {
    "scan": {"pqc-scan.md", "pqc-scan.prompt.md", "scan.toml"},
    "tls": {"pqc-tls.md", "pqc-tls.prompt.md", "tls.toml"},
    "expand": {"pqc-expand.md", "pqc-expand.prompt.md", "expand.toml"},
}


def _parse_toml_fallback(text):
    lines = text.splitlines()
    data = {}
    index = 0

    while index < len(lines):
        line = lines[index].strip()
        if not line or line.startswith("#"):
            index += 1
            continue

        if re.match(r"description\s*=", line):
            match = re.fullmatch(
                r'description\s*=\s*"([^"]*)"\s*(?:#.*)?',
                line,
            )
            if match is None:
                raise ValueError("invalid description")
            data["description"] = match.group(1)
        elif re.match(r"prompt\s*=", line):
            if re.fullmatch(r'prompt\s*=\s*"""\s*(?:#.*)?', line) is None:
                raise ValueError("invalid prompt block")

            end = index + 1
            while end < len(lines) and re.fullmatch(
                r'"""\s*(?:#.*)?',
                lines[end].strip(),
            ) is None:
                end += 1
            if end == len(lines):
                raise ValueError("unterminated prompt block")

            data["prompt"] = "\n".join(lines[index + 1 : end])
            index = end
        index += 1

    if "description" not in data or "prompt" not in data:
        raise ValueError("missing description or prompt")
    return data


class TestAgentCommands(unittest.TestCase):
    def test_every_agent_has_all_commands_with_content(self):
        agent_dirs = sorted(path for path in COMMANDS_ROOT.iterdir() if path.is_dir())
        self.assertTrue(agent_dirs, f"No agent folders found under {COMMANDS_ROOT}")

        for agent_dir in agent_dirs:
            with self.subTest(agent=agent_dir.name):
                found = {}

                for path in agent_dir.rglob("*"):
                    if path.is_file():
                        for command, filenames in COMMAND_FILES.items():
                            if path.name.lower() in filenames:
                                found.setdefault(command, []).append(path)

                self.assertEqual(
                    set(found),
                    set(COMMAND_FILES),
                    f"{agent_dir.name} is missing one or more commands",
                )

                for command, paths in found.items():
                    self.assertEqual(
                        len(paths), 1,
                        f"{agent_dir.name} has multiple files for {command}",
                    )
                    self.assertTrue(
                        paths[0].read_text(encoding="utf-8").strip(),
                        f"{paths[0]} is empty",
                    )
    def test_claude_commands_disable_model_invocation(self):
        claude_dir = COMMANDS_ROOT / "claude"
        filenames = ("pqc-scan.md", "pqc-tls.md", "pqc-expand.md")

        for filename in filenames:
            path = claude_dir / filename
            with self.subTest(file=filename):
                self.assertTrue(path.is_file(), f"Missing command file: {path}")
                lines = path.read_text(encoding="utf-8").splitlines()

                self.assertTrue(
                    lines and lines[0].strip() == "---",
                    f"{path} does not start with frontmatter",
                )

                try:
                    end = lines.index("---", 1)
                except ValueError:
                    self.fail(f"{path} has no closing frontmatter delimiter")

                frontmatter = {line.strip() for line in lines[1:end]}
                self.assertIn("disable-model-invocation: true", frontmatter)
    def test_gemini_command_toml_files(self):
        gemini_dir = COMMANDS_ROOT / "gemini" / "pqc"
        filenames = ("scan.toml", "tls.toml", "expand.toml")

        for filename in filenames:
            path = gemini_dir / filename
            with self.subTest(file=filename):
                self.assertTrue(path.is_file(), f"Missing command file: {path}")
                text = path.read_text(encoding="utf-8")
                self.assertTrue(text.strip(), f"{path} is empty")

                if tomllib is not None:
                    try:
                        data = tomllib.loads(text)
                    except tomllib.TOMLDecodeError as exc:
                        self.fail(f"{path} is invalid TOML: {exc}")

                    self.assertIsInstance(data.get("description"), str)
                    self.assertTrue(data["description"].strip())
                    self.assertIsInstance(data.get("prompt"), str)
                    self.assertTrue(data["prompt"].strip())
                else:
                    try:
                        data = _parse_toml_fallback(text)
                    except ValueError as exc:
                        self.fail(f"{path} is invalid TOML: {exc}")

                    self.assertIsInstance(data["description"], str)
                    self.assertTrue(data["description"].strip())
                    self.assertIsInstance(data["prompt"], str)
                    self.assertTrue(data["prompt"].strip())

    def test_toml_fallback_ignores_blank_and_comment_lines(self):
        text = (
            "\n# Header comment\n"
            'description = "A command" # Inline comment\n'
            "\n# Prompt comment\n"
            'prompt = """\n'
            "Prompt body.\n"
            '"""\n'
            "\n# Trailing comment\n"
        )

        self.assertEqual(
            _parse_toml_fallback(text),
            {"description": "A command", "prompt": "Prompt body."},
        )


if __name__ == "__main__":
    unittest.main()


