# Using this skill in any coding agent

`SKILL.md` (YAML frontmatter + markdown) is an open format that many coding agents load.
The scripts are plain Python 3.8+ with no installs, and `check_tls.py` also needs the
`openssl` CLI. Nothing here is tied to one vendor.

## Install

Easiest: the open `skills` CLI auto-detects installed agents:

    npx skills add ./pqc-migration            # from the unzipped folder
    npx skills add ./pqc-migration -g         # global, for all projects

Or copy the `pqc-migration/` folder yourself into the agent's skills directory. Typical
locations (they differ by agent and version: confirm in your agent's docs):

| Agent | Project folder | Global folder |
|---|---|---|
| Claude Code | `.claude/skills/` | `~/.claude/skills/` |
| Antigravity | `.agents/skills/pqc-migration/` (or `.agent/skills/`) | `~/.gemini/config/skills/pqc-migration/` (legacy: `~/.gemini/antigravity/skills/`) |
| Gemini CLI | `.gemini/skills/` or `.agents/skills/` | `~/.gemini/skills/` |
| Codex | `.codex/skills/` or `.agents/skills/` | `~/.codex/skills/` |
| Cursor | `.cursor/skills/` or `.agents/skills/` | `~/.cursor/skills/` |
| GitHub Copilot | `.github/skills/` | `~/.copilot/skills/` |

Claude.ai: upload the `.skill` file (Settings, Skills) or tap Save skill on the file card.

## Agents without skill support

Copy the `pqc-migration/` folder into the repo (for example `tools/pqc-migration/`) and add
this to `AGENTS.md`, `GEMINI.md`, `CLAUDE.md` or your Cursor rules file:

    For post-quantum / RSA / "quantum-safe" questions, follow
    tools/pqc-migration/SKILL.md. Run its scripts with `python`.

## First run on any machine (one-time / after upgrade)

    python scripts/selftest.py        # optional after first pass; must print "All self-tests passed."
    python scripts/scan_repo.py .

Skip `selftest.py` on repeat audits once this skill version is verified in the current environment. Use `python3` on macOS/Linux and `python` on Windows. Script paths in `SKILL.md` are relative to the skill folder, so run them from there or use the absolute path.

## Windows notes

- `check_tls.py` needs `openssl` on PATH. Git for Windows ships one in
  `C:\Program Files\Git\usr\bin`. For the PQ test it must be 3.5+, otherwise the script
  says `UNTESTABLE_LOCALLY`.
- Scripts force UTF-8 output, so the legacy console codepage won't crash them.

## Slash commands (manual-only)

`SKILL.md` uses Agent Skills spec frontmatter (`name`, `description`, `compatibility`) so hosts that support skill discovery can match it when relevant. Slash-command copies in `commands/` (for example `commands/claude/*.md` with `disable-model-invocation: true`) and `agents/openai.yaml` (`policy.allow_implicit_invocation: false`) keep those CLI command entry points manual-only and delegate to `SKILL.md`:

| Agent | Command syntax | File location (project / global) | Manual-only mechanism | Verification |
|---|---|---|---|---|
| **Claude Code** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.claude/commands/` / `~/.claude/commands/` | Command files only (`disable-model-invocation: true` in `commands/claude/*.md`) | Live-tested (805-file Strapi/Caddy/Azure repo) |
| **Codex CLI** | `$pqc-migration` (or `/skills`) | `.codex/skills/pqc-migration/` / `~/.codex/skills/pqc-migration/` | `agents/openai.yaml` `allow_implicit_invocation: false` | Live-tested (Windows: `$pqc-migration`, `install_commands.py --agent codex`) |
| **Gemini CLI** | `/pqc:scan`, `/pqc:tls`, `/pqc:expand` | `.gemini/commands/pqc/` / `~/.gemini/commands/pqc/` | `.toml` command files only (no auto-activating skill) | Format verified (`geminicli.com`); not live-invoked |
| **Antigravity** | `/pqc-migration` | `.agents/skills/pqc-migration/` / `~/.gemini/config/skills/pqc-migration/` | Full skill bundle (`install_commands.py --agent antigravity --global`); legacy `global_workflows/` is deprecated | Live-tested (Windows: `/pqc-migration`, `/pqc-scan`, `/pqc-tls`, `/pqc-expand`) |
| **Cursor** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.cursor/commands/` / `~/.cursor/commands/` | Command files only | Format verified (Cursor docs); not live-invoked |
| **GitHub Copilot (VS Code)** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.github/prompts/*.prompt.md` / IDE profile | `.prompt.md` files only (skills auto-discover; prompts are manual `/`) | Live-tested (Windows project path); global IDE path unverified |
| **Windsurf** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.windsurf/workflows/` / `~/.codeium/windsurf/global_workflows/` | `.windsurf/workflows/*.md` files only | Project format verified (Windsurf docs); global path unverified |
| **Cline** | `/pqc-scan.md`, `/pqc-tls.md`, `/pqc-expand.md` | `.clinerules/workflows/` / `~/Documents/Cline/Workflows/` | `.clinerules/workflows/*.md` files only (on-demand `/` load) | Project format verified (Cline docs); global path unverified |
| **Roo Code** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.roo/commands/` / `~/.roo/commands/` | `.roo/commands/*.md` files only | Format verified (Roo Code docs); not live-invoked |
| **OpenCode** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.opencode/commands/` / `~/.config/opencode/commands/` | `.opencode/commands/*.md` files only | Format verified (`opencode.ai` docs); not live-invoked |

Install into a project (or pass `--global` for user home, `--dry-run` to preview, `--force` to overwrite):

    python scripts/install_commands.py --agent all --dest /path/to/project
    python scripts/install_commands.py --agent codex --global --dry-run

> **Prerequisite for command-only installs:** For every agent except Codex and Antigravity (`--agent codex` and `--agent antigravity`, which copy the full skill bundle), `install_commands.py` installs **only** the slash-command files. Ensure the `pqc-migration/` skill folder (`SKILL.md`, `scripts/`, `references/`) is also installed in your project or global skills folder (see the table above) so the slash command can locate `SKILL.md` and `scripts/*.py`.
