# pqc-migration v0.1.0-beta.1 (Pre-release)

**Ships as beta.** Under the 5-point stability rule against rules-only `C` (`n=3` on `pomerium` @ `f0dd3f22` and `traefik-helm` @ `49257540`), `V1new-chat` (the default summary users see in chat) scored **`25/33` (`75.8%`, both Eval 1 and Eval 2) vs `C` `27/33` (`81.8%`, both evaluators)** on in-scope recall (**`-6.0` percentage points**; All-GT `38/48` [`79.2%`] Eval 1 and `40/48` [`83.3%`] Eval 2 vs `C` `42/48` [`87.5%`]). `V1new-file` (`pqc-report-full.md`) scored **`26–27/33`** (`78.8–81.8%`) in-scope and **`40–42/48`** (`83.3–87.5%`) All-GT. Because `V1new-chat` trails `C` by more than 5 points, it does not qualify as stable.

## What It Does
- **Static repository scanner (`pqc-migration/scripts/scan_repo.py`)**: Regex-based scanner (treated as a starting point alongside a 9-category coverage checklist) for RSA, ECC, DH, Ed25519, and PGP across source code, TLS configs, Dockerfiles, and manifests.
- **Live TLS 1.3 probe (`pqc-migration/scripts/check_tls.py`)**: Uses local `openssl` (3.5+ required for PQ KEM tests) to test whether a live endpoint negotiates `X25519MLKEM768` (`UNTESTABLE_LOCALLY` if local `openssl` < 3.5.0).
- **Full file + compact chat summary (`pqc-migration/SKILL.md`)**: Writes complete findings to `pqc-report-full.md` and outputs a ~25-line 7-block summary in chat (`VERDICT`, `DO NOW`, `PLAN LATER`, `KEEP FLEXIBLE`, `SKIPPED`, `VERIFY`, `NOT CHECKED`).
- **Manual-only slash commands (`pqc-migration/commands/`, `pqc-migration/scripts/install_commands.py`)**: Included in `pqc-migration.skill` (`disable-model-invocation: true`, `allow_implicit_invocation: false`).

## Release Assets
- **Claude Code / CLI agents** (`pqc-migration.skill`, `42` files, includes `argument-hint`, `disable-model-invocation: true`, and `references/lang/*.md`):
  - SHA-256: `60ccbd8075de4d4d7455a070d33ac3733a9a04c4c6051a98c3e8478bff2a6ffc`
- **Claude.ai web/desktop upload** (`pqc-migration-claude-ai.skill`, `12` files, frontmatter limited to `name`, `description`, `license`, `compatibility`, `manual-plus-auto-trigger`, `allowed-tools` omitted intentionally for Claude.ai sandbox, includes `references/lang/*.md`):
  - SHA-256: `96714460b6e2aa654ea7471e4211d5f8048031395ed29c43628770f6948a71d5`

## Contributors
- `@sujalmallick`
- `@mangeshraut712` (PRs `#23`, `#24`)

## Install Paths per Agent

Run `python pqc-migration/scripts/install_commands.py --agent <name> --dest <project_dir>` (or `--global` for user home, `--dry-run` to preview):

| Agent | Command | Project Path | Global Path |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.claude/commands/` | `~/.claude/commands/` |
| **Gemini CLI** | `/pqc:scan`, `/pqc:tls`, `/pqc:expand` | `.gemini/commands/pqc/` | `~/.gemini/commands/pqc/` |
| **Antigravity** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.agent/workflows/` | `~/.gemini/config/global_workflows/` |
| **Codex CLI** | `$pqc-migration` | `.codex/skills/pqc-migration/` | `~/.codex/skills/pqc-migration/` |
| **Cursor** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.cursor/commands/` | `~/.cursor/commands/` |
| **GitHub Copilot (VS Code)** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.github/prompts/*.prompt.md` | IDE profile (unverified) |
| **Windsurf** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.windsurf/workflows/` | `~/.codeium/windsurf/global_workflows/` |
| **Cline** | `/pqc-scan.md`, `/pqc-tls.md`, `/pqc-expand.md` | `.clinerules/workflows/` | `~/Documents/Cline/Workflows/` |
| **Roo Code** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.roo/commands/` | `~/.roo/commands/` |
| **OpenCode** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.opencode/commands/` | `~/.config/opencode/commands/` |

For **Claude.ai**, enable **Code execution and file creation** under **Settings > Capabilities**, upload `pqc-migration-claude-ai.skill` under **Settings > Capabilities > Skills**, and toggle the skill on.

## Verification Status
- **CI result**: Not yet run on GitHub Actions (`.github/workflows/selftest.yml` YAML validated locally; local `selftest.py` passed: `69 PASS, 1 SKIP` on Windows, `73 PASS, 0 SKIP` on WSL with OpenSSL 3.5.0).
- **Claude.ai upload result**: `NOT TESTED` (pending manual upload of `pqc-migration-claude-ai.skill`).
- **Prompt hand-test result**: `NOT TESTED` (the 5 should-trigger / 5 should-not-trigger prompts in `README.md` are design intent, not yet hand-tested in Claude.ai).

## Known Limitations
- **Author email in public commit history**: The author's personal email appears in public commit history (a3857c8, 9b3ba6b, 6ffcf92); history was not rewritten.
- **Stage 3b per-language references**: n=2, 2 repos (`pomerium`, `traefik-helm`; Go/Helm only), no recall drop, input tokens +0.7%, in-scope gain `16/22` to `18/22` is within noise; strict actionability agreement `10/16`; Python/Node/Java/.NET/Rust language files unbenchmarked (lang-file match is inferred from file timestamps for six files, and `other.md` changed after the benchmark — nginx/Envoy line only; not hash-verified before the run). `pomerium` and `traefik-helm` are now tuning repos; fresh-repo validation (Stage 4) has not been run.
- **Stage 3b per-language references (`references/lang/*.md`)**: `n=2`, 2 repos (Go/Helm only), no recall drop, tokens `+0.7%`, gain within noise; Python/Node/Java/.NET/Rust files unbenchmarked. Lang-file content matches the 3b benchmark by timestamp inference for six files (prior to `python.md`'s post-benchmark `verify` note); `other.md` changed after the benchmark (`nginx`/`Envoy` line only).
- **Recall gap vs `C` & `traefik-helm` miss**: `V1new-chat` (default summary) trails `C` by `2` in-scope items (`25/33 = 75.8%` vs `27/33 = 81.8%`, `-6.0` pts). On `traefik-helm`, GT #3 (witness cosigning keys) was missed in all 3 `V1new` runs despite the 9-category checklist.
- **Stage 2 benchmark caveats (`DrCintas/quantum-safe` @ `05c8019`, MIT)**:
  - `C`, `V1new`, and `E` runs were **not interleaved in time** (`C` was reused from earlier runs).
  - `E`'s short inventory format may lower its recall (`24/33 = 72.7%` in-scope, `38/48 = 79.2%` All-GT, `2.50/4` strict actionability).
  - `V1new` scored `4.00` strict actionability across all runs under a rubric that rewards its report structure (`DO NOW` / `PLAN LATER` / `KEEP FLEXIBLE` + runnable verify commands).
  - Scanner-only (`9` pinned repos, `45` GT items): ours `26/45` (`23/39` in-scope, `9–18` lines) vs `pqc_scan.py` `28/45` default (`23/39` in-scope, `20–570` lines; `29/45` with `--include-tests`); ours `0/6` on `traefik-helm` vs theirs `2/6`.
- **No external validator / Claude.ai upload unverified**: No external skill validator CLI was run; Claude.ai acceptance of `pqc-migration-claude-ai.skill` is **unverified until the owner uploads it**. Its `manual-plus-auto-trigger` description excludes symmetric crypto (`AES`, `SHA-256`, `bcrypt`) and general coding questions (**design intent, not measured** — the 5 should-trigger / 5 should-not-trigger examples in `README.md` must be hand-tested after upload to Claude.ai).
- **Evaluator & redaction caveats**: Inter-evaluator agreement (`20/24` exact recall and `24/24` within ±1 in Stage 2; `32/36` actionability on the 36-run re-score) is **weak evidence** (same rubric, small sample). Earlier `B_7c` blind scoring had `[tool]` path redaction that caused `VERIFY` deductions (`2.67` redacted vs `3.17` unredacted).
- **Slash commands docs-verified, not live-tested**: Claude Code (`/pqc-scan`), Gemini CLI (`/pqc:scan`), and other CLI slash commands have not been live-invoked; Antigravity argument interpolation is unverified; Claude.ai `.skill` upload has not been live-tested in an authenticated session.
- **`age` scanner precision below target**: On `FiloSottile/age`, `src` precision is `9/13 = 69.2%` against the `80%` target (miss).
- **Primary actionability benchmark scope**: Covers 3 repos (`node-express-boilerplate`, `django-oauth-toolkit`, `FiloSottile/age`), `n=2` per condition; Condition `A` actionability (`~2.33`) is estimated from Stage 1.5.
- **Windows skips live handshake tests**: `selftest.py` skips the 4 live OpenSSL `s_server` PQ handshake tests on Windows when local `openssl` is `< 3.5.0`.
