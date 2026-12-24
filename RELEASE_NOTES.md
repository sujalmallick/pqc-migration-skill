# pqc-migration v0.1.0-beta.4 (Pre-release)

## What's New Since v0.1.0-beta.3
- **CLI & installer hardening**:
  - `check_tls.py`: accept valid FQDNs with a trailing root dot (`#202`) and reject targets with an empty port (`#213`).
  - `scan_repo.py`: accept case-insensitive `--fail-on` severities (`#185`), exclude `pqc-report-full.md` from scans (`#253`), and classify `__mocks__/`, `cypress/`, and `__snapshots__/` paths as `tests` (`#216`, `#246`).
  - `install_commands.py`: reject regular-file blockers in target paths cleanly instead of crashing (`#193`).
- **Scanner rules & language coverage**:
  - New `dsa-keygen` rule covering Python, Java, .NET, Node.js, and OpenSSL CLI (`#244`).
  - `ecc-keygen`: PyCryptodome `Crypto.PublicKey.ECC` (`#194`), Ruby `OpenSSL::PKey::EC` (`#191`), Java `KeyPairGenerator` (`Ed25519`/`Ed448`/`EdDSA`) (`#232`), and Java `ECGenParameterSpec` (`#252`).
  - `kex-ecdh`: Rust `x25519_dalek` (`#190`) and Node.js `crypto.diffieHellman` (`#239`).
  - `rsa-encrypt` & `rsa-sign`: Python `padding.OAEP`/`padding.PSS` (`#214`), C# `RSAEncryptionPadding` (`#232`), PyCryptodome `pkcs1_15`/`pss` (`#227`), Go `ecdsa`/`ed25519` `Sign`/`Verify` (`#252`), and skip `ecdsa-sha2` public-key lines (`#214`).
  - `codesign`, `tls-protocols`, `old-runtime`, `crypto-libs`: `cosign attest` (`#214`), C# `SslProtocols.Tls12` (`#232`), Rust `rustls::version::TLS12` (`#252`), EOL `ruby:2` and `php:7` (`#220`), `*.dockerfile` (`#217`), and `k256` / `elliptic` / `tweetnacl` (`#261`).
- **Docs & CI**:
  - Updated `README.md` with live-testing status and `--allow-private` (`#195`), a "Why Use" walkthrough (`#258`), and Star History chart (`#237`); bumped `actions/checkout` (`#240`) and `actions/setup-python` (`#241`).

**Ships as beta.** Under the 5-point stability rule against rules-only `C` (`n=3` on `pomerium` @ `f0dd3f22` and `traefik-helm` @ `49257540`, blind, interleaved, `gemini-4-hydrogen-medium`, `0` runs `"not run"`), `V1-chat` (the default summary users see in chat) scored **`25/33` (`75.8%`, both Eval 1 and Eval 2) vs `C` `27/33` (`81.8%`, both evaluators)** on in-scope recall (**`-6.1` percentage points**; All-GT `40/48` [`83.3%`] vs `C` `42/48` [`87.5%`], `-4.2` pts). `V1-file` (`pqc-report-full.md`) scored **`26–27/33`** (`78.8–81.8%`) in-scope and **`41–42/48`** (`85.4–87.5%`) All-GT. Because `V1-chat` trails `C` by more than 5 points in-scope, `pqc-migration` remains beta.

## What It Does
- **Static repository scanner (`pqc-migration/scripts/scan_repo.py`)**: Regex-based scanner (treated as a starting point alongside a 9-category coverage checklist) for RSA, ECC, DH, Ed25519, and PGP across source code, TLS configs, Dockerfiles, and manifests.
- **Live TLS 1.3 probe (`pqc-migration/scripts/check_tls.py`)**: Uses local `openssl` (3.5+ required for PQ KEM tests) to test whether a live endpoint negotiates `X25519MLKEM768` (`UNTESTABLE_LOCALLY` if local `openssl` < 3.5.0).
- **Full file + compact chat summary (`pqc-migration/SKILL.md`)**: Writes complete findings to `pqc-report-full.md` and outputs a ~25-line 7-block summary in chat (`VERDICT`, `DO NOW`, `PLAN LATER`, `KEEP FLEXIBLE`, `SKIPPED`, `VERIFY`, `NOT CHECKED`).
- **Portable skill + agent-specific manual commands (`pqc-migration/SKILL.md`, `pqc-migration/commands/`, `pqc-migration/scripts/install_commands.py`)**: `SKILL.md` uses pure Agent Skills spec frontmatter (auto-trigger + `/pqc-migration`); `commands/claude/*.md` (`disable-model-invocation: true`, `argument-hint`) and `agents/openai.yaml` (`allow_implicit_invocation: false`) preserve manual-only invocation.

## Release Assets
- **Claude Code / CLI agents** (`pqc-migration.skill`, `42` files, includes `commands/`, `agents/openai.yaml`, `references/agent-setup.md`, and `references/lang/*.md`):
  - SHA-256: `4a144de262f5fc11393f677a094bb2bdfefec2914fe46dbd0198af6b2675d684`
- **Claude.ai web/desktop upload** (`pqc-migration-claude-ai.skill`, `14` files, frontmatter limited to `name`, `description`, `compatibility`, includes `references/lang/*.md`):
  - SHA-256: `f88e03a317e811532fb4ff0266ff26fefd7a49a4dbb231f8d6903ed68fc729b7`

## Contributors
Thank you to everyone who contributed to `v0.1.0-beta.4` and earlier beta releases:
- `@sujalmallick`
- `@jay23606` (`#190`, `#193`, `#217`, `#239`, plus earlier PRs)
- `@hasan2733` (`#213`, `#261`, plus earlier PRs)
- `@Yashas2004` (`#185`, `#173`)
- `@12Moonlight` (`#244`)
- `@200msEthan` (`#216`)
- `@Beehtrix` (`#202`)
- `@Brilliancoder` (`#246`)
- `@Yurii201811` (`#220`)
- `@amirplop` (`#194`)
- `@bhumika-231206` (`#253`)
- `@bugs0000` (`#191`)
- `@kanalia7355` (`#227`)
- `@longmao623` (`#195`)
- Earlier beta contributors: `@kartikbhai23`, `@mangeshraut712`, `@lb1192176991-lab`, `@chenxiaokeng666-prog`, `@muthuganesha567-png`, `@etolip`, `@mehmetalikaner`, `@niyati2912`, `@KiranSinha872`, `@kruthikh`, `@ChidanandB16`, `@DevByPurva`, `@Shiroe-95`

## Install Paths per Agent

Run `python pqc-migration/scripts/install_commands.py --agent <name> --dest <project_dir>` (or `--global` for user home, `--dry-run` to preview):

| Agent | Command | Project Path | Global Path |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.claude/commands/` | `~/.claude/commands/` |
| **Gemini CLI** | `/pqc:scan`, `/pqc:tls`, `/pqc:expand` | `.gemini/commands/pqc/` | `~/.gemini/commands/pqc/` |
| **Antigravity** | `/pqc-migration` | `.agents/skills/pqc-migration/` | `~/.gemini/config/skills/pqc-migration/` |
| **Codex CLI** | `$pqc-migration` | `.codex/skills/pqc-migration/` | `~/.codex/skills/pqc-migration/` |
| **Cursor** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.cursor/commands/` | `~/.cursor/commands/` |
| **GitHub Copilot (VS Code)** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.github/prompts/*.prompt.md` | IDE profile (unverified) |
| **Windsurf** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.windsurf/workflows/` | `~/.codeium/windsurf/global_workflows/` |
| **Cline** | `/pqc-scan.md`, `/pqc-tls.md`, `/pqc-expand.md` | `.clinerules/workflows/` | `~/Documents/Cline/Workflows/` |
| **Roo Code** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.roo/commands/` | `~/.roo/commands/` |
| **OpenCode** | `/pqc-scan`, `/pqc-tls`, `/pqc-expand` | `.opencode/commands/` | `~/.config/opencode/commands/` |

For **Claude.ai**, enable **Code execution and file creation** under **Settings > Capabilities**, upload `pqc-migration-claude-ai.skill` under **Settings > Capabilities > Skills**, and toggle the skill on.

## Verification Status
- **CI result**: GitHub Actions `Check` (`check.yml`) passing (`check (ubuntu-latest, 3.12)`, `check (ubuntu-22.04, 3.8)`, `check (windows-latest, 3.12)`, `pr-guards`; `check-macos` skipped). Local `python tools/check.py` `PASSED (8/8 stages)` (`12` unittest tests, `175 PASS, 2 SKIP` on Windows); WSL `selftest.py` (`0 FAIL, 0 SKIP` with OpenSSL 3.5.0).
- **Claude.ai upload result**: `NOT TESTED` (pending manual upload of `pqc-migration-claude-ai.skill`; CI builds and validates its package layout).
- **Prompt & slash-command test result**: `20/20` on the 20-prompt trigger router (`10/10` true positives, `10/10` true negatives) and `3/3` with `(verify)` vs `0/3` without on blind version-support trap prompts; Antigravity live-tested end-to-end on Windows (`/pqc-migration`, `/pqc-scan`, `/pqc-tls <host>`, `/pqc-expand` via `~/.gemini/config/skills/pqc-migration/`); Claude.ai web UI hand-test `NOT TESTED`.

## Known Limitations
- **Author email in public commit history**: The author's personal email appears in public commit history (a3857c8, 9b3ba6b, 6ffcf92); history was not rewritten.
- **Stage 3b per-language references (`references/lang/*.md`)**: `n=2`, 2 repos (`pomerium`, `traefik-helm`; Go/Helm only), no recall drop, input tokens `+0.7%`, in-scope gain `16/22` to `18/22` (within noise), strict actionability agreement `10/16`; Python/Node/Java/.NET/Rust files unbenchmarked (lang-file match is inferred from file timestamps for six files, and `other.md` changed after the benchmark — nginx/Envoy line only; not hash-verified before the run). `pomerium` and `traefik-helm` are now tuning repos; fresh-repo validation (Stage 4) has not been run.
- **Recall gap vs `C` & `traefik-helm` miss**: `V1-chat` (default summary) trails `C` by `2` in-scope items (`25/33 = 75.8%` vs `27/33 = 81.8%`, `-6.1` pts). On `traefik-helm`, GT #3 (witness cosigning keys) was missed in all 3 `V1-chat` runs despite the 9-category checklist.
- **Stage 2 benchmark caveats (`DrCintas/quantum-safe` @ `05c8019`, MIT)**:
  - `C`, `V1new`, and `E` runs were **not interleaved in time** (`C` was reused from earlier runs).
  - `E`'s short inventory format may lower its recall (`24/33 = 72.7%` in-scope, `38/48 = 79.2%` All-GT, `2.50/4` strict actionability).
  - `V1new` scored `4.00` strict actionability across all runs under a rubric that rewards its report structure (`DO NOW` / `PLAN LATER` / `KEEP FLEXIBLE` + runnable verify commands).
  - Scanner-only (`9` pinned repos, `45` GT items): ours `26/45` (`23/39` in-scope, `9–18` lines) vs `pqc_scan.py` `28/45` default (`23/39` in-scope, `20–570` lines; `29/45` with `--include-tests`); ours `0/6` on `traefik-helm` vs theirs `2/6`.
- **No external validator / Claude.ai upload unverified**: No external skill validator CLI was run; Claude.ai acceptance of `pqc-migration-claude-ai.skill` is **unverified until the owner uploads it**. Its `manual-plus-auto-trigger` description excludes symmetric crypto (`AES`, `SHA-256`, `bcrypt`) and general coding questions (**design intent, not measured** — the 5 should-trigger / 5 should-not-trigger examples in `README.md` must be hand-tested after upload to Claude.ai).
- **Evaluator & redaction caveats**: Step D inter-evaluator agreement (`17/18` exact `gt_matched`, `18/18` within ±1 on 18 blind reports) uses the same rubric on small samples (`n=3` per repo). Earlier `B_7c` blind scoring had `[tool]` path redaction that caused `VERIFY` deductions (`2.67` redacted vs `3.17` unredacted).
- **Slash commands docs-verified (except Antigravity)**: Antigravity (`/pqc-migration`, `/pqc-scan`, `/pqc-tls <host>`, `/pqc-expand`) has been live-tested end-to-end on Windows; Claude Code (`/pqc-scan`), Gemini CLI (`/pqc:scan`), and the other 7 CLI agents have not been live-invoked (tracked in `#15`); Claude.ai `.skill` upload has not been live-tested in an authenticated session.
- **`age` scanner precision below target**: On `FiloSottile/age`, `src` precision is `9/13 = 69.2%` against the `80%` target (miss).
- **Primary actionability benchmark scope**: Covers 3 repos (`node-express-boilerplate`, `django-oauth-toolkit`, `FiloSottile/age`), `n=2` per condition; Condition `A` actionability (`~2.33`) is estimated from Stage 1.5.
- **Windows skips live handshake tests**: `selftest.py` skips the 4 live OpenSSL `s_server` PQ handshake tests on Windows when local `openssl` is `< 3.5.0`.
