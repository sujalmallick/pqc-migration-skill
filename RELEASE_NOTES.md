# pqc-migration v1.1.0

## What's New Since v1.0.1
- **Offline X.509 PEM/DER certificate inspector (`#404`)**: Pure-stdlib `cert_inspect.py` inspects `.der`/`.cer`/`.crt` files and PEM `CERTIFICATE` blocks (never parses private keys), bounds DER reads to `MAX_CERT_BYTES + 1`, reports NIST transition tiers, and emits CycloneDX 1.6 `assetType="certificate"` entries in `cbom.py`.
- **USG Dec 30, 2026 Joint Statement & NIST timelines (`#403`)**: Added `HIGH` rules `pairing-ecc`, `deprecated-dh`, and `dsa-sign`; escalated `dsa-keygen`; expanded `ecc-keygen` and `key-files`; updated `cbom.py`, `graph.py`, `check_tls.py`, `SKILL.md`, and `references/replacements.md` with dated primary-source citations.
- **Scanner, CBOM, Graph, TLS & Security improvements (`#402`, `#399`, `#398`, `#395`, `#394`, `#393`, `#392`, `#391`, `#374`, `#369`)**: Added `config_source`, Rust `#[cfg(test)]` tracking, `tls-groups-pq` SARIF rule metadata, Go 1.24+ subdir `go.mod` detection, `10 MB` lockfile cap, worktree-safe `tools/install_hooks.py`, and hardened redaction / Mermaid escaping / installer reparse-point checks.
- **Winter of Code Social (WOCS) 2026 onboarding & automation (`#413`, `#414`)**: Added WOCS quickstart and explicit AI Policy to `README.md`/`CONTRIBUTING.md`, upgraded `issue-limit.yml` to Hybrid WOCS mode, and added `wocs-pr-guard.yml` with `tests/test_wocs_workflows.py`.
- **Docs & benchmarks (`#400`, `#401`)**: Added lean GitHub Pages docs (`docs/`), Stage 4 pilot scaffold, and pairing/IPsec benchmark (`benchmarks/pairing_ipsec_eval.json`).

**Contributors credited since `v1.0.1`:** @m7wr (`#394`), @strathwelldynamics-spec (`#369`), @imsurya26 (`#395`, `#374`), @AJambla (`#398`).

---

# pqc-migration v1.0.0

## What's New Since v0.1.0-beta.4
- **Chat recall & signing coverage (`SKILL.md`, `scan_repo.py`)**:
  - Tightened `V1-chat` summary rules so every distinct confirmed category from `pqc-report-full.md` stays represented (grouped onto one line rather than dropped), explicitly including `cosign`/`witness` signing keys in Helm values and CI workflows.
  - Extended `codesign` to flag `witness run ... --signer-*` commands (with positive and negative fixtures).
- **Mobile & React Native support (`#321`, `#323`, `#325`, `#327`, `#328`)**:
  - Added `Podfile` and `Package.swift` manifests, `references/lang/mobile.md` (covering RN/Expo/Hermes, iOS `URLSession`/`CryptoKit`, Android `OkHttp`/`Conscrypt`, and Feb/Mar 2027 P-256 CA distrust pinning risk), iOS/RN crypto rules, `tls-pinning` (`INFO`), and Android `OkHttp` / `network_security_config.xml` rules.
  - Validated on `RocketChat/Rocket.Chat.ReactNative` (3,428 files: 7 -> 19 findings, 0 regressions, 12 new `tls-pinning` hits, `react-native-keychain` added).
- **Performance & precision (`scan_repo.py`)**:
  - Zero-backtracking keyword prefilter (`_RULE_KEYWORDS`) + per-file rule hoisting cuts 6-repo scan time (`5,186` files) from `383.5s` to `~16.7s` single-pass (all 4 artifacts).
  - Eliminated Go/Rust TLS false positives (`cert-manager`, `oauth2-proxy`, `supertokens-node`, `full-stack-fastapi-template` all at `0 HIGH`; `caddy` down to `1` cross-file `defaultCurves` ref; `rustls` `46 -> 28`).
  - Fixed Go `token :=` redaction corruption, `key-files` double-slice redaction, structured `package.json`/`Cargo.toml` parsing, and `.t` test classification (`#292`).
- **CBOM, graph, recall & multi-output (`cbom.py`, `graph.py`, `ast_python.py`, `scan_repo.py`)**:
  - Added `yarn.lock`, `pnpm-lock.yaml`, `Pipfile.lock`, and `Gemfile.lock` parsers (`#306`), CycloneDX 1.6 schema compliance (`0` invalid `algorithmProperties`), `ML-DSA` signature primitive split, anchored `PQC_READY_PKGS`, `go.sum` and `purl` dedup, and symlink `commonpath` guards (`#293`).
  - Added simultaneous `--json-out`, `--cbom-out`, `--graph-out`, `--sarif-out`, capped `skipped_files`, and `skill_version` (`1.0.0`) metadata (`#295`, `#296`).
  - Added recall for `aws_lc_rs`, `ring`, `pki.Generate*`, `jose`, numeric WebAuthn COSE IDs, `backup-upload` (including cloud SDKs), and Python `Ed25519`/`Ed448`/`X25519`/`X448` `PrivateKey.generate()`.
- **Security & tooling**:
  - Eliminated shell injection in `action.yml` and blocked CGNAT (`100.64.0.0/10`) in `check_tls.py` (`#303`).
  - Slimmed `SKILL.md` by extracting `references/report-template.md` (`#287`), added `tools/check_report.py --full` (`#285`), exposure-aware triage & DR rules (`#284`), and `tests/test_frontmatter.py` (`#306`).

**Honest benchmark status:** In the prior blind interleaved benchmark (`n=3` on `pomerium` @ `f0dd3f22` and `traefik-helm` @ `49257540`, `gemini-4-hydrogen-medium`, `0` runs `"not run"`), `V1-chat` scored **`25/33` (`75.8%`) vs `C` `27/33` (`81.8%`)** on in-scope recall (`-6.1` pts; `V1-file` scored `26–27/33`). This release fixes the known `V1-chat` miss (`witness` cosigning keys in `codesign` + the no-drop category rule in `SKILL.md`), **but Stage 4 fresh-repo blind re-benchmarking has not yet been re-run** — we will update this section as soon as it is measured.

## What It Does
- **Static repository scanner (`pqc-migration/scripts/scan_repo.py`)**: Regex-based scanner (treated as a starting point alongside a 9-category coverage checklist) for RSA, ECC, DH, Ed25519, and PGP across source code, TLS configs, Dockerfiles, and manifests.
- **Live TLS 1.3 probe (`pqc-migration/scripts/check_tls.py`)**: Uses local `openssl` (3.5+ required for PQ KEM tests) to test whether a live endpoint negotiates `X25519MLKEM768` (`UNTESTABLE_LOCALLY` if local `openssl` < 3.5.0).
- **Full file + compact chat summary (`pqc-migration/SKILL.md`)**: Writes complete findings to `pqc-report-full.md` and outputs a ~25-line 7-block summary in chat (`VERDICT`, `DO NOW`, `PLAN LATER`, `KEEP FLEXIBLE`, `SKIPPED`, `VERIFY`, `NOT CHECKED`).
- **Portable skill + agent-specific manual commands (`pqc-migration/SKILL.md`, `pqc-migration/commands/`, `pqc-migration/scripts/install_commands.py`)**: `SKILL.md` uses pure Agent Skills spec frontmatter (auto-trigger + `/pqc-migration`); `commands/claude/*.md` (`disable-model-invocation: true`, `argument-hint`) and `agents/openai.yaml` (`allow_implicit_invocation: false`) preserve manual-only invocation.

## Release Assets
- **Claude Code / CLI agents** (`pqc-migration.skill`, `46` files, includes `commands/`, `agents/openai.yaml`, `references/agent-setup.md`, and `references/lang/*.md`):
  - SHA-256: `8d284cffa3d392234452ba038c82c735ec7f642c0b191b652d119102d43683b6`
- **Claude.ai web/desktop upload** (`pqc-migration-claude-ai.skill`, `18` files, frontmatter limited to `name`, `description`, `compatibility`, includes `references/lang/*.md`):
  - SHA-256: `71fec411471ccc264c587b516dd908e1a5ec1292ec931c13cbe6d8b6bbaf25af`

## Contributors
Thank you to everyone who helped bring `pqc-migration` to **v1.0.0** — every PR, rule fix, review, issue report, and live test made this release stronger!
- `@sujalmallick`
- `@rajumuke-dev` (`#292`)
- `@Ansh-vishwakarma26` (`#305`)
- `@Epicguest97`
- `@ZweeTy23`, `@whqxc`, `@jay23606`, `@hasan2733`, `@Yashas2004`, `@12Moonlight`, `@200msEthan`, `@Beehtrix`, `@Brilliancoder`, `@Yurii201811`, `@amirplop`, `@bhumika-231206`, `@bugs0000`, `@kanalia7355`, `@longmao623`, `@kartikbhai23`, `@mangeshraut712`, `@lb1192176991-lab`, `@chenxiaokeng666-prog`, `@muthuganesha567-png`, `@etolip`, `@mehmetalikaner`, `@niyati2912`, `@KiranSinha872`, `@kruthikh`, `@ChidanandB16`, `@DevByPurva`, `@Shiroe-95`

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
- **CI result**: GitHub Actions `Check` (`check.yml`) passing (`check (ubuntu-latest, 3.12)`, `check (ubuntu-22.04, 3.8)`, `check (windows-latest, 3.12)`, `check-macos`, `pr-guards`). On `develop`, `unittest` runs `138` tests (one live TLS test skipped without `PQC_LIVE=1` + OpenSSL 3.5+); `selftest.py` reports `187 PASS, 2 SKIP` on Windows with `pqc-migration-claude-ai.skill` built (`3 SKIP` without it); WSL `selftest.py` passes (`0 FAIL, 0 SKIP` with OpenSSL 3.5.0).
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
- **Slash commands docs-verified (live-tested subset matches `README.md`)**: Claude Code (live-tested on 805-file repo, `#254`), Antigravity (`/pqc-migration`, `/pqc-scan`, `/pqc-tls <host>`, `/pqc-expand` on Windows), Codex CLI (`$pqc-migration`, `#255`), and GitHub Copilot (VS Code project path, `#256`) have been live-tested end-to-end; Gemini CLI (`/pqc:scan`), Cursor, Windsurf, Cline, Roo Code, and OpenCode remain docs-verified only (not live-invoked); Claude.ai `.skill` upload has not been live-tested in an authenticated session.
- **`age` scanner precision below target**: On `FiloSottile/age`, `src` precision is `9/13 = 69.2%` against the `80%` target (miss).
- **Primary actionability benchmark scope**: Covers 3 repos (`node-express-boilerplate`, `django-oauth-toolkit`, `FiloSottile/age`), `n=2` per condition; Condition `A` actionability (`~2.33`) is estimated from Stage 1.5.
- **Early-release status (`v1.0.0`)**: Consistent with `README.md` and `SECURITY.md`, treat `v1.0.0` as an early release until Stage 4 fresh-repo blind validation is completed.
- **Windows skips live handshake tests**: `selftest.py` has 1 skip block (`selftest.py:420`) for live OpenSSL `s_server` PQ handshake tests when local `openssl` is `< 3.5.0`. On Windows, symlink (`selftest.py:238`) and unbuilt Claude.ai package (`selftest.py:631`) checks can also skip, yielding `2–3 SKIP` total.
