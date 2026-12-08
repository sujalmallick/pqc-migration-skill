<div align="center">
  <img src="./assets/pqc-logo.png" alt="PQC Migration Skill Logo" width="108" height="108" />
  <h1>pqc-migration</h1>
  <p><strong>Post-Quantum Cryptography Audit &amp; Migration Skill for Coding Agents</strong></p>
  <p>A Python 3.8+ standard-library-only Agent Skill that scans repositories for RSA, ECC, DH, and Ed25519 usages, probes live TLS 1.3 endpoints for <code>X25519MLKEM768</code>, and produces a prioritized migration plan.</p>
  <p>
    <a href="https://github.com/sujalmallick/pqc-migration-skill"><img src="https://img.shields.io/badge/Python-3.8%2B%20(stdlib%20only)-3776AB?logo=python&logoColor=white" alt="Python 3.8+" /></a>
    <a href="pqc-migration/SKILL.md"><img src="https://img.shields.io/badge/Manual--Only-Slash%20Commands-818CF8" alt="Manual-Only Slash Commands" /></a>
    <a href="pqc-migration/scripts/selftest.py"><img src="https://img.shields.io/badge/Self--Tests-Passing-22C55E" alt="Self-Tests" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License" /></a>
  </p>
</div>

---

## Problem Addressed

Generic coding agents asked to audit a repository for post-quantum readiness often:
1. Flag **symmetric crypto** (`HS256`, `AES-256`, `bcrypt`) as quantum-vulnerable false alarms.
2. Mix up **urgent confidentiality** ("harvest now, decrypt later" in TLS key exchange or RSA-OAEP data encryption) with **less-urgent authentication** (short-lived JWTs or public TLS certificates).
3. **Overclaim** ("quantum-safe") when only TLS key exchange is hybrid (`X25519MLKEM768`) while certificates remain RSA/ECDSA.

`pqc-migration` provides a heuristic regex repo scanner, a live `openssl` TLS probe, strict anti-overclaiming rules, and concrete server/code replacement recipes.

---

## Triage Model

| Bucket | Scope | Action |
| :--- | :--- | :--- |
| **Do now** | TLS key exchange, RSA-OAEP / ECDH data encryption, SSH key exchange, VPNs | Fix this sprint (e.g., hybrid `X25519MLKEM768`) |
| **Plan** | Long-lived signatures (code/firmware/doc signing, internal CA roots), 10+ year secrets | Schedule and pick tech (`ML-DSA-65` / `SLH-DSA`) |
| **Stay agile** | JWT signing, public TLS certificates, short-lived auth | Make algorithm configurable; wait for ecosystem |
| **Ignore** | Symmetric crypto (`AES-256`, `SHA-2/3`, `HS256`), test fixtures, vendored code | Note and skip |

---

## How to Use

### 1. Clone

```bash
git clone https://github.com/sujalmallick/pqc-migration-skill.git
```

### 2. Use with `/` Commands (Manual-Only)

`pqc-migration` sets `disable-model-invocation: true` in [SKILL.md](pqc-migration/SKILL.md) and `allow_implicit_invocation: false` in [agents/openai.yaml](pqc-migration/agents/openai.yaml) so it runs only when explicitly invoked.

```bash
# Preview installation (never overwrites without --force)
python pqc-migration/scripts/install_commands.py --agent all --dest /path/to/project --dry-run

# Install for a specific agent (e.g. claude, gemini, codex, cursor, antigravity)
python pqc-migration/scripts/install_commands.py --agent claude --dest /path/to/project
```

Commands:
- `/pqc-scan [path]` (`/pqc:scan` in Gemini CLI, `$pqc-migration` in Codex): Audit a repository and deliver a migration plan.
- `/pqc-tls <host[:port] | https://host:port>` (`/pqc:tls`): Probe a live server for hybrid `X25519MLKEM768` key exchange.
- `/pqc-expand <BLOCK>` (`/pqc:expand`): Expand one block (`VERDICT`, `DO NOW`, `PLAN LATER`, `KEEP FLEXIBLE`, `SKIPPED`, `VERIFY`, `NOT CHECKED`) from the last report.

### 3. Run the Scripts Directly

```bash
# Self-test (note: on Windows without OpenSSL 3.5+, live s_server handshake tests are skipped)
python pqc-migration/scripts/selftest.py

# Scan a repository (compact summary by default; --full or --json for all hits)
# In CI / untrusted PRs, pass --ignore-file <trusted_path> instead of relying on repo-local .pqcignore
python pqc-migration/scripts/scan_repo.py /path/to/repo
python pqc-migration/scripts/scan_repo.py /path/to/repo --ignore-file /trusted/ci.pqcignore
python pqc-migration/scripts/scan_repo.py /path/to/repo --full
python pqc-migration/scripts/scan_repo.py /path/to/repo --json

# Probe a live TLS endpoint (requires local OpenSSL 3.5+ to test X25519MLKEM768)
python pqc-migration/scripts/check_tls.py https://example.com:443
```

IPv6 targets must be bracketed, for example `[::1]` or `https://[::1]:443`. Bare IPv6 targets return a usage error with a bracketing hint.

TLS connection/DNS errors, timeouts and other inconclusive probes report `ERROR`; retry after checking the endpoint and network. `NO_TLS13` requires an explicit OpenSSL protocol-version rejection from the default TLS 1.3 probe. Both outcomes retain a nonzero CLI exit status.

---

## Agent Support: Docs-Verified, Not Live-Tested

Slash commands and agent configurations are **docs-verified, not live-tested** in external agent CLIs:

| Agent | Format & Project Path | Docs-Verified | Live-Tested | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/commands/*.md` | Yes (`code.claude.com`) | No | `disable-model-invocation: true` in `SKILL.md` |
| **Codex CLI** | `.codex/skills/pqc-migration/` | Yes (Codex docs) | No | `allow_implicit_invocation: false` in `agents/openai.yaml` |
| **Gemini CLI** | `.gemini/commands/pqc/*.toml` | Yes (`geminicli.com`) | No | Never installs into `.gemini/skills/` |
| **Antigravity** | `.agents/skills/pqc-migration/` / `~/.gemini/config/skills/pqc-migration/` | Yes (`agy-customizations` / `migrate-workflows`) | Yes (`/pqc-migration`) | Full skill install (`SKILL.md`, `references/`, `scripts/`) |
| **Cursor** | `.cursor/commands/*.md` | Yes (Cursor docs) | No | Command files only |
| **GitHub Copilot** | `.github/prompts/*.prompt.md` | Project path yes | No | Global IDE profile path unverified |
| **Windsurf** | `.windsurf/workflows/*.md` | Project path yes | No | Global path unverified |
| **Cline** | `.clinerules/workflows/*.md` | Project path yes | No | Global path unverified |
| **Roo Code** | `.roo/commands/*.md` | Yes (Roo Code docs) | No | Command files only |
| **OpenCode** | `.opencode/commands/*.md` | Yes (`opencode.ai`) | No | Command files only |

---

## Benchmark Summary

### 1. Recall on Multi-Surface Repos (`pomerium` @ `f0dd3f22`, `traefik-helm` @ `49257540`)

**Stage 2 comparison (`n=3` per repo, blind, 2 evaluators, same `inherit` model — provisional pending Step D re-benchmark because Evaluator #2 provenance is unverified):**

| Condition | In-Scope Recall (E1 / E2) | All-GT Recall (E1 / E2) | False Alarms | Strict Act (0–4) | Input Tokens (Avg) | Output Tokens (Avg) | Wall Time (Avg) | Lines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **C** (rules only, reused) | **81.8%** (`27/33`) / **81.8%** (`27/33`) | **87.5%** (`42/48`) / **87.5%** (`42/48`) | 0 | 3.83 | 108.3k | 15.2k | 131.7s | 93.3 |
| **V1new-file** (`pqc-report-full.md`) | **78.8–81.8%** (`26–27/33`) | **83.3–87.5%** (`40–42/48`) | 0 | 4.00 | 103.3k | 15.8k | 158.8s | 134.5 |
| **V1new-chat** (default summary) | **75.8%** (`25/33`) / **75.8%** (`25/33`) | **79.2%** (`38/48`) / **83.3%** (`40/48`) | 0 | 4.00 | 103.3k | 15.8k | 158.8s | 26.7 |
| **E** (`DrCintas/quantum-safe` @ `05c8019`, MIT) | **72.7%** (`24/33`) / **72.7%** (`24/33`) | **79.2%** (`38/48`) / **79.2%** (`38/48`) | 0 | 2.50 | 119.9k | 16.3k | 139.7s | 49.0 |

- **5-point stability rule (`V1new-chat` vs `C`, `n=3`):** `V1new-chat` (the default summary users see in chat) scores `25/33` (`75.8%`, both Eval 1 and Eval 2) vs `C` `27/33` (`81.8%`, both evaluators) = **`-6.0` percentage points** in-scope (`-8.3` pts Eval 1 / `-4.2` pts Eval 2 on All-GT: `38/48` and `40/48` vs `42/48`). Because `V1new-chat` exceeds the 5-point threshold, `pqc-migration` **remains beta**. `V1new-file` (`pqc-report-full.md`) spans `26–27/33` in-scope (`26/33` Eval 1, `27/33` Eval 2) and `40–42/48` All-GT (`40/48` Eval 1, `42/48` Eval 2).
- **Stage 2 caveats:**
  - GT #3 (witness cosigning keys) on `traefik-helm` was missed in all 3 `V1new` runs despite the 9-category checklist.
  - `C`, `V1new`, and `E` runs were **not interleaved in time** (`C` was reused from earlier runs).
  - `E`'s short inventory format may lower its recall.
  - Actionability is `4.00` for all `V1new` runs under a strict rubric that rewards the report structure (`DO NOW` / `PLAN LATER` / `KEEP FLEXIBLE` + runnable verification commands).
- **Scanner-only comparison (9 pinned repos, `45` GT items = `39` in-scope + `6` borderline):**
  - Method: `pqc_scan.py` from `DrCintas/quantum-safe` @ `05c8019` (MIT License) vs `pqc-migration/scripts/scan_repo.py` run on the same 9 pinned repos (`node-express-boilerplate`, `django-oauth-toolkit`, `age`, `go-jose`, `terraform-aws-cloudfront-s3-cdn`, `authelia`, `nginx-k8s-ingress`, `pomerium`, `traefik-helm`) against pre-written ground truth; no code or text was copied from `DrCintas/quantum-safe`.
  - Result: ours `26/45` (`23/39` in-scope) vs theirs `28/45` default (`23/39` in-scope; `29/45` with `--include-tests` from `*_test.go` hits); ours is far shorter (`9–18` lines vs `20–570` lines); ours `0/6` on `traefik-helm` vs theirs `2/6`.
- **25-line cap ablation (`n=2` per repo, blind):**

| Condition | All-GT Recall | In-Scope Recall | False Alarms | Input Tokens (Avg) | Output Tokens (Avg) | Active Time (Avg) | Report Lines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **C** (rules only, unconstrained) | 90.6% (`29.0/32`) | 86.4% (`19.0/22`) | 0 | 104.7k | 13.4k | 126.2s | 68.2 |
| **C7** (rules only, ~25-line 7-block cap) | 79.7% (`25.5/32`) | 72.7% (`16.0/22`) | 2 | 78.3k | 7.7k | 97.5s | 23.8 |
| **B_7c** (prior skill, ~25-line cap) | 62.5% (`20.0/32`) | 50.0% (`11.0/22`) | 0 | 89.2k | 7.4k | 122.8s | 24.0 |
| **V1** (grep-uncovered, ~25-line cap) | 78.1% (`25.0/32`) | 68.2% (`15.0/22`) | 0 | 81.5k | 9.0k | 136.8s | 25.2 |
| **V1 + expand FINDINGS** (2-turn) | 75.0% (`24.0/32`) | 63.6% (`14.0/22`) | 1 | 156.5k | 11.2k | 152.5s | 66.5 |

- The ~25-line 7-block cap is **a cause** of the recall drop (`C` `86.4%` -> `C7` `72.7%`, `n=2`, `2` repos, `22` in-scope items, `1` item = `4.5` percentage points). On a separate `n=2` blind check (`authelia` @ `e20bff18`, `nginxinc/kubernetes-ingress` @ `fbae6103`), prior `B_7c` trailed `C` (`57.1%` vs `96.4%` in-scope; `61.1%` vs `94.4%` All-GT).
- **Packaging & trigger checks:**
  - Claude.ai package `pqc-migration-claude-ai.skill` (`12` files, SHA-256 `96714460b6e2aa654ea7471e4211d5f8048031395ed29c43628770f6948a71d5`) is **unverified until the owner uploads it**; no external skill validator was run. Claude Code / CLI package `pqc-migration.skill` (`42` files, SHA-256 `60ccbd8075de4d4d7455a070d33ac3733a9a04c4c6051a98c3e8478bff2a6ffc`).
  - **Stage 3b per-language references:** `n=2`, 2 repos (`pomerium`, `traefik-helm`; Go/Helm only), no recall drop, tokens `+0.7%`, gain within noise (`16/22` to `18/22`, strict actionability agreement `10/16`); Python/Node/Java/.NET/Rust files unbenchmarked (lang-file match is inferred from file timestamps for six files, and `other.md` changed after the benchmark — nginx/Envoy line only; not hash-verified before the run).
  - **Tuning vs fresh-repo status:** `pomerium` and `traefik-helm` are now **tuning repos**; fresh-repo validation (**Stage 4**) has **not been run**.
  - Claude.ai `manual-plus-auto-trigger` description explicitly excludes symmetric crypto (`AES`, `SHA-256`, `bcrypt`) and general coding questions (**design intent, not measured** — must be hand-tested after upload to Claude.ai):
    - **Should trigger (5, design intent):** (1) `"Audit this repo for post-quantum readiness."` (2) `"Are our RSA and ECDSA JWTs vulnerable to quantum computers?"` (3) `"Check if https://example.com supports X25519MLKEM768."` (4) `"Help me plan our migration off ECDH and RSA-OAEP for harvest-now-decrypt-later."` (5) `"Review our nginx TLS and SSH keys for PQC migration."`
    - **Should NOT trigger (5, design intent):** (1) `"Hash user passwords with bcrypt or argon2 in Node."` (2) `"Encrypt this database column with AES-256-GCM."` (3) `"Compute a SHA-256 checksum for this file in Python."` (4) `"Fix this TypeScript React hydration error."` (5) `"Explain how HMAC-SHA256 webhook verification works."`
- **Evidence caveats:** Inter-evaluator agreement (`20/24` exact recall and `24/24` within ±1 in Stage 2; `32/36` actionability on the 36-run re-score — **provisional** pending Step D re-benchmark) is **weak evidence** because both evaluators used the same rubric on small samples, and Evaluator #2 provenance from pre-compaction runs is unverified. In an earlier `B_7c` blind run, `[tool]` path redaction caused `VERIFY` deductions (`2.67` redacted vs `3.17` unredacted).

### 2. Actionability & Token Cost (`node-express-boilerplate`, `django-oauth-toolkit`, `FiloSottile/age`; `n=2`, blind)

| Condition | Input Tokens (Avg) | Output Tokens (Avg) | Time (Avg) | Actionability (0–4, Fair / Strict) | False Alarms | Overclaiming | Report Lines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A** (no skill, Stage 1.5 blind) | 203.1k | 23.5k | 165.0s | ~2.33\* / — | 1–3 in 5/6 runs | 1 | — |
| **C** (rules only) | 84.7k | 9.4k | 113.8s | 3.17 / 2.50 | 0 | 0 | 76.5 |
| **D** (rules + `replacements.md`) | 87.0k | 9.3k | 101.3s | 3.50 / — | 0 | 0 | 89.8 |
| **B(2a)** (full report) | 65.8k | 7.3k | 76.7s | 4.00 / — | 0 | 0 | 97.0 |
| **B_7c** (7-block default) | 64.1k | 6.5k | 65.2s | 3.17 / 2.83 | 0 | 0 | 22.5 |
| **B_7c + expand DO NOW** (2-turn) | 69.4k | 8.3k | 74.0s | 3.83 / — | 0 | 0 | 22.5 (default) |

\* `A`'s actionability is estimated from the Stage 1.5 0–5 blind score; `A` was not part of the 36-run 0–4 re-score.

- **Scanner precision/recall:** Fresh un-tuned runs on `go-jose` (`4/4 = 100%` recall, `19/23 = 82.6%` precision) and `terraform-aws-cloudfront-s3-cdn` (`2/2 = 100%` recall, `4/4 = 100%` precision); `age` `src` precision remains **`9/13 = 69.2%` (a miss against the `80%` target)**.
- **Slash-command live testing:** All slash commands are **docs-verified, not live-tested** (Claude Code `/pqc-scan` and Gemini CLI `/pqc:scan` were not live-invoked; Antigravity argument interpolation is unverified).

---

## License

MIT License — see [LICENSE](LICENSE).
