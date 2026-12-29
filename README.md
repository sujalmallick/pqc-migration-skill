<div align="center">
  <img src="https://raw.githubusercontent.com/sujalmallick/pqc-migration-skill/main/assets/pqc-logo.png" alt="pqc-migration — Post-Quantum Cryptography (PQC) Audit and Migration Skill Logo" width="108" height="108" />
  <h1>pqc-migration</h1>
  <p><strong>Post-Quantum Cryptography (PQC) Audit &amp; Migration Skill for AI Coding Agents</strong></p>
  <p>A zero-dependency Python 3.8+ Agent Skill that scans repositories for quantum-vulnerable cryptography (RSA, ECDSA, ECDH, DH, Ed25519), probes live TLS 1.3 endpoints for hybrid <code>X25519MLKEM768</code>, and generates prioritized NIST FIPS 203/204/205 (<code>ML-KEM</code>, <code>ML-DSA</code>, <code>SLH-DSA</code>) migration plans.</p>
  <p>
    <a href="https://github.com/sujalmallick/pqc-migration-skill"><img src="https://img.shields.io/badge/Python-3.8%2B%20(stdlib%20only)-3776AB?logo=python&logoColor=white" alt="Python 3.8+" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/actions/workflows/check.yml"><img src="https://github.com/sujalmallick/pqc-migration-skill/actions/workflows/check.yml/badge.svg" alt="CI Status" /></a>
    <a href="https://pypi.org/project/pqc-migration-skill/"><img src="https://img.shields.io/pypi/v/pqc-migration-skill?color=3776AB&logo=pypi&logoColor=white" alt="PyPI Version" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/releases/latest"><img src="https://img.shields.io/github/v/release/sujalmallick/pqc-migration-skill?color=22C55E" alt="Latest Release" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/SKILL.md"><img src="https://img.shields.io/badge/Agent%20Skills-Spec%20%2B%20Slash%20Commands-818CF8" alt="Agent Skills Spec and Slash Commands" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License" /></a>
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

## Why Use `pqc-migration`?

- **Focused triage, not regex noise:** Separates urgent confidentiality risks (TLS key exchange, RSA-OAEP / ECDH encryption exposed to "harvest now, decrypt later") from lower-urgency short-lived tokens (`RS256` JWTs) and skips symmetric primitives (`AES-256-GCM`, `SHA-256`, `HS256`).
- **Saves AI tokens on earlier benchmark; recall trade-off:** In blind testing of a **prior version** (`B_7c`, `n=2`, 3 repos), structured scanning + triage used **68.4% fewer** input tokens than an unguided agent (`64.1k` vs `203.1k`) and **24.3% fewer** than rules-only (`84.7k`), with **0 false alarms** and **0 overclaiming** — though in later tests `B_7c` found fewer in-scope issues than rules-only (`50.0%` vs `86.4%`, and `57.1%` vs `96.4%` on `authelia`/`kubernetes-ingress`). `v1.0.0` has not yet been benchmarked on unseen repositories.
- **Zero dependencies & CI-friendly:** Runs offline with Python 3.8+ stdlib only, supports `.pqcignore` (with required `# <reason>` audit trail), `--fail-on`, and `--json` output.

### Example: How It Helps on a Real Codebase

Running the scanner on `tests/fixtures/sample_repo` (which contains an Nginx config, a Go RSA key generator, a Node.js JWT signer, and symmetric AES-GCM code):

```bash
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo
```

```text
# PQC readiness scan

Files scanned: 4  |  Unique findings: 5  |  HIGH: 3  MEDIUM: 2  LOW: 0  INFO: 0

- **[HIGH] kex-ecdh** (infra:1): `nginx.conf:2`
- **[HIGH] tls-groups** (infra:1): `nginx.conf:2`
- **[HIGH] tls-protocols** (infra:1): `nginx.conf:1`
- **[MEDIUM] jwt-sig** (src:1): `jwt.js:1`
- **[MEDIUM] rsa-keygen** (src:1): `app.go:3`

_Heuristic scan: review each hit in context before acting._
```

**What this gives your team immediately:**
1. **`nginx.conf` (`HIGH` — Do now):** TLS protocol and group settings (`TLSv1.2`, `X25519:P-256`) are flagged at the top so you prioritize enabling TLS 1.3 + `X25519MLKEM768` first.
2. **`app.go` (`MEDIUM` — Inventory):** Classical RSA key generation is inventoried without blocking symmetric `AES-256-GCM` code (which is cleanly skipped).
3. **`jwt.js` (`MEDIUM` — Stay agile):** Short-lived `RS256` JWT signing is separated from urgent confidentiality fixes so you keep algorithms configurable instead of chasing false alarms.
4. **Live verification:** After updating Nginx, `python pqc-migration/scripts/check_tls.py https://your-host:443` verifies whether `X25519MLKEM768` is actually negotiated on the wire.

**Visual dependency graph (`scan_repo.py tests/fixtures/sample_repo --graph --graph-format mermaid`):**

```mermaid
flowchart LR
    file_app_go_abb76142["app.go"]
    file_jwt_js_f6181182["jwt.js"]
    file_nginx_conf_aeec09c3["nginx.conf"]
    rule_jwt_sig_4defc264["jwt-sig"]
    rule_kex_ecdh_1fe9071e["kex-ecdh"]
    rule_rsa_keygen_65e07557["rsa-keygen"]
    rule_tls_groups_efd33ff2["tls-groups"]
    rule_tls_protocols_512b65b2["tls-protocols"]
    file_app_go_abb76142 -->|"PLAN LATER (65)"| rule_rsa_keygen_65e07557
    file_jwt_js_f6181182 -->|"KEEP FLEXIBLE (65)"| rule_jwt_sig_4defc264
    file_nginx_conf_aeec09c3 -->|"DO NOW (100)"| rule_kex_ecdh_1fe9071e
    file_nginx_conf_aeec09c3 -->|"DO NOW (100)"| rule_tls_groups_efd33ff2
    file_nginx_conf_aeec09c3 -->|"DO NOW (100)"| rule_tls_protocols_512b65b2
```

---

## How to Use

### 1. Run with `uvx` or `pipx` (PyPI)

Run the CLI without cloning using [`pqc-migration-skill` on PyPI](https://pypi.org/project/pqc-migration-skill/):

```bash
# Run without installing (uvx)
uvx pqc-migration-skill scan /path/to/repo
uvx pqc-migration-skill tls https://example.com:443
uvx pqc-migration-skill install --agent claude --dest /path/to/project --dry-run
uvx pqc-migration-skill selftest

# Or with pipx
pipx run pqc-migration-skill scan /path/to/repo
pipx install pqc-migration-skill
pqc-scan /path/to/repo
```

### 2. Clone

```bash
git clone https://github.com/sujalmallick/pqc-migration-skill.git
```

### 3. Use with `/` Commands or Skill Discovery

[SKILL.md](pqc-migration/SKILL.md) uses Agent Skills spec frontmatter for skill discovery and `/pqc-migration`, while [commands/claude/](pqc-migration/commands/claude/) (`disable-model-invocation: true`, `argument-hint`) and [agents/openai.yaml](pqc-migration/agents/openai.yaml) (`allow_implicit_invocation: false`) keep those CLI command copies manual-only.

```bash
# Preview installation (never overwrites without --force)
python pqc-migration/scripts/install_commands.py --agent all --dest /path/to/project --dry-run

# Install for a specific agent (e.g. claude, gemini, codex, cursor, antigravity)
python pqc-migration/scripts/install_commands.py --agent claude --dest /path/to/project
```

Use a project directory for `--dest`. The installer creates it if needed and exits with status 2 if the path is empty, whitespace-only, or points to a file.

#### Slash Commands (When & How to Use)

| Command | Gemini CLI / Codex | When to use | Example |
| :--- | :--- | :--- | :--- |
| `/pqc-scan [path]` | `/pqc:scan [path]` / `$pqc-migration` | First-time audit of a repo (or subfolder); writes `pqc-report-full.md` and outputs a ~25-line 7-block migration plan. | `/pqc-scan .` |
| `/pqc-tls <target>` | `/pqc:tls <target>` | After enabling TLS 1.3 + `X25519MLKEM768` on Nginx/Caddy/HAProxy/CDN, or to check any live endpoint. | `/pqc-tls https://example.com:443` |
| `/pqc-expand <BLOCK>` | `/pqc:expand <BLOCK>` | Follow-up after `/pqc-scan` to drill into one block (`VERDICT`, `DO NOW`, `PLAN LATER`, `KEEP FLEXIBLE`, `SKIPPED`, `VERIFY`, `NOT CHECKED`) with file-by-file fixes. | `/pqc-expand DO NOW` |
| `/pqc-migration` | *(Antigravity / Agent Skills)* | General PQC readiness or migration questions in agents that support Agent Skills discovery. | `/pqc-migration audit auth/` |

**Recommended workflow:** Run `/pqc-scan .` first to get the prioritized 7-block summary and `pqc-report-full.md`, follow up with `/pqc-expand DO NOW` for concrete fixes on the highest-risk items, and run `/pqc-tls https://your-host:443` after deploying TLS changes to verify `X25519MLKEM768` on the wire.

### 4. Run the Scripts Directly

```bash
# Self-test (note: on Windows without OpenSSL 3.5+, live s_server handshake tests are skipped)
python pqc-migration/scripts/selftest.py

# Scan a repository (compact summary by default; --full or --json for all hits)
# In CI / untrusted PRs, pass --ignore-file <trusted_path> instead of relying on repo-local .pqcignore
python pqc-migration/scripts/scan_repo.py /path/to/repo
python pqc-migration/scripts/scan_repo.py /path/to/repo --ignore-file /trusted/ci.pqcignore
python pqc-migration/scripts/scan_repo.py /path/to/repo --full
python pqc-migration/scripts/scan_repo.py /path/to/repo --json
python pqc-migration/scripts/scan_repo.py /path/to/repo --sarif   # SARIF 2.1.0 for GitHub Code Scanning
python pqc-migration/scripts/scan_repo.py /path/to/repo --cbom    # CycloneDX 1.6 CBOM + lockfile deps
python pqc-migration/scripts/scan_repo.py /path/to/repo --graph --graph-format mermaid  # Dependency graph & risk scores
python pqc-migration/scripts/scan_repo.py /path/to/repo --write-baseline pqc-baseline.json  # Snapshot existing findings
python pqc-migration/scripts/scan_repo.py /path/to/repo --baseline pqc-baseline.json --fail-on HIGH  # Fail only on new findings
python pqc-migration/scripts/scan_repo.py /path/to/repo --diff origin/main --fail-on HIGH  # Scan only files changed since origin/main

# Probe a live TLS endpoint (requires local OpenSSL 3.5+ to test X25519MLKEM768)
python pqc-migration/scripts/check_tls.py https://example.com:443
# Pass --allow-private only for private, loopback, or link-local targets such as [::1]
python pqc-migration/scripts/check_tls.py https://[::1]:443 --allow-private
```

The scanner's stdout output modes (`--json`, `--full`, `--sarif`, `--cbom`, `--graph`) are mutually exclusive; file outputs (`--json-out`, `--cbom-out`, `--graph-out`, `--sarif-out`) can be combined in a single scan pass. `--max-per-rule N` requires `--full` and a positive `N`; repeat `--exclude GLOB` to skip paths (a leading `./` is accepted). It skips common generated caches (`.pytest_cache`, `.mypy_cache`, `.ruff_cache`) and lockfiles such as `uv.lock`. The `--cbom` and `--graph` lockfile inventories use the same default directory exclusions. Old-runtime findings include Node.js 6–20, Go 1.0–1.23, Ruby 2, and PHP 7 container image tags.

IPv6 targets must be bracketed, for example `[::1]` or `https://[::1]:443`. Bare IPv6 targets return a usage error with a bracketing hint.

TLS connection/DNS errors, timeouts and other inconclusive probes report `ERROR`; retry after checking the endpoint and network. `NO_TLS13` requires an explicit OpenSSL protocol-version rejection from the default TLS 1.3 probe. Both outcomes retain a nonzero CLI exit status.

### 5. Use as a GitHub Action (CI / SARIF)

Drop the composite action into a workflow to scan on every push or pull request and upload SARIF 2.1.0 to GitHub Code Scanning:

```yaml
- uses: actions/checkout@v4  # pin to a full commit SHA in production
- uses: sujalmallick/pqc-migration-skill@v1.0.1  # pin to a full commit SHA in production
  with:
    path: "."
    fail-on: "HIGH"
    sarif-file: "pqc.sarif"
    # On untrusted PRs, point ignore-file at a trusted policy outside the PR checkout
```

---

## Agent Support

Claude Code, Antigravity (`/pqc-migration`, `/pqc-scan`, `/pqc-tls`, `/pqc-expand`), Codex CLI (`$pqc-migration`), and GitHub Copilot (VS Code) have been live-tested end-to-end; other CLI slash commands and agent configurations remain **docs-verified, not live-tested**:

| Agent | Format & Project Path | Docs-Verified | Live-Tested | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/commands/*.md` | Yes (`code.claude.com`) | Yes (end-to-end) | `disable-model-invocation: true` in `commands/claude/*.md`; live-tested on 805-file repo |
| **Codex CLI** | `.codex/skills/pqc-migration/` | Yes (Codex docs) | Yes (end-to-end) | `allow_implicit_invocation: false` in `agents/openai.yaml`; `$pqc-migration` live-tested |
| **Gemini CLI** | `.gemini/commands/pqc/*.toml` | Yes (`geminicli.com`) | No | Never installs into `.gemini/skills/` |
| **Antigravity** | `.agents/skills/pqc-migration/` / `~/.gemini/config/skills/pqc-migration/` | Yes (`agy-customizations` / `migrate-workflows`) | Yes (end-to-end) | Full skill install (`SKILL.md`, `references/`, `scripts/`); `/pqc-scan`, `/pqc-tls`, `/pqc-expand` live-tested |
| **Cursor** | `.cursor/commands/*.md` | Yes (Cursor docs) | No | Command files only |
| **GitHub Copilot** | `.github/prompts/*.prompt.md` | Project path yes | Yes (project path) | Global IDE profile path unverified |
| **Windsurf** | `.windsurf/workflows/*.md` | Project path yes | No | Global path unverified |
| **Cline** | `.clinerules/workflows/*.md` | Project path yes | No | Global path unverified |
| **Roo Code** | `.roo/commands/*.md` | Yes (Roo Code docs) | No | Command files only |
| **OpenCode** | `.opencode/commands/*.md` | Yes (`opencode.ai`) | No | Command files only |

---

## Benchmark Summary

### 1. Recall on Multi-Surface Repos (`pomerium` @ `f0dd3f22`, `traefik-helm` @ `49257540`)

**Step D re-benchmark (`n=3` per repo, blind, 2 evaluators, interleaved, `gemini-4-hydrogen-medium`, `0` runs `"not run"`):**

| Condition | In-Scope Recall (E1 / E2) | All-GT Recall (E1 / E2) | False Alarms | Strict Act (0–4) | Lines |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C** (rules only) | **81.8%** (`27/33`) / **81.8%** (`27/33`) | **87.5%** (`42/48`) / **87.5%** (`42/48`) | 0 | 4.00 | 107.3 |
| **V1-file** (`pqc-report-full.md`) | **78.8%** (`26/33`) / **81.8%** (`27/33`) | **85.4%** (`41/48`) / **87.5%** (`42/48`) | 0 | 4.00 | 144.3 |
| **V1-chat** (default summary) | **75.8%** (`25/33`) / **75.8%** (`25/33`) | **83.3%** (`40/48`) / **83.3%** (`40/48`) | 0 | 4.00 | 25.7 |

- **5-point stability rule (`V1-chat` vs `C`, `n=3`):** `V1-chat` scores `25/33` (`75.8%`, both evaluators) vs `C` `27/33` (`81.8%`, both evaluators) = **`-6.1` percentage points** in-scope (`-4.2` pts All-GT: `40/48` vs `42/48`). Because `V1-chat` exceeded the 5-point in-scope threshold on that prior benchmark, `v1.0.0` should be treated as an **early release** until **Stage 4** fresh-repo blind validation is completed. `V1-file` (`pqc-report-full.md`) spans `26–27/33` in-scope and `41–42/48` All-GT.
- **Step C trigger & `(verify)` trap checks (post-`3d927d4`):** `20/20` on the 20-prompt trigger router (`10/10` true positives including informal PQC readiness queries, `10/10` true negatives); `3/3` with the `(verify)` rule vs `0/3` without it on blind version-support trap prompts.
- **Stage 2 caveats:**
  - GT #3 (witness cosigning keys) on `traefik-helm` was missed in all 3 `V1new` runs despite the 9-category checklist.
  - `C`, `V1new`, and `E` runs were **not interleaved in time** (`C` was reused from earlier runs).
  - `E`'s short inventory format may lower its recall.
  - Actionability is `4.00` for all `V1new` runs under a strict rubric that rewards the report structure (`DO NOW` / `PLAN LATER` / `KEEP FLEXIBLE` + runnable verification commands).
- **Scanner-only comparison (9 pinned repos, `45` GT items = `39` in-scope + `6` borderline):**
  - Method: `pqc_scan.py` from `DrCintas/quantum-safe` @ `05c8019` (MIT License) vs `pqc-migration/scripts/scan_repo.py` run on the same 9 pinned repos (`node-express-boilerplate`, `django-oauth-toolkit`, `age`, `go-jose`, `terraform-aws-cloudfront-s3-cdn`, `authelia`, `nginx-k8s-ingress`, `pomerium`, `traefik-helm`) against pre-written ground truth; no code or text was copied from `DrCintas/quantum-safe`.
  - Result: ours `26/45` (`23/39` in-scope) vs theirs `28/45` default (`23/39` in-scope; `29/45` with `--include-tests` from `*_test.go` hits); ours is far shorter (`9–18` lines vs `20–570` lines); ours `0/6` on `traefik-helm` vs theirs `2/6`.
  - Full 17-repo pinned benchmark list (name, URL, commit SHA): [`benchmarks/pinned_repos.json`](benchmarks/pinned_repos.json).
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
  - Claude.ai package `pqc-migration-claude-ai.skill` (`12` files, SHA-256 `7918c4900757d76619dcd2a9fb47fcbf096b7c863efc7cabf7f7d7f8416db849`) is **unverified until the owner uploads it**; CI builds and validates its package structure. Claude Code / CLI package `pqc-migration.skill` (`42` files, SHA-256 `1374556aaa8d12117d406d7b5976a1591e32ceba6e4d45632961665872b72315`).
  - **Stage 3b per-language references:** `n=2`, 2 repos (`pomerium`, `traefik-helm`; Go/Helm only), no recall drop, tokens `+0.7%`, gain within noise (`16/22` to `18/22`, strict actionability agreement `10/16`); Python/Node/Java/.NET/Rust files unbenchmarked (lang-file match is inferred from file timestamps for six files, and `other.md` changed after the benchmark — nginx/Envoy line only; not hash-verified before the run).
  - **Tuning vs fresh-repo status:** `pomerium` and `traefik-helm` are now **tuning repos**; fresh-repo validation (**Stage 4**) has **not been run**.
  - Claude.ai `manual-plus-auto-trigger` description explicitly excludes symmetric crypto (`AES`, `SHA-256`, `bcrypt`) and general coding questions (**design intent, not measured** — must be hand-tested after upload to Claude.ai):
    - **Should trigger (5, design intent):** (1) `"Audit this repo for post-quantum readiness."` (2) `"Are our RSA and ECDSA JWTs vulnerable to quantum computers?"` (3) `"Check if https://example.com supports X25519MLKEM768."` (4) `"Help me plan our migration off ECDH and RSA-OAEP for harvest-now-decrypt-later."` (5) `"Review our nginx TLS and SSH keys for PQC migration."`
    - **Should NOT trigger (5, design intent):** (1) `"Hash user passwords with bcrypt or argon2 in Node."` (2) `"Encrypt this database column with AES-256-GCM."` (3) `"Compute a SHA-256 checksum for this file in Python."` (4) `"Fix this TypeScript React hydration error."` (5) `"Explain how HMAC-SHA256 webhook verification works."`
- **Evidence caveats:** Step D inter-evaluator agreement (`17/18` exact `gt_matched`, `18/18` within ±1 on the 18 blind reports) uses the same rubric on small samples (`n=3` per repo). In an earlier `B_7c` blind run, `[tool]` path redaction caused `VERIFY` deductions (`2.67` redacted vs `3.17` unredacted).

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
- **Slash-command live testing:** Claude Code, Antigravity (`/pqc-migration`, `/pqc-scan`, `/pqc-tls`, `/pqc-expand`), Codex CLI (`$pqc-migration`), and GitHub Copilot (VS Code project path) have been live-tested end-to-end; the other CLI slash commands and agent configurations remain **docs-verified, not live-tested** (Cursor and Gemini CLI `/pqc:scan` were not live-invoked).

---

## Contributing

Fork the repository, branch from **`develop`**, and open all pull requests against **`develop`** (not `main`; `develop` is promoted to `main` for releases). Run `python tools/check.py` locally before pushing and see [CONTRIBUTING.md](CONTRIBUTING.md) for the full checklist.

---

## Star History

<a href="https://www.star-history.com/?repos=sujalmallick%2Fpqc-migration-skill&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=sujalmallick/pqc-migration-skill&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=sujalmallick/pqc-migration-skill&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=sujalmallick/pqc-migration-skill&type=date&legend=top-left" />
 </picture>
</a>

---

## License

MIT License — see [LICENSE](LICENSE).
