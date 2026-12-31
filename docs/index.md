# pqc-migration-skill — How to Use & Positioning

Zero-dependency Python 3.8+ CLI and Agent Skill that scans source repositories for quantum-vulnerable cryptography (RSA, ECDSA, ECDH, DH, Ed25519, PGP), probes live TLS 1.3 endpoints for hybrid `X25519MLKEM768`, and produces prioritized NIST FIPS 203/204/205 (`ML-KEM`, `ML-DSA`, `SLH-DSA`) migration plans.

**Documentation:** [How to Use](index.md) | [Benchmarks & Pilot Design](benchmarks.md) | [Limitations, Reference & Standards](limitations.md) | [Repository README](../README.md)

---

## Install

Choose the workflow that fits your environment (Python 3.8+, stdlib only):

### Run via `uvx` (no clone)

```bash
uvx pqc-migration-skill scan .
uvx pqc-migration-skill tls https://example.com:443
uvx pqc-migration-skill install --agent claude --dest /path/to/project --dry-run
uvx pqc-migration-skill selftest
```

### Install via `pipx`

```bash
pipx install pqc-migration-skill
pqc-scan .
```

### Clone the repository

```bash
git clone https://github.com/sujalmallick/pqc-migration-skill.git
cd pqc-migration-skill
```

### GitHub Action (CI / SARIF)

```yaml
- uses: actions/checkout@v4  # pin to a full commit SHA in production
- uses: sujalmallick/pqc-migration-skill@v1.1.0  # pin to a full commit SHA in production
  with:
    path: "."
    fail-on: "HIGH"
    sarif-file: "pqc.sarif"
    # On untrusted PRs, point ignore-file at a trusted policy outside the PR checkout
```

### Install slash commands or skills for coding agents

`install_commands.py` supports 10 coding agents (`antigravity`, `claude`, `cline`, `codex`, `copilot`, `cursor`, `gemini`, `opencode`, `roo`, `windsurf`) or `all`. It never overwrites existing files without `--force`, and rejects symlinks/junctions that escape the target directory.

```bash
# Preview changes for one agent (dry-run)
python pqc-migration/scripts/install_commands.py --agent claude --dest . --dry-run

# Install for all agents in a project (or pass --global for user home)
python pqc-migration/scripts/install_commands.py --agent all --dest /path/to/project --dry-run
```

See the [Agent Verification Matrix](limitations.md#agent-verification-matrix) for which agents are live-tested versus docs-verified only. Command-only installs still require the `pqc-migration/` skill folder (`SKILL.md`, `scripts/`, `references/`) in your project or global skills directory.

---

## Step-by-Step Usage

All examples below were verified against `tests/fixtures/sample_repo` (4 files: `nginx.conf`, `app.go`, `jwt.js`, and symmetric AES-GCM code).

### 1. Run your first scan (`scan_repo.py`)

```bash
# Compact markdown summary (default)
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

#### Output modes and filtering

Stdout modes (`--json`, `--full`, `--sarif`, `--cbom`, `--graph`) are mutually exclusive:

```bash
# Full per-rule file list with redacted snippets (optional --max-per-rule N >= 1)
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --full

# Machine-readable JSON, SARIF 2.1.0, or CycloneDX 1.6 CBOM
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --json
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --sarif
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --cbom

# Cryptographic dependency graph & risk scores (json or mermaid)
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --graph --graph-format mermaid

# Exclude globs (repeatable), use a trusted ignore file, and fail CI on HIGH+
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --exclude "*.js" --fail-on HIGH
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --ignore-file /trusted/ci.pqcignore
```

File-output flags can be **combined in a single scan pass**:

```bash
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo \
  --json-out out/pqc.json \
  --cbom-out out/cbom.json \
  --graph-out out/graph.mmd --graph-format mermaid \
  --sarif-out out/pqc.sarif
```

### 2. Incremental CI (baseline & diff)

Use baselines to gate only *new* findings, or `--diff REF` to scan only files changed since `REF...HEAD`. Note that `--baseline` and `--write-baseline` are **mutually exclusive**.

```bash
# Snapshot existing findings to a baseline file
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --write-baseline pqc-baseline.json

# Fail CI only on new HIGH findings not in the baseline
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --baseline pqc-baseline.json --fail-on HIGH

# Scan only files changed since a git ref
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo --diff HEAD --fail-on HIGH
```

### 3. Probe a live TLS 1.3 endpoint (`check_tls.py`)

`check_tls.py` wraps your local `openssl` CLI. Testing hybrid `X25519MLKEM768` requires **local OpenSSL 3.5.0+**; older OpenSSL versions return `UNTESTABLE_LOCALLY` rather than falsely claiming the server lacks PQ support.

```bash
# Check a public endpoint (add --json for machine-readable output)
python pqc-migration/scripts/check_tls.py https://example.com:443 --json

# Compare CDN/edge TLS against origin TLS
python pqc-migration/scripts/check_tls.py https://example.com:443 --origin origin.example.com:443

# Local/private/loopback/link-local targets require --allow-private and bracketed IPv6
python pqc-migration/scripts/check_tls.py https://[::1]:443 --allow-private
```

- **IPv6 bracketing:** IPv6 literals must be bracketed (for example `[::1]` or `https://[::1]:443`). Bare IPv6 targets exit with status `2` and a bracketing hint.
- **`PQ_KEY_EXCHANGE_OK` capability note:** A passing probe proves **server capability with this PQ-capable client only**. Clients that do not offer hybrid PQ groups still negotiate classical key exchange. Check server/edge logs (such as Nginx `$ssl_curve`) to measure real client traffic.

### 4. Reading the 7-block report & `.pqcignore`

When invoked through an agent using [SKILL.md](../pqc-migration/SKILL.md), the skill writes complete findings to `pqc-report-full.md` (see [report-template.md](../pqc-migration/references/report-template.md)) and returns a ~25-line 7-block summary in chat:

1. `VERDICT:` one-sentence readiness summary.
2. `DO NOW` (max 5 lines): urgent confidentiality risks (TLS key exchange, RSA-OAEP / ECDH data encryption, SSH KEX, VPNs), grouping related files instead of dropping categories.
3. `PLAN LATER`: long-lived signatures and key generation (code/artifact signing such as `cosign`/`witness`, internal CA roots, 10+ year secrets).
4. `KEEP FLEXIBLE`: short-lived auth (`RS256` JWTs, public TLS certs) — keep algorithms swappable.
5. `SKIPPED:` counts and reasons for symmetric crypto (`AES-256`, `SHA-2/3`, `HS256`), test fixtures, and vendored code.
6. `VERIFY`: 1–3 exact commands labeled `config` (reload + `check_tls.py`) vs `hardcoded` (test/release + `check_tls.py`).
7. `NOT CHECKED:` external systems, real client-negotiated TLS groups when server logs are absent, skipped files/dirs/symlinks, and lines over 2,000 characters.

#### Suppressing known paths with `.pqcignore`

Every non-comment rule line in `.pqcignore` (or `--ignore-file PATH`) **requires** a `# <reason>` audit trail:

```text
# Format: <glob-pattern> # <reason>
jwt.js # test fixture excluded during migration
legacy/internal-only.conf # isolated lab host scheduled for decommission
```

Missing `#` or an empty reason exits with code `2`. In CI on untrusted pull requests, pass `--ignore-file <trusted_path>` outside the PR checkout instead of relying on a repo-local `.pqcignore`. Repo-local `.pqcignore` symlinks/junctions or files resolving outside the repository root are rejected.

### 5. Run the self-test (`selftest.py` / `pqc-selftest`)

```bash
python pqc-migration/scripts/selftest.py
# or, when installed via pipx:
pqc-selftest
```

Exits `0` when all executed checks pass (`1` on any failure). On Windows or hosts without OpenSSL 3.5.0+, live `s_server` PQ handshake checks skip cleanly (optional symlink and unbuilt Claude.ai package checks also skip when absent).

---

## Positioning & Comparison

| Tool | Analysis Approach | Best At | Source / License |
| :--- | :--- | :--- | :--- |
| **`pqc-migration-skill`** | Regex heuristics + Python stdlib AST helper (`ast_python.py`), CycloneDX 1.6 CBOM, SARIF 2.1.0, local `openssl` TLS probe, Agent Skill triage | Fast zero-dependency repo triage, agent-guided 7-block prioritization, anti-overclaim rules, CI baseline/diff gates | Open source (MIT), Python 3.8+ stdlib only |
| **[CBOMkit + `sonar-cryptography`](https://github.com/cbomkit/sonar-cryptography)** ([CBOMkit](https://github.com/cbomkit/cbomkit)) | SonarQube-backed AST & local call-graph/call-stack analysis + `cbomkit-theia` image/filesystem scanning | Deep semantic crypto discovery across Java, Python, Go, C#, C/C++; CycloneDX 1.6/1.7 CBOMs; CEL policy checks | Open source (PQCA / Linux Foundation) |
| **[Semgrep PQC rules (`digicatapult/pqc-rules`)](https://github.com/digicatapult/pqc-rules)** | Cross-language AST pattern matching with PQC risk tags (`shor-broken`, `RSA`, `ECC`) | Avoiding regex fragility inside existing Semgrep CI pipelines | Open source |
| **[IBM Quantum Safe Explorer](https://www.ibm.com/quantum-safe)** | Commercial enterprise polyglot discovery | Enterprise estate discovery (C/C++, Java/Kotlin, Python, JS/TS, Go, C#, Dart) with CBOM export & governance dashboards | Commercial |
| **Live TLS scanners:** [`testssl.sh`](https://github.com/testssl/testssl.sh), [`SSLyze`](https://github.com/nabla-c0d3/sslyze), [`CryptoLyzer`](https://pypi.org/project/CryptoLyzer/) | Dedicated TLS/protocol probing (`CryptoLyzer` uses its own protocol stack) | Deep cipher/group/protocol audits (`testssl.sh` 3.3dev + OpenSSL 3.5+, `SSLyze` v7.0+ `--supported_groups`, `CryptoLyzer` TLS/SSH/IKE/DNSSEC/HTTP) | Open source |

### Where `pqc-migration-skill` Loses

Be honest about tool selection — use a stronger tool where these gaps matter:

1. **Mostly regex heuristics, no cross-file call-graph/data-flow:** Only Python uses a lightweight stdlib AST helper (`pqc-migration/scripts/ast_python.py`); all other languages rely on regex, unlike `sonar-cryptography` or Semgrep AST rules.
2. **No binary, JAR, or container image scanning:** Source and config repositories only, unlike `cbomkit-theia` or enterprise binary analyzers.
3. **No cloud control-plane, HSM, or KMS runtime inspection:** Cannot inspect AWS KMS, GCP KMS, Azure Key Vault, CDN edge settings, or SaaS configs beyond checked-in IaC and code.
4. **Local OpenSSL 3.5.0+ dependency for live PQ TLS:** `check_tls.py` shells out to local `openssl s_client`, so it cannot negotiate/probe `X25519MLKEM768` without OpenSSL 3.5.0+, and it lacks `CryptoLyzer`'s self-contained protocol stack and `testssl.sh`/`SSLyze` breadth.

See [Limitations, Reference & Standards](limitations.md) for the full CLI/rule contract and known code caveats, and [Benchmarks & Pilot Design](benchmarks.md) for historical results and the planned Stage 4 unseen-repo evaluation.
