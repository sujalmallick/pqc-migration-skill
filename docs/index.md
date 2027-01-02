---
title: Get Started
description: Find quantum-vulnerable cryptography in your repo in 30 seconds — zero dependencies, Python 3.8+, stdlib only.
---

# pqc-migration-skill

Zero-dependency Python 3.8+ scanner and coding-agent skill that flags RSA, ECC, DH, and PGP, sorts what to fix first, and checks live TLS 1.3.

## 3-Step Quickstart

### 1. Scan your repo

```bash
uvx pqc-migration-skill scan .
```

Sample output (run against `tests/fixtures/sample_repo`, 4 files):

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

- `scan_repo.py` also inspects `.der`/`.cer`/`.crt` files and PEM `CERTIFICATE` blocks offline, without OpenSSL, and never parses private keys.

### 2. Read the 3 buckets

When used inside a coding agent, the skill writes full hits to `pqc-report-full.md` and returns a short 7-block summary sorted into 3 buckets:

- **`DO NOW`** — Confidentiality risks where data can be **recorded now, decrypted later** (TLS key exchange, RSA/PGP encryption, deprecated DH, pairing ECC, DSA).
- **`PLAN LATER`** — Long-lived signatures and keys (code/artifact signing like `cosign` or `witness`, internal CA roots, 10+ year keys).
- **`KEEP FLEXIBLE`** — Short-lived auth (`RS256` JWTs, public TLS certs) where algorithms should stay easy to swap.
- **Skipped on purpose** — Symmetric crypto (`AES-256`, `SHA-2/3`, `HS256`, `bcrypt`/`argon2`), test fixtures, and vendored code.

See the [skill prompt](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/SKILL.md) and [report template](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/report-template.md) for the exact 7-block format.

### 3. Verify live TLS 1.3

```bash
uvx pqc-migration-skill tls https://example.com:443
```

Testing hybrid `X25519MLKEM768` needs local **OpenSSL 3.5.0+**; older OpenSSL reports `UNTESTABLE_LOCALLY` instead of a false failure. A passing check proves **server capability with this client only**.

To measure real client traffic offline, summarize server logs using the installed CLI:

```bash
uvx pqc-migration-skill tls-logs /path/to/access.log
pqc-tls-logs /path/to/access.log
```

For direct use from a repository clone, you can also run the script:

```bash
# Default: auto-detect the log format
python pqc-migration/scripts/summarize_tls_logs.py access.log

# Envoy JSON logs with a custom field
python pqc-migration/scripts/summarize_tls_logs.py envoy.jsonl --format envoy --field tls.group --json

# Plain text logs, one group per line
python pqc-migration/scripts/summarize_tls_logs.py curves.txt --format plain
```

The summarizer reports aggregated counts and percentages only; it never prints raw IP addresses, log lines, headers, or request paths.

## Explore the Docs

| Guide | What's inside |
| :--- | :--- |
| **[Full CLI & CI guide](#more-ways-to-run)** | `pipx`, `git clone`, GitHub Action (`@v1.1.0`), 10 coding agents, SARIF/CBOM/graph, `.pqcignore`, `selftest` |
| **[Learn PQC](learn.md)** | Plain-English concepts, real before/after code examples, triage buckets, and a 5-question self-check quiz |
| **[Benchmarks (honest numbers)](benchmarks.md)** | What is measured vs pending, 8-repo unseen scanner check, and the Stage 4 pilot plan |
| **[Limitations & Reference](limitations.md)** | What this tool does NOT catch, all 21 `RULES` + `tls-groups-pq`, CLI flags, exit codes, and primary standards |

## More ways to run

Expand only what you need — beginners can stop at the 3 steps above.

<details markdown="1">
<summary>Other install methods (<code>pipx</code>, <code>git clone</code>, GitHub Action)</summary>

```bash
# Install once with pipx
pipx install pqc-migration-skill
pqc-scan .

# Or clone and run directly with Python 3.8+ (zero packages to install)
git clone https://github.com/sujalmallick/pqc-migration-skill.git
cd pqc-migration-skill
python pqc-migration/scripts/scan_repo.py .
```

GitHub Action (pin both actions to full commit SHAs in production):

```yaml
- uses: actions/checkout@v4
- uses: sujalmallick/pqc-migration-skill@v1.1.0
  with:
    path: "."
    fail-on: "HIGH"
    sarif-file: "pqc.sarif"
    # On untrusted PRs, pass a trusted ignore-file outside the PR checkout
```

</details>

<details markdown="1">
<summary>Coding-agent skill &amp; slash commands (10 agents)</summary>

`install_commands.py` supports 10 agents (`antigravity`, `claude`, `cline`, `codex`, `copilot`, `cursor`, `gemini`, `opencode`, `roo`, `windsurf`) or `all`. It will not overwrite existing files without `--force` and rejects symlinks or junctions that escape the target directory.

```bash
# Preview changes without writing files
python pqc-migration/scripts/install_commands.py --agent claude --dest . --dry-run

# Install for all agents in a project (or pass --global for your home directory)
python pqc-migration/scripts/install_commands.py --agent all --dest /path/to/project --dry-run
```

Command-only installs still need the `pqc-migration/` skill folder (`SKILL.md`, `scripts/`, `references/`) in your project or global skills directory. See the [Agent Verification Status](limitations.md#agent-verification-status) for which agents were live-tested vs docs-verified only.

</details>

<details markdown="1">
<summary>Output formats, CI baselines &amp; diffs</summary>

Stdout modes (`--full`, `--json`, `--csv`, `--sarif`, `--cbom`, `--graph`) are mutually exclusive:

```bash
# Per-rule file list with redacted snippets (optional --max-per-rule N)
pqc-scan . --full

# Machine-readable outputs
pqc-scan . --json
pqc-scan . --csv
pqc-scan . --sarif
pqc-scan . --cbom
pqc-scan . --graph --graph-format mermaid

# Smaller graph: only matching findings, plus the imports and libraries of their files.
# Libraries of files without a matching finding are left out, also with --graph-min-risk 0.
pqc-scan . --graph --graph-format mermaid --graph-bucket "DO NOW,PLAN LATER" --graph-min-risk 60

# Combine multiple file outputs in one scan pass
pqc-scan . --json-out out/pqc.json --cbom-out out/cbom.json --graph-out out/graph.mmd --sarif-out out/pqc.sarif

# Save CSV output to a file
python pqc-migration/scripts/scan_repo.py . --csv-out out/pqc.csv
```
`--csv` writes CSV to stdout and cannot be combined with another stdout mode. `--csv-out PATH` writes CSV to a file and can be combined with a stdout mode or other supported file outputs. CSV cells beginning with formula-triggering characters are escaped to reduce spreadsheet formula-injection risk.

Incremental CI gates (`--baseline` and `--write-baseline` are mutually exclusive):

```bash
# Exclude paths and fail on HIGH+
pqc-scan . --exclude "*.test.js" --fail-on HIGH

# Save a baseline, then fail only on new HIGH findings
pqc-scan . --write-baseline pqc-baseline.json
pqc-scan . --baseline pqc-baseline.json --fail-on HIGH

# Scan only files changed since a git ref
pqc-scan . --diff HEAD --fail-on HIGH
```

</details>

<details markdown="1">
<summary>Advanced live TLS options (<code>--origin</code>, <code>--strict</code>, <code>--allow-private</code>)</summary>

```bash
# Compare edge/CDN TLS against origin TLS (add --json for scripts)
python pqc-migration/scripts/check_tls.py https://example.com:443 --origin origin.example.com:443

# Fail CI with exit code 3 if local OpenSSL < 3.5.0 cannot test PQ groups
python pqc-migration/scripts/check_tls.py https://example.com:443 --strict

# Probe private, loopback, or link-local hosts (IPv6 literals must be bracketed)
python pqc-migration/scripts/check_tls.py https://[::1]:443 --allow-private
```

</details>

<details markdown="1">
<summary>Suppressing known hits (<code>.pqcignore</code>) &amp; self-test (<code>selftest.py</code>)</summary>

Every rule line in `.pqcignore` (or `--ignore-file PATH`) must end with `# <reason>` or the scan exits with code `2`:

```text
# Format: <glob-pattern> # <reason>
jwt.js # test fixture excluded during migration
legacy/internal-only.conf # isolated lab host scheduled for decommission
```

On untrusted pull requests, pass `--ignore-file <trusted_path>` outside the PR checkout instead of trusting a repo-local `.pqcignore`. Repo-local symlinks or paths resolving outside the repo root are rejected.

Run the built-in self-test:

```bash
python pqc-migration/scripts/selftest.py
# or, when installed via pipx:
pqc-selftest
```

</details>

## Comparison & Honest Trade-Offs

| Tool | Approach | Best for | License |
| :--- | :--- | :--- | :--- |
| **`pqc-migration-skill`** | Regex rules + Python AST helper + offline X.509 cert inspector + CycloneDX 1.6 CBOM / SARIF 2.1.0 + local `openssl` probe + agent skill | Fast zero-dependency triage, 3-bucket prioritization, CI baselines | MIT (open source) |
| **[CBOMkit + `sonar-cryptography`](https://github.com/cbomkit/sonar-cryptography)** ([CBOMkit](https://github.com/cbomkit/cbomkit)) | SonarQube AST &amp; local call-graph analysis + `cbomkit-theia` image/filesystem scan | Deep semantic crypto discovery across Java, Python, Go, C#, C/C++ | Open source (PQCA) |
| **[Semgrep PQC rules (`digicatapult/pqc-rules`)](https://github.com/digicatapult/pqc-rules)** | Cross-language AST pattern matching | Running PQC checks inside an existing Semgrep CI pipeline | Open source |
| **Live TLS:** [`testssl.sh`](https://github.com/testssl/testssl.sh), [`SSLyze`](https://github.com/nabla-c0d3/sslyze), [`CryptoLyzer`](https://pypi.org/project/CryptoLyzer/) | Dedicated protocol probing (`CryptoLyzer` has its own stack) | Deep cipher, group, and multi-protocol audits (TLS/SSH/IKE/DNSSEC) | Open source |
| **[IBM Quantum Safe Explorer](https://www.ibm.com/quantum-safe)** | Commercial polyglot discovery | Enterprise-wide estates with governance dashboards | Commercial |

### Where we lose

Use a stronger tool when these limits matter:

1. **Mostly regex outside Python:** Only Python has an AST helper (plus offline X.509 cert inspection); other languages use regex heuristics with no cross-file call-graph or data-flow analysis.
2. **No binary, JAR, or container image scanning:** Source and config repos only, unlike `cbomkit-theia` or commercial binary scanners.
3. **No cloud, HSM, or KMS runtime inspection:** Cannot inspect live AWS KMS, GCP KMS, Azure Key Vault, or CDN edge consoles beyond checked-in code and IaC.
4. **Depends on local OpenSSL 3.5.0+ for PQ TLS:** `check_tls.py` wraps your installed `openssl`, so it lacks `CryptoLyzer`'s standalone stack and `testssl.sh`/`SSLyze` audit breadth.
