---
title: Limitations, Reference & Standards
description: Plain-English gaps, v1.1.0 caveats, exact CLI and rules reference, and dated primary PQC standards.
---

# Limitations, Reference & Standards

Applies to **`v1.1.0`** (`origin/main`, `de6989c`, `SKILL_VERSION = "1.1.0"`). Treat `v1.1.0` as an early release until Stage 4 blind unseen-repo agent validation completes (see [Benchmarks & Pilot Design](benchmarks.md)).

## What this tool does NOT catch

1. **No cross-file call-graph or data-flow analysis:** Only Python uses a stdlib AST helper (`ast_python.py`), and X.509 certificates use a dedicated offline ASN.1 parser (`cert_inspect.py`). All other languages rely on regex heuristics.
2. **No binary, JAR, or container image scanning:** Scans source code, config files, manifests, lockfiles, and `.der`/`.cer`/`.crt`/PEM certificate files only.
3. **No cloud KMS, HSM, or runtime inspection:** Cannot inspect live AWS KMS, GCP KMS, Azure Key Vault, CDN edge settings, or SaaS configs beyond checked-in code and IaC.
4. **Local OpenSSL 3.5.0+ required for live PQ TLS:** `check_tls.py` shells out to local `openssl s_client`. Hosts with OpenSSL `< 3.5.0` report `UNTESTABLE_LOCALLY` (exit `0` by default, exit `3` with `--strict`). A `PQ_KEY_EXCHANGE_OK` result proves server capability with that client only — older clients still negotiate classical key exchange.
5. **Single-line backup encryption check:** `backup-upload` checks `_BACKUP_ENCRYPT_RX` on the same comment-stripped single line only. Multi-line pipelines, wrapper functions, or separate IAM/config lines are flagged for manual review (`"no encryption cue detected on this line"`).
6. **Blind unseen-repo agent validation pending:** Deterministic scanner benchmarks and historical tuning runs exist, but Stage 4 blind unseen-repo LLM agent validation is not finished yet (see [Benchmarks & Pilot Design](benchmarks.md)).

---

## Code, Testing & Operational Caveats

- **Resolved in `v1.1.0`:**
  - `tls-groups-pq` now has full SARIF `tool.driver.rules` metadata (`#402`, `scan_repo.py:1689`) — no orphan `ruleId`s.
  - `backup-upload` is intentionally excluded from CycloneDX `cryptographic-asset` components via `OPERATIONAL_LEAD_RULES` (`cbom.py:39`) and counted in `pqc:operational_leads_excluded`.
  - Release metadata (`SKILL_VERSION`, `RELEASE_NOTES.md`, `CHANGELOG.md`) is synced to `v1.1.0` (`tls-logs` `#419` sits under `## Unreleased`).
- **Dead `PQC_READY_PKGS` constant:** `cbom.py:26` defines `PQC_READY_PKGS`, which is unreferenced. Actual readiness logic runs in `_is_pqc_ready()` (`cbom.py:107`), checking `cryptography` (`pypi`, release `>= (51, 0, 0, 1)`), `circl` (`golang`, release `>= (1, 4, 0, 1)`), and `_PQC_READY_LIBS` (`liboqs`, `oqs`, `pqcrypto`, `ml-kem`, `ml-dsa`, and `rustls-post-quantum` with `cargo` only).
- **Known precision & comparison gaps:** `FiloSottile/age` `src` precision is `9/13` (`69.2%`, below the `80%` target). Prior tuning-repo `V1-chat` scored `25/33` (`75.8%`) vs `C` `27/33` (`81.8%`) (`witness` fix shipped unbenchmarked). Against `DrCintas/quantum-safe` @ `05c8019`, ours scored `26/45` (`23/39` in-scope) vs `28/45` default (`23/39` in-scope; `0/6` vs `2/6` on `traefik-helm`).
- **Stage 3b & Claude.ai upload untested:** Per-language refs were only benchmarked on Go/Helm (`n=2`); Python, Node, Java, .NET, and Rust are unbenchmarked. Claude.ai `.skill` upload (`pqc-migration-claude-ai.skill`) and its trigger examples are **not tested** in a live session (CI checks layout only).
- **Windows self-test skips:** `selftest.py` skips live OpenSSL `s_server` PQ handshake tests when local OpenSSL `< 3.5.0`, plus optional symlink and unbuilt Claude.ai package checks (`2–3 SKIP`).
- **Public commit email notice:** The author's personal email appears in older public commits (`a3857c8`, `9b3ba6b`, `6ffcf92`); history was not rewritten ([RELEASE_NOTES.md](https://github.com/sujalmallick/pqc-migration-skill/blob/main/RELEASE_NOTES.md)).

### Agent Verification Status

`install_commands.py` supports 10 coding agents (plus `all`):

| Agent | Format & Project Path | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/commands/*.md` | **Live-tested** | `disable-model-invocation: true`; tested on 805-file repo |
| **Codex CLI** | `.codex/skills/pqc-migration/` | **Live-tested** | `allow_implicit_invocation: false`; `$pqc-migration` tested |
| **Antigravity** | `.agents/skills/pqc-migration/` | **Live-tested** | Full skill install; slash commands tested on Windows |
| **GitHub Copilot** | `.github/prompts/*.prompt.md` | **Live-tested** (project path) | Global IDE profile path unverified |
| **Gemini CLI** | `.gemini/commands/pqc/*.toml` | Docs-verified only | Never installs into `.gemini/skills/` |
| **Cursor** | `.cursor/commands/*.md` | Docs-verified only | Not live-invoked |
| **Windsurf** | `.windsurf/workflows/*.md` | Docs-verified only | Global path unverified |
| **Cline** | `.clinerules/workflows/*.md` | Docs-verified only | Global path unverified |
| **Roo Code** | `.roo/commands/*.md` | Docs-verified only | Not live-invoked |
| **OpenCode** | `.opencode/commands/*.md` | Docs-verified only | Not live-invoked |
| **Claude.ai (upload)** | `pqc-migration-claude-ai.skill` | **Not tested** | CI validates layout only |

---

## Reference (expand for exact specs)

<details markdown="1">
<summary>Exact CLI flags, limits, and exit codes</summary>

### Package CLI (`pqc_migration_cli/cli.py`)
- Subcommands: `scan`, `tls`, `tls-logs`, `install`, `selftest` (unknown command exits `2`).
- Global flags: `-h`/`--help`, `-V`/`--version`.
- Console scripts (6): `pqc-migration-skill`, `pqc-scan`, `pqc-check-tls`, `pqc-tls-logs`, `pqc-install`, `pqc-selftest`.

### `scan_repo.py`
- Positional: `repo`.
- Mutually exclusive stdout modes: `--json`, `--full`, `--sarif`, `--cbom`, `--graph` (default: compact markdown summary).
- Other flags: `--graph-format {json,mermaid}` (default `json`), `--max-per-rule INT` (requires `--full`, `>= 1`), `--exclude GLOB` (repeatable), `--ignore-file PATH`, `--fail-on {HIGH,MEDIUM,LOW}` (case-insensitive), `--baseline PATH` and `--write-baseline PATH` (mutually exclusive), `--diff REF`, combinable single-pass file outputs `--json-out`, `--cbom-out`, `--graph-out`, `--sarif-out`.
- Exit codes: `0` clean, `1` finding at/above `--fail-on`, `2` invalid directory / `.pqcignore` error / baseline error / `--diff` error / write failure / usage error.
- Limits: `MAX_BYTES = 1_000_000`, `MAX_LINE_LEN = 2000`, `MAX_BASELINE_BYTES = 5_000_000`, `MAX_PQCIGNORE_BYTES = 1_000_000`, `MAX_SKIPPED_FILES_PER_REASON = 50`.

### `check_tls.py`
- Flags: `target`, `--origin`, `--json`, `--allow-private`, `--strict`.
- OpenSSL PQ threshold: `ver >= (3, 5, 0)`.
- Verdicts: `PQ_KEY_EXCHANGE_OK`, `CLASSICAL_ONLY`, `UNTESTABLE_LOCALLY`, `NO_TLS13`, `ERROR`.
- Exit codes: `0` `PQ_KEY_EXCHANGE_OK` (or `UNTESTABLE_LOCALLY` without `--strict`); `1` `CLASSICAL_ONLY`, `NO_TLS13`, or `ERROR` (takes precedence over `3`); `2` usage or target validation error (private/unresolvable target); `3` `UNTESTABLE_LOCALLY` with `--strict` (target or `--origin`).
- On connection `ERROR`, retries validated public resolved IPs; rejects the target if any resolved IP is non-public (unless `--allow-private`).

### `summarize_tls_logs.py` (`pqc-tls-logs`)
- Flags: `log_file`, `--format {auto,nginx,envoy,haproxy,plain}` (default `auto`), `--field`, `--max-bytes INT` (default `50_000_000`), `--json`.
- Limits & privacy: `DEFAULT_MAX_BYTES = 50_000_000`, `MAX_LINE_LEN = 16_384`; outputs aggregated group counts/percentages only (never echoes raw log lines, client IPs, headers, or request paths).
- Exit codes: `0` success, `2` usage or file error.

### `cert_inspect.py` (offline X.509 inspector)
- Pure-stdlib ASN.1/DER/PEM parser for `.der`, `.cer`, `.crt`, and PEM `CERTIFICATE` blocks. Never decodes or exposes private keys.
- Limits: `MAX_CERT_BYTES = 1_000_000`, `MAX_DER_DEPTH = 32`.
- Output: extracts public-key algorithm, named curve, bit size, BasicConstraints CA flag, and NIST transition tier; emits CycloneDX 1.6 `assetType="certificate"` entries in `cbom.py`.

### `cbom.py`, `graph.py`, `install_commands.py`, `selftest.py`
- `cbom.py`: `MAX_BYTES = 10_000_000` (11 lockfiles incl. Maven `pom.xml`, rejecting DTD/ENTITY before XML parsing); CycloneDX 1.6; `PRIMITIVE_MAP` covers 21 rules (20 non-backup `RULES` + `tls-groups-pq`); excludes `backup-upload` via `OPERATIONAL_LEAD_RULES`.
- `graph.py`: `MAX_BYTES = 1_000_000`; `score_finding()` maps `pairing-ecc`, `deprecated-dh`, `dsa-keygen`, and `dsa-sign` to `urgency="immediate_mitigation"` / `bucket="DO NOW"`, `tls-groups-pq` to `pqc_ready`, `tls-pinning` to `ca_rotation_review`, `key-exchange`/`encryption` to `confidentiality_hndl`, `jwt-sig` to `short_lived_auth`, other `signature`/`key-generation` to `long_lived_auth`, else `inventory`.
- `install_commands.py`: `--agent` (required: `claude`, `codex`, `gemini`, `antigravity`, `cursor`, `copilot`, `windsurf`, `cline`, `roo`, `opencode`, `all`), `--dest` (default `.`), `--global`, `--dry-run`, `--force`; exit `0` or `2`. Rejects reparse points escaping target root.
- `selftest.py`: no CLI flags; exit `0` (all pass) or `1` (any fail).

</details>

<details markdown="1">
<summary>All 21 RULES + tls-groups-pq (22 total rules)</summary>

| Rule ID | Category | Severity | Scope / Notes |
| :--- | :--- | :--- | :--- |
| `kex-ecdh` | `key-exchange` | `HIGH` | Classical ECDH / DH / X25519 key agreement |
| `tls-groups` | `key-exchange` | `HIGH` | TLS group/curve config missing PQ hybrid |
| `tls-groups-pq` *(rewritten outside `RULES`)* | `key-exchange` | `INFO` | Rewritten from `tls-groups` when PQ group detected (`scan_repo.py:1367`); included in SARIF `tool.driver.rules` (`#402`) |
| `tls-protocols` | `key-exchange` | `HIGH` | TLS config without TLS 1.3 |
| `tls-policy` | `key-exchange` | `LOW` | Managed or proxy TLS policy hint |
| `old-runtime` | `key-exchange` | `LOW` | `DOCKER_FILES` only (`Dockerfile*`, `*.dockerfile`, `Containerfile*`, `docker-compose*.yml/yaml`) |
| `deprecated-dh` | `key-exchange` | `HIGH` | Deprecated finite-field DH / IKE groups (`modp768/1024/1536`, groups 1/2/5/22/23/24, RFC 5114) (`#403`) |
| `pairing-ecc` | `key-exchange` | `HIGH` | Pairing-based ECC (`BLS12-381`, `BN254`, `blst`, `py_ecc`, `gnark-crypto`, etc.) (`#403`) |
| `tls-pinning` | `key-exchange` | `INFO` | Certificate/public-key pinning review (2027 P-256 CA distrust) |
| `rsa-encrypt` | `encryption` | `HIGH` | RSA encryption or key wrapping (OAEP, PKCS1v15, etc.) |
| `pgp-encrypt` | `encryption` | `HIGH` | OpenPGP / GPG encryption |
| `rsa-keygen` | `key-generation` | `MEDIUM` | RSA key generation |
| `ecc-keygen` | `key-generation` | `MEDIUM` | ECC / Ed25519 / secp256k1 / P-224 key generation (tags `<384`-bit vs `P-384`/`P-521` notes) |
| `dsa-keygen` | `key-generation` | `HIGH` | DSA key or parameter generation (escalated `MEDIUM` to `HIGH` in `#403`) |
| `dsa-sign` | `signature` | `HIGH` | DSA signing/verification or `ssh-dss` (`#403`) |
| `jwt-sig` | `signature` | `MEDIUM` | JWT / JOSE / WebAuthn asymmetric signing algorithms |
| `rsa-sign` | `signature` | `MEDIUM` | Classical asymmetric signing/verification |
| `codesign` | `signature` | `MEDIUM` | Code/artifact signing (`gpg`, `cosign`, `witness run ... --signer-`, `signtool`, `jarsigner`, `codesign`, `minisign`, `openssl dgst -sign`) |
| `key-files` | `key-material` | `INFO` | PEM private keys/certs, PGP private keys, SSH public keys (incl. `ssh-dss AAAA`) |
| `crypto-libs` | `library` | `INFO` | `MANIFESTS` only (19 manifest patterns incl. `package.json`, `pyproject.toml`, `go.mod`, `pom.xml`, `Cargo.toml`, `Podfile`, `Package.swift`) |
| `backup-upload` | `backup` | `INFO` | Outbound backup/upload; checks same-line `_BACKUP_ENCRYPT_RX` only; excluded from CBOM `cryptographic-asset` |
| `pqc-present` | `pqc-present` | `INFO` | Existing PQ crypto references (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `X25519MLKEM768`, `HQC`, etc.) |

</details>

---

## Dated Primary Standards

| Standard | Date & Status | Key Milestones |
| :--- | :--- | :--- |
| **[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) / [204](https://csrc.nist.gov/pubs/fips/204/final) / [205](https://csrc.nist.gov/pubs/fips/205/final)** | Final — **Aug 13, 2024** | Standardized ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205). |
| **[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)** | Final — **Oct 27, 2026** (`DOI: 10.6028/NIST.IR.8547`) | Deprecates RSA/ECDSA/EdDSA/DH after **2030** and disallows after **2035**. Confirm exact sub-milestone rows inside the PDF before citing specific federal deadlines. |
| **[EU Coordinated Implementation Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)** | Issued — **Jun 23, 2025** | End of **2026**: national plans & inventories/CBOMs; end of **2030**: high-risk migrated; end of **2035**: medium-risk migrated, low-risk as far as feasible. |

**Additional verified USG references (added in `#403`):**
- [NIST Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions/timelines) — tracks updated transition timelines: `<384`-bit ECC (`P-256`, `P-224`, `Ed25519`, `secp256k1`) deprecated **now** and disallowed after **Dec 31, 2027**; RSA/`P-384`+ deprecated after **Dec 31, 2028** and generally disallowed after **Dec 31, 2032**.
- [USG Follow-Up Joint Statement (Dec 30, 2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/), [NSA PQC Advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), and [EO 14412 (Federal Register, Jun 25, 2026)](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks) — NSS owners follow **CNSA 2.0**.

See [Get Started](index.md) for quickstart usage and [Repository README](https://github.com/sujalmallick/pqc-migration-skill/blob/main/README.md) for full CI setup.
