# Limitations, Exact Reference & Dated Primary Standards

**Documentation:** [How to Use](index.md) | [Benchmarks & Pilot Design](benchmarks.md) | [Limitations, Reference & Standards](limitations.md) | [Repository README](../README.md)

This page reflects `origin/develop` (`5f3f67b`, `SKILL_VERSION = "1.0.1"`). Treat `v1.0.1` as an early release until Stage 4 unseen-repo blind validation completes (see [Benchmarks & Pilot Design](benchmarks.md)).

---

## 1. Known Limitations & Code Caveats

### Architecture & scanning gaps
1. **Mostly regex heuristics, no cross-file call-graph/data-flow:** Only Python uses a lightweight stdlib AST helper (`ast_python.py` wired into `scan_repo.py`). All other languages rely on regex, unlike AST/call-graph analyzers such as `sonar-cryptography` or Semgrep rules.
2. **No binary, JAR, or container image scanning:** Source and config repositories only.
3. **No cloud control-plane, HSM, or KMS runtime inspection:** Cannot inspect AWS KMS, GCP KMS, Azure Key Vault, CDN edge settings, or SaaS configs beyond checked-in IaC and code.
4. **Local OpenSSL 3.5.0+ required for live PQ TLS:** [`check_tls.py`](../pqc-migration/scripts/check_tls.py) shells out to local `openssl s_client`. Hosts with OpenSSL `< 3.5.0` return `UNTESTABLE_LOCALLY` rather than testing `X25519MLKEM768`. Even when `PQ_KEY_EXCHANGE_OK` is returned, it proves **server capability with that client only** — older clients still negotiate classical key exchange.

### Code-level caveats on `origin/develop`
- **`backup-upload` single-line encryption cue check:** [`scan_repo.py`](../pqc-migration/scripts/scan_repo.py) lines `134–136`, `165–174`, and `954–955` always emit `backup-upload` at `INFO`, and swap to `_BACKUP_ENCRYPT_NOTE` only if `_BACKUP_ENCRYPT_RX` matches on that **same comment-stripped single line** (`restic backup`, `borg create`, `gpg -e/-c/--encrypt/--symmetric`, `age -e/-r/-R/-p`, `openssl enc`, `rclone crypt`, `sse[-_]kms`, `ServerSideEncryption`, `server-side-encryption`, `KMSKeyId`, `--sse[= ]aws:kms[:dsse]|AES256`). Multi-line pipelines, wrapper functions, or separate config/IAM lines are reported as `"no encryption cue detected on this line"`.
- **`tls-groups-pq` omitted from SARIF `tool.driver.rules`:** `render_sarif()` (`scan_repo.py:1234`) populates `tool.driver.rules` only from `RULES` (18 entries), so rewritten `tls-groups-pq` findings (`scan_repo.py:950–951`) can appear in `results[].ruleId` without a matching entry in `rules[]` (pending in PR `#352`).
- **`cbom.py` `PQC_READY_PKGS` is dead/unreferenced:** [`cbom.py`](../pqc-migration/scripts/cbom.py) lines `24–27` define `PQC_READY_PKGS`, which is not referenced anywhere. Actual readiness logic lives in `_is_pqc_ready()` (`cbom.py:95–111`), which checks `cryptography` (`pypi`, version `>= (51, 0, 0, 1)` release-only), `circl` (`golang`, version `>= (1, 4, 0, 1)` release-only), and `_PQC_READY_LIBS` (`liboqs`, `oqs`, `pqcrypto`, `ml-kem`, `ml-dsa`, `rustls-post-quantum` with `cargo` only). In addition, `PRIMITIVE_MAP` (`cbom.py:36–55`) covers 18 rules (`backup-upload` is omitted).
- **Release docs lag behind `develop`:** `SKILL_VERSION` (`scan_repo.py:40`), `cbom.py:392`, and `graph.py:117` are still `"1.0.1"`, `RELEASE_NOTES.md` is still titled `v1.0.0`, and `CHANGELOG.md` `## Unreleased` omits 8 of 13 post-`v1.0.1` commits (`#369`, `#374`, `#391`, `#393`, `#394`, `#395`, `#398`, `#399`).

### Benchmark, testing & operational caveats
- **Prior `V1-chat` vs `C` gap:** On the prior `n=3` tuning-repo benchmark (`pomerium`, `traefik-helm`), `V1-chat` scored `25/33` (`75.8%`) vs `C` `27/33` (`81.8%`) in-scope (`-6.1` pts), missing `witness` cosigning keys in 3/3 runs. The fix shipped in `v1.0.0` has not yet been re-benchmarked on unseen repos.
- **`FiloSottile/age` scanner precision:** `src` precision is `9/13 = 69.2%` (below the `80%` target).
- **External scanner comparison:** Against `DrCintas/quantum-safe` @ `05c8019` (9 pinned repos), ours scored `26/45` (`23/39` in-scope) vs theirs `28/45` default (`23/39` in-scope; `29/45` with `--include-tests`), and `0/6` vs `2/6` on `traefik-helm`.
- **Stage 3b per-language refs:** Only Go/Helm (`n=2`) were benchmarked; Python, Node, Java, .NET, and Rust remain unbenchmarked, and `other.md` changed post-run.
- **Claude.ai `.skill` upload:** `pqc-migration-claude-ai.skill` acceptance and its 5 should-trigger / 5 should-not-trigger examples are **NOT TESTED** in an authenticated Claude.ai session (CI validates package layout only).
- **Windows self-test skips:** [`selftest.py`](../pqc-migration/scripts/selftest.py) skips live OpenSSL `s_server` PQ handshake tests when local OpenSSL `< 3.5.0`, plus optional symlink and unbuilt Claude.ai package checks (`2–3 SKIP`).
- **Public commit email notice:** The author's personal email appears in public commit history (`a3857c8`, `9b3ba6b`, `6ffcf92`); history was not rewritten ([RELEASE_NOTES.md](../RELEASE_NOTES.md), line 69).

---

## 2. Agent Verification Matrix

`install_commands.py` supports 10 coding agents (plus `all`):

| Agent | Format & Project Path | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/commands/*.md` | **Live-tested** (end-to-end) | `disable-model-invocation: true`; tested on 805-file repo |
| **Codex CLI** | `.codex/skills/pqc-migration/` | **Live-tested** (end-to-end) | `allow_implicit_invocation: false` in `agents/openai.yaml`; `$pqc-migration` tested |
| **Antigravity** | `.agents/skills/pqc-migration/` (global `~/.gemini/config/skills/pqc-migration/`) | **Live-tested** (end-to-end) | Full skill install; `/pqc-migration`, `/pqc-scan`, `/pqc-tls`, `/pqc-expand` tested on Windows |
| **GitHub Copilot** | `.github/prompts/*.prompt.md` | **Live-tested** (project path) | Global IDE profile path not tested / unverified |
| **Gemini CLI** | `.gemini/commands/pqc/*.toml` | Docs-verified only | Not live-invoked (`/pqc:scan`); never installs into `.gemini/skills/` |
| **Cursor** | `.cursor/commands/*.md` | Docs-verified only | Not live-invoked |
| **Windsurf** | `.windsurf/workflows/*.md` | Docs-verified only | Global path unverified |
| **Cline** | `.clinerules/workflows/*.md` | Docs-verified only | Global path unverified |
| **Roo Code** | `.roo/commands/*.md` | Docs-verified only | Not live-invoked |
| **OpenCode** | `.opencode/commands/*.md` | Docs-verified only | Not live-invoked |
| **Claude.ai (upload)** | `pqc-migration-claude-ai.skill` | **Not tested** | CI builds/checks layout; web upload & trigger examples pending |

---

## 3. Exact CLI, Rule & Limits Reference

### Package CLI (`pqc_migration_cli/cli.py`)
- Subcommands: `scan`, `tls`, `install`, `selftest` (unknown command exits `2`).
- Global flags: `-h`/`--help`, `-V`/`--version`.
- Console entry points: `pqc-scan`, `pqc-check-tls`, `pqc-install`, `pqc-selftest`.

### `scan_repo.py` flags, limits & exit codes
- Positional: `repo`.
- Mutually exclusive stdout modes: `--json`, `--full`, `--sarif`, `--cbom`, `--graph` (default: compact markdown summary).
- Other flags: `--graph-format {json,mermaid}` (default `json`), `--max-per-rule INT` (requires `--full` and `>= 1`), `--exclude GLOB` (repeatable), `--ignore-file PATH`, `--fail-on {HIGH,MEDIUM,LOW}` (case-insensitive), `--baseline PATH` and `--write-baseline PATH` (mutually exclusive), `--diff REF`, combinable single-pass file outputs `--json-out`, `--cbom-out`, `--graph-out`, `--sarif-out`.
- Exit codes: `0` clean, `1` finding at/above `--fail-on`, `2` invalid directory / `.pqcignore` error / baseline error / `--diff` error / write failure / `argparse` usage error.
- Limits: `MAX_BYTES = 1_000_000`, `MAX_LINE_LEN = 2000`, `MAX_BASELINE_BYTES = 5_000_000`, `MAX_PQCIGNORE_BYTES = 1_000_000`, `MAX_SKIPPED_FILES_PER_REASON = 50`.

### All 18 `RULES` + `tls-groups-pq`

| Rule ID | Category | Severity | Scope / Notes |
| :--- | :--- | :--- | :--- |
| `kex-ecdh` | `key-exchange` | `HIGH` | Classical ECDH / DH / X25519 key agreement |
| `tls-groups` | `key-exchange` | `HIGH` | TLS group/curve config missing PQ hybrid |
| `tls-groups-pq` *(emitted outside `RULES`)* | `key-exchange` | `INFO` | Rewritten from `tls-groups` when PQ group detected (`scan_repo.py:950–951`); absent from SARIF `tool.driver.rules` |
| `tls-protocols` | `key-exchange` | `HIGH` | TLS config without TLS 1.3 |
| `tls-policy` | `key-exchange` | `LOW` | Managed or proxy TLS policy hint |
| `old-runtime` | `key-exchange` | `LOW` | `DOCKER_FILES` only (`Dockerfile*`, `*.dockerfile`, `Containerfile*`, `docker-compose*.yml/yaml`) |
| `tls-pinning` | `key-exchange` | `INFO` | Certificate/public-key pinning review (2027 P-256 CA distrust) |
| `rsa-encrypt` | `encryption` | `HIGH` | RSA encryption / key wrapping (OAEP, PKCS1v15, etc.) |
| `pgp-encrypt` | `encryption` | `HIGH` | OpenPGP / GPG encryption |
| `rsa-keygen` | `key-generation` | `MEDIUM` | RSA key generation |
| `ecc-keygen` | `key-generation` | `MEDIUM` | ECC / Ed25519 / Ed448 key generation |
| `dsa-keygen` | `key-generation` | `MEDIUM` | DSA key or parameter generation |
| `jwt-sig` | `signature` | `MEDIUM` | JWT / JOSE / WebAuthn asymmetric signing algorithms |
| `rsa-sign` | `signature` | `MEDIUM` | Classical asymmetric signing/verification |
| `codesign` | `signature` | `MEDIUM` | Code/artifact signing (`gpg`, `cosign`, `witness run ... --signer-`, `signtool`, `jarsigner`, `codesign`, `minisign`, `openssl dgst -sign`) |
| `key-files` | `key-material` | `INFO` | PEM private keys/certs, PGP private keys, SSH public keys |
| `crypto-libs` | `library` | `INFO` | `MANIFESTS` only (`package.json`, `requirements*.txt/in`, `pyproject.toml`, `Pipfile`, `setup.py/cfg`, `go.mod`, `pom.xml`, `build.gradle*`, `libs.versions.toml`, `Cargo.toml`, `Gemfile`, `composer.json`, `*.csproj`, `Directory.Packages.props`, `packages.config`, `Podfile`, `Package.swift`) |
| `backup-upload` | `backup` | `INFO` | Outbound backup/upload; checks same-line `_BACKUP_ENCRYPT_RX` only |
| `pqc-present` | `pqc-present` | `INFO` | Existing PQ crypto references (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `X25519MLKEM768`, etc.) |

### `check_tls.py` flags, verdicts & exit codes
- Flags: `target`, `--origin`, `--json`, `--allow-private`.
- OpenSSL PQ threshold: `ver >= (3, 5, 0)`.
- Verdicts: `PQ_KEY_EXCHANGE_OK`, `CLASSICAL_ONLY`, `UNTESTABLE_LOCALLY`, `NO_TLS13`, `ERROR`.
- Exit codes: `0` if verdict (and `origin.verdict` when `--origin` is set) is in `("PQ_KEY_EXCHANGE_OK", "UNTESTABLE_LOCALLY")`; `1` otherwise; `2` on target validation error (e.g., bare IPv6 or disallowed private target).

### `cbom.py`, `graph.py`, `install_commands.py`, `selftest.py`
- [`cbom.py`](../pqc-migration/scripts/cbom.py): `MAX_BYTES = 10_000_000` (lockfiles); CycloneDX 1.6 output; see `_is_pqc_ready()` caveat above.
- [`graph.py`](../pqc-migration/scripts/graph.py): `MAX_BYTES = 1_000_000`; `score_finding()` sets `urgency` to `pqc_ready` (`tls-groups-pq`), `ca_rotation_review` (`tls-pinning`), `confidentiality_hndl` (`key-exchange`/`encryption`), `short_lived_auth` (`jwt-sig`), `long_lived_auth` (`signature`/`key-generation`), else `inventory`.
- [`install_commands.py`](../pqc-migration/scripts/install_commands.py): `--agent` (required, 10 agents + `all`), `--dest` (default `.`), `--global`, `--dry-run`, `--force`; exit `0` or `2`; rejects reparse points escaping target root.
- [`selftest.py`](../pqc-migration/scripts/selftest.py): no CLI flags; exit `0` (all pass) or `1` (any fail).

---

## 4. Dated Primary PQC Standards

- **NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA):** finalized **August 13, 2024**.
  - [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- **NIST IR 8547 (*Transition to Post-Quantum Cryptography Standards*):** **FINAL**, published **October 27, 2026** (`DOI: 10.6028/NIST.IR.8547`; initial public draft was November 12, 2024). Deprecates quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH) after **2030** and disallows them after **2035**.
  - [NIST IR 8547 Final](https://csrc.nist.gov/pubs/ir/8547/final)
  - *Verification note:* Confirm the exact sub-milestone table inside the final PDF directly before citing specific EO 14412 / OMB M-26-15 deadlines (such as federal high-value key establishment vs. signature cutoff dates).
- **EU Coordinated Implementation Roadmap for PQC:** issued **June 23, 2025** (EU Member States / NIS Cooperation Group PQC work stream with the European Commission). Milestones: end of **2026** (national plans, inventories/CBOMs), end of **2030** (high-risk use cases migrated), end of **2035** (medium-risk migrated, low-risk as far as feasible).
  - [EU Coordinated Implementation Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
