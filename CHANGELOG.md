# Changelog

## Unreleased
- **PQC detection and TLS group ordering (`scan_repo.py`, `#382`)**:
  - Detect underscore-separated PQC identifiers (`ML_KEM`, `ML_DSA`, `SLH_DSA`), avoid misclassifying `aws_lc_rs::kem` as classical ECDH, and correct TLS group ordering and suppression so classical-first Nginx configurations are not reported as correctly configured PQ hybrid groups while preserving correctly ordered Go `CurvePreferences` findings.
- **Scanner recall (`scan_repo.py`, `ast_python.py`)**: detect Python `cryptography` `padding.PKCS1v15()` in `encrypt()`/`decrypt()` calls as `rsa-encrypt` (regex + AST, method-aware so `sign()`/`verify()` stay `rsa-sign`), with pos/neg fixtures (#358).
- **Benchmark manifest validation (`benchmarks/run_scanner_bench.py`, `#465`)**:
  - Reject empty embedded URL credentials and malformed ports/authorities; match cached clone commits case-insensitively.
- **CSV scanner output (`scan_repo.py`, `#447`)**:
  - Add mutually exclusive `--csv` stdout output and combinable `--csv-out PATH` file export with deterministic columns and formula-injection escaping; preserve existing JSON schema and golden snapshots.
- **Dependency graph filters (`graph.py`, `scan_repo.py`) (`#448`)**:
  - Add `--graph-bucket` (repeatable or comma-separated) and `--graph-min-risk <0-100>` to limit `--graph` / `--graph-out` to matching findings plus the imports and libraries of their files. Unknown buckets and out-of-range scores exit with code 2; output without these flags is unchanged.
- **Cross-line Python `config_source` tracking (`ast_python.py`, `scan_repo.py`)**:
  - Add `analyze_python_with_config()` to track per-scope variable origin (`config` | `hardcoded` | `unknown`) across assignments, branches (conflicting branches stay `unknown`), `os.getenv`/`config`/`settings` lookups, and algorithm-parameterized calls (keeping fixed-algorithm keygen calls `hardcoded` and preserving sibling-function isolation and `analyze_python()`'s 4-tuple API).
- **Offline TLS negotiated-group log summarizer (`summarize_tls_logs.py`, `cli.py`, `pyproject.toml`)**:
  - Add offline privacy-safe `summarize_tls_logs.py` (`pqc-tls-logs` / `pqc-migration-skill tls-logs`) to aggregate negotiated TLS groups from Nginx (`$ssl_curve`), Envoy JSON, HAProxy, and plain logs (counts/percentages only; no raw IPs, rejects symlinks/binary/oversized inputs).

## 1.1.0 — 2026-12-31
- **Winter of Code Social (WOCS) 2026 onboarding & automation (`#413`, `#414`)**:
  - Add WOCS 2026 quickstart to `README.md`, plus issue-claiming rules (`/claim`, max 3 open issues/PRs), WOCS label rules, Python 3.8+ setup notes, and explicit AI Policy in `CONTRIBUTING.md`.
  - Upgrade `.github/workflows/issue-limit.yml` to Hybrid WOCS mode (verified `wocs-registry` allowlist + merged `wocs` PR check + maintainer/mentor `/approve @username` + concurrency serialization) and add `.github/workflows/wocs-pr-guard.yml` (metadata-only `pull_request_target` auto-copy of `wocs` + level labels, typo & assignee-mismatch warnings) with `tests/test_wocs_workflows.py`.
- **Offline X.509/PEM/DER certificate inspector & pairing/IPsec benchmark (`#404`, `cert_inspect.py`, `scan_repo.py`, `cbom.py`, `benchmarks/pairing_ipsec_eval.json`)**:
  - Cap binary DER certificate reads in `scan_repo.py` to `cert_inspect.MAX_CERT_BYTES + 1` before calling `parse_der_certificate()`.
  - Add pure-stdlib ASN.1/DER/PEM X.509 inspector (`cert_inspect.py`) extracting public-key algorithm, named curve, bit size, `BasicConstraints` CA flag, and NIST Dec 30, 2026 transition tier without OpenSSL or external deps (never parses private keys).
  - Inspect binary DER certificates (`.der`/`.cer`/`.crt`) and PEM `CERTIFICATE` blocks in `scan_repo.py` (`HIGH` for non-test DSA / RSA `<2048`-bit, `MEDIUM` for non-test `<384`-bit EC CA) and emit CycloneDX 1.6 `assetType="certificate"` with `pqc:cert_*` / `pqc:nist_tier` properties in `cbom.py`.
  - Benchmark 5 real pairing/IPsec OSS repos (`py_ecc`, `blst`, `gnark-crypto`, `strongswan`, `libreswan` -> `benchmarks/pairing_ipsec_eval.json`): fixed universal `tests`/`docs` path classifications (`testing`, `test_vectors`, `test-vectors`, `man`, `.chglog`, `issue_template`, `news`, `changes`, `.gitignore`, manpage suffixes) and `"not implemented"` `jwt-sig` debug-log FPs (`libreswan` `HIGH` `99 -> 8`, `strongswan` `HIGH` `28 -> 23` / `MEDIUM` `16 -> 11`, `0` SARIF orphans).
- **USG Dec 30, 2026 Joint Statement & NIST Accelerated Timelines (`scan_repo.py`, `cbom.py`, `graph.py`, `check_tls.py`, `SKILL.md`, `references/replacements.md`)**:
  - Add `HIGH` rules `pairing-ecc` (BLS12-381, BN254, `blst`, `py_ecc`, `ark-bls12-381`, `ark-bn254`, `gnark-crypto`, `@noble/curves/bls12-381`, etc.), `deprecated-dh` (IKE groups 22/23/24, RFC 5114, `modp1024`/`1536`/`2048s256`, Terraform `phase1_dh_group_numbers`), and `dsa-sign` (`ssh-dss`, `SHA*withDSA`, `dsa.Sign`/`Verify`, `openssl dgst -dsa`) with `pos/`/`neg/` fixtures.
  - Escalate `dsa-keygen` to `HIGH` and classify `pairing-ecc`, `deprecated-dh`, `dsa-keygen`, and `dsa-sign` as `urgency="immediate_mitigation"` / `bucket="DO NOW"` in `graph.py`.
  - Expand `ecc-keygen` for `secp256k1`/`k256::`/`P-224`/`secp224r1`, add `ssh-dss AAAA` to `key-files`, and enrich `ecc-keygen`/`jwt-sig`/`rsa-sign` and `check_tls.py` notes to distinguish `<384`-bit ECC (deprecated now, disallowed after Dec 31, 2027) from interim `P-384`/`P-521` (deprecated after Dec 31, 2028) and call out `SecP384r1MLKEM1024` for CNSA 2.0 / NSS environments.
  - Add pairing-based ECC libraries to `cbom.py` `CRYPTO_PKG_RX` / `CLASSICAL_ONLY_PKGS` and map `pairing-ecc`, `deprecated-dh`, and `dsa-sign` in `PRIMITIVE_MAP`.
  - Add dated primary-source citations for EO 14412, Dec 2 & Dec 30, 2026 Joint Statements, CNSA 2.0, and NIST Cryptographic Algorithm Transitions (superseding SP 800-131A / IR 8547) in `SKILL.md` and `references/replacements.md` (`tests/golden/report.json` updated for `jwt-sig` note text).
- **Scanner & TLS reporting (`scan_repo.py`, `check_tls.py`, `SKILL.md`, `references/report-template.md`)**:
  - Add additive best-effort `config_source` (`config` | `hardcoded` | `unknown`) field to findings and markdown output (updates `tests/golden/{full.txt,report.json}`); dependency manifests (`MANIFESTS` / `crypto-libs`) stay `unknown`.
  - Note on `PQ_KEY_EXCHANGE_OK` verdicts that a live probe proves server capability with the probing client only, and add observed negotiated TLS groups guidance (`$ssl_curve` / server logs) and `Change Type` column in `report-template.md`.
- **Scanner, AST & classification (`scan_repo.py`, `scan_paths.py`)**:
  - Add `tls-groups-pq` rule metadata to SARIF `tool.driver.rules` so hybrid PQ findings never emit orphan `ruleId`s.
  - Downgrade comment-only `pqc-present`/`tls-groups-pq` hits to `confidence="low"`, `severity="INFO"` (preventing false `pqc` status in CBOM).
  - Track Rust `#[cfg(test)]` inline test blocks (brace-depth aware, skipping comments/strings/raw strings) and downgrade hits inside them to `path_type="tests"`, `confidence="low"`, `severity="INFO"`.
  - Remove `"migrations"` from `docs` path classification so migration code stays `src`; add universal conventions `test-d` (`tests`) and `cookbook` (`docs`).
  - Include `skill_version` in both `--json` stdout and `--json-out` payloads for schema parity.
  - Tighten non-YAML `PQ_SUPPRESS` window heuristics so unrelated classical lines in separate branches/functions or reversed-order lists are not suppressed.
  - Reduce manifest/FP noise: skip `pyproject.toml` `[tool.pytest]`/`filterwarnings` and metadata keys, restrict `package.json` `pqc-present` to dependency sections, restrict `composer.json` `crypto-libs`/`pqc-present` to `require`/`require-dev`, skip bare Rust `use p256::`/`use p384::` imports in `ecc-keygen`, skip SSH prefix/blocklist constants in `rsa-sign`, and skip unsupported-curve deny-lists/error literals in `kex-ecdh`.
  - Improve recall: detect PHP `openssl_sign`/`openssl_verify`/`sodium_crypto_sign_detached`/`sodium_crypto_sign_verify_detached`, Python `padding.PKCS1v15()`, and shell/infra `openssl dhparam` / `ffdhe*` (with `_RULE_KEYWORDS` sync test).
  - Collect filtered lockfiles and `MANIFEST_DEP_NAMES` (`pom.xml`) during `iter_files()` and cache Python AST edges in `scan()` for single-pass reuse across `cbom.py` and `graph.py`.
- **CBOM & Graph (`cbom.py`, `graph.py`)**:
  - Exclude operational leads (`backup-upload`) from CycloneDX `cryptographic-asset` components (counted in `pqc:operational_leads_excluded`).
  - Map `rsa-keygen` and `ecc-keygen` to primitive `"unknown"` when usage context is unavailable; emit `pqc:migration_status="needs-review"` for low-confidence/non-prod `pqc-present`/`tls-groups-pq` hits.
  - Emit primary upgraded `finding["line"]` first in `evidence.occurrences`.
  - Support safe Maven `pom.xml` dependency extraction (`<!DOCTYPE`/`<!ENTITY` rejected before XML parsing, `${...}` property resolution, `pkg:maven/...` PURLs) while keeping `pom.xml` scanned as a manifest.
  - Respect `.gitignore`, `.pqcignore`, `--exclude`, and `--diff` across CBOM and Graph lockfile/AST inputs and keep `backup-upload`/`tls-groups-pq`/low-confidence `pqc-present` in `SKIPPED`.
- **TLS probing (`check_tls.py`)**:
  - Add `--strict` flag exiting `3` on `UNTESTABLE_LOCALLY` (OpenSSL < 3.5); default exit codes preserved (`0`/`1`/`2`).
  - Fall back across all validated public resolved IPs on connection `ERROR` while still rejecting the entire target if any resolved IP is non-public (unless `--allow-private`).
- **Packaging, skill & docs (`pyproject.toml`, `SKILL.md`, `references/`, `README.md`, `benchmarks/`)**:
  - Set `Development Status :: 4 - Beta` in `pyproject.toml` pending Stage 4 unseen-repo agent validation.
  - Tighten `SKILL.md` (one-time `selftest`, preserve all distinct confirmed categories, document `check_tls.py --strict`) and enrich `references/lang/*.md`.
  - Document the 8-repo unseen deterministic scanner evaluations (`benchmarks/unseen_eval_batch_{a,b}.json`) and archive historical evaluation notes in `benchmarks/README.md`.

## v1.0.1 (2026-12-29)
- **PyPI packaging (`pyproject.toml`, `pqc_migration_cli/`, `.github/workflows/publish-pypi.yml`)**:
  - Add zero-dependency PyPI packaging for `pqc-migration-skill` (`uvx` / `pipx`), CLI router (`pqc-migration-skill scan|tls|install|selftest` + `pqc-scan`, `pqc-check-tls`, `pqc-install`, `pqc-selftest`), OIDC Trusted Publishing workflow on `v*` tags, and `tests/test_packaging.py` version-sync checks (`#375`).
- **Scanner & AST correctness (`scan_repo.py`, `ast_python.py`, `cbom.py`)**:
  - Fix `#329`, `#332`, `#330`, `#331`: harden `PQ_SUPPRESS`, comment stripping, block boundaries, `ast_python` alias scoping/error handling, `--diff` subdirectory path resolution, and baseline fingerprinting (`#347`, `#354`).
  - Add Python backend (`requirements*.in`, `packages.config`, TLS 1.3 disable flags) and KMP/React Native (`libs.versions.toml`, `<trust-anchors>`, `URLSessionDelegate`) rules (`#344`, `#345`).
  - Eliminate `traefik-helm` schema/CRD prose false positives (`#342`), Go algorithm display map / CLI usage false positives (`#348`), and detect Go `rsa.DecryptPKCS1v15` (`#343`), Ruby `OpenSSL::Digest` sign/verify (`#370`), and .NET `ECDiffieHellmanCng`/`ECDiffieHellmanOpenSsl` (`#316`).
  - Tighten `cbom.py` `pqc_ready` checks and lockfile parsing (`#346`).
- **Security & reliability**:
  - Redact cloud keys and URL credentials (`#355`, `#356`, `#371`), harden `.pqcignore`/junctions/dedupe/YAML/Go PQ/AST/`check_report` (`#360`), handle `OSError` in `--*-out` writers (`#351`), and handle report validator help flags (`#350`).
- **Performance, CI & docs**:
  - Trim `references/replacements.md` token cost by 37% (`#353`), fix `pr-guards` false failures and trim Windows `lstat`/comment overhead (`#368`), and polish `README.md` (`#373`).
  - Bump version to `1.0.1` across `pyproject.toml`, `pqc_migration_cli/__init__.py`, `SKILL.md`, `scan_repo.py`, `cbom.py`, and `graph.py`.

## v1.0.0 (2026-12-26)
- **Chat recall & release readiness (`SKILL.md`, `scan_repo.py`)**:
  - Require `V1-chat` summaries to preserve every distinct confirmed category from `pqc-report-full.md` (grouping related files on one line instead of dropping categories), and explicitly call out signing/cosigning keys (`cosign`, `witness`) in Helm values and CI workflows.
  - Extend `codesign` to detect `witness run ... --signer-*` invocations (with positive and negative fixtures).
- **Mobile & React Native support**:
  - Add `Podfile` and `Package.swift` to `MANIFESTS` (`#321`), `references/lang/mobile.md` (`#323`, trimmed `-43%` in `#328`), iOS/RN crypto rules + `tls-pinning` (`#325`), and Android `OkHttp` / `network_security_config.xml` rules (`#327`).
- **CI, performance & version alignment**:
  - Preserve brand-new rule fixture dirs in `pr-guards` and report real unittest failure headers in `tools/check.py` (`#326`).
  - Trim `SKILL.md` overhead (`#324`) and fix `check_report.py` negated/redacted handling (`#322`).
  - Bump `SKILL_VERSION` / `cbom.py` / `graph.py` / `SKILL.md` to `1.0.0` (note: Stage 4 fresh-repo blind benchmark re-run is pending and noted honestly in `RELEASE_NOTES.md`).

## v0.1.0-beta.6 (2026-12-24)
- **Performance & precision (`scan_repo.py`)**:
  - Add zero-backtracking lowercase keyword prefilter (`_RULE_KEYWORDS`) and hoist per-file glob filtering + `ast_python` import, cutting total 6-repo scan time (`5,186` files) from `383.5s` to `~16.7s` single-pass (4 artifacts).
  - Fix Go/Rust TLS precision: suppress Go `(*ecdsa.PublicKey).ECDH()` conversions, Go `tls.VersionTLS1[012]: "TLSv1..."` label maps, struct tags (`TLSMinVersion string`), `ciphers.TLSVersion(...)` wrappers, dynamic `CurvePreferences = append(..., var)` loops, `len(...CurvePreferences)` checks, `MinVersion: x.TLSMinVersion` pass-throughs, Rust enum wire-code match arms, quoted error strings, and CRD YAML `description:` lines; downgrade Go 1.24+ `MinVersion: tls.VersionTLS12` to `INFO`; add block-level `PQ_SUPPRESS`.
  - Parse `package.json` dependency blocks only and skip `[package] name =` / `[workspace]` in `Cargo.toml`.
  - Expand `classify_path()` for `.t` Cram/Perl tests (`#292`), `*_test.rs`, `benches/`, `bogo/`, `test-ca/`, `rustls-test/`, `rustls-provider-test/`, `make/config/pebble/`, `contrib/local-environment/`, `website/`, `manual/`, `*.svg`, and `*.d.ts`.
  - Fix Go `token :=` redaction corruption and `key-files` double-slice redaction (`[content hidden]`).
- **Recall, CBOM, graph & multi-output (`scan_repo.py`, `cbom.py`, `graph.py`, `ast_python.py`)**:
  - Add recall for `aws_lc_rs::{agreement,kem,signature}`, `ring::{agreement,signature}`, `pki.GenerateECPrivateKey`/`GenerateRSAPrivateKey`, `jose` call sites, numeric WebAuthn COSE ID arrays, `INFO` `backup-upload` (including cloud storage SDKs), and Python `Ed25519`/`Ed448`/`X25519`/`X448` `PrivateKey.generate()`.
  - Add simultaneous single-pass `--json-out`, `--cbom-out`, `--graph-out`, `--sarif-out` outputs, capped `skipped_files` (max 50/reason), and `skill_version` (`0.1.0-beta.6`) metadata across `SKILL.md` body, `--json-out`, CBOM, and Graph.
  - `cbom.py`: omit `algorithmProperties` on non-`algorithm` CycloneDX 1.6 assets, split `pqc-present` (`signature` vs `kem`), anchor `PQC_READY_PKGS` matching, drop blanket `golang.org/x/crypto >= 0.31`, expand `CRYPTO_PKG_RX`, deduplicate `go.sum` and `library` components by `purl`, emit top-level `dependencies`, add `yarn.lock`, `pnpm-lock.yaml`, `Pipfile.lock`, and `Gemfile.lock` parsers, and enforce skip-dirs + symlink `commonpath` guards.
  - `graph.py`: version `lib_id`, route `INFO` inventory to `SKIPPED`, stop marking `.github/` as `exposure="external"`, escape `"` in Mermaid edge labels, and skip redundant Python `os.walk` on non-Python repos.
- **Security, tooling & skill guidance**:
  - Eliminate shell injection in `action.yml` and block CGNAT (`100.64.0.0/10`) in `check_tls.py` (`#303`).
  - Extract `references/report-template.md` and slim `SKILL.md` (`#287`); add `tools/check_report.py --full` validator (`#285`); add exposure-aware triage, idempotent key-gen/DR rules, and action-plan table columns (`#284`).
  - Enforce YAML mapping structure for `SKILL.md` `metadata:` in `tools/check.py` (`#296`) with regression tests in `tests/test_frontmatter.py` (`#306`).

## v0.1.0-beta.5 (2026-12-24)
- **Security & TLS probing**:
  - `check_tls.py`: validate resolved IPs via `socket.getaddrinfo` (blocking DNS rebinding to private/loopback/link-local IPs unless `--allow-private` is passed), pin validated IPs for `openssl s_client`, parse full `cert_chain`, add `--origin` edge-vs-origin comparison, probe extra hybrid PQ groups, and warn on P-256 CA certs.
- **Inventory, AST, graph & CI outputs**:
  - `scan_repo.py`: add `--sarif` (SARIF 2.1.0), `--cbom` (`cbom.py`, CycloneDX 1.6 + lockfile extractor), `--graph` (`graph.py`, dependency graph + contextual risk scoring), and `--write-baseline` / `--baseline` / `--diff <base>` PR ratchet mode.
  - `ast_python.py`: stdlib Python `ast` pass to detect aliased crypto imports/calls, suppress docstring false positives, and extract import edges.
  - `tools/check_report.py` & `action.yml`: 7-block report format validator and reusable composite GitHub Action supporting `baseline`, `diff`, and `sarif-file`.
- **Rules & docs**:
  - Expand `rsa-sign` for Go `crypto/x509` signature constants (`#198`), `tls-groups` for `curvePreferences` (`#14`), `classify_path()` for `e2e/` and `__fixtures__/` (`#260`), and `pqc-present` / `PQ_LINE` for 2025–2026 PQ tokens + updated NIST IR 8547 / HQC / `cryptography` 51.0 reference metadata.
  - Update `README.md` and `agent-setup.md` with slash-command workflow and live-tested status for Claude Code (`#254`), Codex CLI (`#255`), and GitHub Copilot (`#256`).

## v0.1.0-beta.4 (2026-12-22)
- **CLI & installer hardening**:
  - `check_tls.py`: accept valid FQDNs with trailing root dot (`#202`) and reject targets with an empty port (`#213`).
  - `scan_repo.py`: accept case-insensitive `--fail-on` severities (`#185`), exclude `pqc-report-full.md` (`#253`), and classify `__mocks__/`, `cypress/`, and `__snapshots__/` paths as `tests` (`#216`, `#246`).
  - `install_commands.py`: reject regular-file blockers in target paths instead of crashing (`#193`).
- **Scanner rules & language coverage**:
  - Add `dsa-keygen` rule for Python, Java, .NET, Node.js, and OpenSSL CLI (`#244`).
  - Expand `ecc-keygen` for PyCryptodome `Crypto.PublicKey.ECC` (`#194`), Ruby `OpenSSL::PKey::EC` (`#191`), Java `KeyPairGenerator` (`Ed25519`/`Ed448`/`EdDSA`) (`#232`) and `ECGenParameterSpec` (`#252`).
  - Expand `kex-ecdh` for Rust `x25519_dalek` (`#190`) and Node.js `crypto.diffieHellman` (`#239`).
  - Expand `rsa-encrypt` for Python `padding.OAEP` (`#214`) and C# `RSAEncryptionPadding` (`#232`).
  - Expand `rsa-sign` for Python `padding.PSS` (`#214`), PyCryptodome `pkcs1_15`/`pss` (`#227`), Go `ecdsa`/`ed25519` `Sign`/`Verify` (`#252`), and skip `ecdsa-sha2` public-key lines (`#214`).
  - Expand `codesign` for `cosign attest` (`#214`), `tls-protocols` for C# `SslProtocols.Tls12` (`#232`) and Rust `rustls::version::TLS12` (`#252`), `old-runtime` for EOL `ruby:2` and `php:7` (`#220`) plus `*.dockerfile` (`#217`), and `crypto-libs` for `k256`, `elliptic`, and `tweetnacl` (`#261`).
- **Docs & CI**:
  - Update `README.md` with live Antigravity status and `--allow-private` (`#195`), a "Why Use" walkthrough (`#258`), and Star History chart (`#237`); bump `actions/checkout` (`#240`) and `actions/setup-python` (`#241`).

## v0.1.0-beta.3 (2026-12-11)
- **Security & CLI hardening**:
  - `check_tls.py`: reject shell metacharacters in `parse_target()` (`#94`) and require `--allow-private` (with warning) for private, loopback, and link-local targets (`#96`).
  - `scan_repo.py`: strip UTF-8 BOM when reading scanned files, `.gitignore`, and `.pqcignore` (`#79`), support `--exclude` trailing-slash directory globs (`#58`), and report skipped files, directories, symlinks, and long lines (`#67`).
- **Scanner rules & accuracy**:
  - Support `.gitignore` `!` negations and nested `.gitignore` files (`#89`).
  - Anchor HAProxy `curves` in `tls-groups` (`#90`), exclude `ssh-rsa AAAA` public-key lines from `rsa-sign` (`#91`), detect Go `crypto/ecdh` (`#81`) and `rsa.VerifyPKCS1v15`/`VerifyPSS` (`#125`), expand `crypto-libs` for Rust/Node/setuptools (`#92`, `#128`), detect `Containerfile` base images (`#124`), match `openssl genpkey -algorithm` case-insensitively (`#112`), detect OpenSSL C TLS version constants (`#149`), strip inline `/* ... */` comments (`#147`), classify `*_test.py`/`*.test.tsx`/`*.spec.tsx`/`*Test.java`/`*Tests.cs` as `tests` (`#48`), and detect `DSA PRIVATE KEY` / `PGP PRIVATE KEY BLOCK` headers (`#148`).
- **Tests, docs & contributor workflow**:
  - Add `tests/test_check_tool.py`, edge-case scanner tests, `120s` timeout handling in `tools/check.py`, YAML issue forms, `last checked` metadata in 3 reference files (`#87`), and `selftest.py` compatibility in installed skill folders (`#145`).
  - Update `agent-setup.md`, `SECURITY.md`, and `scan_repo.py --full` Markdown code-span fencing (`#150`).

## v0.1.0-beta.2 (2026-12-08)
- Added `schema_version: 1` to `scan_repo.py --json` output (additive; all existing keys unchanged).
- Added contributor gate (`tools/check.py`), `unittest` suite (`tests/`), golden snapshots (`tests/golden/`), and CI workflow (`.github/workflows/check.yml`).

## v0.1.0-beta.1 (2026-12-06)
- Initial beta pre-release (`pqc-migration.skill` and `pqc-migration-claude-ai.skill`).
