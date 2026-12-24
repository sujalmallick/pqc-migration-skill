# Changelog

## Unreleased
- `cbom.py` / `graph.py`: reuse `scan_repo.SKIP_DIRS` as the single shared skip set, so `--cbom` and `--graph` no longer walk build outputs and caches (`dist`, `build`, `.pytest_cache`, ...) that the scanner itself skips (#302).
- **Recall, multi-output & metadata (`scan_repo.py`, `cbom.py`, `graph.py`)**: keep rule ID `rsa-sign` non-breaking while updating its description for asymmetric signing, add `skill_version` (`0.1.0-beta.6-dev`) metadata to `SKILL.md` / `--json-out` / CBOM / Graph outputs, and add `--json-out`, `--cbom-out`, `--graph-out`, `--sarif-out` single-pass outputs plus capped `skipped_files`.
- **Recall & precision (`scan_repo.py`, `cbom.py`, `graph.py`)**: add `_RULE_KEYWORDS` prefilter (3.7x+ speedup), Go/Rust TLS precision fixes, structured `package.json`/`Cargo.toml` manifest parsing, expanded `classify_path()`, `aws_lc_rs`/`ring`/`jose`/`pki.Generate*` recall, CBOM schema/primitive/dedup fixes, and graph/redaction/AST fixes (`#288`, `#293`, `#294`, `#295`).
- `scan_repo.py`, `SKILL.md`, `agent-setup.md`, `replacements.md`: add `INFO` `backup-upload` lead rule for outbound backup/storage uploads (`pg_dump`, `mysqldump`, `mongodump`, `azcopy`, `aws s3`, `az storage blob upload`, `gsutil`, `rclone`, `restic`, `borg`), fix contradictory `disable-model-invocation: true` wording in `agent-setup.md`, separate trailing prose from `$ARGUMENTS`/`{{args}}` in `pqc-scan`, and add exposure-aware triage, idempotent key-gen/DR rules, and `pqc-report-full.md` action-plan table columns.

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
