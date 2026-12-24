# Changelog

## Unreleased
- `check_tls.py`: parse full certificate chain (`cert_chain` for leaf + intermediates) and add `--origin` to compare edge vs. origin TLS capabilities with shared SSRF/DNS-rebinding validation.
- `tools/check_report.py` & `action.yml`: add 7-block report format validator (with good/bad fixtures) and reusable composite GitHub Action (`action.yml`) supporting SARIF upload.
- `graph.py` / `scan_repo.py`: add `--graph` (`--graph-format json|mermaid`) cryptographic dependency graph builder and contextual risk scoring (`exposure`, `urgency`, `bucket`, `risk_score`).
- `ast_python.py` / `scan_repo.py`: add stdlib Python `ast` pass to detect aliased crypto imports/calls, suppress docstring false positives, and extract Python import edges (with `SyntaxError` regex fallback).
- `scan_repo.py`: add `curvePreferences` to `tls-groups` for Traefik `TLSOption` and Helm `.tpl` templates (`#14`).
- `scan_repo.py` / `cbom.py`: add `--cbom` output mode generating CycloneDX 1.6 CBOM JSON with crypto-asset inventory and offline lockfile dependency-version extraction (`package-lock.json`, `Cargo.lock`, `go.sum`, `uv.lock`, `poetry.lock`, `composer.lock`).
- `check_tls.py`: validate resolved IP addresses via `socket.getaddrinfo` (blocking DNS rebinding to private/loopback/link-local IPs unless `--allow-private` is passed) and pin the validated IP when invoking `openssl s_client`.
- `scan_repo.py`: add `--sarif` output mode (SARIF 2.1.0 JSON for GitHub Code Scanning).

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
