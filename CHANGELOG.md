# Changelog

## Unreleased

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
