# Contributing

Thank you for contributing to `pqc-migration`.

## Running self-tests

Run the self-test suite before and after any change:

```bash
python pqc-migration/scripts/selftest.py    # Windows
python3 pqc-migration/scripts/selftest.py   # macOS / Linux / WSL
```

Confirm the output ends with `All self-tests passed.`

## Adding or updating a scanner rule

1. Add one entry to `RULES` in `pqc-migration/scripts/scan_repo.py`.
2. Add **both** a positive test case (must match the new rule) and a negative test case (must not false-positive) in `pqc-migration/scripts/selftest.py`.
3. Re-run `selftest.py` and verify there are no regressions on pinned benchmark repositories (`recall_check.py`).

## Benchmark discipline

- **No tuning on benchmark repos**: Never tune scanner rules or thresholds to fit existing benchmark repositories. Rules must be motivated by general cryptographic patterns and verified with synthetic `selftest.py` cases.
- **New benchmark repos**: Write and freeze the ground-truth expectations **before** running the scanner, and pin the repository to an explicit commit SHA.

## Engineering rules

- **Python 3.8+ standard library only**: Do not add third-party dependencies. Everything must work on Windows, macOS, and Linux.
- **No custom cryptography**: Never implement custom cryptographic primitives or protocols. Recommend only maintained standard libraries and tools (OpenSSL 3.5+, Go `crypto/mlkem`, BoringSSL/AWS-LC, Bouncy Castle, liboqs).
- **Accurate claims**: Never label a system "quantum-safe" unless both key exchange and signatures/certificates are post-quantum. Link a primary source and check date for any PQ ecosystem support claim.

## Pull request & release workflow

1. **One fix per branch**: Branch from an up-to-date `main` (`git switch -c <type>/<short-name> main`) and link any public issue with `Closes #N`.
2. **Test-first bug fixes**: Add a regression test in `pqc-migration/scripts/selftest.py` that fails before the fix and passes after, and run `selftest.py` locally on Windows and Linux/WSL.
3. **CI checks**: All 4 matrix jobs (`ubuntu-22.04` Python `3.8`, `ubuntu-latest` Python `3.12`, `windows-latest` Python `3.8`, `windows-latest` Python `3.12`) must pass before squash-merging into `main`.
4. **Security issues**: Do **not** open public issues or include exploit details for security vulnerabilities — follow [SECURITY.md](SECURITY.md) (GitHub private vulnerability reporting).
5. **Release packages**: `.skill` archives are untracked in git (`.gitignore`) and rebuilt once at release time only, with SHA-256 hashes updated in `README.md` and `RELEASE_NOTES.md`.
