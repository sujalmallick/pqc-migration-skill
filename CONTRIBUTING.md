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
