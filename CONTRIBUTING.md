# Contributing to pqc-migration

Thank you for contributing to `pqc-migration`.

## Branch workflow

Please open pull requests against:

```
main
```

Never push directly to `main` or use `--force`.

## Recommended branch names

```
fix/inline-comment-tls-protocols
fix/sec-leading-dash-host
docs/contributing-guidelines
test/pqcignore-scope
chore/beta-docs-ci-templates
```

## Pull request checklist

Before opening a PR, please check:

* [ ] The change has a clear purpose (one fix or topic per PR; link public issues with `Closes #N`)
* [ ] Regression tests were added in `pqc-migration/scripts/selftest.py` (failing before the fix, passing after)
* [ ] All 4 CI matrix jobs (`ubuntu-22.04` 3.8, `ubuntu-latest` 3.12, `windows-latest` 3.8, `windows-latest` 3.12) pass
* [ ] Documentation was updated for user-facing changes
* [ ] `README.md` and `RELEASE_NOTES.md` were updated if public behavior or release metadata changed
* [ ] Benchmark numbers were not changed without fresh benchmark data
* [ ] No new dependency was added (Python 3.8+ standard library only)
* [ ] No secrets, private keys, or exploit details for unpatched security issues are included

## Local commands

```bash
python pqc-migration/scripts/selftest.py    # Windows
python3 pqc-migration/scripts/selftest.py   # macOS / Linux / WSL
```

Confirm the output ends with `All self-tests passed.` On WSL/Linux with OpenSSL 3.5+ on `PATH`, the 4 live `s_server` PQ handshake tests also run.

## Contributor credit

Contributors are credited in:

* the original PR
* `RELEASE_NOTES.md`
* GitHub release notes

When a PR is squashed, preserve contributor credit in the commit message when applicable:

```
Co-authored-by: Name <email@example.com>
```

## Adding or updating a scanner rule

1. Add one entry to `RULES` in `pqc-migration/scripts/scan_repo.py` (keep regexes bounded to prevent ReDoS).
2. Add **both** a positive test case (must match the new rule) and a negative test case (must not false-positive) in `pqc-migration/scripts/selftest.py`.
3. Re-run `selftest.py` and verify there are no regressions on pinned benchmark repositories.

## Benchmark discipline

- **No tuning on benchmark repos**: Never tune scanner rules or thresholds to fit existing benchmark repositories. Rules must be motivated by general cryptographic patterns and verified with synthetic `selftest.py` cases.
- **New benchmark repos**: Write and freeze the ground-truth expectations **before** running the scanner, and pin the repository to an explicit commit SHA.

## Engineering rules

- **Python 3.8+ standard library only**: Do not add third-party dependencies. Everything must work on Windows, macOS, and Linux.
- **No custom cryptography**: Never implement custom cryptographic primitives or protocols. Recommend only maintained standard libraries and tools (OpenSSL 3.5+, Go `crypto/mlkem`, BoringSSL/AWS-LC, Bouncy Castle, liboqs).
- **Accurate claims**: Never label a system "quantum-safe" unless both key exchange and signatures/certificates are post-quantum. Link a primary source and check date for any PQ ecosystem support claim.
- **Security issues**: Do **not** file public issues for security vulnerabilities — report privately via [SECURITY.md](SECURITY.md).
- **Release packages**: `.skill` archives are untracked in git (`.gitignore`) and rebuilt once at release time only, with SHA-256 hashes updated in `README.md` and `RELEASE_NOTES.md`.

## Commit format

```
type(scope): short description (under 72 chars)

Types: feat / fix / docs / test / chore / refactor / perf
Scopes: scanner / tls / cli / skill / ci / docs / test / security
```
