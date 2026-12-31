# Contributing to pqc-migration-skill

Thank you for contributing. Please follow this workflow:

1. **Fork and branch:** Fork the repo and branch from `develop` — open all contributor pull requests against `develop` (never push directly to `develop` or `main`; `develop` is merged into `main` for releases).
2. **Run local checks:** Run `python tools/check.py` (or `python3 tools/check.py`) locally and fix all failures before pushing.
   - Optional pre-push hook: `python tools/install_hooks.py` installs a hook that runs `python tools/check.py --fast`.
3. **Add tests:** Every new scanner rule requires a `RULES` entry plus both `tests/fixtures/rules/<id>/pos/*` and `tests/fixtures/rules/<id>/neg/*` fixtures.
4. **Format or schema changes:** If output format or JSON schema changes, run `python tools/check.py --update-golden`, explain why in the PR, and add a `CHANGELOG.md` entry.
5. **Open the PR:** Fill out `.github/pull_request_template.md` completely.

## Review & Engineering Rules

- **Passing checks does not mean approval:** Maintainers review the full diff (including tests and Markdown) and benchmark any change to `RULES` or `SKILL.md` themselves — **do not submit benchmark numbers**.
- **AI-assisted PRs:** Must be disclosed in the PR template and include the local `python tools/check.py` output.
- **Technical constraints:** Python 3.8+ standard library only (no third-party runtime or gate dependencies), no custom cryptography, and no unverified version claims (`last checked: unverified` or `last checked: <YYYY-MM-DD>, source: <URL>`).
- **Windows & WSL:** Scripts and tests must pass on Windows, macOS, and Linux/WSL. On Windows without OpenSSL 3.5+, live TLS handshake tests skip; on WSL/Linux with OpenSSL 3.5+ on `PATH`, `selftest.py` runs the live `s_server` suite.

## Claiming Issues & Winter of Code Social (WOCS) 2026

- **Claim an issue:** Comment `/claim` (or `/assign`) on an unassigned issue. Contributors can hold at most **3 open issues** and **3 open PRs** at a time (enforced automatically by `.github/workflows/issue-limit.yml` and `.github/workflows/pr-limit.yml`).
- **WOCS eligibility:** Register at https://woc.codesocial.tech and pick issues labeled `wocs`. Every eligible PR must carry `wocs` plus one difficulty label (`level 1`, `level 2`, or `level 3`) **before** it is merged.
- **Setup requirements:** Python 3.8+ (stdlib only — no `pip install` needed to run the scanner or tests). On Windows, use `python`; on macOS/Linux, use `python3`. Run `python tools/check.py` and `python pqc-migration/scripts/selftest.py` locally.

## AI Policy

**AI-assisted contributions are allowed with disclosure and verification:**
- Disclose AI usage in `.github/pull_request_template.md`.
- Run `python tools/check.py` locally and paste the final summary line in your PR.
- You are expected to understand, test, and explain every change in your PR. Unverified, copy-pasted, or fabricated claims/citations will not be merged.
