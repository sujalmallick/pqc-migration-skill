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
