# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `pqc-migration` scripts (`scan_repo.py`, `check_tls.py`, `install_commands.py`, `selftest.py`) or command templates, **please report it privately** instead of opening a public GitHub issue.

- **GitHub**: Open a private Security Advisory on the repository (**Security → Advisories → Report a vulnerability**).

Include:
1. A clear description of the issue (e.g., command injection, path traversal, unsafe TLS/subprocess handling).
2. Steps to reproduce or a minimal proof of concept.
3. Affected file(s) and environment (OS, Python version, OpenSSL version).

We will acknowledge receipt and work on a fix before public disclosure.

## Scanning Untrusted Repositories & Limitations

- **`.pqcignore` trust boundary**: A `.pqcignore` file inside a scanned repository can suppress or hide findings. When running `scan_repo.py` in CI or on untrusted repositories, pass `--ignore-file <trusted-path>` pointing to a policy file outside the target repository.
- **Scope & status**: This project is **beta** software. Scanner and TLS check outputs are informational triage aids and do **not** constitute a security certification, compliance attestation, or cryptographic audit.
