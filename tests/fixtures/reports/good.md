**VERDICT**
5 findings in `pqc-report-full.md`; 3 HIGH TLS items need attention first.

**DO NOW**
- `nginx.conf:1-2` — Enable TLS 1.3 and `X25519MLKEM768` before `X25519` (`ssl_protocols TLSv1.3;`).

**PLAN LATER**
- `app.go:3` — Inventory `rsa.GenerateKey` usage and plan ML-DSA migration for long-lived keys.

**KEEP FLEXIBLE**
- `jwt.js:1` — Short-lived `RS256` JWTs; keep signing algorithm configurable.

**SKIPPED**
- `safe.py` — Symmetric AES-256-GCM; unaffected by Shor's algorithm.

**VERIFY**
- Run `python pqc-migration/scripts/check_tls.py https://example.com:443` after Nginx reload.

**NOT CHECKED**
- Live TLS endpoint was not probed (no target hostname provided).
