# Go PQC Reference

- **APIs to grep:** `crypto/tls` (`Config`, `MinVersion`, `MaxVersion`, `CurvePreferences`), `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519`, `crypto/x509`, `golang.org/x/crypto/nacl/box`, `golang.org/x/crypto/ssh`, `filippo.io/age`, `circl/hpke`, `go-jose`, `golang-jwt/jwt`.
- **High-signal false-negative traps:**
  - *Config overrides & TLS 1.3 disable:* `GODEBUG=tls13=0`, `GODEBUG=tlsmlkem=0` (turns off Go 1.24+ hybrid PQ), `MaxVersion: tls.VersionTLS12`, and custom `CurvePreferences` omitting `tls.X25519MLKEM768` (e.g., pinning `CurveP256`/`X25519`). Note: `CipherSuites` only affects TLS 1.2 in Go `crypto/tls`.
  - *Key wrapping / encryption:* `rsa.EncryptOAEP`/`PKCS1v15`, `ecdh.Curve.ECDH`, `nacl/box`, `filippo.io/age` (`X25519Recipient`; check hybrid recipient support, `(verify)`), classical `hpke` (`DHKEM(X25519)`).
  - *Signing / attestation / internal CA:* `sigstore/cosign`, `in-toto/witness`, `ProtonMail/go-crypto/openpgp`, `x509.CreateCertificate` with `IsCA: true` (internal CA roots), `golang.org/x/crypto/ssh` `KeyExchanges` pinning classical curves without `mlkem768x25519-sha256`, `go-jose`/`golang-jwt/jwt` (`RS*`/`ES*`/`PS*`/`EdDSA`), SAML/XMLDSig.
- **Quantum-vulnerable vs safe:**
  - *Do now:* TLS 1.2-only / `tlsmlkem=0` / classical `CurvePreferences` overrides, RSA/ECDH/NaCl encryption or key wrapping, classical SSH KEX, classical HPKE.
  - *Plan / Flexible:* `rsa.Sign*`, `ecdsa.Sign*`, `ed25519.Sign`, X.509/internal CA roots, release/attestation signing (`cosign`, `witness`), `go-jose`/`golang-jwt` asymmetric JWS (`kid`/`alg`).
  - *Safe (Skip):* `MinVersion: tls.VersionTLS12` alone (still negotiates TLS 1.3 + PQ on Go 1.24+), `ciphers.TLSVersion(...)` config parsers, `crypto/aes` (AES-256-GCM), `chacha20poly1305`, `sha256`/`512`, `hmac`, `hkdf`, `argon2`/`bcrypt`/`scrypt`, `*_test.go` fixtures.
- **Replacements:**
  - TLS KEX: Go 1.24+ (last checked: 2026-12-08, source: https://go.dev/doc/go1.24) enables hybrid `X25519MLKEM768` by default in TLS 1.3; remove classical `CurvePreferences` overrides (or list `tls.X25519MLKEM768` first) and clear `tlsmlkem=0`.
  - App KEM / HPKE: Go 1.24+ `crypto/mlkem` (last checked: 2026-12-08, source: https://go.dev/doc/go1.24); Go 1.26+ `crypto/hpke` (last checked: 2026-12-08, source: https://go.dev/doc/go1.26) / `circl` (verify exact hybrid KEM API in `go.mod`).
  - Signatures: Go 1.27+ `crypto/mldsa` (verify); `SLH-DSA` via third-party (verify); keep JOSE/JWT agile (`kid`/`alg`) until ecosystem `ML-DSA` support lands.
