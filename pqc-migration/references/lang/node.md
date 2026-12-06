# Node.js / TypeScript PQC Reference

- **APIs to grep:** `node:tls` / `https.createServer` (`ecdhCurve`, `minVersion`, `maxVersion`), `node:crypto` (`generateKeyPair*`, `publicEncrypt`, `privateDecrypt`, `diffieHellman`, `createSign`, `createVerify`), `jsonwebtoken`, `jose`, `@simplewebauthn/*`, `ssh2`.
- **Quantum-vulnerable vs safe:**
  - *Vulnerable (Do now):* `ecdhCurve` pinned to `P-256`/`X25519` or `maxVersion: 'TLSv1.2'`, `publicEncrypt` (RSA-OAEP), `diffieHellman` / ECDH key agreement, `jose` JWE with `RSA-OAEP*` / `ECDH-ES*`.
  - *Vulnerable (Plan/Flexible):* `jsonwebtoken` / `jose` `RS*`/`ES*`/`PS*`/`EdDSA` JWS, WebAuthn COSE algorithms, `ssh2` host/user keys.
  - *Safe (Ignore):* `createCipheriv('aes-256-gcm', ...)`, `HS256` JWTs, `createHmac('sha256', ...)`, `bcrypt`/`argon2`/`scrypt`.
- **Replacements:**
  - TLS KEX: Node.js linked against OpenSSL 3.5+ (verify Node release/OpenSSL build version) supports `X25519MLKEM768`; remove classical `ecdhCurve` pins and allow TLS 1.3.
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): check `node:crypto` / `liboqs` bindings / `@noble/post-quantum` (verify exact Node version and audited package status).
