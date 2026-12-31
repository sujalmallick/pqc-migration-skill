# Node.js / TypeScript PQC Reference

- **APIs to grep:** `node:tls` / `https.createServer` / `https.Agent` (`ecdhCurve`, `minVersion`, `maxVersion`, `secureOptions`), `node:crypto` (`generateKeyPair*`, `publicEncrypt`, `privateDecrypt`, `diffieHellman`, `createECDH`, `createSign`, `createVerify`), `jsonwebtoken`, `jose`, `node-forge`, `openpgp`, `@simplewebauthn/*`, `ssh2`, `undici`.
- **High-signal false-negative traps:**
  - *Config overrides & TLS 1.3 disable:* `maxVersion: 'TLSv1.2'`, `secureProtocol: 'TLSv1_2_method'`, `ecdhCurve: 'P-256'` or `'X25519'` (overrides OpenSSL 3.5+ hybrid default), `secureOptions: crypto.constants.SSL_OP_NO_TLSv1_3`, `NODE_OPTIONS=--tls-max-v1.2`, `OPENSSL_CONF` group pins, custom `https.Agent`/`undici`/`axios` TLS options.
  - *Key wrapping / encryption:* `publicEncrypt`/`privateDecrypt` (`RSA_PKCS1_OAEP_PADDING`, `RSA_PKCS1_PADDING`), `diffieHellman`/`createECDH`, `jose` JWE (`RSA-OAEP*`, `ECDH-ES*`), `openpgp`, `node-forge` RSA, `web-push` (ECDH P-256), AWS/GCP KMS RSA decrypt/encrypt.
  - *Signing / attestation / internal CA:* `jsonwebtoken`/`jose` JWS (`RS*`/`ES*`/`PS*`/`EdDSA`), `@sigstore/*`/`cosign` npm provenance, `@simplewebauthn/*` COSE algorithms, `ssh2` host/user keys and KEX, SAML (`xml-crypto`, `samlify`, `passport-saml`), `selfsigned`/`node-forge` internal CA roots.
- **Quantum-vulnerable vs safe:**
  - *Do now:* `ecdhCurve` pinned classical or `maxVersion: 'TLSv1.2'` / `SSL_OP_NO_TLSv1_3`, `publicEncrypt` (RSA-OAEP), ECDH/DH key agreement, `jose` JWE (`RSA-OAEP*`/`ECDH-ES*`), `openpgp`/`web-push` encryption.
  - *Plan / Flexible:* `jsonwebtoken`/`jose` `RS*`/`ES*`/`PS*`/`EdDSA` JWS, WebAuthn COSE keys, SAML signing, `ssh2` keys, internal CA roots.
  - *Safe (Skip):* `createCipheriv('aes-256-gcm', ...)`, `HS256`/`HS384`/`HS512` JWTs, `createHmac`, `bcrypt`/`argon2`/`scrypt`/`pbkdf2`, `crypto.randomBytes`, `sha256` checksums.
- **Replacements:**
  - TLS KEX: Node.js linked against OpenSSL 3.5+ (last checked: 2026-12-11, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0; verify `node -p process.versions.openssl`) supports `X25519MLKEM768`; remove classical `ecdhCurve` pins and allow TLS 1.3.
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): check `node:crypto` / `liboqs` bindings / `@noble/post-quantum` (verify exact Node version and audited package status).
