# Mobile / React Native PQC Reference (RN, Expo, iOS, Android)

- **APIs / files to grep:**
  - *RN / Expo:* `react-native-quick-crypto`, `react-native-rsa-native`, `react-native-ssl-pinning`, `react-native-keychain`, `expo-crypto`, `expo-secure-store`, `package.json`.
  - *iOS:* `URLSession`, `Network.framework`, `CryptoKit` (`P256`/`Curve25519`/`MLKEM*`/`MLDSA*`), `SecureEnclave`, `SecKeyCreate*`, `TrustKit`, `Podfile`, `Package.swift`.
  - *Android:* `OkHttp` (`CertificatePinner`, `ConnectionSpec`), `network_security_config.xml` (`<pin-set>`, `<trust-anchors>`), `Conscrypt`, `jdk.tls.namedGroups`, `build.gradle*`, `libs.versions.toml`.
  - *KMP:* `commonMain`/`androidMain`/`iosMain` `Ktor` engines (`OkHttp`, `Darwin`, `CIO`), `dev.whyoleg.cryptography` (`cryptography-kotlin`), `libs.versions.toml`.
- **Quantum-vulnerable vs safe:**
  - *Do now (Pinning):* Hardcoded intermediate/root pins (`CertificatePinner`, `<pin-set>`, `TrustKit`, `react-native-ssl-pinning`). Windows (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) plan to reject P-256 CA chains (`last checked: 2026-12-26, source: https://blog.cloudflare.com/`); P-256 intermediate pins can break un-updated apps.
  - *Do now (HNDL):* TLS 1.2-only `ConnectionSpec`, app-layer RSA/ECDH encryption (`SecKeyCreateEncryptedData`, `react-native-rsa-native`).
  - *Plan / Flexible:* Device signing (`P256`/`Ed25519`/`SecKeyCreateRandomKey`), JWTs — keep configurable; plan `ML-DSA-65` for long-lived sigs.
  - *Safe (Ignore):* `AES-256-GCM`, `SHA-256`, `bcrypt`/`argon2`, OS keystore/keychain wrapping symmetric keys.
- **Platform TLS & replacements:**
  - *iOS:* `URLSession` / `Network.framework` offer `X25519MLKEM768` by default; `CryptoKit` / `SecureEnclave` add `MLKEM768`/`1024`, `XWingMLKEM768X25519`, `MLDSA65`/`87` (verify min iOS version; `last checked: 2026-12-26, source: https://developer.apple.com/documentation/cryptokit`).
  - *Android:* WebView/Chrome offer `X25519MLKEM768` by default; app sockets (`OkHttp`/system `Conscrypt`) may not. Test `jdk.tls.namedGroups=X25519MLKEM768,...` or bundled `conscrypt-android` behind a feature flag (verify version/`minSdk`; `last checked: 2026-12-26, source: https://github.com/google/conscrypt`).
  - *RN / Hermes:* Skip pure-JS lattice crypto; use native JSI `react-native-quick-crypto` (Nitro + OpenSSL; requires Expo Dev Builds, not Expo Go; verify version; `last checked: 2026-12-26, source: https://github.com/margelo/react-native-quick-crypto`). Watch larger PQ payloads (`ML-DSA-65` > 3 KB, `ML-KEM-768` ~1 KB) and p95 handshake time.
  - *KMP:* `iosMain` Ktor `Darwin` engine inherits `URLSession` default `X25519MLKEM768`; `androidMain` Ktor `OkHttp` inherits system `Conscrypt` asymmetry; check `CIO` engine TLS 1.3 group support directly (`verify`).
- **NOT CHECKED:** End-user OS/`Conscrypt` versions, closed-source third-party SDK pinning, and live API TLS (`check_tls.py <host>` with OpenSSL 3.5+).
