# Java / JVM PQC Reference

- **APIs to grep:** `javax.net.ssl` (`SSLContext`, `SSLParameters`, `setEnabledProtocols`, `setNamedGroups`), `java.security` (`KeyPairGenerator`, `KeyAgreement`, `Signature`, `KeyStore`), `javax.crypto.Cipher` (`RSA/ECB/*`, `WRAP_MODE`), `BouncyCastle` (`BCPQC`), `nimbus-jose-jwt`, `jjwt`, `auth0/java-jwt`, Netty `SslContextBuilder`.
- **High-signal false-negative traps:**
  - *Config overrides & TLS 1.3 disable:* `-Djdk.tls.client.protocols=TLSv1.2`, `-Djdk.tls.server.protocols=TLSv1.2`, `-Djdk.tls.namedGroups=x25519,secp256r1` (strips hybrid groups), `jdk.tls.disabledAlgorithms` in `java.security`, `SSLParameters.setProtocols(new String[]{"TLSv1.2"})`, Netty `SslContextBuilder.protocols("TLSv1.2")`, Spring `server.ssl.enabled-protocols=TLSv1.2`, OkHttp `ConnectionSpec` dropping TLS 1.3.
  - *Key wrapping / encryption:* `Cipher.getInstance("RSA/ECB/OAEP*")` / `PKCS1Padding`, `Cipher.WRAP_MODE` with RSA, `KeyAgreement.getInstance("ECDH"|"XDH"|"DH")`, `nimbus-jose-jwt` JWE (`RSA-OAEP*`, `ECDH-ES*`), BouncyCastle CMS/OpenPGP (`PGPEncryptedDataGenerator`), XML Encryption (`xmlsec`).
  - *Signing / attestation / internal CA:* `jjwt`/`nimbus-jose-jwt`/`auth0/java-jwt` (`RS*`/`ES*`/`PS*`/`EdDSA`), `jarsigner`, BouncyCastle `JcaX509v3CertificateBuilder` (internal CA roots), SAML (`OpenSAML`), `JSch`/`MINA SSHD` host keys and KEX, `PKCS12`/`JKS` keystores.
- **Quantum-vulnerable vs safe:**
  - *Do now:* `TLSv1.2`-only configs or `jdk.tls.namedGroups` without ML-KEM, `KeyAgreement` (`ECDH`, `X25519`, `DH`), RSA `Cipher` encryption/key wrapping, JWE/CMS/PGP asymmetric encryption.
  - *Plan / Flexible:* `Signature.getInstance("SHA256withRSA" | "SHA256withECDSA" | "Ed25519")`, internal CA/X.509 issuance, `jarsigner`, SAML, asymmetric JWTs.
  - *Safe (Skip):* `AES/GCM/NoPadding` (256-bit), `HmacSHA256`, `SHA-256`/`512`, `PBKDF2`/`BCrypt`/`Argon2`, `HS256` JWTs.
- **Replacements:**
  - TLS KEX: Java 24+ JCA includes ML-KEM/ML-DSA APIs (last checked: 2026-12-08, source: https://openjdk.org/jeps/496, https://openjdk.org/jeps/497); verify JDK version and JSSE hybrid `X25519MLKEM768` enablement, or verify BouncyCastle JSSE/OpenSSL provider.
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): JDK 24+ `KEM` / `KeyPairGenerator.getInstance("ML-KEM" | "ML-DSA")` (last checked: 2026-12-08, source: https://openjdk.org/jeps/496, https://openjdk.org/jeps/497) or BouncyCastle (`bcprov`, verify version).
