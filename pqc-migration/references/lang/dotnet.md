# .NET / C# PQC Reference

- **APIs to grep:** `System.Net.Security.SslStream`, `SslProtocols`, `ServicePointManager.SecurityProtocol`, `System.Security.Cryptography` (`RSA`, `ECDsa`, `ECDiffieHellman`, `X509Certificate2`, `CertificateRequest`, `EnvelopedCms`), `Microsoft.IdentityModel.Tokens`, `jose-jwt`, `BouncyCastle.Cryptography`.
- **High-signal false-negative traps:**
  - *Config overrides & TLS 1.3 disable:* `ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12`, `EnabledSslProtocols = SslProtocols.Tls12`, Kestrel `ConfigureHttpsDefaults(o => o.SslProtocols = SslProtocols.Tls12)`, Windows Schannel registry `TLS 1.3\Enabled=0`, Linux `OPENSSL_CONF` group pins or restrictive `CipherSuitesPolicy`.
  - *Key wrapping / encryption:* `RSA.Encrypt`/`Decrypt` (`OaepSHA256`/`Pkcs1`), `ECDiffieHellman.DeriveKeyMaterial`, `EnvelopedCms` (`System.Security.Cryptography.Pkcs`), `jose-jwt` JWE (`RSA-OAEP*`, `ECDH-ES*`), `DataProtection` with `ProtectKeysWithCertificate` (RSA wrapping), BouncyCastle PGP/RSA.
  - *Signing / attestation / internal CA:* `Microsoft.IdentityModel.Tokens` / `System.IdentityModel.Tokens.Jwt` (`RS*`/`ES*`/`PS*`/`EdDSA`), `CertificateRequest` with `BasicConstraintsExtension(certificateAuthority: true)` (internal CA roots), `signtool`/`dotnet nuget sign` code signing, `SignedXml` (SAML/XMLDSig), `SSH.NET` (`Renci.SshNet`).
- **Quantum-vulnerable vs safe:**
  - *Do now:* `SslProtocols.Tls12` pinned without `Tls13`, `ECDiffieHellman` key agreement, `RSA.Encrypt`/`EnvelopedCms`/JWE asymmetric encryption or key wrapping.
  - *Plan / Flexible:* `RSA.SignData`, `ECDsa.SignData`, internal CA/X.509 cert creation, Authenticode/NuGet signing, SAML/XMLDSig, asymmetric JWT signing (`RS256`, `ES256`).
  - *Safe (Skip):* `AesGcm` (256-bit), `HMACSHA256`, `SHA256`, `Rfc2898DeriveBytes`/Argon2, `HS256` JWTs, default symmetric `DataProtection` (when not using `ProtectKeysWithCertificate`).
- **Replacements:**
  - TLS KEX: .NET relies on OS TLS (Windows Schannel / Linux OpenSSL 3.5+, verify OS support for `X25519MLKEM768`); avoid pinning `SslProtocols.Tls12` only.
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): .NET 10+ `MLKem`, `MLDsa`, `SlhDsa` in `System.Security.Cryptography` (last checked: 2026-12-08, source: https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries; verify exact SDK/OS support).
