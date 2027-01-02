#!/usr/bin/env python3
"""Scan a repository for quantum-vulnerable cryptography (RSA, ECC, DH).

Heuristic, regex-based, stdlib only. Findings are LEADS for review, not proof.

Usage:
    python scan_repo.py <repo_path> [--json] [--full] [--max-per-rule N]
                        [--fail-on LEVEL] [--exclude GLOB ...]
                        [--ignore-file PATH]

Severity reflects "harvest now, decrypt later" (HNDL) risk:
    HIGH   - key exchange / encryption: recorded traffic or data can be broken later
    MEDIUM - signatures / certs: only breakable once a quantum computer exists
    LOW    - config or library hints worth checking
    INFO   - context (key files, crypto libraries, PQC already present, or downweighted)
"""
import argparse
import csv
import io
import fnmatch
import hashlib
import json
import os
import re
import subprocess  # allowlist: runs local git diff for --diff PR-only scanning
import sys
from collections import defaultdict

from scan_paths import LOCKFILE_NAMES, MANIFEST_DEP_NAMES, SKIP_DIRS

SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "go.sum", "Cargo.lock", "composer.lock", "Gemfile.lock", "uv.lock",
    "pqc-report-full.md",
    "bun.lock", "Podfile.lock", "Package.resolved", "pubspec.lock", "mix.lock",
    "packages.lock.json", "gradle.lockfile",
}
MAX_BYTES = 1_000_000
MAX_LINE_LEN = 2000
MAX_BASELINE_BYTES = 5_000_000
MAX_PQCIGNORE_BYTES = 1_000_000
MAX_SKIPPED_FILES_PER_REASON = 50
SKILL_VERSION = "1.1.0"
_VALID_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@^~:-]+$")
SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

MANIFESTS = ["package.json", "requirements*.txt", "requirements*.in", "pyproject.toml", "Pipfile",
             "setup.py", "setup.cfg",
             "go.mod", "pom.xml", "build.gradle*", "libs.versions.toml", "Cargo.toml", "Gemfile",
             "composer.json", "*.csproj", "Directory.Packages.props", "packages.config",
             "Podfile", "Package.swift"]
DOCKER_FILES = ["Dockerfile*", "*.dockerfile", "Containerfile*", "docker-compose*.yml", "docker-compose*.yaml"]

# (id, category, severity, regex, note, optional filename globs)
RULES = [
    # ---- Key exchange (HNDL: highest priority) ----
    ("kex-ecdh", "key-exchange", "HIGH",
     r"(\b(?:createECDH|createDiffieHellman|ECDiffieHellman(?:Cng|OpenSsl)?|X25519|x25519|x25519_dalek|dh\.generate_parameters|KeyAgreement\.getInstance)\b|(?<!\.)\bECDH\b|crypto/ecdh|\becdh\.(?:P256|P384|P521)\(\)|\bcrypto\.diffieHellman\b|aws_lc_rs::agreement|ring::agreement|(?:P256|P384|P521|Curve25519)\.KeyAgreement\b|\bopenssl\s+dhparam\b|\bffdhe(?:2048|3072|4096|6144|8192)\b)",
     "Classical key agreement. Use a hybrid (X25519MLKEM768) or ML-KEM instead.", None),
    ("tls-groups", "key-exchange", "HIGH",
     r"(ssl_ecdh_curve|\bssl_dhparam\b|ssl_conf_command\s+Groups|SSLOpenSSLConfCmd\s+Groups|ecdhCurve|ecdh_curves|CurvePreferences|curvePreferences|supported_groups|^\s*curves\s+[A-Za-z0-9:_-]+|\bcurves\s+(?:X25519|P-256|P-384|P-521|prime256v1|secp\d+r\d|ffdhe\d+|X448)\b)",
     "TLS group/curve config. Make sure X25519MLKEM768 is listed first (needs TLS 1.3 + OpenSSL 3.5+/BoringSSL/Go 1.24+).", None),
    ("tls-protocols", "key-exchange", "HIGH",
     r"(ssl_protocols[^;\n]*|(min_?version|MinVersion|tls_minimum_protocol_version|minProtocolVersion|ssl-min-ver)[^\n]*TLS[^\n]*|MaxVersion\s*[:=]\s*[^\n]*(?:VersionTLS1[012]\b|TLSv?1[._][012]\b|Tls1[012]\b|TLS1_[012]\b)|ssl_min_version[^\n]*|nginx\.ingress\.kubernetes\.io/ssl-protocols[^\n]*|"
     r"protocols\s+tls1\.[012]\b|TLSv1\.[012]\b|TLSv1_[012]\b|TLSv1\.2\b|TLS1_(?:[12]_)?VERSION\b|\bSslProtocols\.Tls1[012]?\b|\brustls::version::TLS1[012]\b|\bConnectionSpec\.COMPATIBLE_TLS\b|"
     r"\b(?:SSL_)?OP_NO_TLSv1_3\b|\bno-tlsv13\b|\bProtocol::Tlsv1[012]\b)",
     "TLS version config without TLS 1.3. Hybrid PQ key exchange only works on TLS 1.3: enable it.", None),

    ("tls-policy", "key-exchange", "LOW",
     r"\b(ssl_policy|(?<!content_)security_policy|ELBSecurityPolicy|SslPolicy|minimum_protocol_version|MinimumProtocolVersion|minimum_tls_version|min_tls_version|tlsMinVersion|ssl-default-bind-options|nginx\.ingress\.kubernetes\.io/ssl-ciphers)\b",
     "Managed or proxy TLS policy. Check whether a post-quantum policy / TLS 1.3 hybrid group is enabled.", None),

    ("old-runtime", "key-exchange", "LOW",
     r"^\s*FROM\s+(?:--platform=\S+\s+)?(?:node:(?:[6-9]|1[0-9]|20)\b|python:(?:2\.|3\.(?:[6-9]|10|11)\b)|golang:1\.(?:[0-9]|1[0-9]|2[0-3])\b|ruby:2\b|php:7\b)",
     "Older container base image likely ships OpenSSL < 3.5 (no ML-KEM TLS). Pin a runtime with OpenSSL 3.5+.", DOCKER_FILES),

    ("deprecated-dh", "key-exchange", "HIGH",
     r"(?i)(?:\bmodp(?:768|1024|1536|1024s160|2048s224|2048s256)\b|"
     r"\b(?:dh_?group|dhgroup|modp_?group|pfs_?group|phase[12]_dh_group_numbers|ike[-_]?dh[-_]?group)\b\s*[:=]\s*\[?\s*(?:[\"']?(?:1|2|5|22|23|24)[\"']?\b)|"
     r"\b(?:ike|esp)\s*=\s*[^\n;#]*\bmodp(?:768|1024|1536|1024s160|2048s224|2048s256)\b|"
     r"\b(?:oakley|ike|ipsec)\s+(?:dh\s+)?group\s*(?:22|23|24)\b|"
     r"\brfc\s*5114\b)",
     "Deprecated finite-field DH / IKE group (e.g. groups 22/23/24, RFC 5114, modp1024/1536). USG Dec 30, 2026 statement: mitigate immediately (move to hybrid ML-KEM / CNSA 2.0).", None),
    ("pairing-ecc", "key-exchange", "HIGH",
     r"(?:\b(?:bls12[-_]?381|bls12[-_]?377|bn254|bn_254|bn256|bn_256|alt_bn128|bw6[-_]?761|barreto[-_\s]naehrig)\b|"
     r"\b(?:blst|py_ecc|ark[-_]bls12[-_]381|ark[-_]bn254|ark[-_]ec|gnark[-_]crypto|herumi/bls|kilic/bls12[-_]381|circl/ecc/bls12381|zkcrypto/bls12_381|bls[-_]signatures|pairing_ce)\b|"
     r"@noble/curves/bls12[-_]381|@chainsafe/bls|\bmcl/bn\b|\bpairing::)",
     "Elliptic-curve pairing-based cryptography (e.g. BLS12-381, BN254). USG Dec 30, 2026 statement: mitigate immediately (replace or isolate with compensating controls).", None),

    # ---- Encryption with asymmetric keys (HNDL) ----
    ("rsa-encrypt", "encryption", "HIGH",
     r"(\bpublicEncrypt|\bprivateDecrypt|RSA/ECB|RSA/NONE|Cipher\.getInstance\(\s*[\"']RSA|\bPKCS1_OAEP|\bPKCS1_v1_5|\bpadding\.OAEP\b|\.(?:encrypt|decrypt)\([^\n]*\bpadding\.PKCS1v15\b|\bRSAEncryptionPadding\b|\bEncryptOAEP|\bDecryptOAEP|\bEncryptPKCS1v15|\bDecryptPKCS1v15|\bOAEPWith|"
     r"\bRSA_public_encrypt|\bRSA_private_decrypt|\brsa\.encrypt|\brsa\.decrypt|\bJSEncrypt|RSA-OAEP|RSA1_5|RSA-OAEP-256|\bopenssl_public_encrypt|\bopenssl_private_decrypt|\.public_encrypt\b|\.private_decrypt\b|\bPkcs1v15Encrypt|Oaep::new|\bSecKeyCreateEncryptedData\b|\bSecKeyCreateDecryptedData\b)",
     "RSA used to encrypt data or wrap keys. Harvestable. Move to hybrid KEM (ML-KEM + AES-256-GCM, e.g. HPKE).", None),
    ("pgp-encrypt", "encryption", "HIGH",
     r"(\bopenpgp\.Encrypt|\bopenpgp\.ReadMessage|go-crypto/openpgp|\bopenpgpjs\b|\bPGPainless\b|org\.bouncycastle\.openpgp|\bpython-gnupg\b|\bgnupg\.GPG\b|\bgpg\s+(?:-e|--encrypt|-d|--decrypt)\b)",
     "OpenPGP/GPG encryption uses classical RSA/ECC keys. Harvestable. Plan migration to ML-KEM or PQ age.", None),

    # ---- Key generation (RSA / ECC / DSA) ----
    ("rsa-keygen", "key-generation", "MEDIUM",
     r"(rsa\.generate_private_key|RSA\.generate|rsa\.GenerateKey|pki\.GenerateRSAPrivateKey\s*\(|generateKeyPair(Sync)?\(\s*[\"']rsa|KeyPairGenerator\.getInstance\(\s*[\"']RSA"
     r"|openssl\s+genrsa|openssl\s+genpkey[^\n]*?-algorithm\s+(?i:RSA)\b|-newkey\s+rsa|rsa:\d{3,4}|ssh-keygen[^\n]*-t\s+rsa|NodeRSA|node-rsa|RSA_generate_key|RSACryptoServiceProvider|RSA\.Create|openssl_pkey_new|OpenSSL::PKey::RSA|RsaPrivateKey::new|RsaKeyPairGenerator|Rsa::generate\s*\(|openssl::rsa::Rsa::generate|EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_RSA)",
     "RSA key generation. NIST (Dec 30, 2026): deprecated after Dec 31, 2028; disallowed after Dec 31, 2032. Plan ML-KEM / ML-DSA migration.", None),
    ("ecc-keygen", "key-generation", "MEDIUM",
     r"(\bCrypto(?:dome)?\.PublicKey\.ECC\b|\bfrom\s+Crypto(?:dome)?\.PublicKey\s+import\s+ECC\b|"
     r"ec\.generate_private_key|ecdsa\.GenerateKey|pki\.GenerateECPrivateKey\s*\(|elliptic\.P(224|256|384|521)|KeyPairGenerator\.getInstance\(\s*[\"'](?:EC|Ed25519|Ed448|EdDSA)|"
     r"\bECGenParameterSpec\b|ed25519\.GenerateKey|Ed25519PrivateKey|generateKeyPair(Sync)?\(\s*[\"'](ec|ed25519)|openssl\s+ecparam|openssl\s+genpkey[^\n]*?-algorithm\s+(?i:EC|ED25519|X25519)\b|OpenSSL::PKey::EC\.(?:generate|new)\s*\(|ECDsa\.Create|"
     r"(?:p256|p384|k256)::|SigningKey::random|EcKey::generate\s*\(|openssl::ec::EcKey::generate|EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_(?:EC|ED25519|ED448|X25519)\b|\bEC_KEY_new_by_curve_name\s*\(|ssh-keygen[^\n]*-t\s+(ecdsa|ed25519)|\bSecKeyCreateRandomKey\b|(?:P256|P384|P521|Curve25519)\.Signing\.PrivateKey\b|\b(?:SECP224R1|SECP256K1|secp224r1|secp256k1)\b)",
     "Elliptic-curve key generation. NIST (Dec 30, 2026): curves <384 bits (P-256, P-224, Ed25519, secp256k1) are deprecated NOW and disallowed after Dec 31, 2027; P-384/P-521 remain interim through 2028.", None),
    ("dsa-keygen", "key-generation", "HIGH",
     r"(?:\bdsa\s*\.\s*generate_(?:private_key|parameters)\s*\("
     r"|(?<![\w$])KeyPairGenerator\s*\.\s*getInstance\s*\(\s*\"(?i:DSA)\"(?=\s*(?:[,)]|$))"
     r"|\bnew\s+(?:System\s*\.\s*Security\s*\.\s*Cryptography\s*\.\s*)?DSACryptoServiceProvider\s*\("
     r"|\bDSA\s*\.\s*Create\s*\("
     r"|(?<![\w$])generateKeyPair(?:Sync)?\s*\(\s*(?:'dsa'|\"dsa\")(?=\s*(?:[,)]|$))"
     # Skip dsaparam option values before looking for a generation argument.
     r"|(?<![\w.-])openssl\s+(?:gendsa|dsaparam"
     r"(?:\s+-(?:(?:in|out|inform|outform|rand|writerand|engine|provider(?:-path)?|provparam|propquery)\s+"
     r"(?:\"(?:\\.|[^\"\\])*\"|'[^']*'|(?:\\.|[^\s;&|<>()\"'`#\\])+)"
     r"|noout|text|verbose|quiet|C))*"
     r"\s+(?:-genkey|[0-9]+|\"[0-9]+\"|'[0-9]+'))(?=$|[\s;&|<>()\"'`]))",
     "DSA key or parameter generation. USG Dec 30, 2026 statement: mitigate immediately (move to ML-DSA / SLH-DSA or interim NIST-approved algorithm).", None),

    # ---- Signatures ----
    ("dsa-sign", "signature", "HIGH",
     r"(?:\bssh-dss\b(?!\s+AAAA)|\bSHA\d+withDSA\b|\bDSAWithSHA\d+\b|\bdsa\.(?:Sign|Verify|SignASN1|VerifyASN1)\s*\(|\bSignature\.getInstance\(\s*[\"'][^\"']*withDSA[\"']|\bopenssl\s+dgst\b[^\n]*-dsa\b)",
     "DSA signing/verification or SSH key algorithm. USG Dec 30, 2026 statement: mitigate immediately (move to ML-DSA / SLH-DSA or interim approved signature).", None),
    ("jwt-sig", "signature", "MEDIUM",
     r"(\b(?:RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA|jwtVerify|SignJWT|createRemoteJWKSet|importPKCS8|importSPKI|importJWK)\b|(?:SUPPORTED_ALGORITHM_IDS|pubKeyCredParams)[^\n]*\[[^\]]*(?:-7|-8|-257|-35|-36|-37)\b)",
     "JWT/JOSE signature algorithm. Keep algorithm configurable; note ES256/EdDSA use <384-bit curves deprecated NOW (disallowed after Dec 31, 2027 per NIST).", None),
    ("rsa-sign", "signature", "MEDIUM",
     r"(SignPKCS1v15|VerifyPKCS1v15|SignPSS|VerifyPSS|\bpadding\.PSS\b|\.(?:sign|verify)\([^\n]*\bpadding\.PKCS1v15\b|SHA\d+withRSA|SHA\d+withECDSA|createSign\(|createVerify\(|\bcrypto\.(?:sign|verify)\(|RSA_sign|rsa\.sign|rsa\.verify|\becdsa\.(?:Sign(?:ASN1)?|Verify(?:ASN1)?)\(|\bx509\.(?:(?:SHA(?:1|256|384|512)|MD5)WithRSA(?:PSS)?|ECDSAWithSHA(?:1|256|384|512)|DSAWithSHA(?:1|256)|PureEd25519)\b|"
     r"\bed25519\.(?:Sign|Verify)\(|aws_lc_rs::signature::(?:EcdsaKeyPair|Ed25519KeyPair|RsaKeyPair)|ring::signature|"
     r"\.(?:sign|verify)\(\s*OpenSSL::Digest\b|Crypto\.Signature\.(?:pkcs1_15|pss)\b|from\s+Crypto\.Signature\s+import\s+(?:[^\n#]*,\s*)?(?:pkcs1_15|pss)\b|\b(?:openssl_sign|openssl_verify|sodium_crypto_sign_detached|sodium_crypto_sign_verify_detached)\s*\(|ssh-rsa(?!\s+AAAA)|ecdsa-sha2(?!-\S+\s+AAAA)(?!\s+AAAA))",
     "Classical asymmetric signing/verification. Long-lived signatures (code, firmware, documents) are higher priority.", None),
    ("codesign", "signature", "MEDIUM",
     r"(gpg\s+(?:--(?:sign|detach-sign|clearsign)|-s\b)|cosign\s+(?:sign|attest)\b|witness\s+run\b[^\n]*--signer-|signtool|jarsigner|codesign\s|minisign|openssl\s+dgst\s+-sign)",
     "Code/artifact signing. Long-lived: plan ML-DSA / SLH-DSA (or hybrid) as tooling matures.", None),

    # ---- Key / cert material ----
    ("key-files", "key-material", "INFO",
     r"(-----BEGIN (?:RSA |EC |DSA |ED25519 |ENCRYPTED |OPENSSH )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----|-----BEGIN CERTIFICATE-----|ssh-rsa AAAA|ssh-dss AAAA|ecdsa-sha2-nistp\d+ AAAA|ssh-ed25519 AAAA)",
     "Key or certificate file in repo. Check algorithm with `openssl x509 -noout -text`. Private keys should not be committed.", None),

    # ---- Libraries ----
    ("crypto-libs", "library", "INFO",
     r"(?i)(?<![\w.-])[\"']?(?:[\w./-]{0,64}(?:crypto|jwt|jose|jwk|pgp|gpg|ssl|tls|\brsa|ecdsa|x509|bls12[-_]?381|bn254|gnark[-_]crypto|py_ecc)[\w./-]{0,64}|jsonwebtoken|node-forge|ring|p256|p384|k256|blst|elliptic|tweetnacl|ed25519-dalek|trustkit|react-native-keychain|expo-secure-store)[\"']?\s*(?:[:=<>~^\"']|\sv\d)",
     "Crypto library dependency. Check whether the pinned version has ML-KEM/ML-DSA support (and flag pairing-based or <384-bit ECC libraries).", MANIFESTS),

    # ---- Mobile certificate pinning (2027 P-256 CA distrust review) ----
    ("tls-pinning", "key-exchange", "INFO",
     r"(?:\b(?:TrustKit|sslPinning|CertificatePinner)\b|react-native-ssl-pinning|<pin-set\b|<trust-anchors\b|\burlSession\s*\([^)]*didReceive\s+challenge\b)",
     "Certificate/public-key pinning config. Review before Feb/Mar 2027 P-256 CA distrust so CA rotation does not break mobile clients.", None),

    # ---- Outbound backups / uploads (lead for manual review) ----
    ("backup-upload", "backup", "INFO",
     r"(?:\b(?:pg_dump|mysqldump|mongodump|azcopy|aws\s+s3\s+(?:cp|sync)|az\s+storage\s+blob\s+upload|gsutil\s+(?:cp|rsync)|rclone\s+(?:copy|sync)|restic\s+backup|borg\s+create|s3(?:_client)?\.(?:upload_file|put_object)|BlobServiceClient|minio)\b|@azure/storage-blob|@google-cloud/storage)",
     "Outbound backup or storage upload (no encryption cue detected on this line). Confirm encryption before upload, off-VM key backup/restore, failure alerting, and data retention.", None),

    # ---- PQC already present (good news) ----
    ("pqc-present", "pqc-present", "INFO",
     r"(ML[_-]?KEM|MLKEM|Kyber|ML[_-]?DSA|Dilithium|SLH[_-]?DSA|SPHINCS|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519|ssh-mldsa44-ed25519|liboqs|oqs-provider|crypto/mlkem|crypto/mldsa|crypto/hpke|pqcrypto|\bHQC\b)",
     "Post-quantum crypto already referenced here.", None),
]

PQ_LINE = re.compile(r"ML[_-]?KEM|MLKEM|Kyber|\bHQC\b", re.IGNORECASE)
TLS13_LINE = re.compile(r"TLSv?1[._]3(?![.\d])|TLS13(?![A-Za-z0-9_])|\btls1\.3(?![.\d])", re.IGNORECASE)
_TLS13_DISABLE_RX = re.compile(r"\b(?:(?:SSL_)?OP_NO_TLSv1_3|no-tlsv13)\b", re.IGNORECASE)
TLS_LABEL_MAP_LINE = re.compile(r"""\btls\.VersionTLS1[012]\s*:\s*["']TLSv?1""")
_GO_STRUCT_TAG_LINE = re.compile(r"\bstring\s+`[^`]*(?:flag|cfg|json|yaml):")
_GO_TLS_PARSER_CALL = re.compile(r"\b(?:ciphers\.TLSVersion|WithTLSMinVersion)\s*\(")
_GO_MIN_TLS12 = re.compile(r"\bMinVersion\s*[:=]\s*tls\.VersionTLS12\b")
_GO_MIN_VERSION_VAR = re.compile(r"\bMinVersion\s*[:=]\s*[A-Za-z_][A-Za-z0-9_.]*TLSMinVersion\b")
_GO_CURVE_DYNAMIC_APPEND = re.compile(
    r"\bCurvePreferences\s*=\s*append\s*\(\s*[^,]+,\s*(?!tls\.)[A-Za-z_][A-Za-z0-9_]*\s*\)"
)
_GO_CURVE_LEN_CHECK = re.compile(r"\blen\s*\([^)]*\bCurvePreferences\s*\)")
_GO_ALGO_DISPLAY_MAP = re.compile(r'^\s*"(?:X25519|ssh-rsa)"\s*:\s*(?:"|\{)')
_GO_CLI_USAGE_FLAG = re.compile(r"^\s*-[A-Za-z][A-Za-z0-9_-]*(?:=\S+)?\s{2,}")
_RUST_WIRE_CODE_LINE = re.compile(r"=>\s*0x[0-9a-fA-F]+\s*,?")
_QUOTED_ERROR_JWT = re.compile(
    r"""["'][^"']*\b(?:failed to parse|cannot load|invalid pkcs|private key as|\bCA\b|not implemented)[^"']*["']""",
    re.IGNORECASE,
)
_QUOTED_ERROR_KEX = re.compile(
    r"""(?i)(?:\braise\s+\w*(?:Error|Exception)\s*\(|^\s*(?:description|message|error_description)\s*[:=]\s*(?:["']|\())"""
)
_UNSUPPORTED_CONST_RX = re.compile(
    r"(?i)\b[A-Z0-9_]*(?:UNSUPPORTED|DENYLIST|BLACKLIST|BLOCKLIST|FORBIDDEN|DISALLOWED)[A-Z0-9_]*\b\s*[:=]"
)
_KEX_REAL_CALL_RX = re.compile(
    r"\b(?:createECDH|createDiffieHellman|ECDiffieHellman|KeyAgreement\.getInstance|dh\.generate_parameters|diffieHellman|aws_lc_rs|ring::agreement|openssl\s+dhparam)\b|\becdh\.(?:P256|P384|P521)\(\)"
)
_SSH_PREFIX_CONST_RX = re.compile(
    r"(?i)\b[A-Z0-9_]*(?:PREFIX(?:ES)?|UNSAFE(?:_KEYS)?|BLOCKLIST|DENYLIST|BLACKLIST|UNSUPPORTED)[A-Z0-9_]*\b\s*[:=]"
)
_RSA_NON_SSH_SIGN_RX = re.compile(
    r"(?i)(?:SignPKCS1v15|VerifyPKCS1v15|SignPSS|VerifyPSS|padding\.(?:PSS|PKCS1v15)|withRSA|withECDSA|createSign|createVerify|RSA_sign|rsa\.sign|rsa\.verify|ecdsa\.|ed25519\.|x509\.|signature|openssl::digest|openssl_sign|openssl_verify|sodium_crypto_sign)"
)
_RUST_CFG_TEST_RX = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_RUST_USE_IMPORT_RX = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+")
_RUST_KEYGEN_CALL_RX = re.compile(r"\b(?:SigningKey::random|SecretKey::random|Keypair::generate)\b")
_YAML_DESC_LINE = re.compile(r"^\s*description\s*:")
_GO_MOD_VER_RX = re.compile(r"(?m)^\s*go\s+1\.(\d+)")
_BACKUP_ENCRYPT_RX = re.compile(
    r"(?:\b(?:restic\s+backup|borg\s+create|gpg\s+(?:-e|-c|--encrypt|--symmetric)|age\s+(?:-e|-r|-R|-p)|"
    r"openssl\s+enc|rclone\s+crypt|sse[-_]kms|ServerSideEncryption|server-side-encryption|KMSKeyId)\b|"
    r"--sse(?:=|\s+)(?:aws:kms(?::dsse)?|AES256)\b)",
    re.IGNORECASE,
)
_BACKUP_ENCRYPT_NOTE = (
    "Outbound backup or storage upload with encryption cue detected. "
    "Verify key management (PQ/hybrid for long-term archives), off-VM key backup/restore, failure alerting, and retention."
)
_ECC_SUB384_RX = re.compile(
    r"(?i)\b(?:p-?224|p-?256|secp224r1|secp256r1|secp256k1|prime256v1|ed25519|x25519|k256|es256|eddsa)\b"
)
_ECC_P384_PLUS_RX = re.compile(
    r"(?i)\b(?:p-?384|p-?521|secp384r1|secp521r1|es384|es512)\b"
)
PQ_SUPPRESS = {"kex-ecdh", "tls-groups"}
COMMENT_LINE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|;)")
INLINE_COMMENT = re.compile(r"(?:^|(?<=;)|\s)(?:#|//).*$|/\*.*?(?:\*/|$)")
DOC_EXTS = (".md", ".rst", ".txt", ".1", ".ronn", ".html", ".adoc")

COMPILED = [(i, c, s, re.compile(p, re.IGNORECASE if i in {"tls-protocols", "old-runtime", "pqc-present"} else 0), n, g)
            for i, c, s, p, n, g in RULES]
# Lowercase literal substrings guaranteed to appear in any match for each rule (fast C-level prefilter).
_RULE_KEYWORDS = {
    "kex-ecdh": ("ecdh", "diffiehellman", "x25519", "dh.generate_parameters", "keyagreement.getinstance",
                 "aws_lc_rs::agreement", "ring::agreement", ".keyagreement",
                 "dhparam", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"),
    "deprecated-dh": ("modp768", "modp1024", "modp1536", "modp2048s224", "modp2048s256",
                      "dh_group", "dhgroup", "modp_group", "modpgroup", "pfs_group", "pfsgroup",
                      "phase1_dh_group_numbers", "phase2_dh_group_numbers", "ike-dh-group", "ike_dh_group",
                      "group 22", "group 23", "group 24", "group22", "group23", "group24",
                      "rfc5114", "rfc 5114"),
    "pairing-ecc": ("bls12-381", "bls12_381", "bls12381", "bls12-377", "bls12_377", "bls12377",
                    "bn254", "bn_254", "bn256", "bn_256", "alt_bn128", "bw6-761", "bw6_761", "bw6761",
                    "barreto-naehrig", "barreto_naehrig", "barreto naehrig",
                    "blst", "py_ecc", "ark-bls12", "ark_bls12", "ark-bn254", "ark_bn254", "ark-ec", "ark_ec",
                    "gnark-crypto", "gnark_crypto", "herumi/bls", "kilic/bls12", "circl/ecc/bls12381",
                    "zkcrypto/bls12_381", "bls-signatures", "bls_signatures", "pairing_ce",
                    "@noble/curves/bls12", "@chainsafe/bls", "mcl/bn", "pairing::"),
    "tls-groups": ("ssl_ecdh_curve", "ssl_dhparam", "ssl_conf_command", "sslopensslconfcmd", "ecdhcurve", "ecdh_curves",
                   "curvepreferences", "supported_groups", "curves"),
    "tls-protocols": ("ssl_protocols", "min_version", "minversion", "tls_minimum_protocol_version",
                      "minprotocolversion", "ssl-min-ver", "maxversion", "ssl_min_version",
                      "protocols", "tlsv1", "tls1_", "sslprotocols", "rustls::version",
                      "connectionspec", "op_no_tlsv1_3", "no-tlsv13", "protocol::tlsv1"),
    "tls-policy": ("ssl_policy", "security_policy", "elbsecuritypolicy", "sslpolicy",
                   "minimum_protocol_version", "minimumprotocolversion", "minimum_tls_version",
                   "min_tls_version", "tlsminversion", "ssl-default-bind-options", "ssl-ciphers"),
    "old-runtime": ("from",),
    "rsa-encrypt": ("publicencrypt", "privatedecrypt", "rsa/ecb", "rsa/none", "cipher.getinstance",
                    "pkcs1_oaep", "pkcs1_v1_5", "padding.oaep", "padding.pkcs1v15", "rsaencryptionpadding",
                    "encryptoaep", "decryptoaep", "encryptpkcs1v15", "decryptpkcs1v15", "oaepwith",
                    "rsa_public_encrypt", "rsa_private_decrypt", "rsa.encrypt", "rsa.decrypt",
                    "jsencrypt", "rsa-oaep", "rsa1_5", "openssl_public_encrypt",
                    "openssl_private_decrypt", "public_encrypt", "private_decrypt",
                    "pkcs1v15encrypt", "oaep::new", "seckeycreateencrypteddata", "seckeycreatedecrypteddata"),
    "pgp-encrypt": ("openpgp", "pgpainless", "python-gnupg", "gnupg.gpg", "gpg"),
    "rsa-keygen": ("rsa", "generatekeypair", "keypairgenerator", "openssl", "genrsa", "genpkey",
                   "pki.generatersaprivatekey"),
    "ecc-keygen": ("ecc", "ec.generate_private_key", "ecdsa", "elliptic.p", "keypairgenerator",
                   "ecgenparameterspec", "ed25519", "generatekeypair", "openssl", "pkey::ec",
                   "p256::", "p384::", "k256::", "signingkey::random", "ssh-keygen", "pki.generateecprivatekey",
                   "seckeycreaterandomkey", "signing.privatekey", "secp224r1", "secp256k1",
                   "eckey::generate", "openssl::ec::eckey",
                   "evp_pkey_ctx_new_id", "ec_key_new_by_curve_name"),
    "dsa-keygen": ("dsa", "keypairgenerator", "generatekeypair", "openssl"),
    "dsa-sign": ("ssh-dss", "withdsa", "dsawithsha", "dsa.sign", "dsa.verify", "openssl"),
    "jwt-sig": ("rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "es256", "es384", "es512", "eddsa",
                "jwtverify", "signjwt", "createremotejwkset", "importpkcs8", "importspki", "importjwk",
                "supported_algorithm_ids", "pubkeycredparams"),
    "rsa-sign": ("signpkcs1v15", "verifypkcs1v15", "signpss", "verifypss", "padding.pss", "padding.pkcs1v15",
                 "withrsa", "withecdsa", "createsign(", "createverify(", "crypto.sign(", "crypto.verify(", "rsa_sign",
                 "rsa.sign", "rsa.verify", "ecdsa.", "x509.", "ed25519.",
                 "aws_lc_rs::signature", "ring::signature",
                 "crypto.signature", "openssl::digest", "openssl_sign", "openssl_verify",
                 "sodium_crypto_sign_detached", "sodium_crypto_sign_verify_detached",
                 "ssh-rsa", "ecdsa-sha2"),
    "codesign": ("gpg", "cosign", "witness", "signtool", "jarsigner", "codesign", "minisign", "openssl"),
    "key-files": ("-----begin", "ssh-rsa aaaa", "ssh-dss aaaa", "ecdsa-sha2-nistp", "ssh-ed25519 aaaa"),
    "crypto-libs": ("crypto", "jwt", "jose", "jwk", "pgp", "gpg", "ssl", "tls", "rsa", "ecdsa",
                    "x509", "jsonwebtoken", "node-forge", "ring", "p256", "p384", "k256",
                    "elliptic", "tweetnacl", "ed25519-dalek", "trustkit", "react-native-keychain",
                    "expo-secure-store", "bls12", "bn254", "gnark", "py_ecc", "blst"),
    "tls-pinning": ("trustkit", "sslpinning", "react-native-ssl-pinning", "certificatepinner", "<pin-set",
                    "<trust-anchors", "didreceive"),
    "backup-upload": ("pg_dump", "mysqldump", "mongodump", "azcopy", "aws", "az", "gsutil",
                      "rclone", "restic", "borg", "upload_file", "put_object",
                      "blobserviceclient", "minio", "@azure/storage-blob", "@google-cloud/storage"),
    "pqc-present": ("ml-kem", "ml_kem", "mlkem", "kyber",
                    "ml-dsa", "ml_dsa", "mldsa", "dilithium",
                    "slh-dsa", "slh_dsa", "slhdsa", "sphincs",
                    "liboqs", "oqs-provider", "crypto/hpke", "pqcrypto", "hqc"),
}

_CRED_KEYWORDS = (
    r"SECRET_ACCESS_KEY|SECRET_KEY|STORAGE_KEY|ACCESS_KEY|"
    r"SECRET|TOKEN|PASSWORD|PASSWD|DB_PASS|API_KEY|PRIVATE_KEY|AUTH_KEY|"
    r"APIKEY|ACCESSKEY|SECRETKEY|STORAGEKEY|PRIVATEKEY|AUTHKEY"
)
_CRED_IDENT = (
    r"\b(?![A-Z0-9_]*ACCESS_KEY_ID\b)"
    r"(?!JSONWEBTOKEN[\"']?\s*[:=]\s*[\"'][\^~>=<]*\d+(?:\.\d+){1,2}(?:-[0-9A-Za-z.-]+)?[\"'])"
    rf"[A-Z0-9_]*(?:{_CRED_KEYWORDS})(?:_[A-Z0-9_]+)?\b"
)
_SECRET_QUOTED_OR_WORD = r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\S+)"
_SECRET_QUOTED_ONLY = r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"

_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    # Redact URL userinfo passwords (including unencoded '@') before pass=/key= so '=' stays clean.
    (re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s\"'`#?]*:)[^/\s\"'`#?]+(@(?=[^/\s\"'`#?@]*(?:[/#?]|[\s\"'`]|$)))"), r"\1[REDACTED]\2"),
    (re.compile(rf"(?i)((?:^|[\s\"'`])--?(?:pass(?:phrase|out|in)?|password)\s+){_SECRET_QUOTED_OR_WORD}"), r"\1[REDACTED]"),
    (re.compile(rf"(?i)\b(pass(?:phrase|out)?[\"']?\s*(?::(?!=)|=)\s*){_SECRET_QUOTED_OR_WORD}"), r"\1[REDACTED]"),
    (re.compile(rf"(?i)({_CRED_IDENT}[\"']?\s*(?::(?!=)|=)\s*){_SECRET_QUOTED_OR_WORD}"), r"\1[REDACTED]"),
    (re.compile(rf"(?i)\b((?:pass(?:phrase|out)?|{_CRED_IDENT})\s*:=\s*){_SECRET_QUOTED_ONLY}"), r"\1[REDACTED]"),
    (re.compile(r"(-----BEGIN (?:RSA |EC |DSA |ED25519 |ENCRYPTED |OPENSSH )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----).*"), r"\1 [content hidden]"),
    (re.compile(r"(ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp\d+)\s+AAAA\S+"), r"\1 [content hidden]"),
]


_CONFIG_EXTS = (
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json",
    ".tf", ".tfvars", ".hcl", ".properties", ".xml", ".env",
)
_CONFIG_BASENAMES = ("dockerfile", "nginx.conf", "caddyfile", "haproxy.cfg", "sshd_config", "ssh_config")
# Rules where an env/config lookup can swap the algorithm or protocol itself (not just key size).
_CONFIG_SWAPPABLE_RULES = {
    "tls-protocols", "tls-groups", "tls-policy", "jwt-sig", "kex-ecdh", "deprecated-dh", "rsa-encrypt", "rsa-sign",
}
_FIXED_ALG_KEYGEN_RULES = {"rsa-keygen", "ecc-keygen", "dsa-keygen"}
_CONFIG_READ_RX = re.compile(
    r"(?i)\b(?:os\.getenv|os\.environ|process\.env|System\.getenv|"  # allowlist: regex matching scanned source text, not reading env
    r"Environment\.GetEnvironmentVariable|viper\.|env::var|ENV\[|"
    r"flag\.String|config\.get|settings\.|getenv\s*\()"
)
_HARDCODED_ALG_RX = re.compile(
    r"(?i)(?:[\"'](?:RS|PS|ES)(?:256|384|512)[\"']|"
    r"[\"'](?:EdDSA|X25519|P-256|P-384|P-521|RSA|ECDSA|ED25519|DSA|TLSv1(?:\.[0-3])?)[\"']|"
    r"\belliptic\.P(?:256|384|521)\s*\(|"
    r"\bcurve25519\.X25519\s*\(|"
    r"\btls\.VersionTLS1[0-3]\b|"
    r"\b(?:SSL_)?OP_NO_TLSv1_[0-3]\b|"
    r"\bTLSv1_[0-3]\b|"
    r"\bProtocol::Tlsv1[0-3]\b|"
    r"\bSECP(?:256|384|521)R1\b|"
    r"\b(?:RSAES_OAEP|PKCS1v15|PKCS1_v1_5)\b|"
    r"\bGenerateKey\s*\([^,]+,\s*[^)]+\)|"
    r"\bgenerate_private_key\s*\(|"
    r"\bopenssl\s+(?:genrsa|gendsa|dsaparam|genpkey)\b|"
    r"\bssh-keygen\b[^\n]*-t\s+(?:rsa|ecdsa|dsa|ed25519)\b)"
)


def redact_secrets(text: str) -> str:
    """Redact common credentials and inline private-key material from a snippet."""
    for rx, repl in _SECRET_PATTERNS:
        text = rx.sub(repl, text)
    return text


def is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def load_gitignore(directory: str, base_rel: str = ""):
    """Load .gitignore rules from directory, preserving order and ! negations."""
    gi = os.path.join(directory, ".gitignore")
    rules = []
    if os.path.islink(gi) or not os.path.isfile(gi):
        return rules
    try:
        with open(gi, encoding="utf-8-sig", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                negated = line.startswith("!")
                if negated:
                    line = line[1:]
                dir_only = line.endswith("/")
                if dir_only:
                    line = line[:-1]
                anchored = "/" in line
                pat = line.lstrip("/")
                if not pat:
                    continue
                rules.append((base_rel, negated, dir_only, anchored, pat))
    except OSError:
        pass
    return rules


def _match_gitignore_rule(rel_sub: str, name: str, is_dir: bool, dir_only: bool, anchored: bool, pat: str) -> bool:
    if dir_only:
        if is_dir:
            if anchored:
                return fnmatch.fnmatch(rel_sub, pat)
            return fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_sub, pat)
        if anchored:
            return rel_sub.startswith(pat + "/")
        return any(fnmatch.fnmatch(seg, pat) for seg in rel_sub.split("/")[:-1])
    if pat.startswith("**/"):
        tail = pat[3:]
        return fnmatch.fnmatch(rel_sub, tail) or fnmatch.fnmatch(name, tail)
    if anchored:
        return fnmatch.fnmatch(rel_sub, pat)
    return fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_sub, pat)


def is_gitignored(rel_posix: str, name: str, is_dir: bool, rules) -> bool:
    ignored = False
    for base_rel, negated, dir_only, anchored, pat in rules:
        if base_rel:
            prefix = base_rel + "/"
            if not rel_posix.startswith(prefix):
                continue
            rel_sub = rel_posix[len(prefix):]
        else:
            rel_sub = rel_posix
        if _match_gitignore_rule(rel_sub, name, is_dir, dir_only, anchored, pat):
            ignored = not negated
    return ignored


_IS_JUNCTION = getattr(os.path, "isjunction", None) if os.name == "nt" else None


def _is_reparse_point(path: str) -> bool:
    """True for symlinks and Windows NTFS directory junctions (Python 3.12+)."""
    if os.path.islink(path):
        return True
    return bool(_IS_JUNCTION and _IS_JUNCTION(path))


def load_pqcignore(root: str, ignore_file=None):
    """Load .pqcignore rules requiring '<pattern> # <reason>' on every rule line."""
    is_repo_local = ignore_file is None
    path = ignore_file if ignore_file else os.path.join(root, ".pqcignore")
    if is_repo_local and _is_reparse_point(path):
        return [], [f"{path}: refusing symlink or junction .pqcignore"], True
    if not os.path.isfile(path):
        if ignore_file:
            return [], [f"ignore file not found: {path}"], False
        return [], [], False
    if is_repo_local:
        try:
            root_real = os.path.realpath(root)
            path_real = os.path.realpath(path)
            if os.path.commonpath([root_real, path_real]) != root_real:
                return [], [f"{path}: .pqcignore resolves outside repository root"], True
        except ValueError:
            return [], [f"{path}: .pqcignore resolves outside repository root"], True
    try:
        if os.path.getsize(path) > MAX_PQCIGNORE_BYTES:
            return [], [f"{path}: ignore file exceeds {MAX_PQCIGNORE_BYTES} bytes"], is_repo_local
    except OSError as exc:
        return [], [f"{path}: {exc}"], is_repo_local
    rules = []
    errors = []
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            for lineno, raw in enumerate(f, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "#" not in line:
                    errors.append(f"{path}:{lineno}: missing required '# <reason>'")
                    continue
                pat_part, reason_part = line.split("#", 1)
                pat = pat_part.strip().lstrip("/")
                reason = reason_part.strip()
                if not pat:
                    errors.append(f"{path}:{lineno}: empty pattern before '#'")
                    continue
                if not reason:
                    errors.append(f"{path}:{lineno}: empty reason after '#' (reason is required)")
                    continue
                rules.append((pat, reason))
    except OSError as exc:
        errors.append(f"{path}: {exc}")
    return rules, errors, is_repo_local


def match_pqcignore(rel_posix: str, name: str, rules):
    """Return matching (pattern, reason) from .pqcignore rules, or None."""
    parts = rel_posix.split("/")[:-1]
    for pat, reason in rules:
        clean = pat.rstrip("/")
        if pat.endswith("/"):
            if rel_posix == clean or rel_posix.startswith(clean + "/"):
                return pat, reason
            if "/" not in clean and any(fnmatch.fnmatch(seg, clean) for seg in parts):
                return pat, reason
        elif fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
            return pat, reason
    return None


def classify_path(rel: str) -> str:
    """Classify relative path into vendored, tests, docs, infra, or src."""
    norm = rel.replace("\\", "/")
    orig_base = norm.rsplit("/", 1)[-1]
    p = norm.lower()
    parts = p.split("/")
    base = parts[-1]
    if any(seg in ("vendor", "node_modules", "third_party") for seg in parts[:-1]):
        return "vendored"
    if (any(seg in ("test", "tests", "testing", "__tests__", "__mocks__", "__snapshots__", "cypress",
                    "spec", "fixtures", "__fixtures__", "e2e", "testdata", "test-d",
                    "test_vectors", "test-vectors",
                    "benches", "bogo", "test-ca", "rustls-test", "rustls-provider-test", ".sniffler") for seg in parts[:-1])
            or base == "test-map.json"
            or "make/config/pebble/" in p
            or "contrib/local-environment/" in p
            or base.endswith(("_test.go", "_test.py", "_test.rs", ".test.js", ".test.jsx", ".test.ts", ".test.tsx",
                              ".spec.js", ".spec.jsx", ".spec.ts", ".spec.tsx",
                              ".cy.js", ".cy.jsx", ".cy.ts", ".cy.tsx", ".t"))
            or orig_base.endswith(("Test.java", "Tests.java", "Test.cs", "Tests.cs"))
            or base.startswith("test_")):
        return "tests"
    if (any(seg in ("doc", "docs", "rfcs", "examples", "cookbook", "website", "manual",
                    "man", ".chglog", "issue_template") for seg in parts[:-1])
            or base in ("news", "changes", ".gitignore")
            or base.startswith(("changelog", "readme", "license", "contributing"))
            or base.endswith(DOC_EXTS)
            or base.endswith((".svg", ".d.ts", ".schema.json", ".pod",
                              ".1.in", ".3.in", ".5.in", ".7.in", ".8.in", ".5.tail.in",
                              ".5.xml", ".7.xml", ".8.xml"))):
        return "docs"
    if (base.startswith(("dockerfile", "containerfile", "docker-compose", "caddyfile", "haproxy"))
            or any(seg in (".github", ".gitlab", "helm", "k8s", "kubernetes", "terraform", "deploy", "infra", "nginx", "envoy") for seg in parts[:-1])
            or base.endswith((".tf", ".tfvars", ".conf", ".hcl"))):
        return "infra"
    return "src"


def _in_excluded_dir(rel_posix: str, clean: str) -> bool:
    """True if a directory named/pathed by `clean` (from a 'dir/' pattern) contains rel_posix.

    Mirrors is_gitignored: a bare name matches a directory component at any depth,
    a pattern with '/' is anchored to the scan root.
    """
    if rel_posix.startswith(clean + "/"):
        return True
    dir_parts = rel_posix.split("/")[:-1]
    if "/" in clean:
        return False
    return any(fnmatch.fnmatch(part, clean) for part in dir_parts)


def _strip_dot_slash(pattern):
    """Drop leading ``./`` (and ``.\\`` on Windows) so ``--exclude ./a.py`` matches ``a.py``."""
    while pattern.startswith(("./", ".\\")):
        pattern = pattern[2:]
    return pattern


def _record_skip(skipped, reason, skipped_files=None, rel_path=None):
    if skipped is not None:
        skipped[reason] = skipped.get(reason, 0) + 1
    if skipped_files is not None and rel_path:
        bucket = skipped_files.setdefault(reason, [])
        norm = rel_path.replace("\\", "/")
        if len(bucket) < MAX_SKIPPED_FILES_PER_REASON and norm not in bucket:
            bucket.append(norm)


def iter_files(root, excludes, self_dir, pqcignore_rules=None, pqcignore_hits=None, skipped=None, only_files=None, skipped_files=None, lockfiles=None):
    excludes = [_strip_dot_slash(g) for g in excludes]
    gi_by_dir = {"": load_gitignore(root, "")}
    pqcignore_rules = pqcignore_rules or []
    root_real = os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _err: _record_skip(skipped, "permission_error")):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        if rel_dir == ".":
            rel_dir = ""
        if rel_dir not in gi_by_dir:
            gi_by_dir[rel_dir] = load_gitignore(dirpath, rel_dir)
        active_gi = list(gi_by_dir[""])
        if rel_dir:
            prefix = ""
            for part in rel_dir.split("/"):
                prefix = f"{prefix}/{part}" if prefix else part
                active_gi.extend(gi_by_dir.get(prefix, ()))
        kept_dirs = []
        for d in dirnames:
            d_path = os.path.join(dirpath, d)
            if d in SKIP_DIRS or os.path.abspath(d_path) == self_dir:
                continue
            if _is_reparse_point(d_path):
                _record_skip(skipped, "symlink")
                continue
            d_rel = f"{rel_dir}/{d}" if rel_dir else d
            if is_gitignored(d_rel, d, True, active_gi):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in filenames:
            is_skip_file = fn in SKIP_FILES
            if is_skip_file and not (lockfiles is not None and fn in LOCKFILE_NAMES):
                continue
            path = os.path.join(dirpath, fn)
            # NTFS junctions are directories only; os.path.islink() + commonpath below cover files.
            if os.path.islink(path):
                if not is_skip_file:
                    _record_skip(skipped, "symlink")
                continue
            try:
                if os.path.commonpath([root_real, os.path.realpath(path)]) != root_real:
                    if not is_skip_file:
                        _record_skip(skipped, "symlink")
                    continue
            except ValueError:
                if not is_skip_file:
                    _record_skip(skipped, "symlink")
                continue
            rel = os.path.relpath(path, root)
            rel_posix = rel.replace("\\", "/")
            if only_files is not None and rel_posix not in only_files:
                continue
            if is_gitignored(rel_posix, fn, False, active_gi):
                continue
            matched = match_pqcignore(rel_posix, fn, pqcignore_rules)
            if matched is not None:
                if pqcignore_hits is not None and not is_skip_file:
                    pqcignore_hits.append((rel_posix, matched[0], matched[1]))
                continue
            if any(
                fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(fn, g)
                or (g.endswith("/") and _in_excluded_dir(rel_posix, g.rstrip("/")))
                for g in excludes
            ):
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    if not is_skip_file:
                        _record_skip(skipped, "oversized", skipped_files, rel_posix)
                    continue
            except OSError:
                if not is_skip_file:
                    _record_skip(skipped, "permission_error")
                continue
            if is_skip_file:
                lockfiles.append(rel_posix)
                continue
            if lockfiles is not None and fn in MANIFEST_DEP_NAMES:
                lockfiles.append(rel_posix)
            yield path, rel, fn


def _read_go_mod_is_124_plus(go_mod, root_real_nc):
    if _is_reparse_point(go_mod):
        return False
    try:
        if os.path.normcase(os.path.commonpath([root_real_nc, os.path.normcase(os.path.realpath(go_mod))])) != root_real_nc:
            return False
    except (OSError, ValueError):
        return False
    if not os.path.isfile(go_mod):
        return False
    try:
        with open(go_mod, "r", encoding="utf-8-sig", errors="replace") as fh:
            m = _GO_MOD_VER_RX.search(fh.read(4096))
        return bool(m and int(m.group(1)) >= 24)
    except (OSError, ValueError):
        return False


def _detect_go_124_plus(root, file_path=None, cache=None):
    """Return True if the nearest ancestor go.mod (up to root) declares Go 1.24+."""
    root_abs = os.path.abspath(root)
    cur_abs = root_abs if file_path is None else os.path.dirname(os.path.abspath(os.path.join(root_abs, file_path)))
    cur_key = os.path.normcase(cur_abs)
    if cache is not None and cur_key in cache:
        return cache[cur_key]
    root_abs_nc = os.path.normcase(root_abs)
    try:
        if os.path.normcase(os.path.commonpath([root_abs_nc, cur_key])) != root_abs_nc:
            return False
    except ValueError:
        return False
    rel = os.path.relpath(cur_abs, root_abs)
    parts = [] if rel == "." else rel.split(os.sep)
    if any(seg in SKIP_DIRS for seg in parts):
        return False
    root_real_nc = os.path.normcase(os.path.realpath(root_abs))
    parent_val = False
    cur = root_abs
    for idx, part in enumerate([""] + parts):
        if idx > 0:
            cur = os.path.join(cur, part)
        key = os.path.normcase(cur)
        if cache is not None and key in cache:
            parent_val = cache[key]
            continue
        if idx > 0:
            if _is_reparse_point(cur):
                return False
            try:
                if os.path.normcase(os.path.commonpath([root_real_nc, os.path.normcase(os.path.realpath(cur))])) != root_real_nc:
                    return False
            except (OSError, ValueError):
                return False
        go_mod = os.path.join(cur, "go.mod")
        if os.path.lexists(go_mod):
            if _is_reparse_point(go_mod):
                val = False
            elif os.path.isdir(go_mod):
                val = parent_val
            else:
                val = _read_go_mod_is_124_plus(go_mod, root_real_nc)
        else:
            val = parent_val
        if cache is not None:
            cache[key] = val
        parent_val = val
    return parent_val


def _json_section_lines(file_lines, target_keys, keys_only=True):
    """Return 1-indexed line numbers matching top-level JSON sections.

    When keys_only=True, returns only object-key lines directly inside target_keys
    objects (e.g. package.json dependencies). When keys_only=False, returns every
    line covered by values of target_keys (e.g. composer.json suggest/description).
    """
    text = "\n".join(file_lines)
    matched_lines = set()
    # Stack frames: [kind, pending_key, in_target]; kind is "{" or "[".
    stack = []
    i, n, line = 0, len(text), 1
    while i < n:
        ch = text[i]
        in_parent_target = bool(stack and stack[-1][2])
        if ch == "\n":
            line += 1
            i += 1
        elif ch == '"':
            start, start_line = i, line
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                elif text[i] == '"':
                    i += 1
                    break
                i += 1
            end_line = line
            in_target_scalar = (
                not keys_only and len(stack) == 1 and stack[0][0] == "{"
                and stack[0][1] in target_keys
            )
            if in_target_scalar or (not keys_only and in_parent_target):
                for ln in range(start_line, end_line + 1):
                    matched_lines.add(ln)
            if stack and stack[-1][0] == "{" and stack[-1][1] is None:
                try:
                    key = json.loads(text[start:i])
                except ValueError:
                    key = text[start + 1:i - 1]
                stack[-1][1] = key
                if keys_only and stack[-1][2]:
                    matched_lines.add(start_line)
        elif ch in "{[":
            is_dep = (
                ch == "{" and len(stack) == 1 and stack[0][0] == "{"
                and stack[0][1] in target_keys
            )
            if keys_only:
                frame_target = is_dep
            else:
                frame_target = in_parent_target or (
                    len(stack) == 1 and stack[0][0] == "{"
                    and stack[0][1] in target_keys
                )
                if frame_target:
                    matched_lines.add(line)
            stack.append([ch, None, frame_target])
            i += 1
        elif ch in "}]":
            if not keys_only and in_parent_target:
                matched_lines.add(line)
            if stack:
                stack.pop()
            if stack and stack[-1][0] == "{":
                stack[-1][1] = None
            i += 1
        elif ch == ",":
            if stack and stack[-1][0] == "{":
                stack[-1][1] = None
            i += 1
        else:
            if not keys_only and in_parent_target and not ch.isspace():
                matched_lines.add(line)
            i += 1
    return matched_lines


def _package_json_dep_lines(file_lines):
    """Return 1-indexed line numbers of dependency entries in package.json."""
    allowed_keys = {"dependencies", "devDependencies", "peerDependencies", "optionalDependencies"}
    return _json_section_lines(file_lines, allowed_keys, keys_only=True)


def _composer_json_dep_lines(file_lines):
    """Return 1-indexed line numbers of dependency entries in composer.json."""
    return _json_section_lines(file_lines, {"require", "require-dev"}, keys_only=True)


def _composer_json_prose_lines(file_lines):
    """Return 1-indexed line numbers under non-code prose/metadata fields in composer.json."""
    return _json_section_lines(file_lines, {"suggest", "description", "keywords"}, keys_only=False)


def _toml_scan_state(text, bracket_depth, multiline_delim):
    """Advance bracket depth and triple-quoted string state across a single TOML line fragment."""
    i, n = 0, len(text)
    in_str = ""
    while i < n:
        if multiline_delim:
            if multiline_delim == '"""' and text[i] == "\\":
                i += 2
                continue
            if text.startswith(multiline_delim, i):
                i += 3
                multiline_delim = ""
                continue
            i += 1
            continue
        ch = text[i]
        if in_str:
            if in_str == '"' and ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = ""
            i += 1
            continue
        if ch == "#":
            break
        if text.startswith('"""', i) or text.startswith("'''", i):
            multiline_delim = text[i:i + 3]
            i += 3
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        i += 1
    return bracket_depth, multiline_delim


_PYPROJECT_META_KEYS = {
    "keywords", "description", "classifiers", "urls",
    "readme", "homepage", "repository", "documentation",
}
_TOML_KEY_ASSIGN_RX = re.compile(r'^\s*([A-Za-z0-9_-]+)\s*=\s*(.*)$')


def _pyproject_toml_skip_lines(file_lines):
    """Return 1-indexed line numbers in pyproject.toml pytest sections and package metadata fields."""
    skip = set()
    section = ""
    skip_val_active = False
    bracket_depth = 0
    multiline_delim = ""
    for idx, ln in enumerate(file_lines, 1):
        if skip_val_active:
            skip.add(idx)
            bracket_depth, multiline_delim = _toml_scan_state(ln, bracket_depth, multiline_delim)
            if bracket_depth == 0 and not multiline_delim:
                skip_val_active = False
            continue
        if multiline_delim:
            _, multiline_delim = _toml_scan_state(ln, 0, multiline_delim)
            continue
        s = ln.strip()
        if s.startswith("["):
            section = s.split("]", 1)[0].strip("[] ").lower()
            continue
        if not s or s.startswith("#"):
            continue
        if (section == "tool.pytest" or section.startswith("tool.pytest.")
                or section in ("project.urls", "tool.poetry.urls")):
            skip.add(idx)
            continue
        if section in ("project", "tool.poetry"):
            m = _TOML_KEY_ASSIGN_RX.match(ln)
            if m and m.group(1).lower() in _PYPROJECT_META_KEYS:
                skip.add(idx)
                bracket_depth, multiline_delim = _toml_scan_state(m.group(2), 0, "")
                if bracket_depth > 0 or multiline_delim:
                    skip_val_active = True
            else:
                m_any = _TOML_KEY_ASSIGN_RX.match(ln)
                if m_any:
                    _, multiline_delim = _toml_scan_state(m_any.group(2), 0, "")
    return skip


_RUST_CHAR_LIT_RX = re.compile(r"'(?:\\(?:[nrt0\\'\"abfv]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\})|[^'\\])'")
_RUST_RAW_STR_START_RX = re.compile(r'b?r(#*)"')


def _rust_cfg_test_lines(file_lines):
    """Return 1-indexed line numbers belonging to inline #[cfg(test)] items/modules in Rust."""
    test_lines = set()
    block_comment_depth = 0
    in_str = False
    raw_hashes = -1
    brace_depth = 0
    pending_cfg_test = False
    test_depths = []
    for lineno, line in enumerate(file_lines, 1):
        was_in_test = bool(test_depths or pending_cfg_test)
        line_hit_cfg = False
        i, n = 0, len(line)
        while i < n:
            if block_comment_depth > 0:
                if line.startswith("/*", i):
                    block_comment_depth += 1
                    i += 2
                elif line.startswith("*/", i):
                    block_comment_depth -= 1
                    i += 2
                else:
                    i += 1
                continue
            if raw_hashes >= 0:
                if line[i] == '"' and line.startswith("#" * raw_hashes, i + 1):
                    i += 1 + raw_hashes
                    raw_hashes = -1
                else:
                    i += 1
                continue
            if in_str:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == '"':
                    in_str = False
                i += 1
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                block_comment_depth += 1
                i += 2
                continue
            if line[i] in ("r", "b") and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                mr = _RUST_RAW_STR_START_RX.match(line, i)
                if mr:
                    raw_hashes = len(mr.group(1))
                    i = mr.end()
                    continue
            if line[i] == '"':
                in_str = True
                i += 1
                continue
            if line[i] == "'":
                mc = _RUST_CHAR_LIT_RX.match(line, i)
                if mc:
                    i = mc.end()
                    continue
                i += 1
                continue
            if line[i] == "#":
                mt = _RUST_CFG_TEST_RX.match(line, i)
                if mt:
                    pending_cfg_test = True
                    line_hit_cfg = True
                    i = mt.end()
                    continue
            ch = line[i]
            if ch == "{":
                if pending_cfg_test:
                    test_depths.append(brace_depth)
                    pending_cfg_test = False
                brace_depth += 1
            elif ch == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    if test_depths and brace_depth == test_depths[-1]:
                        test_depths.pop()
            elif ch == ";" and pending_cfg_test:
                pending_cfg_test = False
                line_hit_cfg = True
            i += 1
        if was_in_test or line_hit_cfg or test_depths or pending_cfg_test:
            test_lines.add(lineno)
    return test_lines


def _cargo_toml_skip_lines(file_lines):
    """Return 1-indexed line numbers under [package] (name=) or [workspace] (members) in Cargo.toml."""
    skip = set()
    section = ""
    for idx, ln in enumerate(file_lines, 1):
        s = ln.strip()
        if s.startswith("["):
            section = s.split("]", 1)[0].lstrip("[").strip().lower()
            continue
        if section == "package" and s.startswith("name"):
            skip.add(idx)
        elif section == "workspace":
            skip.add(idx)
    return skip


def _strip_comment_text(line):
    """Strip comments outside quoted string literals (handles #, //, and /* ... */)."""
    if COMMENT_LINE.match(line):
        return ""
    if "#" not in line and "//" not in line and "/*" not in line:
        return line
    out = []
    quote = ""
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            out.append(ch)
            escaped = False
            i += 1
            continue
        if quote:
            out.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "*":
            end = line.find("*/", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
            continue
        if (ch == "#" or (ch == "/" and i + 1 < n and line[i + 1] == "/")) and (
            i == 0 or line[i - 1].isspace() or line[i - 1] == ";"
        ):
            break
        out.append(ch)
        i += 1
    return "".join(out)


def classify_config_source(rel: str, snippet: str, rule: str = "") -> str:
    """Best-effort single-line heuristic: 'config', 'hardcoded', or 'unknown' (never guess)."""
    low_rel = rel.replace("\\", "/").lower()
    base = os.path.basename(low_rel)
    if rule == "crypto-libs" or any(fnmatch.fnmatch(base, pat.lower()) for pat in MANIFESTS):
        return "unknown"
    code = _strip_comment_text(snippet)
    if rule in _CONFIG_SWAPPABLE_RULES or not rule:
        if _CONFIG_READ_RX.search(code):
            return "config"
    if base in _CONFIG_BASENAMES or base.startswith("dockerfile.") or any(low_rel.endswith(ext) for ext in _CONFIG_EXTS):
        return "config"
    if low_rel.endswith(DOC_EXTS):
        return "unknown"
    if rule in _FIXED_ALG_KEYGEN_RULES and _HARDCODED_ALG_RX.search(code):
        return "hardcoded"
    if _HARDCODED_ALG_RX.search(code):
        return "hardcoded"
    return "unknown"


_QUOTED_STR_RX = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def _strip_quoted_strings(line):
    return _QUOTED_STR_RX.sub('""', line)


def _should_upgrade_finding(existing, new_conf, new_sev):
    if new_conf == "low":
        return False
    if existing["confidence"] == "low":
        return True
    return SEV_ORDER[new_sev] < SEV_ORDER[existing["severity"]]


def _yaml_first_list_item_is_pq(code_lines, start_idx):
    """Return True if the first non-empty YAML list entry after start_idx matches PQ_LINE."""
    for j in range(start_idx, len(code_lines)):
        s = code_lines[j].strip()
        if not s:
            continue
        if s.startswith("-"):
            return bool(PQ_LINE.search(s))
        return False
    return False


_PQ_WINDOW_MAX_BACK = 6
_PQ_STMT_BOUNDARY_RX = re.compile(
    r"(?:=|;|=>|(?<!:):(?!:)|\b(?:return|if|elif|else|case|default|def|class|func|fn|function|let|var|const|mut)\b)"
)
_PQ_OPEN_DELIM_RX = re.compile(r"[{[(]\s*$")


def _window_has_pq(code_lines, idx):
    """Check if line idx belongs to an active PQ group list/block (conservative).

    1. Opening line ending with '{', '[', or '(' (e.g. CurvePreferences: []tls.CurveID{):
       only match if the FIRST non-empty entry on the following lines has PQ_LINE.
    2. Bare element line (no assignment/statement/delimiter/control keyword):
       scan backward up to _PQ_WINDOW_MAX_BACK lines within the same unclosed list/block;
       stop on blank lines, closing delimiters, semicolons, or statement/branch boundaries.
    """
    cur_stripped = code_lines[idx].strip()
    if _PQ_OPEN_DELIM_RX.search(cur_stripped):
        for j in range(idx + 1, min(len(code_lines), idx + 4)):
            nxt = code_lines[j].strip()
            if not nxt:
                continue
            if nxt[0] in "}])":
                return False
            return bool(PQ_LINE.search(nxt))
        return False
    if any(ch in cur_stripped for ch in "{}[];") or _PQ_STMT_BOUNDARY_RX.search(cur_stripped):
        return False
    lo_bound = max(0, idx - _PQ_WINDOW_MAX_BACK)
    for j in range(idx - 1, lo_bound - 1, -1):
        cl = code_lines[j].strip()
        if not cl:
            break
        if any(ch in cl for ch in "}]);"):
            break
        if any(ch in cl for ch in "{[("):
            cut = max(cl.rfind("{"), cl.rfind("["), cl.rfind("("))
            if PQ_LINE.search(cl[cut + 1:]):
                return True
            break
        if _PQ_STMT_BOUNDARY_RX.search(cl):
            break
        if PQ_LINE.search(cl):
            return True
    return False


def _in_multiline_header(file_lines, lineno, header_rx, max_back=12):
    """Return True if lineno sits inside a multi-line literal/collection opened by header_rx."""
    idx = lineno - 1
    cur = _strip_comment_text(file_lines[idx]).strip()
    if not cur or cur[0] not in ('"', "'", "b", "r", "f"):
        return False
    for j in range(idx - 1, max(-1, idx - max_back - 1), -1):
        prev = _strip_comment_text(file_lines[j]).strip()
        if not prev:
            continue
        if any(ch in prev for ch in ")]};"):
            return False
        if any(ch in prev for ch in "([{"):
            return bool(header_rx.search(prev))
    return False


def scan(
    root,
    excludes,
    pqcignore_rules=None,
    pqcignore_hits=None,
    long_line_skips=None,
    skipped=None,
    only_files=None,
    skipped_files=None,
    hit_snippets=None,
    lockfiles=None,
    python_edges=None,
):
    self_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import ast_python
    import cert_inspect
    go_124_cache = {}
    # Dedupe by (rule, file): keep first hit and track occurrence count
    deduped = {}
    files_scanned = 0
    def _cert_severity(cinfo, ptype):
        if ptype in ("tests", "docs", "vendored"):
            return "INFO", "low"
        tier = cinfo.get("nist_tier")
        if tier in ("immediate_mitigation", "rsa_legacy_small"):
            return "HIGH", "high"
        if tier == "sub384_deprecated" and cinfo.get("is_ca"):
            return "MEDIUM", "high"
        return "INFO", "medium"

    for path, rel, fn in iter_files(root, excludes, self_dir, pqcignore_rules, pqcignore_hits, skipped, only_files, skipped_files, lockfiles=lockfiles):
        rel_posix = rel.replace("\\", "/")
        path_type = classify_path(rel)
        try:
            with open(path, "rb") as f:
                head = f.read(2048)
                is_utf16_bom = head.startswith((b"\xff\xfe", b"\xfe\xff"))
                if not is_utf16_bom and is_binary(head):
                    if fn.lower().endswith(cert_inspect.DER_CERT_EXTS) and head[:1] == b"\x30":
                        f.seek(0)
                        raw_der = f.read(cert_inspect.MAX_CERT_BYTES + 1)
                        der_info = cert_inspect.parse_der_certificate(raw_der)
                        if der_info is not None:
                            files_scanned += 1
                            sev, conf = _cert_severity(der_info, path_type)
                            deduped[("key-files", rel)] = {
                                "rule": "key-files",
                                "category": "key-material",
                                "severity": sev,
                                "confidence": conf,
                                "path_type": path_type,
                                "config_source": "unknown",
                                "file": rel_posix,
                                "line": 1,
                                "lines": [1],
                                "count": 1,
                                "snippet": "<binary DER X.509 certificate> [content hidden]",
                                "note": f"Offline X.509 cert: {der_info['summary']}.",
                                "cert_info": der_info,
                            }
                            if hit_snippets is not None:
                                hit_snippets.setdefault(("key-files", rel_posix), []).append(
                                    "<binary DER X.509 certificate> [content hidden]"
                                )
                            continue
                    _record_skip(skipped, "utf16_or_binary", skipped_files, rel)
                    continue
                f.seek(0)
                raw = f.read()
                text = raw.decode("utf-16" if is_utf16_bom else "utf-8-sig", errors="replace")
        except OSError:
            _record_skip(skipped, "permission_error")
            continue
        files_scanned += 1
        pem_certs = cert_inspect.inspect_pem_certificates(text) if "-----BEGIN CERTIFICATE-----" in text else []
        py_parsed, py_string_lines, py_ast_hits, py_ast_edges, py_config_sources = False, set(), [], [], {}
        if fn.endswith(".py"):
            py_parsed, py_string_lines, py_ast_hits, py_ast_edges, py_config_sources = (
                ast_python.analyze_python_with_config(text)
            )
        file_has_finding = False
        text_low = text.lower()
        active_rules = [
            r for r in COMPILED
            if (not r[5] or any(fnmatch.fnmatch(fn, g) for g in r[5]))
            and any(k in text_low for k in _RULE_KEYWORDS.get(r[0], ("",)))
        ]
        file_lines = text.splitlines()
        pkg_dep_lines = _package_json_dep_lines(file_lines) if fn == "package.json" else None
        composer_dep_lines = _composer_json_dep_lines(file_lines) if fn == "composer.json" else None
        composer_prose_lines = _composer_json_prose_lines(file_lines) if fn == "composer.json" else None
        cargo_skip_lines = _cargo_toml_skip_lines(file_lines) if fn == "Cargo.toml" else None
        pyproject_skip_lines = _pyproject_toml_skip_lines(file_lines) if fn == "pyproject.toml" else None
        rust_test_lines = (
            _rust_cfg_test_lines(file_lines)
            if fn.endswith(".rs") and "cfg(" in text_low and "test" in text_low
            else None
        )
        code_lines = None
        is_go = fn.endswith(".go")
        is_yaml = fn.endswith((".yaml", ".yml"))
        if "x25519mlkem768" in text_low or "secp256r1mlkem768" in text_low or "mlkem" in text_low:
            code_lines = [_strip_comment_text(ln) for ln in file_lines]
            file_has_pq_default = any(
                "x25519mlkem768" in ln.lower() for ln in code_lines
            )
            pq_check_lines = [_strip_quoted_strings(ln) for ln in code_lines]
        else:
            pq_check_lines = None
            file_has_pq_default = False
        if not active_rules and not (py_parsed and py_ast_hits):
            for line in file_lines:
                if len(line) > MAX_LINE_LEN:
                    _record_skip(skipped, "long_lines")
                    if long_line_skips is not None:
                        long_line_skips.append(rel.replace("\\", "/"))
            continue
        for lineno, line in enumerate(file_lines, 1):
            if len(line) > MAX_LINE_LEN:
                _record_skip(skipped, "long_lines")
                if long_line_skips is not None:
                    long_line_skips.append(rel.replace("\\", "/"))
                continue
            if py_parsed and lineno in py_string_lines:
                continue
            if composer_prose_lines is not None and lineno in composer_prose_lines:
                continue
            effective_path_type = "tests" if (rust_test_lines and lineno in rust_test_lines) else path_type
            line_code = None
            line_is_pq = None
            line_has_tls13 = None
            is_comment = None
            for rid, cat, sev, rx, note, _globs in active_rules:
                if rid in ("crypto-libs", "pqc-present"):
                    if pkg_dep_lines is not None and lineno not in pkg_dep_lines:
                        continue
                    if composer_dep_lines is not None and lineno not in composer_dep_lines:
                        continue
                if rid == "crypto-libs" and cargo_skip_lines is not None and lineno in cargo_skip_lines:
                    continue
                if rid in ("crypto-libs", "tls-protocols", "pqc-present") and pyproject_skip_lines is not None and lineno in pyproject_skip_lines:
                    continue
                if rx.search(line):
                    cur_rid, cur_sev, cur_note = rid, sev, note
                    if line_code is None:
                        line_code = _strip_comment_text(line)
                        is_comment = bool(COMMENT_LINE.match(line))
                    if fn.endswith((".yaml", ".yml")) and _YAML_DESC_LINE.match(line):
                        continue
                    if fn.endswith(".rs") and cur_rid in ("tls-protocols", "kex-ecdh") and _RUST_WIRE_CODE_LINE.search(line_code):
                        continue
                    if fn.endswith(".rs") and cur_rid == "ecc-keygen" and _RUST_USE_IMPORT_RX.match(line_code) and not _RUST_KEYGEN_CALL_RX.search(line_code):
                        continue
                    if cur_rid == "jwt-sig" and _QUOTED_ERROR_JWT.search(line_code):
                        continue
                    if cur_rid == "kex-ecdh" and not _KEX_REAL_CALL_RX.search(line_code) and (
                        _UNSUPPORTED_CONST_RX.search(line_code)
                        or _QUOTED_ERROR_KEX.search(line_code)
                        or _in_multiline_header(file_lines, lineno, _UNSUPPORTED_CONST_RX)
                        or _in_multiline_header(file_lines, lineno, _QUOTED_ERROR_KEX)
                    ):
                        continue
                    if cur_rid == "rsa-sign" and not _RSA_NON_SSH_SIGN_RX.search(line_code) and (
                        _SSH_PREFIX_CONST_RX.search(line_code)
                        or _in_multiline_header(file_lines, lineno, _SSH_PREFIX_CONST_RX)
                    ):
                        continue
                    if cur_rid == "tls-groups" and fn.endswith(".go") and (
                        _GO_CURVE_DYNAMIC_APPEND.search(line_code)
                        or _GO_CURVE_LEN_CHECK.search(line_code)
                    ):
                        continue
                    if fn.endswith(".go") and cur_rid in ("kex-ecdh", "rsa-sign") and (
                        _GO_ALGO_DISPLAY_MAP.match(line_code)
                        or (cur_rid == "kex-ecdh" and _GO_CLI_USAGE_FLAG.match(line_code))
                    ):
                        continue
                    if cur_rid in PQ_SUPPRESS:
                        if line_is_pq is None or cur_rid == "tls-groups":
                            line_is_pq = bool(
                                PQ_LINE.search(
                                    line_code if cur_rid == "tls-groups" else _strip_quoted_strings(line_code)
                                )
                            )
                            if cur_rid == "tls-groups" and line_is_pq:
                                match = re.search(
                                    r"\b(?:ssl_ecdh_curve|ssl_conf_command\s+Groups|"
                                    r"SSLOpenSSLConfCmd\s+Groups|ecdhCurve|ecdh_curves|curves)"
                                    r"\s*(?:[:=]\s*|\s+)([^;#\]\}]+)",
                                    line_code,
                                    re.IGNORECASE,
                                )
                                if match:
                                    first_group = re.split(
                                        r"[:,\s\"']+", match.group(1).strip()
                                    )[0]
                                    line_is_pq = bool(PQ_LINE.search(first_group))
                            if not line_is_pq and is_yaml and line_code.rstrip().endswith(":") and lineno < len(file_lines):
                                if code_lines is None:
                                    code_lines = [_strip_comment_text(ln) for ln in file_lines]
                                if _yaml_first_list_item_is_pq(code_lines, lineno):
                                    line_is_pq = True
                            if (
                                not line_is_pq
                                and (
                                    cur_rid != "tls-groups"
                                    or (is_go and _PQ_OPEN_DELIM_RX.search(line_code))
                                )
                                and not is_yaml
                                and file_has_pq_default
                                and not line_code.rstrip().endswith(";")
                            ):
                                if pq_check_lines is None:
                                    if code_lines is None:
                                        code_lines = [_strip_comment_text(ln) for ln in file_lines]
                                    pq_check_lines = [_strip_quoted_strings(ln) for ln in code_lines] if is_go else code_lines
                                if _window_has_pq(pq_check_lines, lineno - 1):
                                    line_is_pq = True
                        if line_is_pq:
                            if cur_rid == "tls-groups":
                                cur_sev, cur_note, cur_rid = "INFO", "Post-quantum hybrid group configured: good.", "tls-groups-pq"
                            else:
                                continue
                    if cur_rid == "backup-upload" and _BACKUP_ENCRYPT_RX.search(line_code):
                        cur_note = _BACKUP_ENCRYPT_NOTE
                    elif cur_rid in ("ecc-keygen", "jwt-sig", "rsa-sign"):
                        if _ECC_SUB384_RX.search(line_code):
                            cur_note = cur_note + " [<384-bit ECC: deprecated NOW, disallowed after Dec 31, 2027 per NIST]"
                        elif _ECC_P384_PLUS_RX.search(line_code):
                            cur_note = cur_note + " [P-384/P-521: interim-acceptable through 2028; deprecated after Dec 31, 2028 per NIST]"
                    if cur_rid == "tls-protocols":
                        if fn.endswith((".yaml", ".yml")):
                            if not rx.search(line_code):
                                continue
                            if (":" not in line_code and "=" not in line_code
                                    and not re.search(r"TLSv?1[._][012]\b|ssl_protocols|protocols\s+tls1", line_code, re.I)):
                                continue
                        if TLS_LABEL_MAP_LINE.search(line_code):
                            continue
                        if fn.endswith(".go") and (
                            _GO_STRUCT_TAG_LINE.search(line)
                            or _GO_TLS_PARSER_CALL.search(line_code)
                            or _GO_MIN_VERSION_VAR.search(line_code)
                        ):
                            continue
                        if line_has_tls13 is None:
                            line_has_tls13 = bool(TLS13_LINE.search(line_code)) and not _TLS13_DISABLE_RX.search(line_code)
                        if line_has_tls13:
                            continue
                        if fn.endswith(".go") and _GO_MIN_TLS12.search(line_code):
                            nxt_block = "\n".join(
                                _strip_comment_text(ln)
                                for ln in file_lines[
                                    lineno:min(len(file_lines), lineno + 5)
                                ]
                            )
                            if (
                                "VersionTLS13" in nxt_block
                                or _detect_go_124_plus(root, path, go_124_cache)
                            ):
                                cur_sev = "INFO"
                                cur_note = (
                                    "Allows TLS 1.2 fallback; Go 1.24+ still negotiates "
                                    "TLS 1.3 + X25519MLKEM768 by default."
                                )

                    matched_cert = None
                    if cur_rid == "key-files" and pem_certs:
                        for c in pem_certs:
                            if c.get("line") == lineno:
                                matched_cert = {k: v for k, v in c.items() if k != "line"}
                                break
                        if matched_cert is not None:
                            cur_note = f"Offline X.509 cert: {matched_cert['summary']}."
                            c_sev, _ = _cert_severity(matched_cert, effective_path_type)
                            if SEV_ORDER[c_sev] < SEV_ORDER[cur_sev]:
                                cur_sev = c_sev

                    # Confidence & downweighting for tests/docs/vendored/comments
                    if effective_path_type in ("tests", "docs", "vendored"):
                        confidence = "low"
                        if cur_rid not in ("pqc-present", "tls-groups-pq", "key-files"):
                            cur_sev = "INFO"
                    elif is_comment:
                        confidence = "low"
                        cur_sev = "INFO"
                    elif cur_sev in ("HIGH", "MEDIUM"):
                        confidence = "high"
                    else:
                        confidence = "medium"

                    snippet = redact_secrets(line.strip())
                    if cur_rid == "key-files" and "[content hidden]" not in snippet:
                        snippet = snippet[:30] + " [content hidden]"
                    norm_snip = " ".join(snippet[:140].split())

                    key = (cur_rid, rel)
                    file_has_finding = True
                    if hit_snippets is not None:
                        hit_snippets.setdefault((cur_rid, rel_posix), []).append(norm_snip)
                    def _resolved_cs(rule_id, ln, snip):
                        if py_parsed and rule_id != "crypto-libs":
                            ast_cs = py_config_sources.get(ln)
                            if rule_id in _FIXED_ALG_KEYGEN_RULES and ast_cs == "config":
                                return classify_config_source(rel, snip, rule_id)
                            if ast_cs in ("config", "hardcoded"):
                                return ast_cs
                        return classify_config_source(rel, snip, rule_id)

                    if key not in deduped:
                        rec = {
                            "rule": cur_rid,
                            "category": cat,
                            "severity": cur_sev,
                            "confidence": confidence,
                            "path_type": effective_path_type,
                            "config_source": _resolved_cs(cur_rid, lineno, snippet),
                            "file": rel_posix,
                            "line": lineno,
                            "lines": [lineno],
                            "count": 1,
                            "snippet": snippet[:140],
                            "note": cur_note,
                        }
                        if matched_cert is not None:
                            rec["cert_info"] = matched_cert
                        deduped[key] = rec
                    else:
                        deduped[key]["count"] += 1
                        if lineno not in deduped[key]["lines"]:
                            deduped[key]["lines"].append(lineno)
                        # Upgrade if a non-comment/non-test line or higher-severity hit is seen later in the same file
                        if _should_upgrade_finding(deduped[key], confidence, cur_sev):
                            deduped[key]["confidence"] = confidence
                            deduped[key]["severity"] = cur_sev
                            deduped[key]["path_type"] = effective_path_type
                            deduped[key]["config_source"] = _resolved_cs(cur_rid, lineno, snippet)
                            deduped[key]["line"] = lineno
                            deduped[key]["snippet"] = snippet[:140]
                            deduped[key]["note"] = cur_note
                            if matched_cert is not None:
                                deduped[key]["cert_info"] = matched_cert
                        elif matched_cert is not None and "cert_info" not in deduped[key]:
                            deduped[key]["cert_info"] = matched_cert
                            deduped[key]["note"] = cur_note
        if py_parsed and py_ast_hits:
            rules_by_id = {r[0]: r for r in RULES}
            for ast_rid, ast_lineno, _ in py_ast_hits:
                if ast_rid not in rules_by_id:
                    continue
                _, cat, cur_sev, _, cur_note, _ = rules_by_id[ast_rid]
                raw_full = file_lines[ast_lineno - 1] if 1 <= ast_lineno <= len(file_lines) else ""
                ast_code = _strip_comment_text(raw_full)
                if ast_rid == "tls-protocols" and TLS13_LINE.search(ast_code) and not _TLS13_DISABLE_RX.search(ast_code):
                    continue
                if path_type in ("tests", "docs", "vendored"):
                    confidence = "low"
                    if ast_rid not in ("pqc-present", "tls-groups-pq", "key-files"):
                        cur_sev = "INFO"
                elif cur_sev in ("HIGH", "MEDIUM"):
                    confidence = "high"
                else:
                    confidence = "medium"
                raw_ln = raw_full.strip()
                snippet = redact_secrets(raw_ln)
                norm_snip = " ".join(snippet[:140].split())
                key = (ast_rid, rel)
                file_has_finding = True
                if key not in deduped:
                    if hit_snippets is not None:
                        hit_snippets.setdefault((ast_rid, rel_posix), []).append(norm_snip)
                    deduped[key] = {
                        "rule": ast_rid,
                        "category": cat,
                        "severity": cur_sev,
                        "confidence": confidence,
                        "path_type": path_type,
                        "config_source": (
                            py_config_sources[ast_lineno]
                            if (
                                ast_rid != "crypto-libs"
                                and py_config_sources.get(ast_lineno) in ("config", "hardcoded")
                                and not (ast_rid in _FIXED_ALG_KEYGEN_RULES and py_config_sources[ast_lineno] == "config")
                            )
                            else classify_config_source(rel, snippet, ast_rid)
                        ),
                        "file": rel_posix,
                        "line": ast_lineno,
                        "lines": [ast_lineno],
                        "count": 1,
                        "snippet": snippet[:140],
                        "note": cur_note,
                    }
                else:
                    if ast_lineno not in deduped[key]["lines"]:
                        deduped[key]["lines"].append(ast_lineno)
                        deduped[key]["lines"].sort()
                        deduped[key]["count"] += 1
                        if hit_snippets is not None:
                            hit_snippets.setdefault((ast_rid, rel_posix), []).append(norm_snip)
                    if _should_upgrade_finding(deduped[key], confidence, cur_sev):
                        deduped[key]["confidence"] = confidence
                        deduped[key]["severity"] = cur_sev
                        deduped[key]["config_source"] = (
                            py_config_sources[ast_lineno]
                            if ast_rid != "crypto-libs" and py_config_sources.get(ast_lineno) in ("config", "hardcoded")
                            else classify_config_source(rel, snippet, ast_rid)
                        )
                        deduped[key]["line"] = ast_lineno
                        deduped[key]["snippet"] = snippet[:140]
                        deduped[key]["note"] = cur_note
        if python_edges is not None and fn.endswith(".py") and (py_ast_edges or file_has_finding):
            python_edges[rel_posix] = py_ast_edges if py_parsed else []
    return list(deduped.values()), files_scanned


def summarize_pqcignore(pqcignore_hits):
    grouped = defaultdict(list)
    for rel_posix, pat, reason in pqcignore_hits or []:
        grouped[(pat, reason)].append(rel_posix)
    return [{"pattern": pat, "reason": reason, "files": sorted(files)} for (pat, reason), files in sorted(grouped.items())]


def render_summary(findings, files_scanned, pqcignore_hits=None, is_repo_local=False, long_line_skips=None, skipped_counts=None):
    """Compact summary grouped by rule and path type (<= 60 lines)."""
    actionable = [f for f in findings if f["confidence"] != "low" and f["severity"] != "INFO"]
    info_high = [f for f in findings if f["confidence"] != "low" and f["severity"] == "INFO"]
    skipped = [f for f in findings if f["confidence"] == "low"]

    sev_counts = defaultdict(int)
    for f in findings:
        sev_counts[f["severity"]] += 1

    out = [
        "# PQC readiness scan",
        "",
        f"Files scanned: {files_scanned}  |  Unique findings: {len(findings)}  |  "
        + "  ".join(f"{s}: {sev_counts.get(s, 0)}" for s in SEV_ORDER),
        "",
    ]
    if not actionable:
        out.append("No high/medium-confidence vulnerable crypto patterns in src/infra.")
        out.append("")

    by_rule = defaultdict(list)
    for f in actionable + info_high:
        by_rule[f["rule"]].append(f)

    rules_sorted = sorted(by_rule, key=lambda r: (SEV_ORDER[by_rule[r][0]["severity"]], r))
    for rid in rules_sorted[:15]:
        items = by_rule[rid]
        first = items[0]
        paths = defaultdict(int)
        for it in items:
            paths[it["path_type"]] += 1
        pt_str = ", ".join(f"{k}:{v}" for k, v in sorted(paths.items()))
        top = ", ".join(f"`{it['file']}:{it['line']}`" for it in items[:3])
        extra = f" (+{len(items) - 3} more)" if len(items) > 3 else ""
        out.append(f"- **[{first['severity']}] {rid}** ({pt_str}): {top}{extra}")

    if len(rules_sorted) > 15:
        out.append(f"- ... and {len(rules_sorted) - 15} more rules (use `--full` or `--json`)")

    if skipped:
        skip_paths = defaultdict(int)
        for f in skipped:
            skip_paths[f["path_type"]] += 1
        sp_str = ", ".join(f"{k}:{v}" for k, v in sorted(skip_paths.items()))
        out += ["", f"Downweighted (low confidence — {sp_str}): {len(skipped)} hit(s). Use `--full` or `--json` for details."]

    ignored = summarize_pqcignore(pqcignore_hits)
    if ignored:
        total_suppressed = sum(len(g["files"]) for g in ignored)
        desc = "; ".join(f"`{g['pattern']}` ({len(g['files'])} file(s): {g['reason']})" for g in ignored[:5])
        extra = f" (+{len(ignored) - 5} more)" if len(ignored) > 5 else ""
        src_note = " [repo-local ignore file applied]" if is_repo_local else ""
        out += ["", f"{total_suppressed} file(s) suppressed by .pqcignore (reasons listed){src_note}: {desc}{extra}"]
    elif is_repo_local:
        out += ["", "0 file(s) suppressed by .pqcignore [repo-local ignore file applied]."]

    if long_line_skips:
        uniq = sorted(set(long_line_skips))
        sample = ", ".join(f"`{f}`" for f in uniq[:3])
        extra = f" (+{len(uniq) - 3} more)" if len(uniq) > 3 else ""
        out += ["", f"Skipped {len(long_line_skips)} line(s) > {MAX_LINE_LEN} chars across {len(uniq)} file(s): {sample}{extra}."]

    if skipped_counts:
        details = ", ".join(f"{k}: {v}" for k, v in sorted(skipped_counts.items()))
        out += ["", f"NOT CHECKED: Skipped {sum(skipped_counts.values())} item(s) ({details})."]

    out += ["", "_Heuristic scan: review each hit in context before acting._"]
    return "\n".join(out)


def inline_code(text):
    """Wrap text in a Markdown code span that survives backticks in the text."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def render_markdown(findings, files_scanned, max_per_rule, pqcignore_hits=None, is_repo_local=False, long_line_skips=None, skipped_counts=None):
    by_rule = defaultdict(list)
    for f in findings:
        by_rule[f["rule"]].append(f)
    sev_counts = defaultdict(int)
    for f in findings:
        sev_counts[f["severity"]] += 1

    out = ["# PQC readiness scan", "",
           f"Files scanned: {files_scanned}  |  Findings: {len(findings)}  |  "
           + "  ".join(f"{s}: {sev_counts.get(s, 0)}" for s in SEV_ORDER), ""]
    if sev_counts.get("HIGH", 0) == 0 and sev_counts.get("MEDIUM", 0) == 0:
        out += ["No quantum-vulnerable crypto patterns found by the scanner. "
                "That does not prove there are none (dynamic config, other languages, "
                "infrastructure outside the repo).", ""]

    rules_sorted = sorted(by_rule, key=lambda r: (SEV_ORDER[by_rule[r][0]["severity"]], r))
    for rid in rules_sorted:
        items = by_rule[rid]
        first = items[0]
        out.append(f"## [{first['severity']}] {rid} ({first['category']}): {len(items)} file(s)")
        out.append(f"_{first['note']}_")
        out.append("")
        shown = items if max_per_rule is None else items[:max_per_rule]
        for it in shown:
            lines_list = it.get("lines") or [it["line"]]
            loc = f"{it['file']}:{','.join(str(x) for x in lines_list)}"
            cnt = f" (x{it['count']})" if it.get("count", 1) > 1 else ""
            out.append(f"- `{loc}` [{it['confidence']}/{it['path_type']}/{it.get('config_source', 'unknown')}]{cnt}: {inline_code(it['snippet'])}")
        if max_per_rule is not None and len(items) > max_per_rule:
            out.append(f"- ... and {len(items) - max_per_rule} more (use --full or --json for all)")
        out.append("")
    ignored = summarize_pqcignore(pqcignore_hits)
    if ignored or is_repo_local:
        total_suppressed = sum(len(g["files"]) for g in ignored)
        src_note = " (repo-local ignore file applied)" if is_repo_local else ""
        out.append(f"## Suppressed by .pqcignore{src_note}: {total_suppressed} file(s)")
        for g in ignored:
            out.append(f"- `{g['pattern']}` ({len(g['files'])} file(s)): {g['reason']}")
        out.append("")
    if long_line_skips:
        uniq = sorted(set(long_line_skips))
        out.append(f"## Skipped long lines (> {MAX_LINE_LEN} chars): {len(long_line_skips)} line(s) across {len(uniq)} file(s)")
        for f in uniq[:10]:
            out.append(f"- `{f}`")
        if len(uniq) > 10:
            out.append(f"- ... and {len(uniq) - 10} more")
        out.append("")
    if skipped_counts:
        out.append(f"## Not checked (skipped inputs): {sum(skipped_counts.values())} item(s)")
        for reason, count in sorted(skipped_counts.items()):
            out.append(f"- `{reason}`: {count}")
        out.append("")
    out.append("_Heuristic scan: review each hit in context before acting._")
    return "\n".join(out)


SARIF_LEVELS = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def render_sarif(findings):
    """Render findings as a SARIF 2.1.0 document."""
    rules_meta = []
    for rid, cat, sev, _, note, _ in RULES:
        rules_meta.append({
            "id": rid,
            "name": rid,
            "shortDescription": {"text": f"[{cat}] {rid}"},
            "fullDescription": {"text": note},
            "defaultConfiguration": {"level": SARIF_LEVELS.get(sev, "note")},
        })
    rules_meta.append({
        "id": "tls-groups-pq",
        "name": "tls-groups-pq",
        "shortDescription": {"text": "[key-exchange] tls-groups-pq"},
        "fullDescription": {"text": "Post-quantum hybrid group configured: good."},
        "defaultConfiguration": {"level": SARIF_LEVELS["INFO"]},
    })
    results = []
    for f in findings:
        msg = f"{f['note']} (matched: {f['snippet']})" if f.get("snippet") else f["note"]
        results.append({
            "ruleId": f["rule"],
            "level": SARIF_LEVELS.get(f["severity"], "note"),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f["file"].replace("\\", "/"),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {"startLine": f["line"]},
                },
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pqc-migration-scan",
                    "informationUri": "https://github.com/sujalmallick/pqc-migration-skill",
                    "rules": rules_meta,
                },
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def finding_fingerprint(finding, hit_snippets=None):
    """Stable SHA-256 fingerprint for baseline matching using all redacted hit snippets when available."""
    key = (finding.get("rule", ""), finding.get("file", ""))
    snippets = hit_snippets.get(key) if hit_snippets is not None else None
    if snippets:
        body = "\0".join(sorted(snippets))
        payload = f"{key[0]}\0{key[1]}\0{len(snippets)}\0{body}"
    else:
        snippet = " ".join(str(finding.get("snippet", "")).split())
        count = finding.get("count", 1)
        payload = f"{key[0]}\0{key[1]}\0{count}\0{snippet}"
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def write_baseline(path, findings, hit_snippets=None):
    """Write deterministic baseline JSON containing sorted finding fingerprints."""
    fps = sorted({finding_fingerprint(f, hit_snippets) for f in findings})
    data = {"baseline_version": 1, "fingerprints": fps}
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def load_baseline(path):
    """Load baseline JSON and return (set_of_fingerprints, error_message)."""
    if not os.path.isfile(path):
        return set(), f"baseline file not found: {path}"
    try:
        if os.path.getsize(path) > MAX_BASELINE_BYTES:
            return set(), f"baseline file exceeds {MAX_BASELINE_BYTES} bytes: {path}"
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return set(), f"failed to read baseline file {path}: {exc}"
    if not isinstance(data, dict) or data.get("baseline_version") != 1:
        return set(), f"invalid baseline format (expected baseline_version: 1): {path}"
    fps = data.get("fingerprints")
    if not isinstance(fps, list) or not all(isinstance(x, str) for x in fps):
        return set(), f"invalid baseline format (fingerprints must be a list of strings): {path}"
    return set(fps), None


def validate_git_ref(ref):
    """Validate a git ref string before passing it to git diff."""
    raw = ref.strip()
    if not raw or raw != ref:
        raise ValueError(f"invalid git ref {ref!r}")
    if raw.startswith("-") or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw) or not _VALID_GIT_REF_RE.match(raw):
        raise ValueError(f"invalid git ref {ref!r}")
    return raw


def git_changed_files(root, base_ref):
    """Return (set_of_rel_posix_paths, error_message) changed since base_ref...HEAD."""
    try:
        ref = validate_git_ref(base_ref)
    except ValueError as exc:
        return None, str(exc)
    top_cmd = ["git", "-C", root, "rev-parse", "--show-toplevel"]
    try:
        top_proc = subprocess.run(top_cmd, capture_output=True, timeout=30)  # allowlist: resolves git repo root with shell=False
    except subprocess.TimeoutExpired:  # allowlist: handles git rev-parse timeout
        return None, "git rev-parse timed out"
    except FileNotFoundError:
        return None, "git CLI not found"
    if top_proc.returncode != 0:
        err = top_proc.stderr.decode("utf-8", errors="replace").strip()
        return None, f"git rev-parse failed (exit {top_proc.returncode}): {err or 'unknown error'}"
    toplevel_real = os.path.realpath(top_proc.stdout.decode("utf-8", errors="replace").strip())
    cmd = ["git", "-C", root, "diff", "--name-only", "-z", f"{ref}...HEAD", "--"]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=30)  # allowlist: runs local git diff with shell=False and validated ref
    except subprocess.TimeoutExpired:  # allowlist: handles git diff timeout
        return None, "git diff timed out"
    except FileNotFoundError:
        return None, "git CLI not found"
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return None, f"git diff failed (exit {proc.returncode}): {err or 'unknown error'}"
    root_real = os.path.realpath(root)
    try:
        if os.path.commonpath([toplevel_real, root_real]) != toplevel_real:
            return None, f"scan root {root_real} is outside git toplevel {toplevel_real}"
    except ValueError:
        return None, f"scan root {root_real} cannot be mapped from git toplevel {toplevel_real}"
    changed = set()
    for entry in proc.stdout.split(b"\x00"):
        if not entry:
            continue
        rel = entry.decode("utf-8", errors="replace").replace("\\", "/")
        if rel.startswith("/") or ".." in rel.split("/"):
            continue
        full = os.path.realpath(os.path.join(toplevel_real, rel))
        try:
            if os.path.commonpath([root_real, full]) != root_real:
                continue
        except ValueError:
            continue
        changed.add(os.path.relpath(full, root_real).replace("\\", "/"))
    return changed, None


def _csv_safe_cell(value):
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def main():
    for stream in (sys.stdout, sys.stderr):
        try:  # Windows consoles default to a legacy codepage
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="path to repository root")
    output_mode = ap.add_mutually_exclusive_group()
    output_mode.add_argument("--json", action="store_true", help="output JSON instead of markdown")
    output_mode.add_argument("--csv", action="store_true", help="output findings as CSV instead of markdown")
    output_mode.add_argument("--full", action="store_true", help="show full per-rule file list in markdown")
    output_mode.add_argument("--sarif", action="store_true", help="output SARIF 2.1.0 JSON instead of markdown")
    output_mode.add_argument("--cbom", action="store_true", help="output CycloneDX 1.6 CBOM JSON instead of markdown")
    output_mode.add_argument("--graph", action="store_true", help="output cryptographic dependency graph and risk scores")
    output_mode.add_argument("--html", action="store_true", help="output standalone offline HTML report instead of markdown")
    ap.add_argument("--graph-format", choices=["json", "mermaid"], default="json",
                    help="format for --graph output (default: json)")
    ap.add_argument("--graph-bucket", action="append", metavar="BUCKET",
                    help="keep only graph findings in this bucket: DO NOW, PLAN LATER, KEEP FLEXIBLE, SKIPPED "
                         "(repeatable or comma-separated)")
    ap.add_argument("--graph-min-risk", type=int, metavar="0-100",
                    help="keep only graph findings with at least this risk score "
                         "(0 keeps every finding, but still drops libraries of files without findings)")
    ap.add_argument("--max-per-rule", type=int, default=None,
                    help="cap hits shown per rule in --full markdown (default: unlimited)")
    ap.add_argument("--exclude", action="append", default=[], help="glob to skip (repeatable)")
    ap.add_argument("--ignore-file", help="path to .pqcignore file (default: <repo>/.pqcignore)")
    ap.add_argument("--fail-on", type=str.upper, choices=["HIGH", "MEDIUM", "LOW"],
                    help="exit 1 if any finding at or above this severity (for CI)")
    ap.add_argument("--baseline", help="path to baseline JSON; suppress matching existing findings")
    ap.add_argument("--write-baseline", help="write current findings to a baseline JSON file")
    ap.add_argument("--diff", dest="diff_base", help="scan only files changed since <git_ref>...HEAD")
    ap.add_argument("--json-out", help="write JSON output to PATH in the same scan pass")
    ap.add_argument("--csv-out", help="write CSV output to PATH in the same scan pass")
    ap.add_argument("--cbom-out", help="write CycloneDX 1.6 CBOM JSON to PATH in the same scan pass")
    ap.add_argument("--graph-out", help="write dependency graph JSON/Mermaid to PATH in the same scan pass")
    ap.add_argument("--sarif-out", help="write SARIF 2.1.0 JSON to PATH in the same scan pass")
    ap.add_argument("--html-out", help="write standalone offline HTML report to PATH in the same scan pass")
    args = ap.parse_args()

    if args.max_per_rule is not None and args.max_per_rule <= 0:
        ap.error("--max-per-rule must be >= 1")
    if args.max_per_rule is not None and not args.full:
        ap.error("--max-per-rule requires --full")
    if args.baseline and args.write_baseline:
        ap.error("--baseline and --write-baseline cannot be used together")
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    graph_buckets = None
    if args.graph_bucket is not None or args.graph_min_risk is not None:
        if not (args.graph or args.graph_out):
            ap.error("--graph-bucket and --graph-min-risk require --graph or --graph-out")
        if args.graph_min_risk is not None and not 0 <= args.graph_min_risk <= 100:
            ap.error("--graph-min-risk must be between 0 and 100")
        if args.graph_bucket is not None:
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            from graph import parse_buckets
            try:
                graph_buckets = parse_buckets(args.graph_bucket)
            except ValueError as exc:
                ap.error(f"--graph-bucket: {exc}")

    root = os.path.abspath(args.repo)
    if not os.path.isdir(root):
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    pqcignore_rules, pqcignore_errors, is_repo_local = load_pqcignore(root, args.ignore_file)
    if pqcignore_errors:
        for err in pqcignore_errors:
            print(f"error: .pqcignore: {err}", file=sys.stderr)
        return 2

    baseline_fps = None
    if args.baseline:
        baseline_fps, baseline_err = load_baseline(args.baseline)
        if baseline_err:
            print(f"error: {baseline_err}", file=sys.stderr)
            return 2

    only_files = None
    if args.diff_base:
        only_files, diff_err = git_changed_files(root, args.diff_base)
        if diff_err:
            print(f"error: --diff: {diff_err}", file=sys.stderr)
            return 2

    pqcignore_hits = []
    long_line_skips = []
    skipped_counts = {}
    skipped_files = {}
    hit_snippets = {}
    want_cbom = bool(args.cbom or args.cbom_out)
    want_graph = bool(args.graph or args.graph_out)
    want_html = bool(args.html or args.html_out)
    want_inventory = want_cbom or want_graph
    collected_lockfiles = [] if want_inventory else None
    python_edges = {} if want_graph else None
    findings, n = scan(
        root, args.exclude, pqcignore_rules, pqcignore_hits, long_line_skips,
        skipped_counts, only_files, skipped_files, hit_snippets,
        lockfiles=collected_lockfiles, python_edges=python_edges,
    )
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["rule"], f["file"], f["line"]))

    if args.write_baseline:
        try:
            write_baseline(args.write_baseline, findings, hit_snippets)
        except OSError as exc:
            print(f"error: failed to write baseline: {exc}", file=sys.stderr)
            return 2
    if baseline_fps is not None:
        findings = [f for f in findings if finding_fingerprint(f, hit_snippets) not in baseline_fps]

    def _build_json_payload():
        payload = {"schema_version": 1, "skill_version": SKILL_VERSION}
        payload["files_scanned"] = n
        payload["findings"] = findings
        if is_repo_local:
            payload["pqcignore_source"] = "repo-local ignore file applied"
        ignored = summarize_pqcignore(pqcignore_hits)
        if ignored:
            payload["pqcignore_applied"] = ignored
        if long_line_skips:
            payload["skipped_long_lines"] = {
                "count": len(long_line_skips),
                "max_line_len": MAX_LINE_LEN,
                "files": sorted(set(long_line_skips)),
            }
        if skipped_counts:
            payload["skipped"] = dict(sorted(skipped_counts.items()))
        if skipped_files:
            payload["skipped_files"] = {k: sorted(v) for k, v in sorted(skipped_files.items())}
        return payload

    def _render_csv(items):
        columns = [
            "rule", "category", "severity", "confidence", "path_type",
            "config_source", "file", "line", "count", "snippet", "note",
        ]
        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(
            buffer,
            fieldnames=columns,
            extrasaction="ignore",
            lineterminator="\r\n",
        )
        writer.writeheader()

        dangerous_prefixes = ("=", "+", "-", "@", "\t", "\r")

        for item in items:
            row = {}
            for column in columns:
                row[column] = _csv_safe_cell(item.get(column, ""))
            writer.writerow(row)

        return buffer.getvalue()

    def _write_out(out_path, content):
        try:
            parent = os.path.dirname(os.path.abspath(out_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content if content.endswith("\n") else content + "\n")
        except OSError as exc:
            print(f"error: failed to write {out_path}: {exc}", file=sys.stderr)
            return False
        return True

    lockfile_deps = None
    if want_inventory or want_html:
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
    if want_inventory:
        import cbom
        lockfile_deps = cbom.extract_lockfile_deps(root, SKIP_DIRS, lockfiles=collected_lockfiles)
    html_output = None
    if want_html:
        import html_report
        html_output = html_report.render_html(
            findings, n, repo_root=root, skill_version=SKILL_VERSION,
            pqcignore_hits=pqcignore_hits, is_repo_local=is_repo_local,
            long_line_skips=long_line_skips, max_line_len=MAX_LINE_LEN,
            skipped_counts=skipped_counts,
        )

    if args.json_out:
        if not _write_out(args.json_out, json.dumps(_build_json_payload(), indent=2)):
            return 2
    if args.csv_out:
        if not _write_out(args.csv_out, _render_csv(findings)):
            return 2
    if args.sarif_out:
        if not _write_out(args.sarif_out, render_sarif(findings)):
            return 2
    if args.cbom_out:
        if not _write_out(args.cbom_out, json.dumps(cbom.build_cbom(findings, root, n, skill_version=SKILL_VERSION, lockfile_deps=lockfile_deps), indent=2)):
            return 2
    if args.graph_out:
        import graph
        g_out = graph.build_graph(
            findings, root, n, skill_version=SKILL_VERSION, lockfile_deps=lockfile_deps, python_edges=python_edges,
            buckets=graph_buckets, min_risk=args.graph_min_risk,
        )
        if not _write_out(
            args.graph_out,
            graph.render_mermaid(g_out) if args.graph_format == "mermaid" else json.dumps(g_out, indent=2),
        ):
            return 2
    if args.html_out:
        if not _write_out(args.html_out, html_output):
            return 2
    if args.json:
        print(json.dumps(_build_json_payload(), indent=2))
    elif args.csv:
        print(_render_csv(findings), end="")
    elif args.sarif:
        print(render_sarif(findings))
    elif args.cbom:
        print(json.dumps(cbom.build_cbom(findings, root, n, skill_version=SKILL_VERSION, lockfile_deps=lockfile_deps), indent=2))
    elif args.graph:
        import graph
        graph_data = graph.build_graph(
            findings, root, n, skill_version=SKILL_VERSION, lockfile_deps=lockfile_deps, python_edges=python_edges,
            buckets=graph_buckets, min_risk=args.graph_min_risk,
        )
        if args.graph_format == "mermaid":
            print(graph.render_mermaid(graph_data))
        else:
            print(json.dumps(graph_data, indent=2))
    elif args.html:
        print(html_output, end="")
    elif args.full:
        print(render_markdown(findings, n, args.max_per_rule, pqcignore_hits, is_repo_local, long_line_skips, skipped_counts))
    else:
        print(render_summary(findings, n, pqcignore_hits, is_repo_local, long_line_skips, skipped_counts))

    if args.fail_on:
        limit = SEV_ORDER[args.fail_on]
        if any(SEV_ORDER[f["severity"]] <= limit for f in findings):
            return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
