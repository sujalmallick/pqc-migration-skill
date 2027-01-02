#!/usr/bin/env python3
"""Pure-stdlib offline ASN.1/DER/PEM X.509 certificate inspector.

Extracts public-key algorithm, named curve, key bit size, BasicConstraints CA
flag, and NIST Dec 30, 2026 / USG transition tier without OpenSSL or external
dependencies. Never decodes or exposes private-key contents.
"""
import argparse
import base64  # allowlist: decodes PEM CERTIFICATE base64 payload offline
import json
import os
import re
import stat
import sys

MAX_CERT_BYTES = 1_000_000
MAX_DER_DEPTH = 32
DER_CERT_EXTS = (".der", ".cer", ".crt")

_PEM_CERT_RX = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----"
)

# Standard X.509 SubjectPublicKeyInfo algorithm & curve OIDs.
_ALG_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    # NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA) & FIPS 203 (ML-KEM)
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

_CURVE_OIDS = {
    "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.132.0.33": ("P-224", 224),
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.132.0.1": ("sect163k1", 163),
    "1.3.132.0.26": ("sect233k1", 233),
    "1.3.132.0.27": ("sect233r1", 233),
    "1.3.132.0.16": ("sect283k1", 283),
    "1.3.132.0.17": ("sect283r1", 283),
    "1.3.132.0.36": ("sect409k1", 409),
    "1.3.132.0.37": ("sect409r1", 409),
    "1.3.132.0.38": ("sect571k1", 571),
    "1.3.132.0.39": ("sect571r1", 571),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}

_EXT_BASIC_CONSTRAINTS_OID = "2.5.29.19"
_SUB384_ALGOS = {"Ed25519", "X25519"}
_P384_PLUS_ALGOS = {"Ed448", "X448"}
_FIXED_BITS = {"Ed25519": 256, "X25519": 256, "Ed448": 448, "X448": 448}


def _read_tlv(data, offset, end, depth=0):
    """Read a single DER TLV starting at offset; return (tag, val_start, val_end, next_offset) or None."""
    if depth > MAX_DER_DEPTH or offset >= end:
        return None
    tag = data[offset]
    offset += 1
    if offset >= end:
        return None
    # High-tag-number form (unused in standard X.509 headers) — bail safely.
    if (tag & 0x1F) == 0x1F:
        return None
    length_byte = data[offset]
    offset += 1
    if length_byte < 0x80:
        length = length_byte
    elif length_byte == 0x80:
        # Indefinite BER length is invalid in DER certificates.
        return None
    else:
        num_bytes = length_byte & 0x7F
        if num_bytes > 4 or offset + num_bytes > end:
            return None
        length = int.from_bytes(data[offset:offset + num_bytes], "big")
        offset += num_bytes
    val_end = offset + length
    if val_end > end:
        return None
    return tag, offset, val_end, val_end


def _iter_children(data, start, end, depth=0):
    """Return list of (tag, val_start, val_end) direct children of a constructed DER element."""
    if depth > MAX_DER_DEPTH:
        return None
    items = []
    pos = start
    while pos < end:
        tlv = _read_tlv(data, pos, end, depth)
        if tlv is None:
            return None
        tag, vs, ve, pos = tlv
        items.append((tag, vs, ve))
    return items


def _decode_oid(raw):
    """Decode DER OBJECT IDENTIFIER content bytes to dotted string."""
    if not raw:
        return None
    first = raw[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    val = 0
    in_arc = False
    for b in raw[1:]:
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        return None
    return ".".join(str(a) for a in arcs)


def _decode_int_bit_length(raw):
    """Return bit length of a positive DER INTEGER content slice."""
    if not raw:
        return None
    # Reject negative integers (top bit set with no leading zero padding).
    if raw[0] & 0x80:
        return None
    stripped = raw.lstrip(b"\x00")
    if not stripped:
        return 0
    return int.from_bytes(stripped, "big").bit_length()


def _extract_is_ca(data, exts_start, exts_end, depth):
    """Parse X.509v3 extensions [3] EXPLICIT SEQUENCE and return True/False for BasicConstraints cA."""
    seq = _read_tlv(data, exts_start, exts_end, depth)
    if seq is None or seq[0] != 0x30:
        return False
    ext_list = _iter_children(data, seq[1], seq[2], depth + 1)
    if not ext_list:
        return False
    for tag, vs, ve in ext_list:
        if tag != 0x30:
            continue
        fields = _iter_children(data, vs, ve, depth + 2)
        if not fields or len(fields) < 2 or fields[0][0] != 0x06:
            continue
        oid = _decode_oid(data[fields[0][1]:fields[0][2]])
        if oid != _EXT_BASIC_CONSTRAINTS_OID:
            continue
        val_tag, ovs, ove = fields[-1]
        if val_tag != 0x04:
            return False
        bc_seq = _read_tlv(data, ovs, ove, depth + 3)
        if bc_seq is None or bc_seq[0] != 0x30:
            return False
        bc_children = _iter_children(data, bc_seq[1], bc_seq[2], depth + 4)
        if not bc_children:
            return False
        if bc_children[0][0] == 0x01 and bc_children[0][2] > bc_children[0][1]:
            return data[bc_children[0][1]] != 0x00
        return False
    return False


def _classify_nist_tier(algorithm, curve, key_bits):
    """Classify certificate public key under USG Dec 30, 2026 & NIST accelerated timelines."""
    if algorithm.startswith(("ML-DSA", "SLH-DSA", "ML-KEM")):
        return "pqc"
    if algorithm == "DSA":
        return "immediate_mitigation"
    if algorithm in _SUB384_ALGOS:
        return "sub384_deprecated"
    if algorithm in _P384_PLUS_ALGOS:
        return "interim_p384_plus"
    if algorithm == "EC":
        if curve and curve.startswith(("sect", "K-", "B-")):
            if key_bits is not None and key_bits < 384:
                return "sub384_deprecated"
            return "nist_deprecated_binary"
        if key_bits is not None and key_bits < 384:
            return "sub384_deprecated"
        if key_bits is not None and key_bits >= 384:
            return "interim_p384_plus"
        return "unknown"
    if algorithm in ("RSA", "RSA-PSS"):
        if key_bits is not None and key_bits < 2048:
            return "rsa_legacy_small"
        if key_bits is not None:
            return "rsa_2048_plus"
        return "unknown"
    return "unknown"


def _format_summary(info):
    """Render concise single-line summary for scanner notes."""
    algo = info["algorithm"]
    curve = info.get("curve")
    bits = info.get("key_bits")
    is_ca = info.get("is_ca", False)
    parts = [algo]
    if curve:
        parts.append(curve)
    meta = []
    if bits:
        meta.append(f"{bits}-bit")
    if is_ca:
        meta.append("CA=true")
    label = " ".join(parts) + (f" ({', '.join(meta)})" if meta else "")

    tier = info["nist_tier"]
    if tier == "immediate_mitigation":
        return f"{label} — USG Dec 30, 2026: DSA mitigate immediately"
    if tier == "sub384_deprecated":
        extra = "; P-256 CA distrust Feb/Mar 2027" if (is_ca and curve == "P-256") else ""
        return f"{label} — <384-bit ECC deprecated NOW, disallowed after Dec 31, 2027 (NIST){extra}"
    if tier == "interim_p384_plus":
        return f"{label} — interim-acceptable through 2028; deprecated after Dec 31, 2028 (NIST)"
    if tier == "nist_deprecated_binary":
        return f"{label} — binary ECC deprecated (NIST); migrate to PQC or interim P-384/P-521"
    if tier == "rsa_legacy_small":
        return f"{label} — RSA <2048-bit disallowed for signing (NIST)"
    if tier == "rsa_2048_plus":
        return f"{label} — deprecated after Dec 31, 2028; disallowed after Dec 31, 2032 (NIST)"
    if tier == "pqc":
        return f"{label} — post-quantum algorithm"
    return label


def parse_der_certificate(data):
    """Parse a DER-encoded X.509 certificate bytes object.

    Returns a metadata dict on success, or None if bytes are not a valid X.509 cert.
    """
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_CERT_BYTES:
        return None
    buf = bytes(data)
    top = _read_tlv(buf, 0, len(buf), 0)
    if top is None or top[0] != 0x30:
        return None
    cert_fields = _iter_children(buf, top[1], top[2], 1)
    if not cert_fields or len(cert_fields) < 3:
        return None
    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    if cert_fields[0][0] != 0x30 or cert_fields[1][0] != 0x30 or cert_fields[2][0] != 0x03:
        return None
    tbs_fields = _iter_children(buf, cert_fields[0][1], cert_fields[0][2], 2)
    if not tbs_fields or len(tbs_fields) < 6:
        return None

    idx = 0
    # Optional explicit [0] version
    if tbs_fields[0][0] == 0xA0:
        idx = 1
    # TBS layout after optional version: serial(0), sigAlg(1), issuer(2), validity(3), subject(4), spki(5)
    spki_idx = idx + 5
    if spki_idx >= len(tbs_fields) or tbs_fields[spki_idx][0] != 0x30:
        return None
    spki_children = _iter_children(buf, tbs_fields[spki_idx][1], tbs_fields[spki_idx][2], 3)
    if not spki_children or len(spki_children) < 2:
        return None
    alg_seq_tag, avs, ave = spki_children[0]
    spk_tag, bvs, bve = spki_children[1]
    if alg_seq_tag != 0x30 or spk_tag != 0x03 or bve <= bvs:
        return None
    alg_children = _iter_children(buf, avs, ave, 4)
    if not alg_children or alg_children[0][0] != 0x06:
        return None
    alg_oid = _decode_oid(buf[alg_children[0][1]:alg_children[0][2]])
    if alg_oid is None:
        return None
    algorithm = _ALG_OIDS.get(alg_oid, f"OID:{alg_oid}")
    curve = None
    key_bits = _FIXED_BITS.get(algorithm)

    # BIT STRING starts with unused-bits byte.
    unused = buf[bvs]
    if unused > 7:
        return None
    key_bytes = buf[bvs + 1:bve]

    if algorithm in ("RSA", "RSA-PSS"):
        rsa_seq = _read_tlv(key_bytes, 0, len(key_bytes), 0)
        if rsa_seq is not None and rsa_seq[0] == 0x30:
            rsa_parts = _iter_children(key_bytes, rsa_seq[1], rsa_seq[2], 1)
            if rsa_parts and rsa_parts[0][0] == 0x02:
                key_bits = _decode_int_bit_length(key_bytes[rsa_parts[0][1]:rsa_parts[0][2]])
    elif algorithm == "EC" and len(alg_children) >= 2 and alg_children[1][0] == 0x06:
        curve_oid = _decode_oid(buf[alg_children[1][1]:alg_children[1][2]])
        if curve_oid in _CURVE_OIDS:
            curve, key_bits = _CURVE_OIDS[curve_oid]
        elif curve_oid:
            curve = f"OID:{curve_oid}"
    elif algorithm == "DSA" and len(alg_children) >= 2 and alg_children[1][0] == 0x30:
        dsa_params = _iter_children(buf, alg_children[1][1], alg_children[1][2], 5)
        if dsa_params and dsa_params[0][0] == 0x02:
            key_bits = _decode_int_bit_length(buf[dsa_params[0][1]:dsa_params[0][2]])

    is_ca = False
    for tag, vs, ve in tbs_fields[spki_idx + 1:]:
        if tag == 0xA3:
            is_ca = _extract_is_ca(buf, vs, ve, 3)
            break

    tier = _classify_nist_tier(algorithm, curve, key_bits)
    info = {
        "format": "der",
        "algorithm": algorithm,
        "curve": curve,
        "key_bits": key_bits,
        "is_ca": is_ca,
        "nist_tier": tier,
    }
    info["summary"] = _format_summary(info)
    return info


def inspect_pem_certificates(text):
    """Extract and inspect all PEM CERTIFICATE blocks in text (never parses private keys)."""
    results = []
    if "-----BEGIN CERTIFICATE-----" not in text:
        return results
    for m in _PEM_CERT_RX.finditer(text):
        b64 = re.sub(r"\s+", "", m.group(1))
        if not b64 or len(b64) > MAX_CERT_BYTES:
            continue
        try:
            der = base64.b64decode(b64, validate=True)  # allowlist: decodes PEM CERTIFICATE base64 payload offline
        except ValueError:
            continue
        info = parse_der_certificate(der)
        if info is not None:
            info["format"] = "pem"
            info["line"] = text.count("\n", 0, m.start()) + 1
            results.append(info)
    return results


def _is_reparse_point(st):
    """Return True for Windows symlinks/junctions/reparse points."""
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(file_attrs & reparse_flag)


def _read_cert_file_safely(path):
    """Read a regular, non-symlink certificate file bounded by MAX_CERT_BYTES.

    Returns (raw_bytes, None) on success, or (None, error_message) on refusal.
    """
    try:
        st = os.lstat(path)
    except OSError as exc:
        return None, f"cannot access '{path}': {exc.strerror or exc}"
    if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st):
        return None, f"refusing symlink or reparse point '{path}'"
    if not stat.S_ISREG(st.st_mode):
        return None, f"refusing non-regular file '{path}'"
    if st.st_size > MAX_CERT_BYTES:
        return None, f"refusing file larger than {MAX_CERT_BYTES} bytes: '{path}'"
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, f"cannot open '{path}': {exc.strerror or exc}"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or _is_reparse_point(fst):
            return None, f"refusing non-regular file '{path}'"
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_CERT_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CERT_BYTES:
                return None, f"refusing file larger than {MAX_CERT_BYTES} bytes: '{path}'"
            chunks.append(chunk)
    except OSError as exc:
        return None, f"cannot read '{path}': {exc.strerror or exc}"
    finally:
        os.close(fd)
    return b"".join(chunks), None


def _inspect_bytes(raw, path):
    """Inspect certificate bytes as PEM first (if marker present), otherwise DER."""
    ext = os.path.splitext(path)[1].lower()
    if b"-----BEGIN CERTIFICATE-----" in raw or ext == ".pem":
        text = raw.decode("utf-8", errors="ignore")
        certs = inspect_pem_certificates(text)
        if certs:
            return certs
        if ext == ".pem" or b"-----BEGIN " in raw:
            return []
    info = parse_der_certificate(raw)
    return [info] if info is not None else []


def main(argv=None):
    """CLI entry point for inspecting a single X.509 certificate file offline."""
    parser = argparse.ArgumentParser(
        description=(
            "Inspect a single X.509 certificate (.pem, .der, .cer, .crt) offline "
            "using Python's standard library only. Never parses private keys."
        )
    )
    parser.add_argument("cert_path", help="Path to a .pem, .der, .cer, or .crt certificate file.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output instead of text.")
    args = parser.parse_args(argv)

    raw, err = _read_cert_file_safely(args.cert_path)
    if err is not None:
        print(f"error: {err}", file=sys.stderr)
        return 2

    certs = _inspect_bytes(raw, args.cert_path)
    if not certs:
        print(f"error: no valid X.509 certificate found in '{args.cert_path}'", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"file": args.cert_path, "certificates": certs}, indent=2))
    else:
        for idx, info in enumerate(certs, 1):
            prefix = f"[{idx}] " if len(certs) > 1 else ""
            print(f"{prefix}{info['summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
