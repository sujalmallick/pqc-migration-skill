#!/usr/bin/env python3
"""CycloneDX 1.6 CBOM builder and offline lockfile crypto-dependency extractor."""
import json
import os
import re

CRYPTO_PKG_RX = re.compile(
    r"(?i)(?:^|[/._-])(?:crypto|cryptography|pycryptodome|jsonwebtoken|node-forge|"
    r"jose|jwk|pgp|gpg|ssl|tls|rustls|openssl|ring|p256|p384|k256|ed25519|"
    r"elliptic|tweetnacl|rsa|ecdsa|x509|circl|liboqs|oqs|pqcrypto|ml-?kem|ml-?dsa)"
)

CLASSICAL_ONLY_PKGS = {
    "p256", "p384", "k256", "ed25519-dalek", "rsa", "ecdsa",
    "elliptic", "node-forge", "tweetnacl", "jsonwebtoken", "pycryptodome",
}

PQC_READY_PKGS = {"circl", "cloudflare/circl", "liboqs", "oqs", "pqcrypto", "ml-kem", "ml-dsa"}

PRIMITIVE_MAP = {
    "kex-ecdh": ("algorithm", "key-agree"),
    "tls-groups": ("protocol", "other"),
    "tls-protocols": ("protocol", "other"),
    "tls-policy": ("protocol", "other"),
    "old-runtime": ("related-crypto-material", "other"),
    "rsa-encrypt": ("algorithm", "pke"),
    "pgp-encrypt": ("algorithm", "pke"),
    "rsa-keygen": ("algorithm", "key-agree"),
    "ecc-keygen": ("algorithm", "signature"),
    "dsa-keygen": ("algorithm", "signature"),
    "jwt-sig": ("algorithm", "signature"),
    "rsa-sign": ("algorithm", "signature"),
    "codesign": ("algorithm", "signature"),
    "key-files": ("related-crypto-material", "other"),
    "crypto-libs": ("related-crypto-material", "other"),
    "pqc-present": ("algorithm", "kem"),
    "tls-groups-pq": ("protocol", "other"),
}

LOCKFILE_ECOSYSTEMS = {
    "package-lock.json": "npm",
    "Cargo.lock": "cargo",
    "go.sum": "golang",
    "uv.lock": "pypi",
    "poetry.lock": "pypi",
    "composer.lock": "composer",
}

_TOML_NAME_RX = re.compile(r'^\s*name\s*=\s*"([^"]+)"')
_TOML_VER_RX = re.compile(r'^\s*version\s*=\s*"([^"]+)"')


def _parse_ver_tuple(ver):
    nums = re.findall(r"\d+", ver.lstrip("vV"))
    return tuple(int(x) for x in nums[:3]) if nums else ()


def classify_pqc_status(name, version):
    """Classify a crypto dependency as pqc_ready, classical_only, or check_version."""
    low = name.lower().rsplit("/", 1)[-1]
    full_low = name.lower()
    for p in PQC_READY_PKGS:
        if p in full_low:
            return "pqc_ready"
    vt = _parse_ver_tuple(version)
    if low == "cryptography" and vt >= (44, 0):
        return "pqc_ready"
    if "openssl" in low and vt >= (3, 5):
        return "pqc_ready"
    if "golang.org/x/crypto" in full_low and vt >= (0, 31):
        return "pqc_ready"
    if low in CLASSICAL_ONLY_PKGS:
        return "classical_only"
    return "check_version"


def _is_crypto_pkg(name):
    return bool(CRYPTO_PKG_RX.search(name))


def _make_purl(ecosystem, name, version):
    clean_ver = version.lstrip("v") if ecosystem == "golang" else version
    return f"pkg:{ecosystem}/{name}@{clean_ver}" if clean_ver else f"pkg:{ecosystem}/{name}"


def _parse_package_lock(raw):
    data = json.loads(raw)
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or pkg_path.split("node_modules/")[-1]
            ver = str(meta.get("version", ""))
            if name and ver and _is_crypto_pkg(name):
                out.append((name, ver))
    if not out and isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if isinstance(meta, dict) and meta.get("version") and _is_crypto_pkg(name):
                out.append((name, str(meta["version"])))
    return out


def _parse_toml_packages(raw):
    out = []
    name = None
    version = None
    in_pkg = False
    for line in raw.splitlines():
        s = line.strip()
        if s == "[[package]]":
            if in_pkg and name and version and _is_crypto_pkg(name):
                out.append((name, version))
            in_pkg = True
            name = None
            version = None
        elif s.startswith("[") and in_pkg:
            if name and version and _is_crypto_pkg(name):
                out.append((name, version))
            in_pkg = False
        elif in_pkg:
            m_n = _TOML_NAME_RX.match(line)
            if m_n:
                name = m_n.group(1)
            m_v = _TOML_VER_RX.match(line)
            if m_v:
                version = m_v.group(1)
    if in_pkg and name and version and _is_crypto_pkg(name):
        out.append((name, version))
    return out


def _parse_go_sum(raw):
    out = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        mod = parts[0]
        ver = parts[1].split("/")[0]
        if _is_crypto_pkg(mod):
            out.append((mod, ver))
    return out


def _parse_composer_lock(raw):
    data = json.loads(raw)
    out = []
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            if isinstance(pkg, dict):
                name = pkg.get("name", "")
                ver = str(pkg.get("version", ""))
                if name and ver and _is_crypto_pkg(name):
                    out.append((name, ver))
    return out


def extract_lockfile_deps(repo_root, skip_dirs):
    """Extract sorted crypto dependency records from lockfiles under repo_root."""
    records = {}
    for dp, dns, fns in os.walk(repo_root, followlinks=False):
        dns[:] = sorted(d for d in dns if d not in skip_dirs)
        for fn in sorted(fns):
            eco = LOCKFILE_ECOSYSTEMS.get(fn)
            if not eco:
                continue
            full = os.path.join(dp, fn)
            if os.path.islink(full):
                continue
            try:
                with open(full, "r", encoding="utf-8-sig", errors="replace") as fh:
                    raw = fh.read()
            except OSError:
                continue
            rel = os.path.relpath(full, repo_root).replace("\\", "/")
            try:
                if fn == "package-lock.json":
                    items = _parse_package_lock(raw)
                elif fn in ("Cargo.lock", "uv.lock", "poetry.lock"):
                    items = _parse_toml_packages(raw)
                elif fn == "go.sum":
                    items = _parse_go_sum(raw)
                else:
                    items = _parse_composer_lock(raw)
            except (ValueError, json.JSONDecodeError):
                continue
            for name, ver in items:
                key = (eco, name, ver, rel)
                if key not in records:
                    records[key] = {
                        "ecosystem": eco,
                        "name": name,
                        "version": ver,
                        "purl": _make_purl(eco, name, ver),
                        "pqc_status": classify_pqc_status(name, ver),
                        "lockfile": rel,
                    }
    return [records[k] for k in sorted(records)]


def build_cbom(findings, repo_root, files_scanned):
    """Build a deterministic CycloneDX 1.6 CBOM dictionary."""
    components = []
    for idx, f in enumerate(findings, 1):
        asset_type, primitive = PRIMITIVE_MAP.get(f["rule"], ("algorithm", "other"))
        rel_file = f["file"].replace("\\", "/")
        lines_list = f.get("lines") or [f["line"]]
        status = "pqc" if f["category"] == "pqc-present" or f["rule"] == "tls-groups-pq" else "needs-review"
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{idx}-{f['rule']}",
            "name": f["rule"],
            "cryptoProperties": {
                "assetType": asset_type,
                "algorithmProperties": {"primitive": primitive},
            },
            "evidence": {
                "occurrences": [
                    {"location": rel_file, "line": ln} for ln in lines_list
                ],
            },
            "properties": [
                {"name": "pqc:category", "value": f["category"]},
                {"name": "pqc:severity", "value": f["severity"]},
                {"name": "pqc:confidence", "value": f["confidence"]},
                {"name": "pqc:path_type", "value": f["path_type"]},
                {"name": "pqc:migration_status", "value": status},
            ],
        })

    deps = extract_lockfile_deps(repo_root, {".git", "node_modules", "venv", ".venv", "target", "vendor"})
    for idx, d in enumerate(deps, 1):
        components.append({
            "type": "library",
            "bom-ref": f"lib-{idx}-{d['ecosystem']}-{d['name']}",
            "name": d["name"],
            "version": d["version"],
            "purl": d["purl"],
            "properties": [
                {"name": "pqc:ecosystem", "value": d["ecosystem"]},
                {"name": "pqc:pqc_status", "value": d["pqc_status"]},
                {"name": "pqc:lockfile", "value": d["lockfile"]},
            ],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "pqc-migration-scan",
                }],
            },
            "properties": [
                {"name": "pqc:files_scanned", "value": str(files_scanned)},
                {"name": "pqc:crypto_assets", "value": str(len(findings))},
                {"name": "pqc:lockfile_libraries", "value": str(len(deps))},
            ],
        },
        "components": components,
    }
