#!/usr/bin/env python3
"""CycloneDX 1.6 CBOM builder and offline lockfile crypto-dependency extractor."""
import json
import os
import re

from scan_paths import SKIP_DIRS

MAX_BYTES = 1_000_000

CRYPTO_PKG_RX = re.compile(
    r"(?i)(?:^|[/._-])(?:crypto|cryptography|pycryptodome|jsonwebtoken|node-forge|"
    r"jose|joserfc|python-jose|jwk|jwt|pyjwt|dkim|dkimpy|pgp|gpg|ssl|tls|rustls|"
    r"openssl|pyopenssl|certifi|ring|p256|p384|k256|ed25519|elliptic|tweetnacl|"
    r"pynacl|nacl|paramiko|authlib|rsa|ecdsa|x509|circl|liboqs|oqs|pqcrypto|ml-?kem|ml-?dsa|"
    r"aws-lc|graviola|rcgen)(?:$|[/._-])"
)

CLASSICAL_ONLY_PKGS = {
    "p256", "p384", "k256", "ed25519-dalek", "rsa", "ecdsa",
    "elliptic", "node-forge", "tweetnacl", "jsonwebtoken", "pycryptodome",
}

PQC_READY_PKGS = {
    "circl", "cloudflare/circl", "liboqs", "oqs", "pqcrypto",
    "ml-kem", "ml-dsa", "rustls-post-quantum",
}
_PQC_READY_LIBS = {
    "liboqs", "oqs", "pqcrypto", "ml-kem", "ml-dsa", "rustls-post-quantum",
}
_PQC_MIN_VERSION = (1, 4, 0, 1)
_CRYPTOGRAPHY_MIN_VERSION = (51, 0, 0, 1)
_PQC_SIG_RX = re.compile(r"(?i)(?:ML-DSA(?:-\d+)?|MLDSA(?:-\d+)?|Dilithium|SLH-?DSA|SPHINCS|ssh-mldsa)")
_PQC_KEM_RX = re.compile(r"(?i)(?:ML-?KEM|MLKEM|Kyber|X25519MLKEM768|SecP\d+r1MLKEM\d+|\bHQC\b)")

PRIMITIVE_MAP = {
    "kex-ecdh": ("algorithm", "key-agree"),
    "tls-groups": ("protocol", "other"),
    "tls-protocols": ("protocol", "other"),
    "tls-policy": ("protocol", "other"),
    "tls-pinning": ("protocol", "other"),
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
    "backup-upload": ("related-crypto-material", "other"),
}

LOCKFILE_ECOSYSTEMS = {
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "Cargo.lock": "cargo",
    "go.sum": "golang",
    "uv.lock": "pypi",
    "poetry.lock": "pypi",
    "Pipfile.lock": "pypi",
    "composer.lock": "composer",
    "Gemfile.lock": "gem",
}

_TOML_NAME_RX = re.compile(r'^\s*name\s*=\s*"([^"]+)"')
_TOML_VER_RX = re.compile(r'^\s*version\s*=\s*"([^"]+)"')
_YARN_VER_RX = re.compile(r"""^\s+version:?\s+['"]?([^'"\s]+)['"]?\s*$""")
_PNPM_PKG_RX = re.compile(r"""^\s{2,4}['"]?/?((?:@[^/@]+/)?[^/@('":\s]+)@([^('":\s]+)""")
_GEMFILE_SPEC_RX = re.compile(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([0-9A-Za-z.+_-]+)\)\s*$")


def _parse_ver_tuple(ver):
    """Parse a version into a comparable (major, minor, patch, is_release) tuple."""
    s = str(ver).strip().lstrip("vV=~<>! ")
    m = re.match(r"(\d+(?:\.\d+)*)(.*)$", s)
    if m:
        nums = [int(x) for x in m.group(1).split(".")][:3]
        suffix = m.group(2)
    else:
        nums = [int(x) for x in re.findall(r"\d+", s)][:3]
        suffix = ""
    while len(nums) < 3:
        nums.append(0)
    if "+" in suffix:
        suffix = suffix.split("+", 1)[0]
    is_release = 1 if not suffix else 0
    return tuple(nums) + (is_release,)


def _is_pqc_ready(name, version, ecosystem=None):
    full = name.lower().strip()
    leaf = full.rsplit("/", 1)[-1]
    eco = ecosystem.lower() if isinstance(ecosystem, str) else None
    if leaf == "cryptography":
        if eco in (None, "pypi") and _parse_ver_tuple(version) >= _CRYPTOGRAPHY_MIN_VERSION:
            return True
        return False
    if leaf == "circl":
        if eco in (None, "golang") and _parse_ver_tuple(version) >= _PQC_MIN_VERSION:
            return True
        return False
    if leaf in _PQC_READY_LIBS:
        if leaf == "rustls-post-quantum" and eco not in (None, "cargo"):
            return False
        return True
    return False


def classify_pqc_status(name, version, ecosystem=None):
    """Classify a crypto dependency as pqc_ready, classical_only, or check_version."""
    low = name.lower().rsplit("/", 1)[-1]
    if _is_pqc_ready(name, version, ecosystem):
        return "pqc_ready"
    if low in CLASSICAL_ONLY_PKGS:
        return "classical_only"
    return "check_version"


def _is_crypto_pkg(name):
    return isinstance(name, str) and bool(CRYPTO_PKG_RX.search(name))


def _make_purl(ecosystem, name, version):
    clean_ver = version.lstrip("v") if ecosystem == "golang" else version
    clean_name = name.replace("@", "%40") if ecosystem == "npm" else name
    return f"pkg:{ecosystem}/{clean_name}@{clean_ver}" if clean_ver else f"pkg:{ecosystem}/{clean_name}"


def _parse_package_lock(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        return []
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or pkg_path.split("node_modules/")[-1]
            raw_ver = meta.get("version")
            ver = "" if raw_ver is None else str(raw_ver)
            if isinstance(name, str) and name and ver and _is_crypto_pkg(name):
                out.append((name, ver))
    if not out and isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if not isinstance(meta, dict):
                continue
            raw_ver = meta.get("version")
            ver = "" if raw_ver is None else str(raw_ver)
            if isinstance(name, str) and name and ver and _is_crypto_pkg(name):
                out.append((name, ver))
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
    best = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        mod = parts[0]
        ver = parts[1].split("/")[0]
        if not _is_crypto_pkg(mod):
            continue
        vt = _parse_ver_tuple(ver)
        prev = best.get(mod)
        if prev is None or vt > prev[0] or (vt == prev[0] and ver > prev[1]):
            best[mod] = (vt, ver)
    return [(mod, ver) for mod, (_, ver) in sorted(best.items())]


def _parse_composer_lock(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        return []
    out = []
    for section in ("packages", "packages-dev"):
        pkgs = data.get(section)
        if not isinstance(pkgs, list):
            continue
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name", "")
            raw_ver = pkg.get("version")
            ver = "" if raw_ver is None else str(raw_ver)
            if isinstance(name, str) and name and ver and _is_crypto_pkg(name):
                out.append((name, ver))
    return out


def _parse_yarn_lock(raw):
    out = []
    cur_name = None
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace() and line.rstrip().endswith(":"):
            header = line.rstrip()[:-1].strip()
            if header.startswith("__metadata"):
                cur_name = None
                continue
            first = header.split(",", 1)[0].strip().strip("\"'")
            if "@npm:" in first:
                cur_name = first.split("@npm:", 1)[0].strip("\"'")
            elif first.startswith("@"):
                idx = first.find("@", 1)
                cur_name = first[:idx].strip("\"'") if idx > 1 else None
            elif "@" in first:
                cur_name = first.split("@", 1)[0].strip("\"'")
            else:
                cur_name = None
        elif cur_name:
            m = _YARN_VER_RX.match(line)
            if m:
                ver = m.group(1).strip("\"'")
                if _is_crypto_pkg(cur_name):
                    out.append((cur_name, ver))
                cur_name = None
    return out


def _parse_pnpm_lock(raw):
    out = []
    in_packages = False
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if not line[0].isspace():
            in_packages = (s == "packages:")
            continue
        if not in_packages:
            continue
        m = _PNPM_PKG_RX.match(line)
        if m:
            name, ver = m.group(1), m.group(2)
            if _is_crypto_pkg(name):
                out.append((name, ver))
    return out


def _parse_pipfile_lock(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        return []
    out = []
    for section in ("default", "develop"):
        pkgs = data.get(section)
        if not isinstance(pkgs, dict):
            continue
        for name, meta in pkgs.items():
            if not isinstance(meta, dict):
                continue
            raw_ver = meta.get("version")
            ver = "" if raw_ver is None else str(raw_ver).lstrip("=~<>! ")
            if isinstance(name, str) and name and ver and _is_crypto_pkg(name):
                out.append((name, ver))
    return out


def _parse_gemfile_lock(raw):
    out = []
    in_specs = False
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if not line[0].isspace():
            in_specs = False
            continue
        if s == "specs:":
            in_specs = True
            continue
        if in_specs:
            m = _GEMFILE_SPEC_RX.match(line)
            if m and _is_crypto_pkg(m.group(1)):
                out.append((m.group(1), m.group(2)))
    return out


def extract_lockfile_deps(repo_root, skip_dirs):
    """Extract sorted crypto dependency records from lockfiles under repo_root."""
    real_root = os.path.realpath(repo_root)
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
                real_full = os.path.realpath(full)
                if os.path.commonpath([real_root, real_full]) != real_root:
                    continue
                if os.path.getsize(real_full) > MAX_BYTES:
                    continue
                with open(real_full, "r", encoding="utf-8-sig", errors="replace") as fh:
                    raw = fh.read()
            except (OSError, ValueError):
                continue
            rel = os.path.relpath(full, repo_root).replace("\\", "/")
            try:
                if fn == "package-lock.json":
                    items = _parse_package_lock(raw)
                elif fn == "yarn.lock":
                    items = _parse_yarn_lock(raw)
                elif fn == "pnpm-lock.yaml":
                    items = _parse_pnpm_lock(raw)
                elif fn in ("Cargo.lock", "uv.lock", "poetry.lock"):
                    items = _parse_toml_packages(raw)
                elif fn == "Pipfile.lock":
                    items = _parse_pipfile_lock(raw)
                elif fn == "go.sum":
                    items = _parse_go_sum(raw)
                elif fn == "Gemfile.lock":
                    items = _parse_gemfile_lock(raw)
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
                        "pqc_status": classify_pqc_status(name, ver, eco),
                        "lockfile": rel,
                    }
    return [records[k] for k in sorted(records)]


def _asset_primitive_and_name(finding):
    rule = finding["rule"]
    asset_type, primitive = PRIMITIVE_MAP.get(rule, ("algorithm", "other"))
    snippet = finding.get("snippet", "")
    name = rule
    if rule == "pqc-present":
        sigs = _PQC_SIG_RX.findall(snippet)
        kems = _PQC_KEM_RX.findall(snippet)
        if sigs and not kems:
            primitive = "signature"
            name = max(sigs, key=len)
        elif kems:
            primitive = "kem"
            name = max(kems, key=len)
        else:
            primitive = "other"
    return asset_type, primitive, name


def build_cbom(findings, repo_root, files_scanned, skill_version="1.0.0"):
    """Build a deterministic CycloneDX 1.6 CBOM dictionary."""
    components = []
    dependencies = []
    for idx, f in enumerate(findings, 1):
        asset_type, primitive, name = _asset_primitive_and_name(f)
        rel_file = f["file"].replace("\\", "/")
        lines_list = f.get("lines") or [f["line"]]
        status = "pqc" if f["category"] == "pqc-present" or f["rule"] == "tls-groups-pq" else "needs-review"
        crypto_props = {"assetType": asset_type}
        if asset_type == "algorithm":
            crypto_props["algorithmProperties"] = {"primitive": primitive}
        ref = f"crypto-{idx}-{f['rule']}"
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": crypto_props,
            "evidence": {
                "occurrences": [
                    {"location": rel_file, "line": ln} for ln in lines_list
                ],
            },
            "properties": [
                {"name": "pqc:rule", "value": f["rule"]},
                {"name": "pqc:category", "value": f["category"]},
                {"name": "pqc:severity", "value": f["severity"]},
                {"name": "pqc:confidence", "value": f["confidence"]},
                {"name": "pqc:path_type", "value": f["path_type"]},
                {"name": "pqc:migration_status", "value": status},
            ],
        })
        dependencies.append({"ref": ref, "dependsOn": []})

    deps = extract_lockfile_deps(repo_root, SKIP_DIRS)
    seen_purls = set()
    unique_deps = []
    for d in deps:
        if d["purl"] in seen_purls:
            continue
        seen_purls.add(d["purl"])
        unique_deps.append(d)
    for idx, d in enumerate(unique_deps, 1):
        lib_ref = f"lib-{idx}-{d['ecosystem']}-{d['name']}@{d['version']}"
        components.append({
            "type": "library",
            "bom-ref": lib_ref,
            "name": d["name"],
            "version": d["version"],
            "purl": d["purl"],
            "properties": [
                {"name": "pqc:ecosystem", "value": d["ecosystem"]},
                {"name": "pqc:pqc_status", "value": d["pqc_status"]},
                {"name": "pqc:lockfile", "value": d["lockfile"]},
            ],
        })
        dependencies.append({"ref": lib_ref, "dependsOn": []})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "pqc-migration-scan",
                    "version": skill_version,
                }],
            },
            "properties": [
                {"name": "pqc:files_scanned", "value": str(files_scanned)},
                {"name": "pqc:crypto_assets", "value": str(len(findings))},
                {"name": "pqc:lockfile_libraries", "value": str(len(unique_deps))},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }
