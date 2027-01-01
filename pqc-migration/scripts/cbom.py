#!/usr/bin/env python3
"""CycloneDX 1.6 CBOM builder and offline lockfile crypto-dependency extractor."""
import json
import os
import re
import xml.etree.ElementTree as ET

from scan_paths import SKIP_DIRS

MAX_BYTES = 10_000_000

CRYPTO_PKG_RX = re.compile(
    r"(?i)(?:^|[/._-])(?:crypto|cryptography|pycryptodome|jsonwebtoken|node-forge|"
    r"jose|joserfc|python-jose|jwk|jwt|pyjwt|dkim|dkimpy|pgp|gpg|ssl|tls|rustls|"
    r"openssl|pyopenssl|bouncycastle|certifi|p256|p384|k256|ed25519|elliptic|tweetnacl|"
    r"pynacl|nacl|paramiko|authlib|rsa|ecdsa|x509|circl|liboqs|oqs|pqcrypto|ml-?kem|ml-?dsa|"
    r"pycryptodomex|slh-?dsa|asyncssh|"
    r"aws-lc|graviola|rcgen|blst|bls12[-_]?381|bn254|py_ecc|ark-bls12-381|ark-bn254|gnark-crypto|pairing|"
    r"conscrypt|cryptoswift)(?:$|[/._-])"
)

CLASSICAL_ONLY_PKGS = {
    "p256", "p384", "k256", "ed25519-dalek", "rsa", "ecdsa",
    "elliptic", "node-forge", "tweetnacl", "jsonwebtoken", "pycryptodome",
    "blst", "py_ecc", "ark-bls12-381", "ark-bn254", "gnark-crypto",
}

_PQC_MIN_VERSION = (1, 4, 0, 1)
_CRYPTOGRAPHY_MIN_VERSION = (51, 0, 0, 1)
# First release of each library that ships ML-KEM/ML-DSA rather than Kyber/Dilithium.
_PQC_MIN_VERSIONS = {
    "liboqs": (0, 9, 0, 1),
    "oqs": (0, 9, 0, 1),
    "pqcrypto": (0, 3, 4, 1),
    "ml-kem": (0, 2, 0, 1),
    "ml-dsa": (0, 0, 0, 1),
    "rustls-post-quantum": (0, 1, 0, 1),
}
_PQC_SIG_RX = re.compile(r"(?i)(?:ML-DSA(?:-\d+)?|MLDSA(?:-\d+)?|Dilithium|SLH-?DSA|SPHINCS|ssh-mldsa)")
_PQC_KEM_RX = re.compile(r"(?i)(?:ML-?KEM|MLKEM|Kyber|X25519MLKEM768|SecP\d+r1MLKEM\d+|\bHQC\b)")

# Operational lead rules (e.g. backup commands) are not CycloneDX cryptographic assets.
OPERATIONAL_LEAD_RULES = frozenset({"backup-upload"})

PRIMITIVE_MAP = {
    "kex-ecdh": ("algorithm", "key-agree"),
    "deprecated-dh": ("algorithm", "key-agree"),
    "pairing-ecc": ("algorithm", "other"),
    "tls-groups": ("protocol", "other"),
    "tls-protocols": ("protocol", "other"),
    "tls-policy": ("protocol", "other"),
    "tls-pinning": ("protocol", "other"),
    "old-runtime": ("related-crypto-material", "other"),
    "rsa-encrypt": ("algorithm", "pke"),
    "pgp-encrypt": ("algorithm", "pke"),
    # Key generation rules lack usage context (signing vs. encryption/key-agree).
    "rsa-keygen": ("algorithm", "unknown"),
    "ecc-keygen": ("algorithm", "unknown"),
    "dsa-keygen": ("algorithm", "signature"),
    "dsa-sign": ("algorithm", "signature"),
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
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "Cargo.lock": "cargo",
    "go.sum": "golang",
    "uv.lock": "pypi",
    "poetry.lock": "pypi",
    "Pipfile.lock": "pypi",
    "composer.lock": "composer",
    "Gemfile.lock": "gem",
    "pom.xml": "maven",
    "packages.lock.json": "nuget",
    "gradle.lockfile": "maven",
    "Package.resolved": "swift",
}

_TOML_NAME_RX = re.compile(r"""^\s*name\s*=\s*['"]([^'"]+)['"]""")
_TOML_VER_RX = re.compile(r"""^\s*version\s*=\s*['"]([^'"]+)['"]""")
_YARN_VER_RX = re.compile(r"""^\s+version:?\s+['"]?([^'"\s]+)['"]?\s*$""")
_PNPM_PKG_RX = re.compile(r"""^\s{2,4}['"]?/?((?:@[^/@]+/)?[^/@('":\s]+)@([^('":\s]+)""")
# pnpm v6 and earlier key packages as `/name/1.2.3:` instead of `/name@1.2.3:`.
_PNPM_V6_PKG_RX = re.compile(r"""^\s{2,4}['"]?/?((?:@[^/]+/)?[^/('":\s]+)/([^('":\s]+):?\s*$""")
_GEMFILE_SPEC_RX = re.compile(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([0-9A-Za-z.+_-]+)\)\s*$")
_XML_DTD_RX = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_MAVEN_PROP_RX = re.compile(r"\$\{([^}]+)\}")
_SWIFT_SCHEME_RX = re.compile(r"^(?:https?|ssh|git)://(?:[^/@\s]+@)?([^/?#\s]+)/([^?#\s]+)", re.IGNORECASE)
_SWIFT_SCP_RX = re.compile(r"^(?:[^/@\s:]+@)?([^/?#\s:]+):([^?#\s]+)$")
_SAFE_PART_RX = re.compile(r"^[A-Za-z0-9._-]+$")
_PURL_FORBIDDEN_CHARS = frozenset("/?#@")


def _is_safe_purl_component(value):
    if not isinstance(value, str) or not value:
        return False
    return not any(
        ch.isspace() or ch in _PURL_FORBIDDEN_CHARS or ord(ch) < 32 or ord(ch) == 127
        for ch in value
    )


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
    if re.match(r"^\.post\d*$", suffix):
        # A post-release carries the same feature set as the release it follows.
        suffix = ""
    is_release = 1 if not suffix else 0
    return tuple(nums) + (is_release,)


def _is_pqc_ready(name, version, ecosystem=None):
    """True only for a known package identity at or above its PQC-capable release.

    A matching leaf name is not enough: a scoped or namespaced package can reuse
    a known leaf (`@evil/ml-kem`, `github.com/random/circl`) without shipping any
    post-quantum code, so each library is checked against the ecosystem and
    package path it actually publishes under.
    """
    full = name.lower().strip()
    leaf = full.rsplit("/", 1)[-1]
    eco = ecosystem.lower() if isinstance(ecosystem, str) else None
    if leaf == "cryptography":
        if eco in (None, "pypi") and full == "cryptography":
            return _parse_ver_tuple(version) >= _CRYPTOGRAPHY_MIN_VERSION
        return False
    if leaf == "circl":
        if eco in (None, "golang") and full.startswith("github.com/cloudflare/circl"):
            return _parse_ver_tuple(version) >= _PQC_MIN_VERSION
        return False
    if leaf == "liboqs":
        if eco in (None, "pypi") and full == "liboqs":
            return _parse_ver_tuple(version) >= _PQC_MIN_VERSIONS["liboqs"]
        # Swift, Go and Cargo consumers resolve the C library through its repo path.
        if eco in (None, "swift", "golang", "cargo") and full.endswith("open-quantum-safe/liboqs"):
            return _parse_ver_tuple(version) >= _PQC_MIN_VERSIONS["liboqs"]
        return False
    if leaf == "oqs":
        if eco in (None, "pypi") and full == "oqs":
            return _parse_ver_tuple(version) >= _PQC_MIN_VERSIONS["oqs"]
        return False
    if leaf == "pqcrypto":
        if eco in (None, "pypi") and full == "pqcrypto":
            return _parse_ver_tuple(version) >= _PQC_MIN_VERSIONS["pqcrypto"]
        return False
    if leaf in ("ml-kem", "ml-dsa"):
        # The RustCrypto crates publish under these exact names; npm and PyPI
        # names that merely contain them are not the same code.
        if eco == "cargo" and full == leaf:
            return _parse_ver_tuple(version) >= _PQC_MIN_VERSIONS[leaf]
        return False
    if leaf == "rustls-post-quantum":
        if eco in (None, "cargo") and full == leaf:
            return _parse_ver_tuple(version) >= _PQC_MIN_VERSIONS[leaf]
        return False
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
    if not isinstance(name, str):
        return False
    if re.search(r"(?i)(?:^|[/])ring$", name):
        return True
    return bool(CRYPTO_PKG_RX.search(name))


def _make_purl(ecosystem, name, version):
    clean_ver = version.lstrip("v") if ecosystem == "golang" else version
    clean_name = name.replace("@", "%40") if ecosystem == "npm" else name
    if ecosystem == "pypi":
        # PEP 503: PyPI names are case-insensitive and normalise ._ - to a single -.
        clean_name = re.sub(r"[-_.]+", "-", clean_name).lower()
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
        # lockfileVersion 1 nests a package's own dependencies inside its entry,
        # so the tree has to be walked rather than read one level deep.
        stack = [data["dependencies"]]
        seen = set()
        while stack:
            deps = stack.pop()
            if not isinstance(deps, dict):
                continue
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                raw_ver = meta.get("version")
                ver = "" if raw_ver is None else str(raw_ver)
                if isinstance(name, str) and name and ver and _is_crypto_pkg(name):
                    key = (name, ver)
                    if key not in seen:
                        seen.add(key)
                        out.append((name, ver))
                nested = meta.get("dependencies")
                if isinstance(nested, dict):
                    stack.append(nested)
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
    """Selected module versions from go.sum.

    Each module appears twice per version - once for the module archive and once
    for its `/go.mod` - and the go.mod line alone does not mean the module is
    built. Prefer versions that have a real module line and fall back to a
    go.mod-only version when nothing else exists.
    """
    real = {}
    gomod_only = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        mod = parts[0]
        field = parts[1]
        is_gomod = field.endswith("/go.mod")
        ver = field.split("/")[0]
        if not _is_crypto_pkg(mod):
            continue
        vt = _parse_ver_tuple(ver)
        bucket = gomod_only if is_gomod else real
        prev = bucket.get(mod)
        if prev is None or vt > prev[0] or (vt == prev[0] and ver > prev[1]):
            bucket[mod] = (vt, ver)
    best = dict(gomod_only)
    best.update(real)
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
            continue
        m6 = _PNPM_V6_PKG_RX.match(line)
        if m6:
            name, ver = m6.group(1), m6.group(2)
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


def _xml_local(tag):
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1] if tag.startswith("{") else tag


def _resolve_maven_prop(value, props):
    cur = value.strip()
    for _ in range(5):
        if "${" not in cur:
            return cur
        nxt = _MAVEN_PROP_RX.sub(lambda m: props.get(m.group(1).strip(), m.group(0)), cur)
        if nxt == cur:
            break
        cur = nxt
    return cur if "${" not in cur else ""


def _parse_pom_xml(raw):
    # Reject DTD/entity declarations before parsing to prevent XML entity expansion / XXE.
    if _XML_DTD_RX.search(raw):
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []

    props = {}
    proj_group = ""
    proj_version = ""
    parent_group = ""
    parent_version = ""
    dep_elements = []

    for child in root:
        tag = _xml_local(child.tag)
        if tag == "groupId" and (child.text or "").strip():
            proj_group = child.text.strip()
        elif tag == "version" and (child.text or "").strip():
            proj_version = child.text.strip()
        elif tag == "parent":
            for pchild in child:
                ptag = _xml_local(pchild.tag)
                if ptag == "groupId" and (pchild.text or "").strip():
                    parent_group = pchild.text.strip()
                elif ptag == "version" and (pchild.text or "").strip():
                    parent_version = pchild.text.strip()
        elif tag == "properties":
            for prop in child:
                pkey = _xml_local(prop.tag)
                pval = (prop.text or "").strip()
                if pkey and pval:
                    props[pkey] = pval
        elif tag == "dependencies":
            dep_elements.extend(d for d in child if _xml_local(d.tag) == "dependency")
        elif tag == "dependencyManagement":
            for dm_child in child:
                if _xml_local(dm_child.tag) == "dependencies":
                    dep_elements.extend(d for d in dm_child if _xml_local(d.tag) == "dependency")

    eff_group = proj_group or parent_group
    eff_version = proj_version or parent_version
    if eff_group:
        props.setdefault("project.groupId", eff_group)
        props.setdefault("pom.groupId", eff_group)
    if eff_version:
        props.setdefault("project.version", eff_version)
        props.setdefault("pom.version", eff_version)

    out = []
    for dep in dep_elements:
        gid = ""
        aid = ""
        ver = ""
        for dchild in dep:
            dtag = _xml_local(dchild.tag)
            txt = (dchild.text or "").strip()
            if dtag == "groupId":
                gid = txt
            elif dtag == "artifactId":
                aid = txt
            elif dtag == "version":
                ver = txt
        if not gid or not aid or not ver:
            continue
        gid = _resolve_maven_prop(gid, props)
        aid = _resolve_maven_prop(aid, props)
        ver = _resolve_maven_prop(ver, props)
        if not gid or not aid or not ver:
            continue
        coord = f"{gid}/{aid}"
        if _is_crypto_pkg(coord):
            out.append((coord, ver))
    return out


def _parse_nuget_lock(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        return []
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, dict):
        return []
    out = []
    for _tfm, pkgs in dependencies.items():
        if not isinstance(pkgs, dict):
            continue
        for name, meta in pkgs.items():
            if (
                not _is_safe_purl_component(name)
                or name in (".", "..")
                or ".." in name
            ):
                continue
            if not isinstance(meta, dict):
                continue
            pkg_type = meta.get("type")
            if isinstance(pkg_type, str) and pkg_type.strip().lower() == "project":
                continue
            raw_ver = meta.get("resolved")
            if not isinstance(raw_ver, str):
                continue
            ver = raw_ver.strip(" ")
            if not _is_safe_purl_component(ver):
                continue
            if _is_crypto_pkg(name):
                out.append((name, ver))
    return out


def _parse_gradle_lockfile(raw):
    out = []
    for line in re.split(r"\r?\n|\r", raw):
        s = line.strip(" ")
        if not s or s.startswith("#"):
            continue
        left = s.split("=", 1)[0].strip(" ")
        if not left or left.lower() == "empty":
            continue
        parts = left.split(":")
        if len(parts) != 3:
            continue
        gid, aid, ver = (p.strip(" ") for p in parts)
        if not all(_is_safe_purl_component(p) for p in (gid, aid, ver)):
            continue
        if gid in (".", "..") or aid in (".", "..") or ".." in gid or ".." in aid:
            continue
        coord = f"{gid}/{aid}"
        if _is_crypto_pkg(coord):
            out.append((coord, ver))
    return out


def _normalize_swift_location(location, fallback_identity):
    if isinstance(location, str):
        loc = location.strip()
        host = None
        path = None
        m = _SWIFT_SCHEME_RX.match(loc)
        if m:
            host = m.group(1).lower()
            path = m.group(2)
        else:
            m_scp = _SWIFT_SCP_RX.match(loc)
            if m_scp:
                host = m_scp.group(1).lower()
                path = m_scp.group(2)
        if host and "." in host and path:
            if ":" in host:
                host = host.split(":", 1)[0]
            clean_path = path.rstrip("/")
            if clean_path.lower().endswith(".git"):
                clean_path = clean_path[:-4]
            segments = [seg for seg in clean_path.split("/") if seg]
            if (
                len(segments) >= 2
                and all(seg not in (".", "..") and _SAFE_PART_RX.match(seg) for seg in segments)
            ):
                return f"{host}/{'/'.join(segments)}"
    if isinstance(fallback_identity, str):
        ident = fallback_identity.strip(" ")
        if ident not in (".", "..") and ".." not in ident and _is_safe_purl_component(ident):
            return ident
    return ""


def _parse_swift_package_resolved(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        return []
    pins = None
    is_v1 = False
    if isinstance(data.get("pins"), list):
        pins = data["pins"]
    elif isinstance(data.get("object"), dict) and isinstance(data["object"].get("pins"), list):
        pins = data["object"]["pins"]
        is_v1 = True
    if pins is None:
        return []

    out = []
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        state = pin.get("state")
        if not isinstance(state, dict):
            continue
        raw_ver = state.get("version")
        raw_rev = state.get("revision")
        ver = ""
        if isinstance(raw_ver, str) and raw_ver.strip(" "):
            ver = raw_ver.strip(" ")
        elif isinstance(raw_rev, str) and raw_rev.strip(" "):
            ver = raw_rev.strip(" ")
        if not _is_safe_purl_component(ver):
            continue
        if is_v1:
            location = pin.get("repositoryURL")
            fallback = pin.get("package")
        else:
            location = pin.get("location")
            fallback = pin.get("identity")
        name = _normalize_swift_location(location, fallback)
        if name and _is_crypto_pkg(name):
            out.append((name, ver))
    return out


def _parse_lockfile_content(fn, raw):
    if fn == "package-lock.json":
        return _parse_package_lock(raw)
    if fn == "yarn.lock":
        return _parse_yarn_lock(raw)
    if fn == "pnpm-lock.yaml":
        return _parse_pnpm_lock(raw)
    if fn in ("Cargo.lock", "uv.lock", "poetry.lock"):
        return _parse_toml_packages(raw)
    if fn == "Pipfile.lock":
        return _parse_pipfile_lock(raw)
    if fn == "go.sum":
        return _parse_go_sum(raw)
    if fn == "Gemfile.lock":
        return _parse_gemfile_lock(raw)
    if fn == "pom.xml":
        return _parse_pom_xml(raw)
    if fn == "packages.lock.json":
        return _parse_nuget_lock(raw)
    if fn == "gradle.lockfile":
        return _parse_gradle_lockfile(raw)
    if fn == "Package.resolved":
        return _parse_swift_package_resolved(raw)
    if fn == "composer.lock":
        return _parse_composer_lock(raw)
    return []


def _iter_lockfile_candidates(repo_root, skip_dirs, lockfiles):
    if lockfiles is None:
        for dp, dns, fns in os.walk(repo_root, followlinks=False):
            dns[:] = sorted(d for d in dns if d not in skip_dirs)
            for fn in sorted(fns):
                if fn in LOCKFILE_ECOSYSTEMS:
                    full = os.path.join(dp, fn)
                    rel = os.path.relpath(full, repo_root).replace("\\", "/")
                    yield full, rel, fn
        return

    seen = set()
    for raw_rel in lockfiles:
        raw_str = str(raw_rel)
        if os.path.isabs(raw_str):
            continue
        rel = raw_str.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
        if not rel or rel in seen:
            continue
        parts = rel.split("/")
        if any(p in ("", "..") for p in parts):
            continue
        if any(p in skip_dirs for p in parts[:-1]):
            continue
        fn = parts[-1]
        if fn not in LOCKFILE_ECOSYSTEMS:
            continue
        seen.add(rel)
    for rel in sorted(seen):
        parts = rel.split("/")
        yield os.path.join(repo_root, *parts), rel, parts[-1]


def extract_lockfile_deps(repo_root, skip_dirs, lockfiles=None):
    """Extract sorted crypto dependency records from lockfiles under repo_root.

    When `lockfiles` is provided (an iterable of repo-relative paths already
    filtered by scanner ignore/exclude/diff rules), only those paths are read
    instead of walking `repo_root`.
    """
    real_root = os.path.realpath(repo_root)
    records = {}
    for full, rel, fn in _iter_lockfile_candidates(repo_root, skip_dirs, lockfiles):
        eco = LOCKFILE_ECOSYSTEMS.get(fn)
        if not eco or os.path.islink(full):
            continue
        try:
            real_full = os.path.realpath(full)
            if os.path.commonpath([real_root, real_full]) != real_root:
                continue
            if not os.path.isfile(real_full):
                continue
            if os.path.getsize(real_full) > MAX_BYTES:
                continue
            with open(real_full, "r", encoding="utf-8-sig", errors="replace") as fh:
                raw = fh.read()
        except (OSError, ValueError):
            continue
        try:
            items = _parse_lockfile_content(fn, raw)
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


def build_cbom(findings, repo_root, files_scanned, skill_version="1.1.0", lockfiles=None, lockfile_deps=None):
    """Build a deterministic CycloneDX 1.6 CBOM dictionary.

    Operational lead rules (such as `backup-upload`) are excluded from
    `cryptographic-asset` components because they are not cryptographic
    algorithms; their excluded count is recorded in metadata properties when
    nonzero. Pass `lockfile_deps` to reuse pre-extracted dependencies, or
    `lockfiles` to restrict lockfile extraction to scanner-filtered paths.
    """
    components = []
    dependencies = []
    crypto_count = 0
    operational_excluded = 0
    for f in findings:
        if f["rule"] in OPERATIONAL_LEAD_RULES:
            operational_excluded += 1
            continue
        crypto_count += 1
        asset_type, primitive, name = _asset_primitive_and_name(f)
        rel_file = f["file"].replace("\\", "/")
        raw_lines = f.get("lines") or [f["line"]]
        primary_line = f.get("line")
        if primary_line in raw_lines:
            lines_list = [primary_line] + [ln for ln in raw_lines if ln != primary_line]
        else:
            lines_list = raw_lines
        cert_info = f.get("cert_info")
        is_pqc_hit = f["category"] == "pqc-present" or f["rule"] == "tls-groups-pq"
        if (
            (is_pqc_hit or (cert_info and cert_info.get("nist_tier") == "pqc"))
            and f.get("confidence") in ("high", "medium")
            and f.get("path_type") not in ("tests", "docs", "vendored")
        ):
            status = "pqc"
        else:
            status = "needs-review"
        if cert_info:
            asset_type = "certificate"
        crypto_props = {"assetType": asset_type}
        if asset_type == "algorithm":
            crypto_props["algorithmProperties"] = {"primitive": primitive}
        props = [
            {"name": "pqc:rule", "value": f["rule"]},
            {"name": "pqc:category", "value": f["category"]},
            {"name": "pqc:severity", "value": f["severity"]},
            {"name": "pqc:confidence", "value": f["confidence"]},
            {"name": "pqc:path_type", "value": f["path_type"]},
            {"name": "pqc:migration_status", "value": status},
        ]
        if cert_info:
            props.append({"name": "pqc:cert_algorithm", "value": str(cert_info.get("algorithm", "unknown"))})
            if cert_info.get("curve"):
                props.append({"name": "pqc:cert_curve", "value": str(cert_info["curve"])})
            if cert_info.get("key_bits") is not None:
                props.append({"name": "pqc:cert_key_bits", "value": str(cert_info["key_bits"])})
            props.append({"name": "pqc:cert_is_ca", "value": str(bool(cert_info.get("is_ca"))).lower()})
            props.append({"name": "pqc:nist_tier", "value": str(cert_info.get("nist_tier", "unknown"))})
        ref = f"crypto-{crypto_count}-{f['rule']}"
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
            "properties": props,
        })
        dependencies.append({"ref": ref, "dependsOn": []})

    deps = (
        extract_lockfile_deps(repo_root, SKIP_DIRS, lockfiles=lockfiles)
        if lockfile_deps is None
        else lockfile_deps
    )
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

    metadata_props = [
        {"name": "pqc:files_scanned", "value": str(files_scanned)},
        {"name": "pqc:crypto_assets", "value": str(crypto_count)},
        {"name": "pqc:lockfile_libraries", "value": str(len(unique_deps))},
    ]
    if operational_excluded:
        metadata_props.append({
            "name": "pqc:operational_leads_excluded",
            "value": str(operational_excluded),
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
                    "version": skill_version,
                }],
            },
            "properties": metadata_props,
        },
        "components": components,
        "dependencies": dependencies,
    }
#!/usr/bin/env python3
"""CycloneDX 1.6 CBOM builder and offline lockfile crypto-dependency extractor."""
import json
import os
import re
import xml.etree.ElementTree as ET

from scan_paths import SKIP_DIRS

MAX_BYTES = 10_000_000

CRYPTO_PKG_RX = re.compile(
    r"(?i)(?:^|[/._-])(?:crypto|cryptography|pycryptodome|jsonwebtoken|node-forge|"
    r"jose|joserfc|python-jose|jwk|jwt|pyjwt|dkim|dkimpy|pgp|gpg|ssl|tls|rustls|"
    r"openssl|pyopenssl|bouncycastle|certifi|ring|p256|p384|k256|ed25519|elliptic|tweetnacl|"
    r"pynacl|nacl|paramiko|authlib|rsa|ecdsa|x509|circl|liboqs|oqs|pqcrypto|ml-?kem|ml-?dsa|"
    r"aws-lc|graviola|rcgen|blst|bls12[-_]?381|bn254|py_ecc|ark-bls12-381|ark-bn254|gnark-crypto|pairing|"
    r"conscrypt|cryptoswift)(?:$|[/._-])"
)

CLASSICAL_ONLY_PKGS = {
    "p256", "p384", "k256", "ed25519-dalek", "rsa", "ecdsa",
    "elliptic", "node-forge", "tweetnacl", "jsonwebtoken", "pycryptodome",
    "blst", "py_ecc", "ark-bls12-381", "ark-bn254", "gnark-crypto",
}

_PQC_READY_LIBS = {
    "liboqs", "oqs", "pqcrypto", "ml-kem", "ml-dsa", "rustls-post-quantum",
}
_PQC_MIN_VERSION = (1, 4, 0, 1)
_CRYPTOGRAPHY_MIN_VERSION = (51, 0, 0, 1)
_PQC_SIG_RX = re.compile(r"(?i)(?:ML-DSA(?:-\d+)?|MLDSA(?:-\d+)?|Dilithium|SLH-?DSA|SPHINCS|ssh-mldsa)")
_PQC_KEM_RX = re.compile(r"(?i)(?:ML-?KEM|MLKEM|Kyber|X25519MLKEM768|SecP\d+r1MLKEM\d+|\bHQC\b)")

# Operational lead rules (e.g. backup commands) are not CycloneDX cryptographic assets.
OPERATIONAL_LEAD_RULES = frozenset({"backup-upload"})

PRIMITIVE_MAP = {
    "kex-ecdh": ("algorithm", "key-agree"),
    "deprecated-dh": ("algorithm", "key-agree"),
    "pairing-ecc": ("algorithm", "other"),
    "tls-groups": ("protocol", "other"),
    "tls-protocols": ("protocol", "other"),
    "tls-policy": ("protocol", "other"),
    "tls-pinning": ("protocol", "other"),
    "old-runtime": ("related-crypto-material", "other"),
    "rsa-encrypt": ("algorithm", "pke"),
    "pgp-encrypt": ("algorithm", "pke"),
    # Key generation rules lack usage context (signing vs. encryption/key-agree).
    "rsa-keygen": ("algorithm", "unknown"),
    "ecc-keygen": ("algorithm", "unknown"),
    "dsa-keygen": ("algorithm", "signature"),
    "dsa-sign": ("algorithm", "signature"),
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
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "Cargo.lock": "cargo",
    "go.sum": "golang",
    "uv.lock": "pypi",
    "poetry.lock": "pypi",
    "Pipfile.lock": "pypi",
    "composer.lock": "composer",
    "Gemfile.lock": "gem",
    "pom.xml": "maven",
    "packages.lock.json": "nuget",
    "gradle.lockfile": "maven",
    "Package.resolved": "swift",
}

_TOML_NAME_RX = re.compile(r'^\s*name\s*=\s*"([^"]+)"')
_TOML_VER_RX = re.compile(r'^\s*version\s*=\s*"([^"]+)"')
_YARN_VER_RX = re.compile(r"""^\s+version:?\s+['"]?([^'"\s]+)['"]?\s*$""")
_PNPM_PKG_RX = re.compile(r"""^\s{2,4}['"]?/?((?:@[^/@]+/)?[^/@('":\s]+)@([^('":\s]+)""")
_GEMFILE_SPEC_RX = re.compile(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([0-9A-Za-z.+_-]+)\)\s*$")
_XML_DTD_RX = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_MAVEN_PROP_RX = re.compile(r"\$\{([^}]+)\}")
_SWIFT_SCHEME_RX = re.compile(r"^(?:https?|ssh|git)://(?:[^/@\s]+@)?([^/?#\s]+)/([^?#\s]+)", re.IGNORECASE)
_SWIFT_SCP_RX = re.compile(r"^(?:[^/@\s:]+@)?([^/?#\s:]+):([^?#\s]+)$")
_SAFE_PART_RX = re.compile(r"^[A-Za-z0-9._-]+$")
_PURL_FORBIDDEN_CHARS = frozenset("/?#@")


def _is_safe_purl_component(value):
    if not isinstance(value, str) or not value:
        return False
    return not any(
        ch.isspace() or ch in _PURL_FORBIDDEN_CHARS or ord(ch) < 32 or ord(ch) == 127
        for ch in value
    )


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


def _xml_local(tag):
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1] if tag.startswith("{") else tag


def _resolve_maven_prop(value, props):
    cur = value.strip()
    for _ in range(5):
        if "${" not in cur:
            return cur
        nxt = _MAVEN_PROP_RX.sub(lambda m: props.get(m.group(1).strip(), m.group(0)), cur)
        if nxt == cur:
            break
        cur = nxt
    return cur if "${" not in cur else ""


def _parse_pom_xml(raw):
    # Reject DTD/entity declarations before parsing to prevent XML entity expansion / XXE.
    if _XML_DTD_RX.search(raw):
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []

    props = {}
    proj_group = ""
    proj_version = ""
    parent_group = ""
    parent_version = ""
    dep_elements = []

    for child in root:
        tag = _xml_local(child.tag)
        if tag == "groupId" and (child.text or "").strip():
            proj_group = child.text.strip()
        elif tag == "version" and (child.text or "").strip():
            proj_version = child.text.strip()
        elif tag == "parent":
            for pchild in child:
                ptag = _xml_local(pchild.tag)
                if ptag == "groupId" and (pchild.text or "").strip():
                    parent_group = pchild.text.strip()
                elif ptag == "version" and (pchild.text or "").strip():
                    parent_version = pchild.text.strip()
        elif tag == "properties":
            for prop in child:
                pkey = _xml_local(prop.tag)
                pval = (prop.text or "").strip()
                if pkey and pval:
                    props[pkey] = pval
        elif tag == "dependencies":
            dep_elements.extend(d for d in child if _xml_local(d.tag) == "dependency")
        elif tag == "dependencyManagement":
            for dm_child in child:
                if _xml_local(dm_child.tag) == "dependencies":
                    dep_elements.extend(d for d in dm_child if _xml_local(d.tag) == "dependency")

    eff_group = proj_group or parent_group
    eff_version = proj_version or parent_version
    if eff_group:
        props.setdefault("project.groupId", eff_group)
        props.setdefault("pom.groupId", eff_group)
    if eff_version:
        props.setdefault("project.version", eff_version)
        props.setdefault("pom.version", eff_version)

    out = []
    for dep in dep_elements:
        gid = ""
        aid = ""
        ver = ""
        for dchild in dep:
            dtag = _xml_local(dchild.tag)
            txt = (dchild.text or "").strip()
            if dtag == "groupId":
                gid = txt
            elif dtag == "artifactId":
                aid = txt
            elif dtag == "version":
                ver = txt
        if not gid or not aid or not ver:
            continue
        gid = _resolve_maven_prop(gid, props)
        aid = _resolve_maven_prop(aid, props)
        ver = _resolve_maven_prop(ver, props)
        if not gid or not aid or not ver:
            continue
        coord = f"{gid}/{aid}"
        if _is_crypto_pkg(coord):
            out.append((coord, ver))
    return out


def _parse_nuget_lock(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        return []
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, dict):
        return []
    out = []
    for _tfm, pkgs in dependencies.items():
        if not isinstance(pkgs, dict):
            continue
        for name, meta in pkgs.items():
            if (
                not _is_safe_purl_component(name)
                or name in (".", "..")
                or ".." in name
            ):
                continue
            if not isinstance(meta, dict):
                continue
            pkg_type = meta.get("type")
            if isinstance(pkg_type, str) and pkg_type.strip().lower() == "project":
                continue
            raw_ver = meta.get("resolved")
            if not isinstance(raw_ver, str):
                continue
            ver = raw_ver.strip(" ")
            if not _is_safe_purl_component(ver):
                continue
            if _is_crypto_pkg(name):
                out.append((name, ver))
    return out


def _parse_gradle_lockfile(raw):
    out = []
    for line in re.split(r"\r?\n|\r", raw):
        s = line.strip(" ")
        if not s or s.startswith("#"):
            continue
        left = s.split("=", 1)[0].strip(" ")
        if not left or left.lower() == "empty":
            continue
        parts = left.split(":")
        if len(parts) != 3:
            continue
        gid, aid, ver = (p.strip(" ") for p in parts)
        if not all(_is_safe_purl_component(p) for p in (gid, aid, ver)):
            continue
        if gid in (".", "..") or aid in (".", "..") or ".." in gid or ".." in aid:
            continue
        coord = f"{gid}/{aid}"
        if _is_crypto_pkg(coord):
            out.append((coord, ver))
    return out


def _normalize_swift_location(location, fallback_identity):
    if isinstance(location, str):
        loc = location.strip()
        host = None
        path = None
        m = _SWIFT_SCHEME_RX.match(loc)
        if m:
            host = m.group(1).lower()
            path = m.group(2)
        else:
            m_scp = _SWIFT_SCP_RX.match(loc)
            if m_scp:
                host = m_scp.group(1).lower()
                path = m_scp.group(2)
        if host and "." in host and path:
            if ":" in host:
                host = host.split(":", 1)[0]
            clean_path = path.rstrip("/")
            if clean_path.lower().endswith(".git"):
                clean_path = clean_path[:-4]
            segments = [seg for seg in clean_path.split("/") if seg]
            if (
                len(segments) >= 2
                and all(seg not in (".", "..") and _SAFE_PART_RX.match(seg) for seg in segments)
            ):
                return f"{host}/{'/'.join(segments)}"
    if isinstance(fallback_identity, str):
        ident = fallback_identity.strip(" ")
        if ident not in (".", "..") and ".." not in ident and _is_safe_purl_component(ident):
            return ident
    return ""


def _parse_swift_package_resolved(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        return []
    pins = None
    is_v1 = False
    if isinstance(data.get("pins"), list):
        pins = data["pins"]
    elif isinstance(data.get("object"), dict) and isinstance(data["object"].get("pins"), list):
        pins = data["object"]["pins"]
        is_v1 = True
    if pins is None:
        return []

    out = []
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        state = pin.get("state")
        if not isinstance(state, dict):
            continue
        raw_ver = state.get("version")
        raw_rev = state.get("revision")
        ver = ""
        if isinstance(raw_ver, str) and raw_ver.strip(" "):
            ver = raw_ver.strip(" ")
        elif isinstance(raw_rev, str) and raw_rev.strip(" "):
            ver = raw_rev.strip(" ")
        if not _is_safe_purl_component(ver):
            continue
        if is_v1:
            location = pin.get("repositoryURL")
            fallback = pin.get("package")
        else:
            location = pin.get("location")
            fallback = pin.get("identity")
        name = _normalize_swift_location(location, fallback)
        if name and _is_crypto_pkg(name):
            out.append((name, ver))
    return out


def _parse_lockfile_content(fn, raw):
    if fn == "package-lock.json":
        return _parse_package_lock(raw)
    if fn == "yarn.lock":
        return _parse_yarn_lock(raw)
    if fn == "pnpm-lock.yaml":
        return _parse_pnpm_lock(raw)
    if fn in ("Cargo.lock", "uv.lock", "poetry.lock"):
        return _parse_toml_packages(raw)
    if fn == "Pipfile.lock":
        return _parse_pipfile_lock(raw)
    if fn == "go.sum":
        return _parse_go_sum(raw)
    if fn == "Gemfile.lock":
        return _parse_gemfile_lock(raw)
    if fn == "pom.xml":
        return _parse_pom_xml(raw)
    if fn == "packages.lock.json":
        return _parse_nuget_lock(raw)
    if fn == "gradle.lockfile":
        return _parse_gradle_lockfile(raw)
    if fn == "Package.resolved":
        return _parse_swift_package_resolved(raw)
    if fn == "composer.lock":
        return _parse_composer_lock(raw)
    return []


def _iter_lockfile_candidates(repo_root, skip_dirs, lockfiles):
    if lockfiles is None:
        for dp, dns, fns in os.walk(repo_root, followlinks=False):
            dns[:] = sorted(d for d in dns if d not in skip_dirs)
            for fn in sorted(fns):
                if fn in LOCKFILE_ECOSYSTEMS:
                    full = os.path.join(dp, fn)
                    rel = os.path.relpath(full, repo_root).replace("\\", "/")
                    yield full, rel, fn
        return

    seen = set()
    for raw_rel in lockfiles:
        raw_str = str(raw_rel)
        if os.path.isabs(raw_str):
            continue
        rel = raw_str.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
        if not rel or rel in seen:
            continue
        parts = rel.split("/")
        if any(p in ("", "..") for p in parts):
            continue
        if any(p in skip_dirs for p in parts[:-1]):
            continue
        fn = parts[-1]
        if fn not in LOCKFILE_ECOSYSTEMS:
            continue
        seen.add(rel)
    for rel in sorted(seen):
        parts = rel.split("/")
        yield os.path.join(repo_root, *parts), rel, parts[-1]


def extract_lockfile_deps(repo_root, skip_dirs, lockfiles=None):
    """Extract sorted crypto dependency records from lockfiles under repo_root.

    When `lockfiles` is provided (an iterable of repo-relative paths already
    filtered by scanner ignore/exclude/diff rules), only those paths are read
    instead of walking `repo_root`.
    """
    real_root = os.path.realpath(repo_root)
    records = {}
    for full, rel, fn in _iter_lockfile_candidates(repo_root, skip_dirs, lockfiles):
        eco = LOCKFILE_ECOSYSTEMS.get(fn)
        if not eco or os.path.islink(full):
            continue
        try:
            real_full = os.path.realpath(full)
            if os.path.commonpath([real_root, real_full]) != real_root:
                continue
            if not os.path.isfile(real_full):
                continue
            if os.path.getsize(real_full) > MAX_BYTES:
                continue
            with open(real_full, "r", encoding="utf-8-sig", errors="replace") as fh:
                raw = fh.read()
        except (OSError, ValueError):
            continue
        try:
            items = _parse_lockfile_content(fn, raw)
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


def build_cbom(findings, repo_root, files_scanned, skill_version="1.1.0", lockfiles=None, lockfile_deps=None):
    """Build a deterministic CycloneDX 1.6 CBOM dictionary.

    Operational lead rules (such as `backup-upload`) are excluded from
    `cryptographic-asset` components because they are not cryptographic
    algorithms; their excluded count is recorded in metadata properties when
    nonzero. Pass `lockfile_deps` to reuse pre-extracted dependencies, or
    `lockfiles` to restrict lockfile extraction to scanner-filtered paths.
    """
    components = []
    dependencies = []
    crypto_count = 0
    operational_excluded = 0
    for f in findings:
        if f["rule"] in OPERATIONAL_LEAD_RULES:
            operational_excluded += 1
            continue
        crypto_count += 1
        asset_type, primitive, name = _asset_primitive_and_name(f)
        rel_file = f["file"].replace("\\", "/")
        raw_lines = f.get("lines") or [f["line"]]
        primary_line = f.get("line")
        if primary_line in raw_lines:
            lines_list = [primary_line] + [ln for ln in raw_lines if ln != primary_line]
        else:
            lines_list = raw_lines
        cert_info = f.get("cert_info")
        is_pqc_hit = f["category"] == "pqc-present" or f["rule"] == "tls-groups-pq"
        if (
            (is_pqc_hit or (cert_info and cert_info.get("nist_tier") == "pqc"))
            and f.get("confidence") in ("high", "medium")
            and f.get("path_type") not in ("tests", "docs", "vendored")
        ):
            status = "pqc"
        else:
            status = "needs-review"
        if cert_info:
            asset_type = "certificate"
        crypto_props = {"assetType": asset_type}
        if asset_type == "algorithm":
            crypto_props["algorithmProperties"] = {"primitive": primitive}
        props = [
            {"name": "pqc:rule", "value": f["rule"]},
            {"name": "pqc:category", "value": f["category"]},
            {"name": "pqc:severity", "value": f["severity"]},
            {"name": "pqc:confidence", "value": f["confidence"]},
            {"name": "pqc:path_type", "value": f["path_type"]},
            {"name": "pqc:migration_status", "value": status},
        ]
        if cert_info:
            props.append({"name": "pqc:cert_algorithm", "value": str(cert_info.get("algorithm", "unknown"))})
            if cert_info.get("curve"):
                props.append({"name": "pqc:cert_curve", "value": str(cert_info["curve"])})
            if cert_info.get("key_bits") is not None:
                props.append({"name": "pqc:cert_key_bits", "value": str(cert_info["key_bits"])})
            props.append({"name": "pqc:cert_is_ca", "value": str(bool(cert_info.get("is_ca"))).lower()})
            props.append({"name": "pqc:nist_tier", "value": str(cert_info.get("nist_tier", "unknown"))})
        ref = f"crypto-{crypto_count}-{f['rule']}"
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
            "properties": props,
        })
        dependencies.append({"ref": ref, "dependsOn": []})

    deps = (
        extract_lockfile_deps(repo_root, SKIP_DIRS, lockfiles=lockfiles)
        if lockfile_deps is None
        else lockfile_deps
    )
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

    metadata_props = [
        {"name": "pqc:files_scanned", "value": str(files_scanned)},
        {"name": "pqc:crypto_assets", "value": str(crypto_count)},
        {"name": "pqc:lockfile_libraries", "value": str(len(unique_deps))},
    ]
    if operational_excluded:
        metadata_props.append({
            "name": "pqc:operational_leads_excluded",
            "value": str(operational_excluded),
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
                    "version": skill_version,
                }],
            },
            "properties": metadata_props,
        },
        "components": components,
        "dependencies": dependencies,
    }
