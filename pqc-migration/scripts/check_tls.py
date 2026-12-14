#!/usr/bin/env python3
"""Check whether a live server negotiates post-quantum key exchange.

Uses the local `openssl` CLI (stdlib only otherwise). To actually TEST the hybrid
group, your local OpenSSL must be 3.5+ (older versions cannot offer ML-KEM, so the
check reports that instead of giving a false "not supported").

Usage:
    python check_tls.py example.com            # port 443
    python check_tls.py example.com:8443 --json
"""
import argparse
import ipaddress
import json
import re
import shutil
import subprocess  # allowlist: invokes local openssl CLI for TLS 1.3 handshake probing
import sys
from urllib.parse import urlsplit  # allowlist: parses host, port, and scheme from CLI target URL

PQ_GROUP = "X25519MLKEM768"


def run(cmd, stdin=b"", timeout=20):
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout)  # allowlist: runs local openssl CLI with timeout
        return p.returncode, p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:  # allowlist: handles openssl CLI timeout
        return 124, "timeout"
    except FileNotFoundError:
        return 127, "openssl not found"


def openssl_version():
    rc, out = run(["openssl", "version"])
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", out)
    return (tuple(int(x) for x in m.groups()), out.strip()) if m else (None, out.strip())


def parse_handshake(text):
    """Pull protocol, cipher and key-exchange group out of `openssl s_client` output."""
    info = {}
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    if m:
        info["group"] = m.group(1)
    else:
        m = re.search(r"(?:Server|Peer) Temp Key:\s*([^,\n]+)", text)
        if m and m.group(1).strip() != "<NULL>":
            info["group"] = m.group(1).strip()
    m = re.search(r"Protocol\s*:\s*(\S+)", text) or re.search(r"New,\s*(TLSv[\d.]+)", text)
    if m:
        info["protocol"] = m.group(1)
    m = re.search(r"Cipher\s*:\s*(\S+)", text) or re.search(r"Cipher is\s+(\S+)", text)
    if m:
        info["cipher"] = m.group(1)
    pem = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if pem:
        info["_pem"] = pem.group(0)
    return info


def handshake_succeeded(info):
    return bool(info.get("protocol")) and info.get("cipher") not in (None, "(NONE)", "0000")


def parse_cert(pem):
    rc, out = run(["openssl", "x509", "-noout", "-text"], stdin=pem.encode())
    info = {}
    m = re.search(r"Public Key Algorithm:\s*(\S+)", out)
    if m:
        info["cert_key_algorithm"] = m.group(1)
    m = re.search(r"Public-Key:\s*\((\d+) bit\)", out)
    if m:
        info["cert_key_bits"] = int(m.group(1))
    m = re.search(r"ASN1 OID:\s*(\S+)", out)
    if m:
        info["cert_curve"] = m.group(1)
    m = re.search(r"Signature Algorithm:\s*(\S+)", out)
    if m:
        info["cert_signature"] = m.group(1)
    m = re.search(r"Not After\s*:\s*(.+)", out)
    if m:
        info["cert_expires"] = m.group(1).strip()
    return info


def handshake(host, port, groups=None):
    connect_host = f"[{host}]" if ":" in host else host
    cmd = ["openssl", "s_client", "-connect", f"{connect_host}:{port}", "-servername", host,
           "-tls1_3", "-showcerts"]
    if groups:
        cmd += ["-groups", groups]
    rc, out = run(cmd)
    return rc, out


def handshake_failure(rc, output):
    """A failed default probe is inconclusive without a protocol-version error."""
    protocol_rejected = re.search(
        r"(?im)^[ \t]*(?:[0-9a-f]+:)?error:[0-9a-f]+:SSL routines:[^\r\n]*:"
        r"(?:tlsv1 alert protocol version|unsupported protocol):", output)
    if rc >= 0 and rc not in (124, 127) and protocol_rejected:
        return "NO_TLS13", "The endpoint rejected the TLS 1.3 protocol version. Hybrid PQ key exchange needs TLS 1.3."
    reason = "TLS probe timed out" if rc == 124 else f"TLS probe failed (openssl exit code {rc})"
    return "ERROR", reason + "; TLS 1.3 support could not be determined. Check the endpoint/network and retry."


def check(host, port):
    result = {"host": host, "port": port, "notes": []}
    if not shutil.which("openssl"):
        result["verdict"] = "ERROR"
        result["notes"].append("openssl CLI not found on this machine.")
        return result

    ver, ver_str = openssl_version()
    result["local_openssl"] = ver_str
    can_test_pq = ver is not None and ver >= (3, 5, 0)

    if can_test_pq:
        rc, out = handshake(host, port, groups=PQ_GROUP)
        info = parse_handshake(out)
        if info.get("group") and "MLKEM" in info["group"].upper() and handshake_succeeded(info):
            result["verdict"] = "PQ_KEY_EXCHANGE_OK"
            result["notes"].append(f"Server negotiated {info['group']} (hybrid post-quantum).")
        else:
            # Retry with defaults so we can say what it does negotiate
            rc2, out2 = handshake(host, port)
            info2 = parse_handshake(out2)
            if handshake_succeeded(info2):
                info = info2
                grp = info.get("group", "")
                if grp and "MLKEM" in grp.upper():
                    result["verdict"] = "PQ_KEY_EXCHANGE_OK"
                    result["notes"].append(
                        f"Strict -groups {PQ_GROUP} probe failed, but default handshake negotiated {grp} "
                        "(hybrid post-quantum).")
                else:
                    result["verdict"] = "CLASSICAL_ONLY"
                    result["notes"].append(
                        f"Server does not accept {PQ_GROUP}; it negotiated {grp or 'a classical group'}. "
                        "Enable hybrid PQ key exchange (see references/replacements.md).")
            else:
                result["verdict"], note = handshake_failure(rc2, out2)
                result["notes"].append(note)
    else:
        rc, out = handshake(host, port)
        info = parse_handshake(out)
        result["verdict"] = "UNTESTABLE_LOCALLY"
        result["notes"].append(
            f"Local OpenSSL is older than 3.5 ({ver_str}), so it cannot offer ML-KEM and the "
            f"PQ test was skipped. Upgrade OpenSSL, or check with a browser-based tool "
            f"(e.g. Cloudflare Radar's PQ check) or `curl --curves {PQ_GROUP}` on a PQ-capable curl.")
        if not handshake_succeeded(info):
            result["verdict"], note = handshake_failure(rc, out)
            result["notes"].append(note)
        else:
            result["notes"].append(f"Classical handshake works: {info.get('protocol')}, group {info.get('group', '?')}.")

    pem = info.pop("_pem", None)
    result.update({k: v for k, v in info.items()})
    if pem:
        result.update(parse_cert(pem))
        algo = result.get("cert_key_algorithm", "")
        if "rsa" in algo.lower() or "ec" in algo.lower() or "ed25519" in algo.lower():
            result["notes"].append(
                f"Certificate key is {algo} ({result.get('cert_key_bits', '?')} bit): classical. "
                "That is expected today: PQ certificates are not supported by mainstream browsers yet. "
                "Authentication is the less urgent half of the migration.")
    return result


_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$")
_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def is_private_target(host):
    """Return True if host is localhost or a private/loopback/link-local IP."""
    norm = host.lower().rstrip(".")
    if norm == "localhost" or norm.endswith(".localhost"):
        return True
    ip_part = host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(ip_part)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
    )


def parse_target(target):
    """Parse host/URL/IPv6 target into (host, port). Raises ValueError on bad input."""
    raw = target.strip()
    if not raw:
        raise ValueError("empty target")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        raise ValueError(f"invalid whitespace or control character in target {target!r}")
    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    authority = parsed.netloc.rsplit("@", 1)[-1]
    if authority.count(":") >= 2 and not authority.startswith("["):
        raise ValueError("IPv6 targets must use brackets, e.g. [::1] or [::1]:8443")
    if authority.endswith(":"):
        raise ValueError(f"missing port after ':' in target {target!r}")
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid port in target {target!r}") from exc
    if not host:
        raise ValueError(f"missing host in target {target!r}")
    if host.startswith("-") or any(ord(c) <= 0x20 or ord(c) == 0x7F or c.isspace() for c in host):
        raise ValueError(f"invalid host in target {target!r}")
    if host.endswith("."):
        # A trailing root dot is the FQDN spelling of the same name, so
        # "example.com." and "example.com" are one host: drop it here so the
        # name checks below and the connection both see one spelling. A bare
        # "." or ".." is still rejected, since nothing is left of the name.
        if not host.rstrip("."):
            raise ValueError(f"invalid host in target {target!r}")
        host = host[:-1]
    ip_part, _, zone = host.partition("%")
    try:
        ipaddress.ip_address(ip_part)
        if zone and not _ZONE_ID_RE.match(zone):
            raise ValueError(f"invalid IPv6 zone ID in target {target!r}")
    except ValueError:
        if "%" in host or not _HOSTNAME_RE.match(host):
            raise ValueError(f"invalid host characters in target {target!r}")
    if port is None:
        port = 443
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range (1-65535): {port}")
    return host, port


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="host, host:port, [ipv6]:port, or https://host:port/path")
    ap.add_argument("--json", action="store_true", help="output JSON instead of text")
    ap.add_argument(
        "--allow-private",
        action="store_true",
        help="allow probing private, loopback, or link-local targets",
    )
    args = ap.parse_args()

    try:
        host, port = parse_target(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if is_private_target(host):
        if not args.allow_private:
            print(
                f"error: target {host!r} is a private/loopback/link-local address; "
                "pass --allow-private to probe it",
                file=sys.stderr,
            )
            return 2
        print(f"warning: probing private/loopback/link-local target {host}:{port}", file=sys.stderr)
    res = check(host, port)

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"# TLS PQ check: {res['host']}:{res['port']}")
        print(f"Verdict: {res['verdict']}")
        for k in ("local_openssl", "protocol", "cipher", "group",
                  "cert_key_algorithm", "cert_key_bits", "cert_curve", "cert_signature", "cert_expires"):
            if k in res:
                print(f"{k}: {res[k]}")
        for n in res["notes"]:
            print(f"- {n}")
    return 0 if res["verdict"] in ("PQ_KEY_EXCHANGE_OK", "UNTESTABLE_LOCALLY") else 1


if __name__ == "__main__":
    sys.exit(main())
