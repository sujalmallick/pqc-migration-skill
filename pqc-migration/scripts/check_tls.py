#!/usr/bin/env python3
"""Check whether a live server negotiates post-quantum key exchange.

Uses the local `openssl` CLI (stdlib only otherwise). To actually TEST the hybrid
group, your local OpenSSL must be 3.5+ (older versions cannot offer ML-KEM, so the
check reports UNTESTABLE_LOCALLY instead of giving a false "not supported").

Usage:
    python check_tls.py example.com            # port 443
    python check_tls.py example.com:8443 --json
    python check_tls.py example.com --strict   # exit 3 if untestable locally

Exit codes:
    0  PQ_KEY_EXCHANGE_OK (or UNTESTABLE_LOCALLY without --strict)
    1  CLASSICAL_ONLY, NO_TLS13, or ERROR (target or --origin)
    2  usage or target validation error (e.g. private/unresolvable target)
    3  UNTESTABLE_LOCALLY with --strict (target or --origin)
"""
import argparse
import ipaddress
import json
import re
import shutil
import socket  # allowlist: resolves hostnames to validate non-private IPs before probing
import subprocess  # allowlist: invokes local openssl CLI for TLS 1.3 handshake probing
import sys
from urllib.parse import urlsplit  # allowlist: parses host, port, and scheme from CLI target URL

PQ_GROUP = "X25519MLKEM768"
PQ_PROBE_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
P256_CURVES = {"prime256v1", "secp256r1", "p-256"}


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
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if pems:
        info["_pem"] = pems[0]
        info["_pems"] = pems
    return info


def handshake_succeeded(info):
    return bool(info.get("protocol")) and info.get("cipher") not in (None, "(NONE)", "0000")


def parse_cert(pem):
    rc, out = run(["openssl", "x509", "-noout", "-text"], stdin=pem.encode())
    info = {}
    m = re.search(r"Subject:\s*(.+)", out)
    if m:
        info["subject"] = m.group(1).strip()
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


def _parse_ip_any(text):
    """Parse standard IPv4/IPv6 or legacy IPv4 spellings (e.g. 127.1, 0x7f000001)."""
    ip_part = text.split("%", 1)[0]
    try:
        return ipaddress.ip_address(ip_part)
    except ValueError:
        pass
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)(?:\.(?:0x[0-9a-fA-F]+|[0-9]+)){0,3}", ip_part):
        try:
            return ipaddress.ip_address(socket.inet_aton(ip_part))  # allowlist: normalize legacy IPv4 spellings for SSRF guard
        except OSError:
            pass
    return None


def handshake(host, port, groups=None, connect_host=None):
    target_host = connect_host or host
    formatted = f"[{target_host}]" if ":" in target_host else target_host
    cmd = ["openssl", "s_client", "-connect", f"{formatted}:{port}"]
    if _parse_ip_any(host) is None:
        cmd += ["-servername", host]
    cmd += ["-tls1_3", "-showcerts"]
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


def _check_single(host, port, ver_str, can_test_pq, connect_host=None):
    result = {"host": host, "port": port, "notes": []}
    if connect_host is not None:
        result["connected_ip"] = connect_host
    result["local_openssl"] = ver_str

    def _hs(grps=None):
        if connect_host is not None:
            return handshake(host, port, groups=grps, connect_host=connect_host)
        return handshake(host, port, groups=grps)

    if can_test_pq:
        _CAPABILITY_NOTE = (
            "Probe proves server capability with this client only; older clients that do not offer "
            "hybrid PQ groups still negotiate classical key exchange. Check server/edge logs "
            "(e.g., Nginx $ssl_curve) for actually negotiated client groups."
        )
        rc, out = _hs(PQ_PROBE_GROUPS)
        info = parse_handshake(out)
        if info.get("group") and "MLKEM" in info["group"].upper() and handshake_succeeded(info):
            result["verdict"] = "PQ_KEY_EXCHANGE_OK"
            result["notes"].append(f"Server negotiated {info['group']} (hybrid post-quantum).")
            result["notes"].append(_CAPABILITY_NOTE)
        else:
            # Retry with defaults so we can say what it does negotiate
            rc2, out2 = _hs()
            info2 = parse_handshake(out2)
            if handshake_succeeded(info2):
                info = info2
                grp = info.get("group", "")
                if grp and "MLKEM" in grp.upper():
                    result["verdict"] = "PQ_KEY_EXCHANGE_OK"
                    result["notes"].append(
                        f"Strict -groups {PQ_GROUP} probe failed, but default handshake negotiated {grp} "
                        "(hybrid post-quantum).")
                    result["notes"].append(_CAPABILITY_NOTE)
                else:
                    result["verdict"] = "CLASSICAL_ONLY"
                    result["notes"].append(
                        f"Server does not accept {PQ_GROUP}; it negotiated {grp or 'a classical group'}. "
                        "Enable hybrid PQ key exchange (see references/replacements.md).")
                    if grp and any(k in grp.lower() for k in ("x25519", "p-256", "prime256v1", "secp256r1", "p-224", "secp224r1")):
                        result["notes"].append(
                            f"Classical {grp} (<384-bit ECC) is deprecated now and disallowed after Dec 31, 2027 "
                            "(NIST Dec 30, 2026 timelines); prefer SecP384r1MLKEM1024 for CNSA 2.0 / NSS environments.")
            else:
                result["verdict"], note = handshake_failure(rc2, out2)
                result["notes"].append(note)
    else:
        rc, out = _hs()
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
    pems = info.pop("_pems", None) or ([pem] if pem else [])
    result.update({k: v for k, v in info.items()})
    if pems:
        leaf_info = parse_cert(pems[0])
        result.update({k: v for k, v in leaf_info.items() if k != "subject"})
        chain = [leaf_info]
        for inter_pem in pems[1:]:
            chain.append(parse_cert(inter_pem))
        result["cert_chain"] = chain
        algo = result.get("cert_key_algorithm", "")
        leaf_curve = str(result.get("cert_curve", "")).lower()
        if "rsa" in algo.lower() or "ec" in algo.lower() or "ed25519" in algo.lower():
            if leaf_curve in P256_CURVES or "ed25519" in algo.lower() or "secp224r1" in leaf_curve:
                result["notes"].append(
                    f"Certificate key is {algo} ({result.get('cert_key_bits', '?')} bit, {result.get('cert_curve') or 'Ed25519'}): "
                    "classical <384-bit ECC (deprecated now, disallowed after Dec 31, 2027 per NIST Dec 30, 2026 timelines). "
                    "Plan P-384/P-521 interim or ML-DSA-65 when browsers/CAs support it.")
            else:
                result["notes"].append(
                    f"Certificate key is {algo} ({result.get('cert_key_bits', '?')} bit): classical. "
                    "That is expected today: PQ certificates are not supported by mainstream browsers yet. "
                    "Authentication is the less urgent half of the migration.")
        for ca_cert in chain[1:]:
            curve = str(ca_cert.get("cert_curve", "")).lower()
            if curve in P256_CURVES:
                ca_label = ca_cert.get("subject", "intermediate CA")
                result["p256_ca_warning"] = True
                result["notes"].append(
                    f"Warning: CA certificate '{ca_label}' uses a P-256 key ({ca_cert.get('cert_curve')}). "
                    "Windows Trusted Root Program (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) plan to "
                    "reject certificate chains containing P-256 CA keys (verify with your CA).")
                break
    return result


def check(host, port, connect_host=None, connect_hosts=None):
    """Probe host:port for hybrid PQ TLS 1.3 key exchange.

    When connect_hosts contains multiple pre-validated IPs, fall back to the next
    IP only on a connection/network ERROR verdict (never on NO_TLS13 or
    CLASSICAL_ONLY). Direct callers may still pass connect_host for single-IP
    pinning.
    """
    if not shutil.which("openssl"):
        return {
            "host": host,
            "port": port,
            "verdict": "ERROR",
            "notes": ["openssl CLI not found on this machine."],
        }

    ver, ver_str = openssl_version()
    can_test_pq = ver is not None and ver >= (3, 5, 0)

    if connect_hosts is not None:
        candidates = list(connect_hosts) or [None]
    elif connect_host is not None:
        candidates = [connect_host]
    else:
        candidates = [None]

    failed_ips = []
    last_result = None
    for candidate in candidates:
        res = _check_single(host, port, ver_str, can_test_pq, connect_host=candidate)
        if res["verdict"] != "ERROR":
            if failed_ips:
                res["notes"].append(
                    f"Connection error on {', '.join(failed_ips)}; succeeded via {candidate}."
                )
            return res
        if candidate is not None:
            failed_ips.append(candidate)
        last_result = res

    if len(failed_ips) > 1:
        last_result["notes"].append(
            f"Tried {len(failed_ips)} resolved IP(s) ({', '.join(failed_ips)}); all failed."
        )
    return last_result


_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$")
_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _is_non_public_addr(addr):
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None and _is_non_public_addr(mapped):
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
        or addr.is_multicast
        or not addr.is_global
    )


def is_private_target(host):
    """Return True if host is localhost or a private/loopback/link-local IP."""
    norm = host.lower().rstrip(".")
    if norm == "localhost" or norm.endswith(".localhost"):
        return True
    addr = _parse_ip_any(host)
    if addr is None:
        return False
    return _is_non_public_addr(addr)


def resolve_target_ips(host, port):
    """Resolve host via DNS and return (all_ips, non_public_ips)."""
    addr = _parse_ip_any(host)
    if addr is not None:
        ip_str = str(addr)
        non_pub = [ip_str] if _is_non_public_addr(addr) else []
        return [ip_str], non_pub
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)  # allowlist: resolve A/AAAA records for SSRF/rebinding guard
    except OSError:
        return [], []
    seen = []
    non_public = []
    for _, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        if ip_str in seen:
            continue
        seen.append(ip_str)
        try:
            addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
        except ValueError:
            continue
        if _is_non_public_addr(addr):
            non_public.append(ip_str)
    return seen, non_public


def parse_target(target):
    """Parse host/URL/IPv6 target into (host, port). Raises ValueError on bad input."""
    raw = target.strip()
    if not raw:
        raise ValueError("empty target")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        raise ValueError(f"invalid whitespace or control character in target {target!r}")
    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    if "://" in raw and parsed.scheme.lower() != "https":
        raise ValueError(f"unsupported URL scheme {parsed.scheme!r} in target {target!r} (use https:// or host:port)")
    if "@" in parsed.netloc:
        raise ValueError(f"userinfo not allowed in target {target!r}")
    authority = parsed.netloc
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
        if "%" in host or ".." in host or not _HOSTNAME_RE.match(host):
            raise ValueError(f"invalid host characters in target {target!r}")
    if port is None:
        port = 443
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range (1-65535): {port}")
    return host, port


def _validate_target(raw_target, allow_private):
    """Parse target and validate literal and resolved IPs against private ranges."""
    host, port = parse_target(raw_target)
    connect_hosts = None
    if is_private_target(host):
        if not allow_private:
            raise ValueError(
                f"target {host!r} is a private/loopback/link-local address; pass --allow-private to probe it"
            )
        print(f"warning: probing private/loopback/link-local target {host}:{port}", file=sys.stderr)
    else:
        resolved_ips, non_public_ips = resolve_target_ips(host, port)
        if not resolved_ips:
            raise ValueError(f"could not resolve target {host!r}; refusing unverified connection")
        if non_public_ips:
            if not allow_private:
                raise ValueError(
                    f"target {host!r} resolved to non-public address {non_public_ips[0]!r}; "
                    "pass --allow-private to probe it"
                )
            print(
                f"warning: probing target {host}:{port} resolved to non-public IP(s) {', '.join(non_public_ips)}",
                file=sys.stderr,
            )
        connect_hosts = list(resolved_ips)
    return host, port, connect_hosts


def _run_check(host, port, connect_hosts):
    if not connect_hosts:
        return check(host, port)
    if len(connect_hosts) == 1:
        return check(host, port, connect_host=connect_hosts[0])
    return check(host, port, connect_hosts=connect_hosts)


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="host, host:port, [ipv6]:port, or https://host:port/path")
    ap.add_argument("--origin", help="optional origin host/URL to compare edge vs origin TLS")
    ap.add_argument("--json", action="store_true", help="output JSON instead of text")
    ap.add_argument(
        "--allow-private",
        action="store_true",
        help="allow probing private, loopback, or link-local targets",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="exit 3 instead of 0 when OpenSSL < 3.5 yields UNTESTABLE_LOCALLY (target or --origin)",
    )
    args = ap.parse_args()

    try:
        host, port, connect_hosts = _validate_target(args.target, args.allow_private)
        origin_target = _validate_target(args.origin, args.allow_private) if args.origin else None
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    res = _run_check(host, port, connect_hosts)
    if origin_target:
        ohost, oport, oconns = origin_target
        res["origin"] = _run_check(ohost, oport, oconns)

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"# TLS PQ check: {res['host']}:{res['port']}")
        print(f"Verdict: {res['verdict']}")
        for k in ("local_openssl", "connected_ip", "protocol", "cipher", "group",
                  "cert_key_algorithm", "cert_key_bits", "cert_curve", "cert_signature", "cert_expires"):
            if k in res:
                print(f"{k}: {res[k]}")
        if res.get("cert_chain"):
            print(f"cert_chain: {len(res['cert_chain'])} certificate(s)")
        for n in res["notes"]:
            print(f"- {n}")
        if "origin" in res:
            orig = res["origin"]
            print(f"# Origin TLS check: {orig['host']}:{orig['port']}")
            print(f"Origin Verdict: {orig['verdict']}")
    verdicts = [res["verdict"]]
    if "origin" in res:
        verdicts.append(res["origin"]["verdict"])
    if any(v not in ("PQ_KEY_EXCHANGE_OK", "UNTESTABLE_LOCALLY") for v in verdicts):
        return 1
    if args.strict and any(v == "UNTESTABLE_LOCALLY" for v in verdicts):
        print(
            "error: --strict enabled and TLS PQ check was UNTESTABLE_LOCALLY (OpenSSL < 3.5)",
            file=sys.stderr,
        )
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
