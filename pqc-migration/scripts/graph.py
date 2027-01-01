#!/usr/bin/env python3
"""Cryptographic dependency graph builder and contextual risk scoring."""
import hashlib
import os
import re

from scan_paths import SKIP_DIRS

MAX_BYTES = 1_000_000

_BASE_SCORE = {"HIGH": 70, "MEDIUM": 45, "LOW": 25, "INFO": 10}
_EXPOSURE_BONUS = {"external": 20, "application": 10, "non_prod": -20}
_CONF_BONUS = {"high": 10, "medium": 0, "low": -15}

VALID_BUCKETS = ("DO NOW", "PLAN LATER", "KEEP FLEXIBLE", "SKIPPED")


def parse_buckets(values):
    """Return the set of bucket names in one string or an iterable of strings.

    Names are case-insensitive and can be comma-separated. Raises ValueError for an unknown or missing name.
    """
    if isinstance(values, str):
        values = [values]
    names = [part.strip().upper() for value in values for part in value.split(",")]
    for name in names:
        if name not in VALID_BUCKETS:
            raise ValueError(f"unknown bucket {name!r} (choose from: {', '.join(VALID_BUCKETS)})")
    if not names:
        raise ValueError(f"no bucket given (choose from: {', '.join(VALID_BUCKETS)})")
    return set(names)


def score_finding(finding):
    """Compute contextual risk metadata (exposure, urgency, bucket, risk_score) for a finding."""
    path_type = finding.get("path_type", "src")
    category = finding.get("category", "")
    rule = finding.get("rule", "")
    sev = finding.get("severity", "INFO")
    conf = finding.get("confidence", "medium")

    rel_file = finding.get("file", "").replace("\\", "/")
    if path_type == "infra" and not rel_file.startswith(".github/"):
        exposure = "external"
    elif path_type in ("tests", "docs", "vendored"):
        exposure = "non_prod"
    else:
        exposure = "application"

    if rule == "tls-groups-pq":
        # already PQ hybrid: informational finding, not a confidentiality hazard
        urgency = "pqc_ready"
    elif rule == "tls-pinning":
        # pinning review note (CA distrust timeline): not a confidentiality hazard
        urgency = "ca_rotation_review"
    elif rule == "pqc-present":
        urgency = "inventory"
    elif rule in ("pairing-ecc", "deprecated-dh", "dsa-keygen", "dsa-sign"):
        # USG Dec 30, 2026 joint statement: mitigate immediately
        urgency = "immediate_mitigation"
    elif category in ("key-exchange", "encryption"):
        urgency = "confidentiality_hndl"
    elif rule == "jwt-sig":
        urgency = "short_lived_auth"
    elif category in ("signature", "key-generation"):
        urgency = "long_lived_auth"
    else:
        urgency = "inventory"

    if (
        conf == "low"
        or path_type in ("tests", "docs", "vendored")
        or rule in ("pqc-present", "tls-groups-pq", "backup-upload")
        or sev == "INFO"
    ):
        bucket = "SKIPPED"
    elif urgency in ("confidentiality_hndl", "immediate_mitigation") and sev in ("HIGH", "MEDIUM"):
        bucket = "DO NOW"
    elif urgency == "short_lived_auth":
        bucket = "KEEP FLEXIBLE"
    else:
        bucket = "PLAN LATER"

    raw = _BASE_SCORE.get(sev, 10) + _EXPOSURE_BONUS.get(exposure, 0) + _CONF_BONUS.get(conf, 0)
    risk_score = max(0, min(100, raw))
    return {
        "exposure": exposure,
        "urgency": urgency,
        "bucket": bucket,
        "risk_score": risk_score,
    }


def _collect_python_edges(repo_root, findings, skip_dirs, python_edges=None, allowed_files=None):
    allowed_set = None if allowed_files is None else {p.replace("\\", "/") for p in allowed_files}
    py_files = sorted({
        rel
        for f in findings
        for rel in (f["file"].replace("\\", "/"),)
        if rel.endswith(".py") and (allowed_set is None or rel in allowed_set)
    })
    if not py_files:
        return []
    edges = []
    seen = set()
    if python_edges is not None:
        norm_cache = {k.replace("\\", "/"): v for k, v in python_edges.items()}
        for rel in py_files:
            parts = rel.split("/")
            if any(p in skip_dirs or p == ".." for p in parts):
                continue
            for mod, sym, rid, ln in (norm_cache.get(rel) or ()):
                key = (rel, mod, sym, rid, ln)
                if key not in seen:
                    seen.add(key)
                    edges.append({
                        "from": f"file:{rel}",
                        "to": f"rule:{rid}",
                        "relation": "imports_crypto",
                        "module": mod,
                        "symbol": sym,
                        "line": ln,
                    })
        return edges
    import ast_python  # noqa: F401
    root_real = os.path.realpath(repo_root)
    for rel in py_files:
        parts = rel.split("/")
        if any(p in skip_dirs or p == ".." for p in parts):
            continue
        full = os.path.join(repo_root, *parts)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        full_real = os.path.realpath(full)
        try:
            if os.path.commonpath([root_real, full_real]) != root_real:
                continue
        except ValueError:
            continue
        try:
            if os.path.getsize(full_real) > MAX_BYTES:
                continue
            with open(full_real, "r", encoding="utf-8-sig", errors="replace") as fh:
                src = fh.read()
        except OSError:
            continue
        ok, _, _, py_e = ast_python.analyze_python(src)
        if not ok:
            continue
        for mod, sym, rid, ln in py_e:
            key = (rel, mod, sym, rid, ln)
            if key not in seen:
                seen.add(key)
                edges.append({
                    "from": f"file:{rel}",
                    "to": f"rule:{rid}",
                    "relation": "imports_crypto",
                    "module": mod,
                    "symbol": sym,
                    "line": ln,
                })
    return edges


def _filter_graph(nodes, edges, buckets=None, min_risk=None):
    """Keep matching findings plus the imports and libraries of the files they are in."""
    def matches(e):
        return (
            e["relation"] == "uses"
            and (buckets is None or e["bucket"] in buckets)
            and (min_risk is None or e["risk_score"] >= min_risk)
        )

    pairs = {(e["from"], e["to"]) for e in edges if matches(e)}
    files = {src for src, _ in pairs}
    kept = [
        e for e in edges
        if matches(e)
        or (e["relation"] == "imports_crypto" and (e["from"], e["to"]) in pairs)
        or (e["relation"] == "depends_on" and e["from"] in files)
    ]
    linked = {e["from"] for e in kept} | {e["to"] for e in kept}
    return {k: v for k, v in nodes.items() if k in linked}, kept


def build_graph(
    findings,
    repo_root,
    files_scanned,
    skill_version="1.1.0",
    lockfiles=None,
    lockfile_deps=None,
    python_edges=None,
    allowed_files=None,
    buckets=None,
    min_risk=None,
):
    """Build deterministic cryptographic dependency graph and contextual risk summary.

    `buckets` (names from VALID_BUCKETS) and `min_risk` (0-100) limit the graph to matching
    findings and what is connected to them; invalid values raise ValueError. With both None the
    graph is unfiltered. `min_risk=0` keeps every finding but is still a filter, so libraries of
    files without findings are left out.
    """
    if buckets is not None:
        buckets = parse_buckets(buckets)
    if min_risk is not None and (
        isinstance(min_risk, bool) or not isinstance(min_risk, int) or not 0 <= min_risk <= 100
    ):
        raise ValueError(f"min_risk must be an integer between 0 and 100, got {min_risk!r}")

    allowed_set = None if allowed_files is None else {p.replace("\\", "/") for p in allowed_files}

    nodes = {}
    edges = []

    for f in findings:
        rel = f["file"].replace("\\", "/")
        f_id = f"file:{rel}"
        r_id = f"rule:{f['rule']}"
        risk = score_finding(f)

        if f_id not in nodes:
            nodes[f_id] = {"id": f_id, "kind": "file", "label": rel, "path_type": f["path_type"]}
        if r_id not in nodes:
            nodes[r_id] = {
                "id": r_id,
                "kind": "crypto_rule",
                "label": f["rule"],
                "category": f["category"],
                "severity": f["severity"],
            }
        edges.append({
            "from": f_id,
            "to": r_id,
            "relation": "uses",
            "lines": f.get("lines") or [f["line"]],
            "bucket": risk["bucket"],
            "exposure": risk["exposure"],
            "urgency": risk["urgency"],
            "risk_score": risk["risk_score"],
        })

    if lockfile_deps is not None:
        deps = lockfile_deps
    else:
        import cbom
        if lockfiles is not None:
            lf_list = [p.replace("\\", "/") for p in lockfiles]
            if allowed_set is not None:
                lf_list = [p for p in lf_list if p in allowed_set]
            deps = cbom.extract_lockfile_deps(repo_root, SKIP_DIRS, lockfiles=lf_list)
        else:
            deps = cbom.extract_lockfile_deps(repo_root, SKIP_DIRS)
    if allowed_set is not None:
        deps = [d for d in deps if d["lockfile"].replace("\\", "/") in allowed_set]

    for d in deps:
        lf_id = f"file:{d['lockfile']}"
        lib_id = f"lib:{d['ecosystem']}:{d['name']}@{d['version']}"
        if lf_id not in nodes:
            nodes[lf_id] = {"id": lf_id, "kind": "lockfile", "label": d["lockfile"]}
        if lib_id not in nodes:
            nodes[lib_id] = {
                "id": lib_id,
                "kind": "library",
                "label": f"{d['name']}@{d['version']}",
                "ecosystem": d["ecosystem"],
                "pqc_status": d["pqc_status"],
            }
        edges.append({
            "from": lf_id,
            "to": lib_id,
            "relation": "depends_on",
            "pqc_status": d["pqc_status"],
        })

    for py_e in _collect_python_edges(
        repo_root,
        findings,
        SKIP_DIRS,
        python_edges=python_edges,
        allowed_files=allowed_set,
    ):
        if py_e["from"] not in nodes:
            nodes[py_e["from"]] = {"id": py_e["from"], "kind": "file", "label": py_e["from"][5:]}
        if py_e["to"] not in nodes:
            nodes[py_e["to"]] = {"id": py_e["to"], "kind": "crypto_rule", "label": py_e["to"][5:]}
        edges.append(py_e)

    if buckets is not None or min_risk is not None:
        nodes, edges = _filter_graph(nodes, edges, buckets, min_risk)

    edges.sort(key=lambda e: (e["from"], e["relation"], e["to"], e.get("line", 0), e.get("module", ""), e.get("symbol", ""), e.get("pqc_status", "")))
    node_list = [nodes[k] for k in sorted(nodes)]

    bucket_counts = {name: 0 for name in VALID_BUCKETS}
    for e in edges:
        if e["relation"] == "uses":
            bucket_counts[e["bucket"]] = bucket_counts.get(e["bucket"], 0) + 1

    return {
        "schema_version": 1,
        "skill_version": skill_version,
        "files_scanned": files_scanned,
        "summary": {
            "nodes": len(node_list),
            "edges": len(edges),
            "buckets": bucket_counts,
        },
        "nodes": node_list,
        "edges": edges,
    }


def _safe_id(raw):
    slug = re.sub(r"[^A-Za-z0-9_]", "_", raw)
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"{slug}_{digest}"


_MERMAID_ESCAPES = {
    "#": "&#35;",
    "%": "&#37;",
    ";": "&#59;",
    "{": "&#123;",
    "}": "&#125;",
    '"': "#quot;",
    "<": "#lt;",
    ">": "#gt;",
    "|": "&#124;",
    "[": "&#91;",
    "]": "&#93;",
    "`": "&#96;",
}
_MERMAID_ESCAPE_RX = re.compile("|".join(re.escape(k) for k in _MERMAID_ESCAPES))


def _escape_mermaid_label(raw):
    # Single-pass substitution prevents double-escaping entities containing '#' or ';'.
    txt = str(raw).replace("\r", " ").replace("\n", " ")
    return _MERMAID_ESCAPE_RX.sub(lambda m: _MERMAID_ESCAPES[m.group(0)], txt)


def render_mermaid(graph_data):
    """Render dependency graph dictionary as a Mermaid flowchart LR diagram."""
    lines = ["flowchart LR"]
    for n in graph_data["nodes"]:
        nid = _safe_id(n["id"])
        lbl = _escape_mermaid_label(n["label"])
        lines.append(f'    {nid}["{lbl}"]')
    for e in graph_data["edges"]:
        src = _safe_id(e["from"])
        dst = _safe_id(e["to"])
        if e["relation"] == "uses":
            lbl = f"{e['bucket']} ({e['risk_score']})"
        elif e["relation"] == "depends_on":
            lbl = e["pqc_status"]
        else:
            lbl = e.get("symbol", e["relation"])
        lbl = _escape_mermaid_label(lbl)
        lines.append(f'    {src} -->|"{lbl}"| {dst}')
    return "\n".join(lines)
