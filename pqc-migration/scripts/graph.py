#!/usr/bin/env python3
"""Cryptographic dependency graph builder and contextual risk scoring."""
import os
import re

_BASE_SCORE = {"HIGH": 70, "MEDIUM": 45, "LOW": 25, "INFO": 10}
_EXPOSURE_BONUS = {"external": 20, "application": 10, "non_prod": -20}
_CONF_BONUS = {"high": 10, "medium": 0, "low": -15}


def score_finding(finding):
    """Compute contextual risk metadata (exposure, urgency, bucket, risk_score) for a finding."""
    path_type = finding.get("path_type", "src")
    category = finding.get("category", "")
    rule = finding.get("rule", "")
    sev = finding.get("severity", "INFO")
    conf = finding.get("confidence", "medium")

    if path_type == "infra":
        exposure = "external"
    elif path_type in ("tests", "docs", "vendored"):
        exposure = "non_prod"
    else:
        exposure = "application"

    if category in ("key-exchange", "encryption"):
        urgency = "confidentiality_hndl"
    elif rule == "jwt-sig":
        urgency = "short_lived_auth"
    elif category in ("signature", "key-generation"):
        urgency = "long_lived_auth"
    else:
        urgency = "inventory"

    if conf == "low" or path_type in ("tests", "docs", "vendored") or rule in ("pqc-present", "tls-groups-pq"):
        bucket = "SKIPPED"
    elif urgency == "confidentiality_hndl" and sev in ("HIGH", "MEDIUM"):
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


def _collect_python_edges(repo_root, findings, skip_dirs):
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    import ast_python  # noqa: F401
    py_files = sorted({f["file"].replace("\\", "/") for f in findings if f["file"].endswith(".py")})
    if not py_files:
        for dp, dns, fns in os.walk(repo_root, followlinks=False):
            dns[:] = sorted(d for d in dns if d not in skip_dirs)
            for fn in sorted(fns):
                if fn.endswith(".py"):
                    full = os.path.join(dp, fn)
                    if not os.path.islink(full):
                        py_files.append(os.path.relpath(full, repo_root).replace("\\", "/"))
    edges = []
    seen = set()
    for rel in py_files:
        full = os.path.join(repo_root, rel.replace("/", os.sep))
        if not os.path.isfile(full) or os.path.islink(full):
            continue
        try:
            with open(full, "r", encoding="utf-8-sig", errors="replace") as fh:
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
    del scripts_dir
    return edges


def build_graph(findings, repo_root, files_scanned):
    """Build deterministic cryptographic dependency graph and contextual risk summary."""
    import cbom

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

    skip_dirs = {".git", "node_modules", "venv", ".venv", "target", "vendor"}
    deps = cbom.extract_lockfile_deps(repo_root, skip_dirs)
    for d in deps:
        lf_id = f"file:{d['lockfile']}"
        lib_id = f"lib:{d['ecosystem']}:{d['name']}"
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

    for py_e in _collect_python_edges(repo_root, findings, skip_dirs):
        if py_e["from"] not in nodes:
            nodes[py_e["from"]] = {"id": py_e["from"], "kind": "file", "label": py_e["from"][5:]}
        if py_e["to"] not in nodes:
            nodes[py_e["to"]] = {"id": py_e["to"], "kind": "crypto_rule", "label": py_e["to"][5:]}
        edges.append(py_e)

    edges.sort(key=lambda e: (e["from"], e["relation"], e["to"]))
    node_list = [nodes[k] for k in sorted(nodes)]

    bucket_counts = {"DO NOW": 0, "PLAN LATER": 0, "KEEP FLEXIBLE": 0, "SKIPPED": 0}
    for e in edges:
        if e["relation"] == "uses":
            bucket_counts[e["bucket"]] = bucket_counts.get(e["bucket"], 0) + 1

    return {
        "schema_version": 1,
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
    return re.sub(r"[^A-Za-z0-9_]", "_", raw)


def render_mermaid(graph_data):
    """Render dependency graph dictionary as a Mermaid flowchart LR diagram."""
    lines = ["flowchart LR"]
    for n in graph_data["nodes"]:
        nid = _safe_id(n["id"])
        lbl = n["label"].replace('"', "'")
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
        lines.append(f'    {src} -->|"{lbl}"| {dst}')
    return "\n".join(lines)
