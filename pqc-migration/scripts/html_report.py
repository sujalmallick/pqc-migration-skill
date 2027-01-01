#!/usr/bin/env python3
"""Self-contained offline HTML5 report generator for pqc-migration scans.

Python 3.8+ stdlib only. Zero external assets and zero inline JavaScript.
Every dynamic field is escaped via html.escape(..., quote=True) and guarded
with a strict Content-Security-Policy meta header.
"""
import html
import os
from collections import defaultdict

from graph import score_finding

CSP_POLICY = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';"
BUCKET_ORDER = ("DO NOW", "PLAN LATER", "KEEP FLEXIBLE", "SKIPPED")
SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

_BUCKET_META = {
    "DO NOW": ("do-now", "Confidentiality (HNDL) or immediate-mitigation findings (HIGH/MEDIUM)."),
    "PLAN LATER": ("plan-later", "Long-lived signatures, key generation, or config leads to plan on your roadmap."),
    "KEEP FLEXIBLE": ("keep-flexible", "Short-lived auth (e.g. JWT/JOSE); keep algorithms configurable."),
    "SKIPPED": ("skipped", "Downweighted low-confidence, INFO, test/doc/vendored, backup-upload (operational leads), or already-PQC items."),
}

_CSS = """
:root {
  color-scheme: light;
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --high-bg: #fee2e2;
  --high-fg: #991b1b;
  --med-bg: #fef3c7;
  --med-fg: #92400e;
  --low-bg: #e0f2fe;
  --low-fg: #075985;
  --info-bg: #f1f5f9;
  --info-fg: #334155;
  --do-now: #b91c1c;
  --plan-later: #b45309;
  --keep-flexible: #0369a1;
  --skipped: #475569;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
}
.container { max-width: 1200px; margin: 0 auto; }
header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 20px 24px;
  margin-bottom: 20px;
}
h1 { margin: 0 0 6px; font-size: 1.5rem; }
.meta { color: var(--muted); font-size: 0.9rem; margin: 0; }
.disclaimer {
  margin: 12px 0 0;
  padding: 10px 12px;
  background: #f1f5f9;
  border-left: 3px solid #64748b;
  border-radius: 4px;
  font-size: 0.88rem;
  color: var(--muted);
}
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
}
.card .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.card .value { font-size: 1.5rem; font-weight: 700; margin-top: 4px; }
.card.bucket-do-now { border-top: 3px solid var(--do-now); }
.card.bucket-plan-later { border-top: 3px solid var(--plan-later); }
.card.bucket-keep-flexible { border-top: 3px solid var(--keep-flexible); }
.card.bucket-skipped { border-top: 3px solid var(--skipped); }
.sev-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 20px; }
section.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
  margin-bottom: 18px;
}
section.panel h2 {
  margin: 0 0 4px;
  font-size: 1.15rem;
  display: flex;
  align-items: center;
  gap: 8px;
}
.count-pill {
  font-size: 0.78rem;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--info-bg);
  color: var(--info-fg);
}
.bucket-desc { margin: 0 0 12px; font-size: 0.88rem; color: var(--muted); }
.empty { margin: 8px 0 0; font-size: 0.9rem; color: var(--muted); font-style: italic; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td {
  text-align: left;
  vertical-align: top;
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
}
th {
  background: #f8fafc;
  font-weight: 600;
  color: var(--muted);
  white-space: nowrap;
}
tr:last-child td { border-bottom: none; }
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 700;
  white-space: nowrap;
}
.sev-HIGH { background: var(--high-bg); color: var(--high-fg); }
.sev-MEDIUM { background: var(--med-bg); color: var(--med-fg); }
.sev-LOW { background: var(--low-bg); color: var(--low-fg); }
.sev-INFO { background: var(--info-bg); color: var(--info-fg); }
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.82rem;
}
code.snippet {
  display: block;
  max-width: 340px;
  white-space: pre-wrap;
  word-break: break-word;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 4px 6px;
}
.submeta { color: var(--muted); font-size: 0.78rem; margin-top: 2px; }
ul.plain { margin: 8px 0 0; padding-left: 20px; font-size: 0.88rem; }
ul.plain li { margin-bottom: 4px; }
footer {
  margin-top: 20px;
  font-size: 0.82rem;
  color: var(--muted);
  text-align: center;
}
@media print {
  body { background: #ffffff; padding: 0; }
  section.panel, header, .card { break-inside: avoid; }
}
""".strip()


def _esc(value):
    return html.escape(str(value), quote=True)


def _safe_int(value, default=0):
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _summarize_pqcignore(pqcignore_hits):
    grouped = defaultdict(list)
    for rel_posix, pat, reason in pqcignore_hits or []:
        grouped[(pat, reason)].append(rel_posix)
    return [
        {"pattern": pat, "reason": reason, "files": sorted(files)}
        for (pat, reason), files in sorted(grouped.items())
    ]


def _render_finding_row(finding, risk):
    sev = str(finding.get("severity", "INFO"))
    sev_cls = sev if sev in SEV_ORDER else "INFO"
    rule = finding.get("rule", "")
    category = finding.get("category", "")
    rel_file = str(finding.get("file", "")).replace("\\", "/")
    lines = finding.get("lines") or [finding.get("line", 1)]
    loc = f"{rel_file}:{','.join(str(x) for x in lines)}"
    count = _safe_int(finding.get("count", 1), default=1)
    count_html = f' <span class="submeta">(x{_esc(count)})</span>' if count > 1 else ""
    context = (
        f"{_esc(finding.get('confidence', 'medium'))} / "
        f"{_esc(finding.get('path_type', 'src'))} / "
        f"{_esc(finding.get('config_source', 'unknown'))}"
    )
    risk_meta = f"{_esc(risk['exposure'])} · {_esc(risk['urgency'])}"
    snippet = finding.get("snippet", "")
    note = finding.get("note", "")
    return (
        "<tr>"
        f'<td><span class="badge sev-{_esc(sev_cls)}">{_esc(sev)}</span></td>'
        f'<td><strong>{_esc(risk["risk_score"])}</strong><div class="submeta">{risk_meta}</div></td>'
        f'<td><code>{_esc(rule)}</code><div class="submeta">{_esc(category)}</div></td>'
        f'<td><code>{_esc(loc)}</code>{count_html}</td>'
        f"<td>{context}</td>"
        f'<td><code class="snippet">{_esc(snippet)}</code></td>'
        f"<td>{_esc(note)}</td>"
        "</tr>"
    )


def _render_bucket_section(bucket, items):
    slug, desc = _BUCKET_META[bucket]
    parts = [
        f'<section class="panel" id="bucket-{_esc(slug)}">',
        f'<h2>{_esc(bucket)} <span class="count-pill">{len(items)}</span></h2>',
        f'<p class="bucket-desc">{_esc(desc)}</p>',
    ]
    if not items:
        parts.append('<p class="empty">No findings in this bucket.</p>')
    else:
        parts.append(
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Severity</th><th>Risk</th><th>Rule</th><th>Location</th>"
            "<th>Context</th><th>Snippet</th><th>Guidance</th>"
            "</tr></thead><tbody>"
        )
        for finding, risk in items:
            parts.append(_render_finding_row(finding, risk))
        parts.append("</tbody></table></div>")
    parts.append("</section>")
    return "\n".join(parts)


def render_html(
    findings,
    files_scanned,
    repo_root="",
    skill_version="unknown",
    repo_name=None,
    pqcignore_hits=None,
    is_repo_local=False,
    long_line_skips=None,
    max_line_len=2000,
    skipped_counts=None,
):
    """Render scan findings as a self-contained offline HTML5 report string."""
    if repo_name is None:
        if repo_root:
            norm_root = os.path.abspath(repo_root)
            repo_name = os.path.basename(norm_root) or norm_root
        else:
            repo_name = "repository"

    sev_counts = {s: 0 for s in ("HIGH", "MEDIUM", "LOW", "INFO")}
    buckets = {b: [] for b in BUCKET_ORDER}
    for finding in findings:
        sev = str(finding.get("severity", "INFO"))
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        risk = score_finding(finding)
        bucket = risk["bucket"] if risk["bucket"] in buckets else "PLAN LATER"
        buckets[bucket].append((finding, risk))

    for bucket in BUCKET_ORDER:
        buckets[bucket].sort(
            key=lambda pair: (
                SEV_ORDER.get(str(pair[0].get("severity", "INFO")), 9),
                -_safe_int(pair[1].get("risk_score", 0), default=0),
                str(pair[0].get("rule", "")),
                str(pair[0].get("file", "")),
                _safe_int(pair[0].get("line", 0), default=0),
            )
        )

    cards_html = [
        f'<div class="card"><div class="label">Files Scanned</div><div class="value">{_esc(files_scanned)}</div></div>',
        f'<div class="card"><div class="label">Unique Findings</div><div class="value">{_esc(len(findings))}</div></div>',
    ]
    for bucket in BUCKET_ORDER:
        slug, _ = _BUCKET_META[bucket]
        cards_html.append(
            f'<div class="card bucket-{_esc(slug)}">'
            f'<div class="label">{_esc(bucket)}</div>'
            f'<div class="value">{len(buckets[bucket])}</div>'
            "</div>"
        )

    sev_order_keys = ["HIGH", "MEDIUM", "LOW", "INFO"]
    extra_sevs = sorted(s for s in sev_counts if s not in SEV_ORDER)
    sev_badges = [
        f'<span class="badge sev-{_esc(s if s in SEV_ORDER else "INFO")}">{_esc(s)}: {_esc(sev_counts.get(s, 0))}</span>'
        for s in sev_order_keys + extra_sevs
    ]

    extra_sections = []
    ignored = _summarize_pqcignore(pqcignore_hits)
    if ignored or is_repo_local:
        total_sup = sum(len(g["files"]) for g in ignored)
        src_note = " (repo-local ignore file applied)" if is_repo_local else ""
        sec = [
            '<section class="panel">',
            f'<h2>Suppressed by .pqcignore{_esc(src_note)} <span class="count-pill">{total_sup}</span></h2>',
        ]
        if ignored:
            sec.append('<ul class="plain">')
            for g in ignored:
                sec.append(
                    f'<li><code>{_esc(g["pattern"])}</code> ({len(g["files"])} file(s)): {_esc(g["reason"])}</li>'
                )
            sec.append("</ul>")
        else:
            sec.append('<p class="empty">0 files suppressed.</p>')
        sec.append("</section>")
        extra_sections.append("\n".join(sec))

    if long_line_skips:
        uniq = sorted(set(long_line_skips))
        sec = [
            '<section class="panel">',
            f'<h2>Skipped long lines (&gt; {_esc(max_line_len)} chars) <span class="count-pill">{len(long_line_skips)} hit(s), {len(uniq)} file(s)</span></h2>',
            '<ul class="plain">',
        ]
        for path in uniq[:20]:
            sec.append(f"<li><code>{_esc(path)}</code></li>")
        if len(uniq) > 20:
            sec.append(f"<li>... and {len(uniq) - 20} more file(s)</li>")
        sec.append("</ul></section>")
        extra_sections.append("\n".join(sec))

    if skipped_counts:
        total_skipped = sum(skipped_counts.values())
        sec = [
            '<section class="panel">',
            f'<h2>Not checked (skipped inputs) <span class="count-pill">{total_skipped}</span></h2>',
            '<ul class="plain">',
        ]
        for reason, count in sorted(skipped_counts.items()):
            sec.append(f"<li><code>{_esc(reason)}</code>: {_esc(count)}</li>")
        sec.append("</ul></section>")
        extra_sections.append("\n".join(sec))

    sections_html = "\n".join(_render_bucket_section(b, buckets[b]) for b in BUCKET_ORDER)
    extra_html = "\n".join(extra_sections)
    no_hm_note = ""
    if sev_counts.get("HIGH", 0) == 0 and sev_counts.get("MEDIUM", 0) == 0:
        no_hm_note = (
            '<section class="panel">'
            "<p>No HIGH or MEDIUM patterns were flagged by the scanner. "
            "That does not prove there are none (dynamic config, other languages, "
            "or infrastructure outside the repository are not covered).</p>"
            "</section>"
        )

    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">',
        f"<title>PQC Readiness Scan — {_esc(repo_name)}</title>",
        f"<style>\n{_CSS}\n</style>",
        "</head>",
        "<body>",
        '<div class="container">',
        "<header>",
        f"<h1>PQC Readiness Scan — {_esc(repo_name)}</h1>",
        f'<p class="meta">Skill version: <code>{_esc(skill_version)}</code> | Offline self-contained HTML report (no scripts, no external assets)</p>',
        '<p class="disclaimer"><strong>Heuristic scan disclaimer:</strong> Regex- and AST-based leads only — review each finding in context before acting. A clean scan does not prove post-quantum readiness across dynamic configs, runtime TLS, or external infrastructure.</p>',
        "</header>",
        f'<div class="grid">{"".join(cards_html)}</div>',
        f'<div class="sev-bar">{"".join(sev_badges)}</div>',
        no_hm_note,
        sections_html,
        extra_html,
        "<footer>Generated by pqc-migration (offline, Python stdlib only). Heuristic leads for review — not proof of vulnerability or readiness.</footer>",
        "</div>",
        "</body>",
        "</html>",
        "",
    ])

