# Full Report Template (`pqc-report-full.md`)

Load this file only at Step 4 (*Deliver the plan*). Write `pqc-report-full.md` outside the repo working tree when possible (or ask first and suggest adding it to `.gitignore`).

## Required Sections

```markdown
# PQC Migration Full Report

## Findings

- `<file:line>` [<confidence>/<path_type>/<config_source>]: `<redacted snippet>`
  - `config_source`: best-effort single-line heuristic — `config` (infra/config file or env-driven algorithm), `hardcoded` (literal algorithm in code), or `unknown` (dependency manifests or cross-line code; verify app code in context)
  - Current algorithm/config and exposure path (public internet vs. same-region internal)
  - Recommended replacement (minimum version/config, or `(verify)`)
  - Minimal diff / verification command (reload + probe for `config`; test/release + probe for `hardcoded`)

## Observed Negotiated TLS Groups (from Server Logs)

A single `check_tls.py` probe proves **server capability** with that PQ-capable client only; clients that do not offer hybrid PQ groups still negotiate classical key exchange. Record real traffic distribution here when logs are available (otherwise list under `NOT CHECKED:`):

- Source log: `<Nginx $ssl_curve / Envoy / HAProxy / Cloudflare / none provided>`
- Observed group share: `<e.g., X25519MLKEM768: 82%, X25519: 18%, unknown (no logs)>`
- Summarize locally (no client IPs printed): `python pqc-migration/scripts/summarize_tls_logs.py <access.log>` (Nginx example: `log_format pqc '$time_iso8601 ssl_curve=$ssl_curve';`)

## Backup Key Handling & Disaster Recovery (if backups exist)

- Generate keys idempotently so re-running never destroys access to older backups:
  `sudo sh -c 'umask 077; [ -e /path/to/backup.key ] || openssl rand -base64 32 > /path/to/backup.key'`
- Document off-VM key backup and the VM-rebuild restore step.
- Add failure alerting to scheduled backup jobs so a missing key fails loudly.

## Action Plan

| Item | Change Type | Owner | Effort | Done criteria | Regression check |
| :--- | :--- | :--- | :--- | :--- | :--- |
| <fix> | config / code / unknown | <team or TBD> | S / M / L | <observable verification> | <CI or monitoring check> |
```

## Self-Check (when running inside this repo)

- Show report-validator CLI usage: `python tools/check_report.py --help` (or `-h`)
- Validate the chat summary: `python tools/check_report.py <chat_summary.md>` (group related paths rather than dropping any distinct confirmed category — signing/attestation, Helm/CI keys, internal CA roots, encryption/key wrapping — while keeping the summary compact)
- Validate the full report: `python tools/check_report.py --full pqc-report-full.md`
  - Rejects unguarded non-idempotent key-gen commands, unredacted secrets, banned overclaiming phrases, and missing action-plan columns (`Owner`, `Effort`, `Done`/`Completion`, `Regression`).

## Pre-Delivery Checklist

- Confirm every distinct confirmed category in `pqc-report-full.md` is also represented in the chat summary (grouped onto shared lines if needed).
- Never print raw secret values or private-key bodies (use `[REDACTED]` / `[content hidden]`).
- Trace execution order in deploy/service scripts before claiming a change breaks deploys.
- Prefer official vendor documentation over third-party blog posts; mark secondary-only claims `(verify)`.
- Never claim hybrid key exchange makes a site invulnerable while certificates remain classical.
