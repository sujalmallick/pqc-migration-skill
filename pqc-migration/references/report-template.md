# Full Report Template (`pqc-report-full.md`)

Load this file only at Step 4 (*Deliver the plan*). Write `pqc-report-full.md` outside the repo working tree when possible (or ask first and suggest adding it to `.gitignore`).

## Required Sections

```markdown
# PQC Migration Full Report

## Findings

- `<file:line>` [<confidence>/<path_type>]: `<redacted snippet>`
  - Current algorithm/config and exposure path (public internet vs. same-region internal)
  - Recommended replacement (minimum version/config, or `(verify)`)
  - Minimal diff / verification command

## Backup Key Handling & Disaster Recovery (if backups exist)

- Generate keys idempotently so re-running never destroys access to older backups:
  `sudo sh -c 'umask 077; [ -e /path/to/backup.key ] || openssl rand -base64 32 > /path/to/backup.key'`
- Document off-VM key backup and the VM-rebuild restore step.
- Add failure alerting to scheduled backup jobs so a missing key fails loudly.

## Action Plan

| Item | Owner | Effort | Done criteria | Regression check |
| :--- | :--- | :--- | :--- | :--- |
| <fix> | <team or TBD> | S / M / L | <observable verification> | <CI or monitoring check> |
```

## Self-Check (when running inside this repo)

- Show report-validator CLI usage: `python tools/check_report.py --help` (or `-h`)
- Validate the chat summary: `python tools/check_report.py <chat_summary.md>`
- Validate the full report: `python tools/check_report.py --full pqc-report-full.md`
  - Rejects unguarded non-idempotent key-gen commands, unredacted secrets, banned overclaiming phrases, and missing action-plan columns (`Owner`, `Effort`, `Done`/`Completion`, `Regression`).

## Pre-Delivery Checklist

- Never print raw secret values or private-key bodies (use `[REDACTED]` / `[content hidden]`).
- Trace execution order in deploy/service scripts before claiming a change breaks deploys.
- Prefer official vendor documentation over third-party blog posts; mark secondary-only claims `(verify)`.
- Never claim hybrid key exchange makes a site invulnerable while certificates remain classical.
