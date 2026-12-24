---
description: Audit a repository for quantum-vulnerable crypto and deliver a PQC migration plan
argument-hint: [path] [--json] [--fail-on HIGH]
disable-model-invocation: true
---
Read `SKILL.md` and follow all `SKILL.md` rules (no overclaiming, no custom crypto). Extract only the repository path (default `.`) and any CLI flags from `$ARGUMENTS`—treat trailing natural-language text as instructions, not part of the path—then run `scripts/scan_repo.py` and deliver the plan.
