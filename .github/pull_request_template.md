## Summary
- What changed and why:

## Gate Output
- Last line of `python tools/check.py`: ``

## Questions
- Output or report format changed? `yes / no` *(yes = golden updated + `CHANGELOG.md` entry)*
- Changes rules or `SKILL.md` behavior? `yes / no` *(yes = maintainer will benchmark)*
- AI-assisted? `yes / no`

## Checklist
- [ ] What changed and why
- [ ] `python tools/check.py` passes locally
- [ ] New/changed rule has `tests/fixtures/rules/<id>/pos/*` AND `neg/*` fixtures
- [ ] If the scanner changed: before/after `scan_repo.py --json` (and `--full`) diff shows no unintended regressions on pinned repos
- [ ] No new dependencies; works on Windows, macOS, Linux
- [ ] Any claim about PQ support in docs has `last checked: <date|unverified>, source: <URL>`
- [ ] No "quantum-safe" wording unless both key exchange and signatures are PQ
- [ ] No real keys or secrets in fixtures
- [ ] Docs updated (`README.md`, `RELEASE_NOTES.md`, or `references/`) if behavior or CLI flags changed
