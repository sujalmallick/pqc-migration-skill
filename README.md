<div align="center">
  <img src="https://raw.githubusercontent.com/sujalmallick/pqc-migration-skill/main/assets/pqc-logo.png" alt="pqc-migration — Post-Quantum Cryptography (PQC) Audit and Migration Skill Logo" width="108" height="108" />
  <h1>pqc-migration</h1>
  <p><strong>Post-Quantum Cryptography (PQC) Audit &amp; Migration Skill for AI Coding Agents</strong></p>
  <p>A zero-dependency Python 3.8+ CLI and Agent Skill that scans repositories for quantum-vulnerable cryptography (RSA, ECDSA, ECDH, DH, Ed25519), probes live TLS 1.3 endpoints for hybrid <code>X25519MLKEM768</code>, and generates prioritized NIST FIPS 203/204/205 (<code>ML-KEM</code>, <code>ML-DSA</code>, <code>SLH-DSA</code>) migration plans.</p>
  <p>
    <a href="https://github.com/sujalmallick/pqc-migration-skill"><img src="https://img.shields.io/badge/Python-3.8%2B%20(stdlib%20only)-3776AB?logo=python&logoColor=white" alt="Python 3.8+" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/actions/workflows/check.yml"><img src="https://github.com/sujalmallick/pqc-migration-skill/actions/workflows/check.yml/badge.svg" alt="CI Status" /></a>
    <a href="https://pypi.org/project/pqc-migration-skill/"><img src="https://img.shields.io/pypi/v/pqc-migration-skill?color=3776AB&logo=pypi&logoColor=white" alt="PyPI Version" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/releases/latest"><img src="https://img.shields.io/github/v/release/sujalmallick/pqc-migration-skill?color=22C55E" alt="Latest Release" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/SKILL.md"><img src="https://img.shields.io/badge/Agent%20Skills-Spec%20%2B%20Slash%20Commands-818CF8" alt="Agent Skills Spec and Slash Commands" /></a>
    <a href="https://github.com/sujalmallick/pqc-migration-skill/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License" /></a>
  </p>
</div>

---

## Documentation

- **[How to Use & Positioning](docs/index.md)** — install options, step-by-step commands, 7-block report & `.pqcignore`, positioning table, and where this tool loses.
- **[Benchmarks & Pilot Design](docs/benchmarks.md)** — reproducible `run_scanner_bench.py` command, historical tuning-repo numbers, and the lean Stage 4 unseen-repo pilot plan.
- **[Limitations, Reference & Standards](docs/limitations.md)** — known limitations, code caveats, agent verification matrix, exact CLI/rule reference, and dated primary standards.

---

## Why Use `pqc-migration`?

Generic coding agents asked to audit a repo for PQC readiness often flag symmetric crypto (`HS256`, `AES-256`, `bcrypt`) as false alarms, mix up urgent confidentiality risks ("harvest now, decrypt later" in TLS key exchange or RSA-OAEP encryption) with short-lived auth (`RS256` JWTs), or **Overclaim** ("quantum-safe") when only key exchange is hybrid while certificates remain classical.

`pqc-migration` separates findings into **Do now**, **Plan**, **Stay agile**, and **Ignore**, runs offline with Python 3.8+ stdlib only, and exports JSON, SARIF 2.1.0, CycloneDX 1.6 CBOM, dependency graphs (JSON / Mermaid), and self-contained offline HTML reports (`--html` / `--html-out`, no scripts or external assets).

---

## Quick Install

```bash
# Run without installing (uvx)
uvx pqc-migration-skill scan /path/to/repo
uvx pqc-migration-skill tls https://example.com:443

# Or install via pipx
pipx install pqc-migration-skill
pqc-scan /path/to/repo

# Or clone
git clone https://github.com/sujalmallick/pqc-migration-skill.git
```

GitHub Action (SARIF upload / CI gate):

```yaml
- uses: actions/checkout@v4  # pin to a full commit SHA in production
- uses: sujalmallick/pqc-migration-skill@v1.1.0  # pin to a full commit SHA in production
  with:
    path: "."
    fail-on: "HIGH"
    sarif-file: "pqc.sarif"
```

Install manual slash commands / skills for 10 coding agents (preview with `--dry-run`):

```bash
python pqc-migration/scripts/install_commands.py --agent claude --dest /path/to/project --dry-run
```

---

## First Scan

```bash
python pqc-migration/scripts/scan_repo.py tests/fixtures/sample_repo
```

```text
# PQC readiness scan

Files scanned: 4  |  Unique findings: 5  |  HIGH: 3  MEDIUM: 2  LOW: 0  INFO: 0

- **[HIGH] kex-ecdh** (infra:1): `nginx.conf:2`
- **[HIGH] tls-groups** (infra:1): `nginx.conf:2`
- **[HIGH] tls-protocols** (infra:1): `nginx.conf:1`
- **[MEDIUM] jwt-sig** (src:1): `jwt.js:1`
- **[MEDIUM] rsa-keygen** (src:1): `app.go:3`

_Heuristic scan: review each hit in context before acting._
```

After updating TLS config, verify hybrid negotiation with local OpenSSL 3.5.0+:

```bash
python pqc-migration/scripts/check_tls.py https://your-host:443
# In CI, pass --strict so OpenSSL < 3.5 (UNTESTABLE_LOCALLY) exits 3 instead of 0
# Summarize actually negotiated groups from server logs offline (no raw IPs printed)
python pqc-migration/scripts/summarize_tls_logs.py access.log
```

See [docs/index.md](docs/index.md) for `--full`, `--json`, `--sarif`, `--cbom`, `--graph --graph-format mermaid`, `--graph-bucket`, `--graph-min-risk`, `--html`, `--html-out`, `--baseline`, `--write-baseline`, `--diff`, `--exclude`, `--ignore-file`, `--fail-on`, combinable `--*-out` flags, IPv6 bracketing, and `.pqcignore`.

---

## Agent Support (Summary)

Supports 10 coding agents via [SKILL.md](pqc-migration/SKILL.md) and `install_commands.py`:

- **Live-tested:** Claude Code (`.claude/commands/`), Codex CLI (`.codex/skills/pqc-migration/`), Antigravity (`.agents/skills/pqc-migration/`), GitHub Copilot (`.github/prompts/`, project path).
- **Docs-verified only:** Gemini CLI, Cursor, Windsurf, Cline, Roo Code, OpenCode.
- **Not tested:** Claude.ai `.skill` web upload.

Full matrix: [docs/limitations.md](docs/limitations.md#agent-verification-matrix).

---

## Benchmark Highlights (Prior Versions / Early Release)

Treat `v1.1.0` as an **early release** until Stage 4 unseen-repo blind validation completes:

- **Prior `n=3` tuning-repo recall (`pomerium`, `traefik-helm`, single model `gemini-4-hydrogen-medium`):** `V1-chat` scored `25/33` (`75.8%`) vs rules-only `C` `27/33` (`81.8%`) in-scope (`-6.1` pts); `V1-file` scored `26–27/33` (`78.8%–81.8%`).
- **Prior `n=2` actionability / token cost (3 repos, `B_7c`):** `-68.4%` fewer input tokens than no-skill (`64.1k` vs `203.1k`) and `-24.3%` fewer than `C` (`64.1k` vs `84.7k`), with `0` false alarms — though `B_7c` trailed `C` on later recall checks.
- **Scanner-only precision:** `FiloSottile/age` `src` precision is `9/13 = 69.2%` (below `80%` target). See [benchmarks/pinned_repos.json](benchmarks/pinned_repos.json) and [docs/benchmarks.md](docs/benchmarks.md) for the full tables, `DrCintas/quantum-safe` comparison, and the planned lean Stage 4 pilot.
- **Unseen-repo deterministic scanner eval (8 OSS repos, `2,362` files, `2026-12-30`):** Batch A H/M precision rose `56/64 (87.5%)` -> `57/59 (96.6%)` (`CBOM pqc` `1` -> `0`, `+8` Maven PURLs on `jjwt`); Batch B `firebase/php-jwt` precision rose `33.3%` -> `100.0%` and `CBOM pqc` fell `64` -> `14` -> `11` (`0` SARIF orphans across all 8 repos). Details: [benchmarks/README.md](benchmarks/README.md).

---

## Contributing & License

Branch from **`develop`** and open pull requests against **`develop`**. Run `python tools/check.py` before pushing; see [CONTRIBUTING.md](CONTRIBUTING.md), [RELEASE_NOTES.md](RELEASE_NOTES.md), and [LICENSE](LICENSE) (MIT).

### Winter of Code Social (WOCS) 2026

New contributors are welcome! Start here:
1. Register for WOCS at https://woc.codesocial.tech.
2. Browse open issues labeled [`wocs`](https://github.com/sujalmallick/pqc-migration-skill/labels/wocs) (`level 1`, `level 2`, `level 3`) or [`good first issue`](https://github.com/sujalmallick/pqc-migration-skill/labels/good%20first%20issue).
3. Comment `/claim` on an unassigned issue to have the bot assign it to you (max **3** open issues and **3** open PRs per contributor).
4. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening your PR against `develop`.
