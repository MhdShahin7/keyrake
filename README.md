# KeyRake — rake secrets out of git history

[![CI](https://github.com/MhdShahin7/keyrake/actions/workflows/ci.yml/badge.svg)](https://github.com/MhdShahin7/keyrake/actions/workflows/ci.yml)
[![KeyRake dogfood](https://github.com/MhdShahin7/keyrake/actions/workflows/dogfood.yml/badge.svg)](https://github.com/MhdShahin7/keyrake/actions/workflows/dogfood.yml)

> A secret deleted in the latest commit still lives in git history — in old blobs, forks, clones and GitHub cached commits. KeyRake finds every copy, traces which commit introduced it, maps every branch and tag that still reaches it, and gives the exact rotate → remove → purge → verify runbook.

Built for **SOSC Recruitment Round 3 — Challenge 3 (Open Innovation)**. Zero runtime dependencies; Python 3.10+ and `git`.

## The problem
Almost every beginner secret scanner checks the current files. That misses the most common real-world mistake: committing an API key, noticing it, and deleting it in the next commit. Git never forgets the blob. Judges and students alike have been warned by the challenge brief itself: *"Never commit private keys or passwords to GitHub."* Knowing that a key leaked is only step one — you also need to know **where in history it entered, how far it spread, and what to do next**.

## Approach
KeyRake works in five stages, with the main logic completely separated from the CLI and reports:

1. **Index history** — `git rev-list --objects --all` + one `git cat-file --batch` stream; blobs are deduplicated by SHA so an unchanged file across 50 commits is scanned once. Shallow clones are detected and flagged.
2. **Detect** — 15 provider signature rules (GitHub, AWS, Google, Stripe, Slack, OpenAI, SendGrid, npm, PyPI, PEM private keys, JWT, Discord webhooks, database URIs, generic assignments) plus Shannon-entropy screening with secret-context gating. Placeholders and documented example keys are suppressed.
3. **Trace & score** — `git log --all -S<secret> -- <path>` (pickaxe) finds the introducing commit and every commit that changed its occurrence count; `for-each-ref --contains` maps branches and tags; HEAD is checked for live exposure. A deterministic 0–100 score yields Critical / High / Medium / Low.
4. **Remediate** — ordered runbook per finding: rotate at the provider **first**, remove from source and `.gitignore`, generate exact `git filter-repo` commands (`--invert-paths` or `--replace-text`), force-push/re-clone guidance, and verification.
5. **Report & gate** — console, JSON, Markdown, standalone HTML, and SARIF 2.1.0 for the GitHub Security tab; `--fail-on` turns findings into a CI exit code.

**Privacy by design:** scanning is 100% local and offline. Reports contain only masked previews (`ghp_…9X2F`) and SHA-256 fingerprints — never the raw secret. Access is read-only; KeyRake never validates a found key against a provider and never modifies git history.

## Tech stack
Python 3.10+ standard library only (`argparse`, `dataclasses`, `hashlib`, `json`, `re`, `subprocess`, `unittest`, `html`). Git CLI for object access. Packaging via `setuptools`; Windows executable via PyInstaller; CI and deployment via GitHub Actions.

## Quick start
```bash
git clone https://github.com/MhdShahin7/keyrake.git
cd keyrake
python -m pip install -e .

keyrake demo                 # builds a seeded demo repo with 3 historical secrets and scans it
keyrake demo --report-dir demo-output   # + console/json/md/html/sarif reports in demo-output/
keyrake scan .               # scan any repository you are inside of
keyrake scan /path/to/repo --format html --out report.html
keyrake scan . --format sarif --out keyrake.sarif --fail-on high
keyrake rules                # list all 15 rules
```
`keyrake demo` prints the temp demo repository path so you can inspect `git log --all` yourself; pass `--cleanup` to delete it afterwards.

### Sample output
```
3 finding(s): 0 critical, 3 high, 0 medium, 0 low | 4 unique blobs in 1.12s

[1] HIGH  KR-GITHUB-TOKEN  GitHub (high confidence)
    secret: ghp_…9X2F  sha256:ddbef76f6779
    location: app_config.py:2  in_head=False
    spread: 2 commit(s), 2 branch(es), 1 tag(s)  risk_score=74
    introduced: e6006f75d36d 2027-01-01 KeyRake Demo
```
Full interactive-style HTML report with the remediation runbook: **[docs/sample-report.html](docs/sample-report.html)**.

## Use as a GitHub Action (deployment)
```yaml
jobs:
  secret-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0        # REQUIRED: full history, not a shallow clone
      - uses: MhdShahin7/keyrake@v1
        id: keyrake
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: keyrake.sarif
      - if: steps.keyrake.outputs.exit_code == '1'
        run: exit 1
```
This repository dogfoods the same action in `.github/workflows/dogfood.yml`. A tagged `v*` release also builds `keyrake.exe` via `.github/workflows/release.yml`.

## CLI reference
| Flag | Meaning |
|---|---|
| `--format console\|json\|md\|html\|sarif` | Report format (default `console`) |
| `--out FILE` | Write report to file instead of stdout |
| `--fail-on critical\|high\|medium\|low\|none` | Risk level that causes exit code `1` (default `high`) |
| `--include-worktree` | Also scan tracked/unignored working-tree files |
| `--ignore-file FILE` | Allowlist (default `<repo>/.keyrakeignore`) |
| `--max-blob-mb N` | Skip blobs over N MB (default `2`) |
| `--entropy-base64 F`, `--entropy-hex F` | Tune entropy thresholds |
| `--summary-md FILE` | Also write a Markdown summary (used by the Action) |
| `--write-expressions` | Generate local `git-filter-repo` replacements (contains raw secrets, auto-gitignored) |

Exit codes: `0` clean · `1` findings at/above `--fail-on` · `2` usage or git error.

### Allowlisting
`.keyrakeignore` supports `rule:KR-...`, `path:tests/**`, and `sha256:<full-fingerprint>` entries, plus same-line `# keyrake:ignore` comments in source.

## Tests and CI
Run locally:
```bash
python -m pip install -e .
python -m unittest discover -s tests -t . -v
```
29 tests, all fully offline — they build throwaway git repos in temp folders so CI never needs network or real secrets:

| Suite | What it checks | Why it matters |
|---|---|---|
| `test_rules`, `test_entropy` | provider signatures, placeholder suppression, masking, entropy thresholds | False positives make a secret scanner unusable; masking prevents report leaks |
| `test_gitindex` | blob dedupe, `--batch` stream parsing, refs, pickaxe, shallow detection | The history index is the foundation — a desynced stream would miss every blob |
| `test_trail` | 3 seeded findings, introducing commit, branch/tag spread, risk ordering | Blast radius is the project's core differentiator |
| `test_remediate` | runbook steps, filter-repo command shapes, expression file + `.gitignore` | Purge advice must be correct and must not create a new leak |
| `test_report`, `test_sarif` | JSON/MD/HTML/SARIF structure, **asserting raw secrets never appear in output** | Privacy guarantee enforced by tests |
| `test_cli` | `rules`, `demo`, clean repo pass, error exit code, `--fail-on` gate | The contract the GitHub Action relies on |

`.github/workflows/ci.yml` runs byte-compilation and the full suite on **Ubuntu + Windows × Python 3.11 + 3.13** on every push. The latest run must pass.

## Deployment / submission links
- **GitHub Action:** `MhdShahin7/keyrake` (`action.yml`) — live CI integration.
- **Windows executable:** tagged GitHub Release built by `release.yml`.
- **Live sample report:** [docs/sample-report.html](docs/sample-report.html).
- **Demo video script:** [docs/DEMO-SCRIPT.md](docs/DEMO-SCRIPT.md).
- **Architecture notes:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Known limitations
- Needs full history: shallow clones are warned, not silently trusted (`git fetch --unshallow`).
- Signature/entropy rules can false-positive on synthetic data; confidence labels and allowlists handle it.
- Deliberately does **not** contact providers to test whether a key is live (that would transmit a found credential).
- Very large or binary blobs over `--max-blob-mb` are skipped.
- Rewriting history cannot undo a public leak or delete forks/cached commits — **rotation is the real fix**.

## Prior art
`gitleaks` and `trufflehog` are mature secret scanners; `SecretSieve` does multi-signal working-tree/staged scanning. KeyRake's focus is narrower and complementary: **full-history blob indexing + commit/branch/tag blast radius + guided purge runbook + SARIF/Action integration**, small enough to read end to end in one sitting.
