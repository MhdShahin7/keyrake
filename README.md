# KeyRake — rake secrets out of git history

[![CI](https://github.com/MhdShahin7/keyrake/actions/workflows/ci.yml/badge.svg)](https://github.com/MhdShahin7/keyrake/actions/workflows/ci.yml)
[![KeyRake dogfood](https://github.com/MhdShahin7/keyrake/actions/workflows/dogfood.yml/badge.svg)](https://github.com/MhdShahin7/keyrake/actions/workflows/dogfood.yml)

> A secret deleted in the latest commit still lives in git history — in old blobs, forks, clones and GitHub cached commits. KeyRake finds every copy, traces which commit introduced it, maps every branch and tag that still reaches it, and gives the exact rotate → remove → purge → verify runbook. A pre-commit hook stops the next one from getting in.

**Live interactive demo:** https://mhdShahin7.github.io/keyrake/ (a clickable nav row reaches the [how-it-works subpage](https://mhdshahin7.github.io/keyrake/how-it-works.html), static report, scan JSON, GitHub repo and Release)
Built for **SOSC Recruitment Round 3 — Challenge 3 (Open Innovation)**. Zero runtime dependencies; Python 3.10+ and `git`.

## The problem
Most beginner secret scanners check current files. That misses the most common real mistake: committing an API key, noticing it, and deleting it in the next commit. Git never forgets the blob. The challenge brief itself warns: *"Never commit private keys or passwords to GitHub."* Knowing a key leaked is only step one — you need to know **where in history it entered, how far it spread, and what to do next**, and then stop it happening again.

## Approach
The main logic has no HTTP or UI imports. Five stages plus prevention:

1. **Index history** — `git rev-list --objects --all` + one `git cat-file --batch` stream; blobs are deduplicated by SHA so an unchanged file across 50 commits is scanned once. Shallow clones are detected and flagged.
2. **Detect** — 15 provider signature rules (GitHub, AWS, Google, Stripe, Slack, OpenAI, SendGrid, npm, PyPI, PEM private keys, JWT, Discord webhooks, database URIs, generic assignments) plus Shannon-entropy screening gated by secret context. Placeholders and documented example keys are suppressed.
3. **Trace & score** — `git log --all -S<secret> -- <path>` (pickaxe) finds the introducing commit and every commit that changed its occurrence count; `for-each-ref --contains` maps branches and tags; HEAD is checked for live exposure. A deterministic 0–100 score yields Critical / High / Medium / Low.
4. **Remediate** — ordered runbook: rotate at the provider **first**, remove from source and `.gitignore`, generate exact `git filter-repo` commands, force-push/re-clone guidance, verification.
5. **Report & gate** — console, JSON, Markdown, standalone HTML, and SARIF 2.1.0 for the GitHub Security tab; `--fail-on` turns findings into a CI exit code.
6. **Prevent** — `keyrake staged` scans only staged blobs, and `keyrake install-hook` installs that as a pre-commit hook. Full lifecycle: **prevent → detect → trace → remediate → verify**.
7. **Purge for real** — `keyrake verify <fingerprint>` proves a value is gone from history; `keyrake purge <fingerprint>` plans a `git filter-repo` rewrite, and `--execute` creates a full bundle backup, rewrites, and re-verifies.
8. **Go deeper** — `--include-dangling` scans reflogs and unreachable objects; a clean-blob cache makes repeat scans fast; the Action can post an updated Markdown comment on pull requests; reports export to CSV and JUnit XML; `keyrake init`, `explain`, `report`, `rules-json` and shell completions round out the CLI.

**Privacy by design:** 100% local and offline. Reports contain only masked previews (`ghp_…9X2F`) and SHA-256 fingerprints — never the raw secret. Access is read-only; KeyRake never validates a found key against a provider and never modifies git history.

## Live demo screenshots

![KeyRake live sample report](docs/screenshots/pages-demo-1280.png)
*One plain list of four findings: provider, masked value, location, whether it is still live, and where it came from.*

![Expanded finding with its fix](docs/screenshots/pages-demo-open.png)
*Click a finding to see only the numbered rotate → remove → `git filter-repo` → verify steps.*

![KeyRake on a phone](docs/screenshots/pages-demo-375.png)
*Same page at 375px: three simple filter buttons, no horizontal scroll.*

![How KeyRake traced these](docs/screenshots/how-it-works.png)
*Separate subpage for the five-step method, real scan numbers, and expandable per-finding provenance.*

![Static HTML report](docs/screenshots/report.png)
*Generated `docs/sample-report.html` uses the same OLED-dark token system, distribution bar and disclosure rows.*

## Tech stack
Python 3.10+ standard library only (`argparse`, `dataclasses`, `hashlib`, `json`, `re`, `subprocess`, `unittest`, `html`). Git CLI for object access. `setuptools` packaging, PyInstaller Windows executable, GitHub Actions for CI/Action/Pages, and a dependency-free HTML+JS client for the live demo.

## Quick start
```bash
git clone https://github.com/MhdShahin7/keyrake.git
cd keyrake
python -m pip install -e .

keyrake demo                                 # seeded 4-secret repo (1 Critical + 3 High)
keyrake demo --report-dir demo-output        # + console/json/md/html/sarif reports
keyrake scan .                               # scan any repository you are inside of
keyrake scan /path/to/repo --format html --out report.html
keyrake scan . --format sarif --out keyrake.sarif --fail-on high
keyrake rules                                # list all 15 rules
```
`keyrake demo` prints the temp repo path and its `git log` command. Exit code **`1` is expected** on the demo — that is the CI gate firing on the 4 seeded findings.

### Sample output
```
4 finding(s): 1 critical, 3 high, 0 medium, 0 low | 4 unique blobs in 0.43s

[1] CRITICAL  KR-GOOGLE-API  Google API key (high confidence)
    secret: AI…DDDD  sha256:...
    location: config.py:2  in_head=True
    spread: 1 commit(s), 1 branch(es), 0 tag(s)  risk_score=90
[2] HIGH  KR-GITHUB-TOKEN  GitHub (high confidence)
    secret: ghp_…9X2F
    location: app_config.py:2  in_head=False
    spread: 2 commit(s), 2 branch(es), 1 tag(s)  risk_score=74
```
All demo credentials are deliberately fake strings built at runtime by concatenation (repeated filler characters), never issued by a provider and never used in network calls.

## Prevent leaks before they happen
```bash
keyrake install-hook                 # installs .git/hooks/pre-commit (fails existing hook unless --force)
keyrake staged --fail-on high        # scans only staged blobs, not old history
keyrake install-hook --uninstall     # removes it (only if installed by KeyRake)
```

## CLI reference
| Command / flag | Meaning |
|---|---|
| `scan [PATH]` | Full git history scan (`--include-dangling`, `--no-cache`, `--include-worktree`) |
| `staged [PATH]` | Staged blobs only (pre-commit mode) |
| `install-hook [--uninstall] [--force]` | Manage `.git/hooks/pre-commit` |
| `demo [--report-dir DIR] [--cleanup]` | Seeded demo repo + report bundle |
| `verify <FINGERPRINT>` | Check whether a secret fingerprint is still reachable |
| `purge <FINGERPRINT...>` | Dry-run plan; `--execute` rewrites history with bundle backup + post-verify |
| `init [PATH]` | Scaffold `.keyrakeignore`, pre-commit hook and GitHub workflow |
| `explain <RULE_ID>` | Detection logic, safe example and rotation URL |
| `report <scan.json>` | Re-render a saved JSON scan (`--format csv\|junit\|html\|md\|sarif`) |
| `comment-pr --scan keyrake.json` | Post/update the KeyRake PR comment (Action) |
| `completion bash\|zsh\|powershell` | Shell completion script |
| `rules` / `rules-json` | List the 15 rules (text or JSON) |
| `--format console\|json\|md\|html\|sarif\|csv\|junit` | Report format (default `console`) |
| `--out FILE` | Write report to file |
| `--fail-on critical\|high\|medium\|low\|none` | Risk level that causes exit `1` (default `high`) |
| `--ignore-file FILE` | Allowlist (default `<repo>/.keyrakeignore`) |
| `--max-blob-mb N` | Skip blobs over N MB (default `2`) |
| `--summary-md FILE` | Also write a Markdown summary (used by the Action) |
| `--write-expressions` | Write local `git-filter-repo` replacements (contains raw secrets, auto-gitignored) |

Exit codes: `0` clean · `1` findings at/above `--fail-on` (or `verify` still present) · `2` usage/git error.

Full command walkthrough: [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md).

### Allowlisting
`.keyrakeignore` supports `rule:KR-...`, `path:tests/**`, and `sha256:<fingerprint>` entries, plus same-line `# keyrake:ignore` comments in source.

## Tests and CI
```bash
python -m pip install -e .
python -m unittest discover -s tests -t . -v
```
**53 tests, all offline** — they build throwaway git repos in temp folders so CI never needs network or real secrets:

| Suite | What it checks | Why it matters |
|---|---|---|
| `test_rules`, `test_entropy` | signatures, placeholder/doc-example/inline/allowlist suppression stats, masking, entropy thresholds | False positives make a scanner unusable; masking prevents report leaks |
| `test_gitindex` | blob dedupe, `--batch` stream parsing, staged/index blobs, refs, pickaxe, shallow/empty repos | A desynced stream would miss every blob |
| `test_dangling` | secret reset out of a branch is missed normally but found with `--include-dangling` | Reflog/unreachable objects still leak |
| `test_trail` | 4 seeded findings, introducing commit, branch/tag spread, Critical vs High, risk ordering | Blast radius is the core differentiator |
| `test_hook` | install/uninstall, staged-only detection, **a real `git commit` blocked by the hook** | Prevention must not be bypassed by historical leaks |
| `test_cache` | clean-blob cache hits, corrupt/old version ignored, disabled cache | Repeat scans stay fast without caching secrets |
| `test_verify_purge` | fingerprint verify, purge dry-run, **real `filter-repo` execute with bundle backup + post-verify** | Remediation must actually work and stay reversible |
| `test_prcomment` | PR Markdown body, marker, no raw secrets, JSON round-trip | The Action comment is public output |
| `test_remediate` | runbook steps, filter-repo commands, expression file + `.gitignore` | Purge advice must be correct and must not create a new leak |
| `test_report`, `test_sarif`, `test_extras` | JSON/MD/HTML/SARIF/CSV/JUnit structure, re-render, `init`, `explain`, completions, **raw-secret absence** | Privacy guarantee and CLI contract |
| `test_cli` | `rules`, `demo`, `demo --report-dir`, clean repo pass, error exit code, `--fail-on` gate | The contract the GitHub Action relies on |

`.github/workflows/ci.yml` runs byte-compilation and all tests on **Ubuntu + Windows × Python 3.11 + 3.13** on every push. `.github/workflows/dogfood.yml` runs the Action on this repo itself (0 findings), and `.github/workflows/release.yml` builds `keyrake.exe` on `v*` tags.

## Comparison
| | Working-tree scan | Full git history | Commit/branch/tag blast radius | Runbook + purge expressions | Pre-commit hook | SARIF / Action | Runtime deps |
|---|---|---|---|---|---|---|---|
| **KeyRake** | yes | yes | yes | yes | yes | yes | 0 |
| gitleaks / trufflehog | yes | yes | raw findings, no spread map | basic guidance | via separate setup | yes | Go binary |
| SecretSieve | yes | staged files only | no | no | no | no | Python |

KeyRake is narrower and complementary: the history exposure layer plus full remediation lifecycle, small enough to read end to end in one sitting.

## Deployment / submission links
- **Live clickable demo:** https://mhdShahin7.github.io/keyrake/ (`docs/index.html` + `docs/sample-report-data.json`, Pages from `/docs`)
- **GitHub Action:** `MhdShahin7/keyrake` (`action.yml`)
- **Windows executable:** tagged GitHub Release built by `release.yml`
- **Demo video script:** [docs/DEMO-SCRIPT.md](docs/DEMO-SCRIPT.md)
- **Architecture notes:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Known limitations
- Needs full history: shallow clones are warned, not silently trusted (`git fetch --unshallow`).
- Signature/entropy rules can false-positive on synthetic data; confidence labels and allowlists handle it.
- Deliberately does **not** contact providers to test whether a key is live (that would transmit a found credential).
- Very large or binary blobs over `--max-blob-mb` are skipped.
- Rewriting history cannot undo a public leak or delete forks/cached commits — **rotation is the real fix**.
