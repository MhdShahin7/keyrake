# Demo video script (60–90 seconds)

All secrets in the demo are generated at runtime by string concatenation — deliberately fake, never valid, never committed.

## Shot 1 — The problem (0–10 s)
Terminal in the project folder:
```bash
python -m keyrake demo --report-dir demo-output
```
This builds a seeded temp git repo with 3 fake historical secrets, prints its path and `git log` command, scans it, and writes `demo-output/demo-console.txt`, `demo-report.json`, `demo-report.md`, `demo-report.html`, `demo-report.sarif`, and `DEMO-REPO.txt`. Show the console output: 3 findings, all `in_head=False`, each with commit/branch/tag spread and SHA-256 fingerprint. Narrate: *"These secrets were deleted from the latest commit — and KeyRake still found every one of them in history."*

## Shot 2 — Where it came from (10–30 s)
In the printed demo repo path:
```bash
git log --all --oneline --decorate
TOKEN="ghp_$(printf 'A%.0s' {1..32})9X2F"   # built at runtime: no literal key in this repo
git log --all -S"$TOKEN" --oneline -- app_config.py
```
Show commit 1 introduced the config (tagged `v0.1.0`), commit 2 deleted it, and pickaxe finds both commits. Point out that deleting a file never deletes its blob.

## Shot 3 — Blast radius + report (30–50 s)
Open `demo-output/demo-report.html` (or the committed `docs/sample-report.html`): summary cards, exposure map table, and expand per-finding remediation runbook showing rotate-first, `.gitignore`, and exact `git filter-repo` commands. Highlight that no raw secret appears anywhere in the report, and show `demo-output/demo-report.sarif` loading as 3 results in the Security tab.

## Shot 4 — CI + Action + Release (50–75 s)
GitHub repo in browser:
1. Green `CI` check (Ubuntu + Windows × 3.11/3.13) and green `KeyRake dogfood` check.
2. Actions → dogfood job summary showing the Markdown report; Security tab / SARIF artifact.
3. `action.yml` usage snippet in README, then the tagged Release page with `keyrake.exe`.

## Shot 5 — Tests that matter (75–90 s)
```bash
python -m unittest discover -s tests -t . -v
```
Show 29 passing tests, briefly naming the synthetic-git-repo tests and the test asserting raw secrets never appear in reports.

## Recording tips
- Use a clean terminal, 80–100 columns, large font; dark theme matches the HTML report.
- Keep the `--fail-on high` exit code `1` visible — that's the CI gate.
- Do not paste real keys anywhere on screen.
