# Demo video script (60–90 seconds)

All secrets in the demo are generated at runtime by string concatenation — deliberately fake, never valid, never committed.

## Shot 1 — The problem (0–12 s)
Terminal in the project folder:
```bash
python -m keyrake demo --report-dir demo-output
```
Show the output: **4 findings, 1 Critical + 3 High**, all masked, with commit/branch/tag spread and SHA-256 fingerprints. Narrate: *"The Google key is still in HEAD, so it is Critical. The other three were deleted from the latest commit — and KeyRake still found every one of them in history."*

## Shot 2 — Where they came from (12–30 s)
In the printed demo repo path:
```bash
git -C "<demo repo>" log --all --oneline --decorate
TOKEN="ghp_$(printf 'A%.0s' {1..32})9X2F"   # built at runtime: no literal key in this repo
git -C "<demo repo>" log --all -S"$TOKEN" --oneline -- app_config.py
```
Show commit 1 introduced the config (tagged `v0.1.0`), commit 2 deleted it, and pickaxe finds both commits. Point out that deleting a file never deletes its blob.

## Shot 3 — Clickable demo + runbook (30–50 s)
Open **https://mhdShahin7.github.io/keyrake/** (or local `demo-output/demo-report.html`):
- Click `Critical` (URL becomes `?risk=Critical`), then `All`.
- Expand the Critical finding: one short line of context and the numbered rotate → remove → `git filter-repo` → verify steps.
- Click the **How it works** nav button to show the five-step method, real scan numbers and expandable provenance on the subpage. Show the same nav row on every page (`Static report`, `Scan JSON`, `GitHub repo`, `Release .exe`), then return to Findings.
- Highlight that no raw secret appears anywhere on the page; `demo-output/demo-report.sarif` is ready for the GitHub Security tab.

## Shot 3b — Verify and purge (optional, 15 s)
```bash
keyrake verify <fingerprint-prefix>
keyrake purge <fingerprint-prefix>            # dry run
keyrake purge <fingerprint-prefix> --execute  # bundle backup + rewrite + verify
```
Show the dry-run plan first; only run `--execute` on the throwaway demo repo.

## Shot 4 — Prevention (50–65 s)
In a scratch git repo or the demo repo copy:
```bash
keyrake install-hook
# stage a file with a fake Google-style key, then git commit -m "oops"
```
Show the commit blocked by `keyrake staged` with the rule ID, then a clean commit succeeding. Narrate: *"prevent, detect, trace, remediate, verify."*

## Shot 5 — CI, release and tests (65–85 s)
GitHub repo in browser:
1. Green `CI` check (Ubuntu + Windows × 3.11/3.13) and green `KeyRake dogfood` check (0 findings on its own repo).
2. Actions → dogfood job summary + SARIF artifact; Release page with `keyrake.exe` for `v0.1.0`.
3. Terminal: `python -m unittest discover -s tests -t . -v` → 35 passing tests.

## Recording tips
- Use OBS Studio or Windows Game Bar (`Win+Alt+R`), 1280×720+, terminal font large and dark theme to match the report.
- Keep the `--fail-on high` exit code `1` visible — that is the CI gate.
- Do not paste real keys anywhere on screen.
