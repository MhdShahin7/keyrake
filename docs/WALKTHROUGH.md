# KeyRake walkthrough

Exact commands for a live demo or a judge reproducing the project. All credentials below are fake and generated at runtime.

## 1. Install

```bash
git clone https://github.com/MhdShahin7/keyrake.git
cd keyrake
python -m pip install -e .
```

## 2. See it work without your own repo

```bash
keyrake demo --report-dir demo-output
```

This creates a throwaway git repository with four fake secrets spread across commits, a tag and an unmerged branch, scans its full history, and writes console/JSON/Markdown/HTML/SARIF reports into `demo-output/`.

Inspect the history yourself:

```bash
git -C "<printed demo repo path>" log --all --oneline --decorate
```

## 3. Scan a real repository

```bash
keyrake scan .                                   # console report
keyrake scan . --format html --out report.html   # shareable report
keyrake scan . --format sarif --out keyrake.sarif # GitHub code scanning
keyrake scan . --include-dangling                # reflog + unreachable objects
keyrake scan . --no-cache                        # ignore the clean-blob cache
```

Exit codes: `0` clean at threshold, `1` findings at/above `--fail-on`, `2` usage/git error.

## 4. Prevent new leaks

```bash
keyrake init          # .keyrakeignore + pre-commit hook + GitHub workflow
keyrake staged        # scan only staged blobs (what the hook runs)
```

## 5. Verify and purge a leaked secret

From a scan JSON report, copy the fingerprint prefix:

```bash
keyrake verify <fingerprint-prefix>
keyrake purge <fingerprint-prefix>            # dry run: plan only
keyrake purge <fingerprint-prefix> --execute # bundle backup + filter-repo + verify
```

`purge --execute` requires a clean working tree and `git-filter-repo` (`pip install git-filter-repo`). It never pushes. Rotate the credential at the provider first.

## 6. Re-render and export

```bash
keyrake report keyrake.json --format csv --out findings.csv
keyrake report keyrake.json --format junit --out junit.xml
keyrake explain KR-GITHUB-TOKEN
keyrake rules-json
keyrake completion powershell
```

## 7. GitHub Actions

The repository's own `.github/workflows/dogfood.yml` runs the composite action with `fetch-depth: 0`, uploads SARIF, and enforces the gate. Add `comment-pr: 'true'` to post the Markdown summary on pull requests.
