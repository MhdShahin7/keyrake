"""Format and post KeyRake findings as a GitHub pull-request comment."""

import json
import os
import re
import urllib.error
import urllib.request

from . import __version__
from .remediate import runbook
from .report import ScanResult

MARKER = "<!-- keyrake-report -->"


def format_pr_comment(result: ScanResult) -> str:
    counts = result.counts()
    lines = [
        MARKER,
        f"## KeyRake secret scan ({__version__})",
        "",
        f"{len(result.findings)} finding(s): {counts['Critical']} critical, "
        f"{counts['High']} high, {counts['Medium']} medium, {counts['Low']} low. "
        f"{result.scanned_blobs} unique blobs scanned.",
        "",
    ]
    if result.shallow:
        lines += ["> Shallow checkout: run `git fetch --unshallow` to scan full history.", ""]
    if not result.findings:
        lines += ["No secrets found. History is clean at the configured thresholds."]
        return "\n".join(lines)
    lines += ["| Risk | Rule | Provider | Masked | Location | In HEAD | First step |",
              "|---|---|---|---|---|---|---|"]
    for item in result.findings[:20]:
        f, t = item.finding, item.trail
        steps = runbook(item)
        step = (steps[0] if steps else "Rotate the exposed credential.").replace("|", "\\|")
        lines.append(f"| {t.risk} | `{f.rule_id}` | {f.provider} | `{f.masked}` | `{f.path}:{f.line}` | {t.in_head} | {step} |")
    if len(result.findings) > 20:
        lines += ["", f"Showing the first 20 of {len(result.findings)} findings."]
    lines += ["", "Values are masked. Rotate credentials at the provider before purging history."]
    return "\n".join(lines)


def post_pr_comment(token: str, api_url: str, repo: str, pr_number: str, body: str) -> tuple[str, str]:
    """Create or update the single KeyRake comment on a pull request."""
    base = api_url.rstrip("/")
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "KeyRake",
        "Content-Type": "application/json",
    }
    list_url = f"{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
    req = urllib.request.Request(list_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            comments = json.load(resp)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"could not list PR comments (HTTP {exc.code})") from exc
    existing = next((c for c in comments if MARKER in (c.get("body") or "")), None)
    if existing:
        url = existing["url"]
        method = "PATCH"
    else:
        url = f"{base}/repos/{repo}/issues/{pr_number}/comments"
        method = "POST"
    payload = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.load(resp)
            return "updated" if existing else "created", data.get("html_url", "")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"could not post PR comment (HTTP {exc.code})") from exc


def pr_number_from_env() -> str:
    ref = os.environ.get("GITHUB_REF", "")
    m = re.match(r"refs/pull/(\d+)/", ref)
    if m:
        return m.group(1)
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if event_path and os.path.isfile(event_path):
        try:
            with open(event_path, encoding="utf-8") as fh:
                data = json.load(fh)
            pr = data.get("pull_request") or data.get("number")
            if isinstance(pr, dict):
                pr = pr.get("number")
            if pr:
                return str(pr)
        except (OSError, ValueError):
            pass
    return ""


def context_from_env() -> tuple[str, str, str, str]:
    return (
        os.environ.get("GITHUB_TOKEN", ""),
        os.environ.get("GITHUB_API_URL", "https://api.github.com"),
        os.environ.get("GITHUB_REPOSITORY", ""),
        pr_number_from_env(),
    )
