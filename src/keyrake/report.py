"""Report renderers: console, JSON, Markdown, standalone HTML."""

from dataclasses import dataclass, field
import html
import json
import os

from . import __version__
from .trail import EnrichedFinding


@dataclass
class ScanResult:
    repo_root: str
    head: str
    scanned_objects: int
    scanned_blobs: int
    duration_s: float
    findings: list[EnrichedFinding] = field(default_factory=list)
    shallow: bool = False

    def counts(self) -> dict[str, int]:
        out = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for item in self.findings:
            out[item.trail.risk] = out.get(item.trail.risk, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "schema": "keyrake.scan/1",
            "tool": {"name": "KeyRake", "version": __version__},
            "repo_root": self.repo_root,
            "head": self.head,
            "shallow": self.shallow,
            "scanned_objects": self.scanned_objects,
            "scanned_blobs": self.scanned_blobs,
            "duration_s": round(self.duration_s, 3),
            "counts": self.counts(),
            "findings": [item.to_dict() for item in self.findings],
        }


def _summary_line(result: ScanResult) -> str:
    counts = result.counts()
    return (
        f"{len(result.findings)} finding(s): "
        f"{counts['Critical']} critical, {counts['High']} high, "
        f"{counts['Medium']} medium, {counts['Low']} low "
        f"| {result.scanned_blobs} unique blobs in {result.duration_s:.2f}s"
    )


def render_console(result: ScanResult, no_color: bool = False) -> str:
    lines = [
        "KeyRake — git history secret exposure",
        f"repo: {result.repo_root}  head: {result.head[:12] or '(none)'}",
        _summary_line(result),
    ]
    if result.shallow:
        lines.append("WARNING: shallow clone — run `git fetch --unshallow` to scan full history")
    lines.append("")
    if not result.findings:
        lines.append("No secrets found. History is clean at the configured thresholds.")
        return "\n".join(lines)
    for idx, item in enumerate(result.findings, 1):
        f, t = item.finding, item.trail
        lines.append(f"[{idx}] {t.risk.upper()}  {f.rule_id}  {f.provider} ({f.confidence} confidence)")
        lines.append(f"    secret: {f.masked}  sha256:{f.fingerprint[:12]}")
        lines.append(f"    location: {f.path}:{f.line}  in_head={t.in_head}")
        lines.append(
            f"    spread: {len(t.commits)} commit(s), {len(t.branches)} branch(es), "
            f"{len(t.tags)} tag(s)  risk_score={t.score}"
        )
        if t.introduced:
            lines.append(f"    introduced: {t.introduced.sha[:12]} {t.introduced.date[:10]} {t.introduced.author}")
        if t.commit_url:
            lines.append(f"    commit: {t.commit_url}")
        lines.append(f"    reason: {f.reason}")
    lines.append("")
    lines.append("Run with --format html --out report.html for the full runbook and remediation steps.")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def render_markdown(result: ScanResult) -> str:
    counts = result.counts()
    lines = [
        "# KeyRake — Secret Exposure Report",
        "",
        f"- Repository: `{result.repo_root}`",
        f"- HEAD: `{result.head[:12] or '(none)'}`",
        f"- Scanned: {result.scanned_blobs} unique blobs / {result.scanned_objects} objects in {result.duration_s:.2f}s",
        f"- Findings: **{len(result.findings)}** ({counts['Critical']} Critical, "
        f"{counts['High']} High, {counts['Medium']} Medium, {counts['Low']} Low)",
        "",
    ]
    if result.shallow:
        lines += ["> **Warning:** shallow clone — run `git fetch --unshallow` before trusting this report.", ""]
    if not result.findings:
        return "\n".join(lines + ["No secrets found.", ""])

    lines += [
        "| Risk | Rule | Provider | Masked | Path | In HEAD | Commits | Branches | Tags |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for item in result.findings:
        f, t = item.finding, item.trail
        lines.append(
            f"| {t.risk} | `{f.rule_id}` | {f.provider} | `{f.masked}` | "
            f"`{f.path}:{f.line}` | {t.in_head} | {len(t.commits)} | "
            f"{len(t.branches)} | {len(t.tags)} |"
        )
    lines.append("")
    from .remediate import runbook
    for idx, item in enumerate(result.findings, 1):
        f, t = item.finding, item.trail
        lines += [
            f"## {idx}. {t.risk} — {f.provider} (`{f.masked}`)",
            "",
            f"- Rule: `{f.rule_id}` ({f.confidence} confidence) — {f.reason}",
            f"- SHA-256 fingerprint: `{f.fingerprint}`",
            f"- Location: `{f.path}:{f.line}` · blob `{f.blob_sha[:12] or 'worktree'}`",
            f"- Introduced: `{t.introduced.sha[:12] if t.introduced else 'unknown'}` "
            f"({t.introduced.date[:10] if t.introduced else '-'}, {t.introduced.author if t.introduced else '-'})",
            f"- Branches: `{', '.join(t.branches) or '-'}` · Tags: `{', '.join(t.tags) or '-'}`",
            "",
            "### Remediation",
            "",
        ]
        for step in runbook(item):
            lines.append(f"- {step.replace('`', '')}")
        lines.append("")
    return "\n".join(lines)


HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KeyRake — Secret Exposure Report</title>
<style>
:root{--bg:#0d1117;--card:#161b22;--line:#30363d;--fg:#e6edf3;--mut:#8b949e;--red:#f85149;--org:#d29922;--yel:#e3b341;--blu:#58a6ff;--grn:#3fb950}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:36px 24px 80px}
h1{margin:0 0 4px;font-size:28px;letter-spacing:-.02em}h2{font-size:18px;margin:0 0 12px}
.sub{color:var(--mut);margin-bottom:26px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:28px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.card b{display:block;font-size:26px;line-height:1.2}.card span{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.crit b{color:var(--red)}.high b{color:var(--org)}.med b{color:var(--yel)}.low b{color:var(--grn)}
.notice{background:#3b2214;border:1px solid #9e4c1d;border-radius:8px;padding:12px 16px;margin-bottom:20px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:11px 13px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.05em;background:#10161e}
tr:last-child td{border-bottom:0}
code{background:#21262d;padding:2px 6px;border-radius:5px;font:12.5px ui-monospace,Consolas,monospace}
.risk{font-weight:700;font-size:12px;padding:3px 8px;border-radius:999px;display:inline-block}
.risk.Critical{background:#4a171b;color:#ff7b72}.risk.High{background:#422a0d;color:#f0b64b}
.risk.Medium{background:#3b300d;color:#e3b341}.risk.Low{background:#12341f;color:#56d364}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-top:14px;padding:14px 18px}
summary{cursor:pointer;font-weight:600}.run{margin:12px 0 0;padding:14px;background:#0a0e13;border:1px solid var(--line);border-radius:8px;white-space:pre-wrap;font:12.5px/1.6 ui-monospace,Consolas,monospace;color:#c9d1d9}
.clean{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:26px;color:var(--grn)}
footer{color:var(--mut);font-size:12px;margin-top:30px}
</style>
</head>
<body><div class="wrap">
<h1>KeyRake — Secret Exposure Report</h1>
<div class="sub">Repository: <code>__REPO__</code> · HEAD <code>__HEAD__</code> · __SUMMARY__</div>
__SHALLOW__
<div class="cards">
<div class="card crit"><b>__CRIT__</b><span>Critical</span></div>
<div class="card high"><b>__HIGH__</b><span>High</span></div>
<div class="card med"><b>__MED__</b><span>Medium</span></div>
<div class="card low"><b>__LOW__</b><span>Low</span></div>
<div class="card"><b>__BLOBS__</b><span>Blobs scanned</span></div>
</div>
__BODY__
<footer>Generated by KeyRake __VERSION__ — secrets are never included in this report.</footer>
</div></body></html>
"""


def render_html(result: ScanResult) -> str:
    counts = result.counts()
    esc = html.escape
    parts = [HTML_TEMPLATE
             .replace("__REPO__", esc(result.repo_root))
             .replace("__HEAD__", esc(result.head[:12] or "(none)"))
             .replace("__SUMMARY__", esc(f"{result.scanned_objects} objects · {result.duration_s:.2f}s"))
             .replace("__CRIT__", str(counts["Critical"]))
             .replace("__HIGH__", str(counts["High"]))
             .replace("__MED__", str(counts["Medium"]))
             .replace("__LOW__", str(counts["Low"]))
             .replace("__BLOBS__", str(result.scanned_blobs))
             .replace("__VERSION__", esc(__version__))]
    shallow = (
        '<div class="notice"><b>Shallow clone detected.</b> '
        'Run <code>git fetch --unshallow</code> to scan the complete history.</div>'
        if result.shallow else ""
    )
    parts[0] = parts[0].replace("__SHALLOW__", shallow)

    if not result.findings:
        body = '<div class="clean">No secrets found. History is clean at the configured thresholds.</div>'
    else:
        rows = []
        for item in result.findings:
            f, t = item.finding, item.trail
            rows.append(
                "<tr>"
                f'<td><span class="risk {esc(t.risk)}">{esc(t.risk)}</span></td>'
                f'<td><code>{esc(f.rule_id)}</code></td>'
                f'<td>{esc(f.provider)}</td>'
                f'<td><code>{esc(f.masked)}</code></td>'
                f'<td><code>{esc(f.path)}:{f.line}</code></td>'
                f'<td>{t.in_head}</td>'
                f'<td>{len(t.commits)}</td>'
                f'<td>{esc(", ".join(t.branches) or "-")}</td>'
                f'<td>{esc(", ".join(t.tags) or "-")}</td>'
                "</tr>"
            )
        body = (
            "<h2>Exposure map</h2><table><thead><tr>"
            "<th>Risk</th><th>Rule</th><th>Provider</th><th>Masked</th>"
            "<th>Location</th><th>In HEAD</th><th>Commits</th><th>Branches</th><th>Tags</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
        )
        from .remediate import runbook
        for idx, item in enumerate(result.findings, 1):
            f, t = item.finding, item.trail
            steps = "\n".join(step.replace("`", "") for step in runbook(item))
            body += (
                f'<details><summary>#{idx} {esc(t.risk)} — {esc(f.provider)} '
                f'<code>{esc(f.masked)}</code> · score {t.score}</summary>'
                f'<p>Introduced in <code>{esc(t.introduced.sha[:12] if t.introduced else "unknown")}</code> '
                f'({esc(t.introduced.date[:10] if t.introduced else "-")}, '
                f'{esc(t.introduced.author if t.introduced else "-")}) · '
                f'SHA-256 <code>{esc(f.fingerprint[:16])}…</code> · {esc(f.reason)}</p>'
                f'<pre class="run">{esc(steps)}</pre></details>'
            )
    return parts[0].replace("__BODY__", body)


FORMATS = {
    "console": render_console,
    "json": render_json,
    "md": render_markdown,
    "html": render_html,
}


def write_report(result: ScanResult, fmt: str, out: str | None = None, no_color: bool = False) -> str:
    if fmt not in FORMATS:
        raise ValueError(f"unknown format: {fmt}")
    content = FORMATS[fmt](result, no_color=no_color) if fmt == "console" else FORMATS[fmt](result)
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content + ("\n" if not content.endswith("\n") else ""))
    else:
        print(content)
    return content
