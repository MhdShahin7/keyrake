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
    cache_hits: int = 0
    suppressed: dict[str, int] = field(default_factory=dict)
    dangling: bool = False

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
            "dangling": self.dangling,
            "cache_hits": self.cache_hits,
            "suppressed": dict(self.suppressed),
            "scanned_objects": self.scanned_objects,
            "scanned_blobs": self.scanned_blobs,
            "duration_s": round(self.duration_s, 3),
            "counts": self.counts(),
            "findings": [item.to_dict() for item in self.findings],
        }


def _summary_line(result: ScanResult) -> str:
    counts = result.counts()
    extra = f", {result.cache_hits} cache hits" if result.cache_hits else ""
    skipped = sum(result.suppressed.values())
    extra += f", {skipped} skipped placeholders" if skipped else ""
    return (
        f"{len(result.findings)} finding(s): "
        f"{counts['Critical']} critical, {counts['High']} high, "
        f"{counts['Medium']} medium, {counts['Low']} low "
        f"| {result.scanned_blobs} unique blobs in {result.duration_s:.2f}s{extra}"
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
        for num, step in enumerate(runbook(item), 1):
            lines.append(f"{num}. {step.replace('`', '')}")
        lines.append("")
    return "\n".join(lines)


HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KeyRake: Secret Exposure Report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600;700&display=swap">
<style>
:root{color-scheme: dark;--bg:#0b0f14;--surface:#111820;--line:#26313d;--line2:#384755;--text:#eaf0f6;--mut:#96a6b7;--ring:#7ec8e3;--green:#22c55e;--crit:#ef4444;--high:#f59e0b;--med:#eab308;--mono:"JetBrains Mono",ui-monospace,Consolas,monospace;--sans:"IBM Plex Sans",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 var(--sans);scrollbar-color:#33414f var(--bg)}
::selection{background:#275044;color:var(--text)}a{color:var(--ring)}:focus-visible{outline:2px solid var(--ring);outline-offset:3px}
.wrap{max-width:1120px;margin:0 auto;padding:28px clamp(16px,3vw,36px) 72px}
h1{margin:0 0 6px;font:600 24px/1.2 var(--sans)}h2{margin:26px 0 10px;font:600 12px var(--mono);color:var(--mut);letter-spacing:.04em}
.sub{font:12px/1.6 var(--mono);color:var(--mut);margin-bottom:18px;overflow-wrap:anywhere}
.pages{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 22px}
.pages a{display:inline-flex;align-items:center;gap:7px;font:14px var(--sans);color:var(--text);text-decoration:none;background:var(--surface);border:1px solid var(--line);border-radius:5px;padding:7px 12px}
.pages a svg{width:15px;height:15px;flex:none}
.pages a:hover{border-color:var(--ring);color:var(--ring)}
.sub code{font:inherit;color:var(--text)}
.dist{height:8px;background:var(--surface);border-radius:2px;overflow:hidden;display:flex;margin-bottom:10px}
.dist span{display:block;height:100%}.dist .d-crit{background:var(--crit)}.dist .d-high{background:var(--high)}.dist .d-med{background:var(--med)}.dist .d-low{background:var(--green)}
.legend{display:flex;flex-wrap:wrap;gap:8px 20px;font:12px var(--mono);color:var(--mut);margin-bottom:22px}
.legend b{color:var(--text)}
.notice{background:var(--surface);border:1px solid var(--line);border-left:2px solid var(--green);border-radius:4px;padding:11px 14px;margin-bottom:20px;font-size:14px;color:var(--mut)}
.finding{border-top:1px solid var(--line)}.finding:last-of-type{border-bottom:1px solid var(--line)}
summary{list-style:none;cursor:pointer;padding:16px 0;display:grid;gap:8px 16px;grid-template-columns:auto minmax(0,1.35fr) minmax(0,1fr) auto;align-items:baseline}
summary::-webkit-details-marker{display:none}
.risk{font:700 11px var(--mono);padding:3px 8px;border:1px solid currentColor;border-radius:3px;white-space:nowrap}
.risk.Critical{color:var(--crit)}.risk.High{color:var(--high)}.risk.Medium{color:var(--med)}.risk.Low{color:var(--green)}
.ruleid{font:600 14px var(--mono);overflow-wrap:anywhere}.ruleid small{display:block;margin-top:3px;font:400 13px var(--sans);color:var(--mut)}
.where{font:12px/1.55 var(--mono);color:var(--mut);overflow-wrap:anywhere}.where b{color:var(--text);font-weight:600}
.where .live{color:var(--crit);font-weight:600}.where .hist{color:var(--high)}
.score{font:13px var(--mono);color:var(--mut);text-align:right;white-space:nowrap}
.body{padding:0 0 22px;display:grid;gap:22px;grid-template-columns:minmax(0,1fr) minmax(0,1.35fr);min-width:0}
.finding[open] .body{animation:settle 190ms cubic-bezier(.2,.8,.2,1) both}
@keyframes settle{from{opacity:.72;transform:translateY(-4px)}to{opacity:1;transform:none}}
.body h3{margin:0 0 9px;font:600 12px var(--mono);color:var(--mut);letter-spacing:.04em}
dl{margin:0;display:grid;grid-template-columns:auto minmax(0,1fr);gap:6px 14px;font:12px/1.5 var(--mono)}
dt{color:var(--mut)}dd{margin:0;overflow-wrap:anywhere}
ol.runbook{margin:0;padding-left:22px;font-size:14px}ol.runbook li{margin-bottom:10px;overflow-wrap:anywhere}ol.runbook li:last-child{margin-bottom:0}
.clean{background:var(--surface);border:1px solid var(--line);border-left:2px solid var(--green);border-radius:4px;padding:22px;color:var(--green);font:14px var(--mono)}
footer{margin-top:36px;padding-top:18px;border-top:1px solid var(--line);font:12px var(--mono);color:var(--mut)}
@media (max-width:760px){summary{display:flex;flex-direction:column;align-items:flex-start;gap:6px}.body{grid-template-columns:minmax(0,1fr)}.score{text-align:left}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:0s!important;transition-duration:0s!important}}
</style>
</head>
<body><div class="wrap">
__NAV__
<h1>KeyRake: Secret Exposure Report</h1>
<div class="sub">Repository: <code>__REPO__</code>, HEAD <code>__HEAD__</code>, __SUMMARY__</div>
__SHALLOW__
<div class="dist" aria-hidden="true">__DIST__</div>
<div class="legend">__LEGEND__</div>
__BODY__
<footer>Generated by KeyRake __VERSION__. Secrets are never included in this report.</footer>
</div></body></html>
"""


def render_html(result: ScanResult, nav_html: str = "") -> str:
    counts = result.counts()
    esc = html.escape
    total = max(1, len(result.findings))
    dist_parts, legend_parts = [], []
    for label, cls in (("Critical", "d-crit"), ("High", "d-high"),
                       ("Medium", "d-med"), ("Low", "d-low")):
        n = counts.get(label, 0)
        if n:
            dist_parts.append(f'<span class="{cls}" style="width:{100 * n / total:.1f}%"></span>')
        legend_parts.append(f"<span>{label} <b>{n}</b></span>")

    body_html = HTML_TEMPLATE.replace("__REPO__", esc(result.repo_root)) \
        .replace("__HEAD__", esc(result.head[:12] or "(none)")) \
        .replace("__SUMMARY__", esc(f"{result.scanned_blobs} unique blobs, {result.duration_s:.2f}s")) \
        .replace("__DIST__", "".join(dist_parts)) \
        .replace("__LEGEND__", "".join(legend_parts)) \
        .replace("__NAV__", nav_html) \
        .replace("__VERSION__", esc(__version__))

    shallow = (
        '<div class="notice"><b>Shallow clone detected.</b> '
        'Run <code>git fetch --unshallow</code> to scan the complete history.</div>'
        if result.shallow else ""
    )
    body_html = body_html.replace("__SHALLOW__", shallow)

    from .remediate import runbook
    if not result.findings:
        body = '<div class="clean">No secrets found. History is clean at the configured thresholds.</div>'
    else:
        chunks = ["<h2>Exposure map and runbooks</h2>"]
        for idx, item in enumerate(result.findings, 1):
            f, t = item.finding, item.trail
            state = '<span class="live">IN HEAD</span>' if t.in_head else '<span class="hist">history only</span>'
            steps = "".join(f"<li>{esc(step.replace('`', ''))}</li>" for step in runbook(item))
            provenance = [
                ("introduced", (t.introduced.sha[:12] if t.introduced else "unknown")),
                ("date", (t.introduced.date[:10] if t.introduced else "-")),
                ("author", (t.introduced.author if t.introduced else "-")),
                ("branches", ", ".join(t.branches) or "-"),
                ("tags", ", ".join(t.tags) or "-"),
                ("sha256", f.fingerprint),
            ]
            dl = "".join(f"<dt>{esc(k)}</dt><dd>{esc(v)}</dd>" for k, v in provenance)
            chunks.append(
                f'<details class="finding"><summary>'
                f'<span class="risk {esc(t.risk)}">{esc(t.risk)}</span>'
                f'<span class="ruleid">{esc(f.rule_id)}: <code>{esc(f.masked)}</code>'
                f'<small>{esc(f.provider)} ({esc(f.confidence)} confidence), {esc(f.reason)}</small></span>'
                f'<span class="where"><b>{esc(f.path)}:{f.line}</b> {state}, '
                f'{len(t.commits)} commit(s), {len(t.branches)} branch(es), {len(t.tags)} tag(s)</span>'
                f'<span class="score">score {t.score}</span>'
                f'</summary><div class="body">'
                f'<div><h3>Provenance</h3><dl>{dl}</dl></div>'
                f'<div><h3>Remediation runbook</h3><ol class="runbook">{steps}</ol></div>'
                f'</div></details>'
            )
        body = "".join(chunks)
    return body_html.replace("__BODY__", body)


def render_csv(result: ScanResult) -> str:
    import csv
    import io
    buf = io.StringIO()
    cols = ["risk", "rule", "provider", "masked", "path", "line", "in_head",
            "commits", "branches", "tags", "score", "sha256"]
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
    w.writeheader()
    for item in result.findings:
        f, t = item.finding, item.trail
        w.writerow({
            "risk": t.risk, "rule": f.rule_id, "provider": f.provider,
            "masked": f.masked, "path": f.path, "line": f.line,
            "in_head": t.in_head, "commits": len(t.commits),
            "branches": ", ".join(t.branches), "tags": ", ".join(t.tags),
            "score": t.score, "sha256": f.fingerprint,
        })
    return buf.getvalue().rstrip("\n")


def render_junit(result: ScanResult) -> str:
    n = len(result.findings)
    out = [
        '<?xml version="1.0" encoding="utf-8"?>',
        f'<testsuite name="KeyRake" tests="{n}" failures="{n}" '
        f'time="{result.duration_s:.3f}">',
    ]
    for item in result.findings:
        f, t = item.finding, item.trail
        msg = html.escape(f"{t.risk}: {f.provider} {f.masked} in {f.path}:{f.line}", quote=True)
        out.append(
            f'  <testcase classname="KeyRake.{html.escape(f.rule_id, quote=True)}" '
            f'name="{html.escape(f.path + ":" + str(f.line), quote=True)}">'
            f'<failure message="{msg}" type="{html.escape(t.risk, quote=True)}">'
            f'{html.escape(f.fingerprint)}</failure></testcase>'
        )
    out.append("</testsuite>")
    return "\n".join(out)


def from_dict(data: dict) -> ScanResult:
    """Rebuild a ScanResult from its JSON report (for offline re-rendering)."""
    from .detect import Finding
    from .gitindex import CommitInfo
    from .trail import Trail
    findings: list[EnrichedFinding] = []
    for item in data.get("findings", []):
        f = Finding(
            rule_id=item["rule_id"], provider=item["provider"],
            severity=item["severity"], confidence=item["confidence"],
            path=item["path"], line=item["line"], fingerprint=item["fingerprint"],
            masked=item["masked"], value="", blob_sha=item.get("blob_sha", ""),
            rotate_url=item.get("rotate_url", ""), reason=item.get("reason", ""),
        )
        intro = None
        if item.get("introduced_commit"):
            intro = CommitInfo(
                sha=item["introduced_commit"], date=item.get("introduced_date", ""),
                author=item.get("introduced_author", ""),
                subject=item.get("introduced_subject", ""),
            )
        t = Trail(
            introduced=intro, commits=item.get("commits", []),
            branches=item.get("branches", []), tags=item.get("tags", []),
            in_head=bool(item.get("in_head", False)),
            score=int(item.get("score", 0)), risk=item.get("risk", "Low"),
            commit_url=item.get("commit_url", ""),
        )
        findings.append(EnrichedFinding(finding=f, trail=t))
    tool = data.get("tool", {})
    return ScanResult(
        repo_root=data.get("repo_root", ""), head=data.get("head", ""),
        scanned_objects=int(data.get("scanned_objects", 0)),
        scanned_blobs=int(data.get("scanned_blobs", 0)),
        duration_s=float(data.get("duration_s", 0.0)),
        findings=findings, shallow=bool(data.get("shallow", False)),
        cache_hits=int(data.get("cache_hits", 0)),
        suppressed=data.get("suppressed", {}),
        dangling=bool(data.get("dangling", False)),
    )


FORMATS = {
    "console": render_console,
    "json": render_json,
    "md": render_markdown,
    "html": render_html,
    "csv": render_csv,
    "junit": render_junit,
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
