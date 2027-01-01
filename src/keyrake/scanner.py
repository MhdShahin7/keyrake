"""Orchestrate history indexing, detection, provenance and reporting."""

from dataclasses import dataclass, field
import os
import time

from . import entropy, remediate, report
from .cache import FindingCache
from .detect import IgnoreSpec, SuppressionStats, Finding, detect_content
from .gitindex import CommitInfo, GitRepo
from .trail import RISK_ORDER, EnrichedFinding, Trail, build_trail, score_risk


@dataclass
class ScanOptions:
    fail_on: str = "high"                    # critical | high | medium | low | none
    ignore_file: str | None = None
    include_worktree: bool = False
    include_dangling: bool = False
    use_cache: bool = True
    max_blob_mb: int = 2
    entropy_base64_threshold: float = entropy.DEFAULT_BASE64_THRESHOLD
    entropy_hex_threshold: float = entropy.DEFAULT_HEX_THRESHOLD
    summary_md: str = ""
    write_expressions: bool = False
    expressions_dir: str = ".keyrake"


def _dedupe(raw: list[Finding]) -> list[Finding]:
    """One finding per (secret, path), keeping the strongest rule hit."""
    strength = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    best: dict[tuple[str, str], Finding] = {}
    for f in raw:
        key = (f.fingerprint, f.path)
        prev = best.get(key)
        if prev is None or strength.get(f.severity, 0) > strength.get(prev.severity, 0):
            best[key] = f
    return list(best.values())


def scan(path: str | os.PathLike[str] = ".", options: ScanOptions | None = None) -> tuple[report.ScanResult, bool]:
    """Return (result, should_fail) for the configured --fail-on gate."""
    opts = options or ScanOptions()
    started = time.monotonic()
    repo = GitRepo(path)
    shallow = repo.is_shallow()
    ignore = IgnoreSpec.from_file(opts.ignore_file or os.path.join(repo.root, ".keyrakeignore"))
    max_bytes = max(1, opts.max_blob_mb) * 1024 * 1024
    cache_path = os.path.join(repo.root, ".keyrake", "cache.json")
    cache = FindingCache(cache_path if opts.use_cache else None)
    stats = SuppressionStats()

    raw: list[Finding] = []
    scanned_objects = len(repo.object_paths())
    scanned_blobs = 0
    cache_hits = 0
    for sha, paths, data in repo.iter_blobs(max_bytes, include_dangling=opts.include_dangling):
        scanned_blobs += 1
        if cache.is_clean(sha):
            cache_hits += 1
            continue
        # Scan each unique blob once, using its best real path (dangling markers
        # are only fallback labels, not separate files).
        real_paths = [p for p in (paths or []) if not p.startswith("<")]
        file_path = real_paths[0] if real_paths else (paths[0] if paths else "<unknown>")
        blob_findings = detect_content(
            data, file_path, ignore,
            entropy_base64_threshold=opts.entropy_base64_threshold,
            entropy_hex_threshold=opts.entropy_hex_threshold,
            blob_sha=sha, stats=stats,
        )
        raw.extend(blob_findings)
        if not blob_findings:
            cache.mark_clean(sha)

    if opts.include_worktree:
        for rel in repo.worktree_files():
            full = os.path.join(repo.root, rel)
            if not os.path.isfile(full) or os.path.getsize(full) > max_bytes:
                continue
            with open(full, "rb") as fh:
                data = fh.read()
            raw.extend(detect_content(
                data, rel.replace("\\", "/"), ignore,
                entropy_base64_threshold=opts.entropy_base64_threshold,
                entropy_hex_threshold=opts.entropy_hex_threshold,
                stats=stats,
            ))

    cache.save()
    provenance_cache: dict[tuple[str, str], list[CommitInfo]] = {}
    enriched = [
        EnrichedFinding(finding=f, trail=build_trail(repo, f, provenance_cache))
        for f in _dedupe(raw)
    ]
    enriched.sort(
        key=lambda item: (-item.trail.score, -RISK_ORDER[item.trail.risk],
                          item.finding.path, item.finding.line)
    )
    result = report.ScanResult(
        repo_root=repo.root,
        head=repo.head(),
        scanned_objects=scanned_objects,
        scanned_blobs=scanned_blobs,
        duration_s=time.monotonic() - started,
        findings=enriched,
        shallow=shallow,
        cache_hits=cache_hits,
        suppressed=stats.to_dict(),
        dangling=opts.include_dangling,
    )

    if opts.summary_md:
        with open(opts.summary_md, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(report.render_markdown(result))
    if opts.write_expressions and enriched:
        remediate.write_expressions(enriched, opts.expressions_dir)

    fail = should_fail(result, opts.fail_on)
    return result, fail


def scan_staged(
    path: str | os.PathLike[str] = ".",
    options: ScanOptions | None = None,
) -> tuple[report.ScanResult, bool]:
    """Scan only blobs staged in the git index — fast enough for a pre-commit hook."""
    opts = options or ScanOptions()
    started = time.monotonic()
    repo = GitRepo(path)
    ignore = IgnoreSpec.from_file(opts.ignore_file or os.path.join(repo.root, ".keyrakeignore"))
    max_bytes = max(1, opts.max_blob_mb) * 1024 * 1024
    staged = repo.staged_files()
    stats = SuppressionStats()
    raw: list[Finding] = []
    for rel in staged:
        data = repo.index_content(rel)
        if data is None or len(data) > max_bytes:
            continue
        raw.extend(detect_content(
            data, rel.replace("\\", "/"), ignore,
            entropy_base64_threshold=opts.entropy_base64_threshold,
            entropy_hex_threshold=opts.entropy_hex_threshold,
            stats=stats,
        ))
    enriched: list[EnrichedFinding] = []
    for f in _dedupe(raw):
        score, risk = score_risk(f, [], [], [], False)
        enriched.append(EnrichedFinding(
            finding=f,
            trail=Trail(introduced=None, commits=[], branches=[], tags=[],
                        in_head=False, score=score, risk=risk),
        ))
    enriched.sort(key=lambda item: (-item.trail.score, item.finding.path, item.finding.line))
    result = report.ScanResult(
        repo_root=repo.root,
        head=repo.head(),
        scanned_objects=len(staged),
        scanned_blobs=len(staged),
        duration_s=time.monotonic() - started,
        findings=enriched,
        shallow=False,
        suppressed=stats.to_dict(),
    )
    return result, should_fail(result, opts.fail_on)


def should_fail(result: report.ScanResult, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = RISK_ORDER.get(fail_on.capitalize(), 3)
    return any(RISK_ORDER[item.trail.risk] >= threshold for item in result.findings)
