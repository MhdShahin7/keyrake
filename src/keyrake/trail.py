"""Provenance, blast radius, and deterministic risk scoring."""

from dataclasses import dataclass

from .detect import Finding
from .gitindex import CommitInfo, GitRepo

SEVERITY_BASE = {"critical": 50, "high": 35, "medium": 20, "low": 10}
RISK_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


@dataclass
class Trail:
    introduced: CommitInfo | None
    commits: list[str]
    branches: list[str]
    tags: list[str]
    in_head: bool
    score: int
    risk: str
    commit_url: str = ""

    def to_dict(self) -> dict:
        return {
            "introduced_commit": self.introduced.sha if self.introduced else "",
            "introduced_date": self.introduced.date if self.introduced else "",
            "introduced_author": self.introduced.author if self.introduced else "",
            "introduced_subject": self.introduced.subject if self.introduced else "",
            "commit_url": self.commit_url,
            "commits": self.commits,
            "commit_count": len(self.commits),
            "branches": self.branches,
            "tags": self.tags,
            "in_head": self.in_head,
            "score": self.score,
            "risk": self.risk,
        }


@dataclass
class EnrichedFinding:
    finding: Finding
    trail: Trail

    def to_dict(self) -> dict:
        from .remediate import runbook
        f = self.finding
        return {
            "rule_id": f.rule_id,
            "provider": f.provider,
            "severity": f.severity,
            "confidence": f.confidence,
            "path": f.path,
            "line": f.line,
            "fingerprint": f.fingerprint,
            "masked": f.masked,
            "blob_sha": f.blob_sha,
            "rotate_url": f.rotate_url,
            "reason": f.reason,
            "runbook": runbook(self),
            **self.trail.to_dict(),
        }


def score_risk(finding: Finding, commits: list[str], branches: list[str],
               tags: list[str], in_head: bool) -> tuple[int, str]:
    score = SEVERITY_BASE.get(finding.severity, 10)
    score += 10 if finding.confidence == "high" else (0 if finding.confidence == "medium" else -10)
    if in_head:
        score += 20
    score += min(15, max(0, len(commits) - 1) * 5)
    score += min(10, (len(branches) + len(tags)) * 3)
    score = max(0, min(100, score))
    if finding.severity == "critical" and in_head and finding.confidence == "high":
        score = max(score, 90)
    risk = "Critical" if score >= 75 else "High" if score >= 50 else "Medium" if score >= 25 else "Low"
    return score, risk


def build_trail(
    repo: GitRepo,
    finding: Finding,
    cache: dict[tuple[str, str], list[CommitInfo]] | None = None,
) -> Trail:
    cache = cache if cache is not None else {}
    key = (finding.fingerprint, finding.path)
    if key not in cache:
        cache[key] = repo.pickaxe(finding.value, finding.path)
    commits_info = cache[key]
    commits = [c.sha for c in commits_info]
    # git log is newest-first; the oldest commit that introduced the value is last.
    introduced = commits_info[-1] if commits_info else None
    branches = repo.branches_containing(introduced.sha) if introduced else []
    tags = repo.tags_containing(introduced.sha) if introduced else []
    current = repo.head_content(finding.path)
    in_head = bool(current and finding.value.encode("utf-8", "replace") in current)
    score, risk = score_risk(finding, commits, branches, tags, in_head)
    url = repo.commit_url(introduced.sha) if introduced else ""
    return Trail(introduced, commits, branches, tags, in_head, score, risk, url)
