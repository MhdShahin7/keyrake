"""Detection, masking, fingerprinting, and false-positive suppression."""

from dataclasses import dataclass, field
import fnmatch
import hashlib
import os
import re

from . import entropy
from .rules import DOC_EXAMPLES, RULES

PLACEHOLDER_MARKERS = (
    "example", "your_", "xxxx", "changeme", "dummy", "placeholder",
    "not-a-real", "fake", "${", "process.env", "os.environ", "<", ">",
)
INLINE_IGNORE = re.compile(r"(?:#|//|/\*|--)\s*keyrake:ignore")
ENV_REF = re.compile(r"^\$[A-Z_][A-Z0-9_]*$|^[A-Z_][A-Z0-9_]*_[A-Z0-9_]*$")


@dataclass
class SuppressionStats:
    placeholder: int = 0
    doc_example: int = 0
    inline: int = 0
    ignore_file: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "placeholder": self.placeholder, "doc_example": self.doc_example,
            "inline": self.inline, "ignore_file": self.ignore_file,
        }


@dataclass
class Finding:
    rule_id: str
    provider: str
    severity: str
    confidence: str
    path: str
    line: int
    fingerprint: str
    masked: str
    value: str = field(repr=False)   # in memory only; never serialized
    blob_sha: str = ""
    rotate_url: str = ""
    reason: str = ""


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def mask(value: str) -> str:
    """Masked preview that never reveals more than a prefix tag + last 4 chars."""
    if len(value) <= 8:
        return "…" + value[-2:]
    head = value[:8]
    prefix = ""
    for i, ch in enumerate(head):
        if ch in "_-" and i <= 6:
            prefix = head[: i + 1]
            break
    if not prefix:
        prefix = head[:2]
    return f"{prefix}…{value[-4:]}"


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if value in DOC_EXAMPLES or low in {e.lower() for e in DOC_EXAMPLES}:
        return True
    if ENV_REF.fullmatch(value):
        return True
    if len(set(value)) <= 2:
        return True
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


class IgnoreSpec:
    """Allowlist loaded from .keyrakeignore (rule:, path:, sha256:)."""

    def __init__(self, rules: set[str] | None = None, paths: list[str] | None = None,
                 fingerprints: set[str] | None = None):
        self.rules = rules or set()
        self.paths = paths or []
        self.fingerprints = fingerprints or set()

    @classmethod
    def from_file(cls, path: str | os.PathLike[str] | None) -> "IgnoreSpec":
        if not path or not os.path.isfile(path):
            return cls()
        rules, paths, fps = set(), [], set()
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                entry = line.split("#", 1)[0].strip()
                if entry.startswith("rule:"):
                    rules.add(entry[5:].strip())
                elif entry.startswith("path:"):
                    paths.append(entry[5:].strip().replace("\\", "/"))
                elif entry.startswith("sha256:"):
                    fps.add(entry[7:].strip().lower())
        return cls(rules, paths, fps)

    def matches(self, finding: Finding) -> bool:
        if finding.rule_id in self.rules:
            return True
        if finding.fingerprint.lower() in self.fingerprints:
            return True
        posix = finding.path.replace("\\", "/")
        for pattern in self.paths:
            if fnmatch.fnmatch(posix, pattern) or fnmatch.fnmatch(posix, pattern.rstrip("*") + "*"):
                return True
        return False


def detect_content(
    content: bytes | str,
    path: str,
    ignore: IgnoreSpec | None = None,
    entropy_base64_threshold: float = entropy.DEFAULT_BASE64_THRESHOLD,
    entropy_hex_threshold: float = entropy.DEFAULT_HEX_THRESHOLD,
    blob_sha: str = "",
    stats: SuppressionStats | None = None,
) -> list[Finding]:
    """Scan one file/blob and return deduplicated, masked findings."""
    ignore = ignore or IgnoreSpec()
    stats = stats or SuppressionStats()
    if isinstance(content, bytes):
        text = content.decode("utf-8", "replace")
    else:
        text = content

    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    pattern_values: list[str] = []

    doc_examples_lower = {e.lower() for e in DOC_EXAMPLES}
    for lineno, line in enumerate(text.splitlines(), 1):
        if INLINE_IGNORE.search(line):
            stats.inline += 1
            continue
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                try:
                    value = match.group(rule.group)
                except IndexError:
                    value = match.group()
                if not value:
                    continue
                if value in DOC_EXAMPLES or value.lower() in doc_examples_lower:
                    stats.doc_example += 1
                    continue
                if is_placeholder(value):
                    stats.placeholder += 1
                    continue
                fp = fingerprint(value)
                finding = Finding(
                    rule_id=rule.id, provider=rule.provider, severity=rule.severity,
                    confidence=rule.confidence, path=path, line=lineno,
                    fingerprint=fp, masked=mask(value), value=value,
                    blob_sha=blob_sha, rotate_url=rule.rotate_url,
                    reason=f"{rule.provider} signature",
                )
                key = (rule.id, fp, lineno)
                if key in seen:
                    continue
                seen.add(key)
                pattern_values.append(value)
                findings.append(finding)

        if not entropy.has_context(line):
            continue
        low_line = line.lower()
        for token in entropy.candidate_tokens(line):
            # A labeled SHA-256 fingerprint/hash is not a credential.
            if re.fullmatch(r"[0-9a-fA-F]{64}", token) and (
                "sha256" in low_line or "fingerprint" in low_line
            ):
                continue
            if any(token in v or v in token for v in pattern_values):
                continue
            if token in DOC_EXAMPLES or token.lower() in doc_examples_lower:
                stats.doc_example += 1
                continue
            if is_placeholder(token):
                stats.placeholder += 1
                continue
            if not entropy.is_high_entropy(token, entropy_base64_threshold, entropy_hex_threshold):
                continue
            fp = fingerprint(token)
            finding = Finding(
                rule_id="KR-ENTROPY", provider="High-entropy secret (heuristic)",
                severity="medium", confidence="low", path=path, line=lineno,
                fingerprint=fp, masked=mask(token), value=token,
                blob_sha=blob_sha,
                reason=f"Shannon entropy {entropy.shannon_entropy(token):.2f} bits/char with secret context",
            )
            key = (finding.rule_id, fp, lineno)
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)

    # Keep the strongest single rule for each (secret, line), then apply the allowlist
    # so a rule/path/fingerprint ignore removes the winning finding, not a weaker duplicate.
    strength = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    best: dict[tuple[str, int], Finding] = {}
    for finding in findings:
        key = (finding.fingerprint, finding.line)
        prev = best.get(key)
        rank = (strength.get(finding.severity, 0), 1 if finding.confidence == "high" else 0)
        prev_rank = (strength.get(prev.severity, 0), 1 if prev.confidence == "high" else 0) if prev else (-1, -1)
        if rank > prev_rank:
            best[key] = finding
    kept: list[Finding] = []
    for f in best.values():
        if ignore.matches(f):
            stats.ignore_file += 1
        else:
            kept.append(f)
    return kept
