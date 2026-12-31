"""Shannon entropy screening for unknown credential formats."""

import math
import re

BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/=_]{20,120}")
HEX_TOKEN = re.compile(r"\b[0-9a-fA-F]{32,120}\b")
CONTEXT_WORDS = re.compile(
    r"(?i)\b(?:key|secret|token|pass|pwd|cred|auth|api|private|session|salt)\b"
)

DEFAULT_BASE64_THRESHOLD = 4.3
DEFAULT_HEX_THRESHOLD = 3.0


def shannon_entropy(value: str) -> float:
    """Bits per character over the observed character distribution."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def is_high_entropy(
    value: str,
    base64_threshold: float = DEFAULT_BASE64_THRESHOLD,
    hex_threshold: float = DEFAULT_HEX_THRESHOLD,
) -> bool:
    """Reject low-variety strings before applying the format threshold."""
    if len(set(value)) < 8:
        return False
    if not (any(c.isdigit() for c in value) and any(c.isalpha() for c in value)):
        return False
    is_hex = bool(HEX_TOKEN.fullmatch(value))
    threshold = hex_threshold if is_hex else base64_threshold
    return shannon_entropy(value) >= threshold


def candidate_tokens(line: str) -> list[str]:
    """Yield candidate credential strings from a line, without duplicates."""
    found: dict[str, None] = {}
    for pat in (BASE64_TOKEN, HEX_TOKEN):
        for match in pat.finditer(line):
            token = match.group()
            found.setdefault(token, None)
    return list(found)


def has_context(line: str) -> bool:
    return bool(CONTEXT_WORDS.search(line))
