"""Verify whether a specific secret fingerprint is still present in history."""

from dataclasses import dataclass, field
import os

from .detect import IgnoreSpec, detect_content
from .gitindex import GitRepo


@dataclass
class VerifyResult:
    fingerprint: str
    clean: bool
    blobs: list[dict[str, object]] = field(default_factory=list)
    scanned_blobs: int = 0
    include_dangling: bool = False

    def to_dict(self) -> dict:
        return {
            "fingerprint": self.fingerprint,
            "clean": self.clean,
            "blobs": self.blobs,
            "scanned_blobs": self.scanned_blobs,
            "include_dangling": self.include_dangling,
        }


def verify_fingerprint(
    path: str | os.PathLike[str] = ".",
    fingerprint_value: str = "",
    include_dangling: bool = False,
    max_blob_mb: int = 2,
) -> VerifyResult:
    target = fingerprint_value.strip().lower()
    if len(target) < 8:
        raise ValueError("fingerprint must be at least 8 hex characters")
    repo = GitRepo(path)
    max_bytes = max(1, max_blob_mb) * 1024 * 1024
    found: list[dict[str, object]] = []
    scanned = 0
    for sha, paths, data in repo.iter_blobs(max_bytes, include_dangling=include_dangling):
        scanned += 1
        hits = detect_content(data, paths[0] if paths else "<unknown>", IgnoreSpec(), blob_sha=sha)
        if any(f.fingerprint.startswith(target) for f in hits):
            found.append({"blob_sha": sha, "paths": paths})
    return VerifyResult(target, not found, found, scanned, include_dangling)
