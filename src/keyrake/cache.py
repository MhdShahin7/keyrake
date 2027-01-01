"""Incremental clean-blob cache (never stores secrets, only clean blob SHAs)."""

import json
import os

from . import __version__
from .rules import RULES

DETECTOR_REV = "2"  # bump when detection logic changes within a release
CACHE_VERSION = f"{__version__}:{len(RULES)}:{DETECTOR_REV}"


class FindingCache:
    def __init__(self, path: str | os.PathLike[str] | None = None):
        self.path = os.fspath(path) if path else ""
        self.clean_blobs: set[str] = set()
        self.version = CACHE_VERSION
        self.enabled = bool(self.path)
        if self.enabled and os.path.isfile(self.path):
            self._load()

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                obj = json.load(fh)
            if isinstance(obj, dict) and obj.get("version") == CACHE_VERSION:
                blobs = obj.get("clean_blobs")
                if isinstance(blobs, list):
                    self.clean_blobs = {s for s in blobs if isinstance(s, str)}
            else:
                self.clean_blobs = set()
        except (OSError, ValueError):
            self.clean_blobs = set()

    def is_clean(self, blob_sha: str) -> bool:
        return self.enabled and blob_sha in self.clean_blobs

    def mark_clean(self, blob_sha: str) -> None:
        if self.enabled:
            self.clean_blobs.add(blob_sha)

    def save(self) -> None:
        if not self.enabled:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        with open(self.path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"version": CACHE_VERSION, "clean_blobs": sorted(self.clean_blobs)}, fh, indent=1)
