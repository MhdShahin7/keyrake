"""Guarded history purge using git-filter-repo, with bundle backup and verification."""

from dataclasses import dataclass, field
import os
import shutil
import subprocess
import tempfile

from .detect import IgnoreSpec, detect_content
from .gitindex import GitRepo
from .verify import VerifyResult, verify_fingerprint


class PurgeError(RuntimeError):
    pass


@dataclass
class PurgeResult:
    targets: list[str]
    planned: list[dict] = field(default_factory=list)
    executed: bool = False
    backup_path: str = ""
    verifications: list[dict] = field(default_factory=list)
    clean: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "targets": self.targets,
            "planned": self.planned,
            "executed": self.executed,
            "backup_path": self.backup_path,
            "verifications": self.verifications,
            "clean": self.clean,
            "notes": self.notes,
        }


def _collect_matches(repo: GitRepo, targets: list[str],
                     include_dangling: bool, max_bytes: int) -> list[dict]:
    matched: dict[str, dict] = {}
    for sha, paths, data in repo.iter_blobs(max_bytes, include_dangling=include_dangling):
        for f in detect_content(data, paths[0] if paths else "<unknown>", IgnoreSpec(), blob_sha=sha):
            if any(f.fingerprint.startswith(t) for t in targets):
                matched.setdefault(f.fingerprint, {
                    "fingerprint": f.fingerprint, "rule_id": f.rule_id,
                    "provider": f.provider, "masked": f.masked,
                    "path": f.path, "value": f.value,
                })
    return list(matched.values())


def purge_fingerprints(
    path: str | os.PathLike[str] = ".",
    fingerprints: list[str] | None = None,
    execute: bool = False,
    include_dangling: bool = False,
    max_blob_mb: int = 2,
    filter_repo_bin: str | None = None,
) -> PurgeResult:
    targets = sorted({f.strip().lower() for f in (fingerprints or []) if f.strip()})
    if not targets:
        raise PurgeError("provide at least one fingerprint (8+ hex characters)")
    for t in targets:
        if len(t) < 8:
            raise PurgeError("fingerprint must be at least 8 hex characters")

    repo = GitRepo(path)
    max_bytes = max(1, max_blob_mb) * 1024 * 1024
    matches = _collect_matches(repo, targets, include_dangling, max_bytes)
    result = PurgeResult(targets=targets,
                         planned=[{k: v for k, v in m.items() if k != "value"} for m in matches])
    if not matches:
        result.clean = True
        result.notes.append("No matching secrets found in reachable history.")
        return result

    head = repo.head()
    short = head[:12] if head else "nohistory"
    backup_path = os.path.join(tempfile.gettempdir(), f"keyrake-backup-{short}-{os.getpid()}.bundle")
    result.backup_path = backup_path

    if not execute:
        result.notes += [
            "DRY RUN. No changes made. Re-run with --execute to rewrite local history.",
            f"A full bundle backup will be written to {backup_path} before rewriting.",
            "Then git filter-repo --force --replace-text <expressions> removes the values.",
            "Rotate exposed credentials at the provider first. Never force-push without team agreement.",
        ]
        return result

    tool = filter_repo_bin or shutil.which("git-filter-repo")
    if not tool:
        raise PurgeError("git-filter-repo is required for --execute (pip install git-filter-repo)")
    status = repo._run("status", "--porcelain").strip()
    if status:
        raise PurgeError("working tree must be clean before purging history")
    if not head:
        raise PurgeError("cannot purge a repository with no commits")

    bundle = subprocess.run(["git", "-C", repo.root, "bundle", "create", backup_path, "--all"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            encoding="utf-8", errors="replace")
    if bundle.returncode != 0 or not os.path.isfile(backup_path):
        raise PurgeError("could not create backup bundle: " + bundle.stderr.strip()[:300])

    origin = repo._run("config", "--get", "remote.origin.url", check=False).strip()
    expr_fd, expr_path = tempfile.mkstemp(prefix="keyrake-expr-", suffix=".txt")
    try:
        with os.fdopen(expr_fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("# KeyRake purge expressions (temporary, contains raw secrets)\n")
            for m in matches:
                fh.write(f"literal:{m['value']}\n")
        proc = subprocess.run([tool, "--force", "--replace-text", expr_path],
                              cwd=repo.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            raise PurgeError("git-filter-repo failed: " + (proc.stderr.strip() or proc.stdout.strip())[:400])
    finally:
        try:
            os.remove(expr_path)
        except OSError:
            pass

    if origin and not repo._run("config", "--get", "remote.origin.url", check=False).strip():
        repo._run("remote", "add", "origin", origin)

    for t in targets:
        v: VerifyResult = verify_fingerprint(repo.root, t, include_dangling=False, max_blob_mb=max_blob_mb)
        result.verifications.append(v.to_dict())
    result.clean = all(v["clean"] for v in result.verifications)
    result.executed = True
    result.notes += [
        f"Full backup bundle preserved at {backup_path}.",
        "Force-push rewritten refs and tell collaborators to re-clone. Forks and GitHub cached commits may retain the old objects.",
        "Rotate credentials at the provider regardless of history rewrite.",
    ]
    return result
