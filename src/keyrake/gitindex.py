"""Read-only git object/history access via the git CLI (no third-party deps)."""

from dataclasses import dataclass
import os
import re
import subprocess
from collections.abc import Iterator


@dataclass(frozen=True)
class CommitInfo:
    sha: str
    date: str
    author: str
    subject: str


def find_git_root(path: str | os.PathLike[str]) -> str | None:
    cur = os.path.abspath(os.fspath(path))
    if os.path.isfile(cur):
        cur = os.path.dirname(cur)
    while True:
        if os.path.isdir(os.path.join(cur, ".git")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


class GitError(RuntimeError):
    pass


class GitRepo:
    def __init__(self, path: str | os.PathLike[str] = "."):
        root = find_git_root(path)
        if root is None:
            raise GitError(f"not a git repository: {os.path.abspath(os.fspath(path))}")
        self.root = root

    def _run(self, *args: str, check: bool = True) -> str:
        proc = subprocess.run(
            ["git", "-C", self.root, *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace",
        )
        if check and proc.returncode != 0:
            raise GitError(proc.stderr.strip() or f"git {' '.join(args)} failed")
        return proc.stdout

    def _run_bytes(self, *args: str) -> bytes | None:
        proc = subprocess.run(
            ["git", "-C", self.root, *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout

    def head(self) -> str:
        """Return HEAD SHA, or '' for a freshly initialized repo with no commits."""
        return self._run("rev-parse", "--verify", "HEAD", check=False).strip()

    def is_shallow(self) -> bool:
        return self._run("rev-parse", "--is-shallow-repository").strip() == "true"

    def refs(self) -> list[str]:
        out = self._run("for-each-ref", "--format=%(refname)")
        return [line.strip() for line in out.splitlines() if line.strip()]

    def object_paths(self) -> dict[str, list[str]]:
        """Map every object SHA reachable from --all to the paths it appears at."""
        out = self._run("rev-list", "--objects", "--all")
        result: dict[str, list[str]] = {}
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split(" ", 1)
            sha = parts[0]
            path = parts[1] if len(parts) > 1 else ""
            paths = result.setdefault(sha, [])
            if path and path not in paths:
                paths.append(path)
        return result

    def extra_object_paths(self) -> dict[str, list[str]]:
        """Objects only reachable through reflogs or unreachable/dangling objects."""
        lines = self._run("rev-list", "--objects", "--reflog", check=False).splitlines()
        fsck = self._run("fsck", "--unreachable", "--no-reflogs", check=False)
        for line in fsck.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "unreachable":
                lines.append(f"{parts[2]} <dangling:{parts[1]}>")
        result: dict[str, list[str]] = {}
        for line in lines:
            if not line.strip():
                continue
            parts = line.split(" ", 1)
            sha = parts[0]
            path = parts[1] if len(parts) > 1 else ""
            paths = result.setdefault(sha, [])
            if path and path not in paths:
                paths.append(path)
        return result

    def iter_blobs(self, max_bytes: int = 2 * 1024 * 1024,
                   include_dangling: bool = False) -> Iterator[tuple[str, list[str], bytes]]:
        """Stream unique blobs once using a single `git cat-file --batch` process."""
        objects = self.object_paths()
        if include_dangling:
            for sha, paths in self.extra_object_paths().items():
                target = objects.setdefault(sha, [])
                for p in paths:
                    if p not in target:
                        target.append(p)
        if not objects:
            return
        proc = subprocess.Popen(
            ["git", "-C", self.root, "cat-file", "--batch"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            for sha, paths in objects.items():
                proc.stdin.write((sha + "\n").encode("ascii"))
                proc.stdin.flush()
                header = proc.stdout.readline().decode("ascii", "replace").strip()
                parts = header.split()
                if len(parts) < 3 or not parts[2].isdigit():
                    continue
                size = int(parts[2])
                data = proc.stdout.read(size)
                proc.stdout.read(1)  # trailing record separator
                # Always consume every object body, including commits/trees,
                # otherwise the --batch stream desynchronizes.
                if parts[1] != "blob" or size > max_bytes or len(data) != size:
                    continue
                yield sha, paths, data
        finally:
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()
            proc.wait()

    def head_content(self, path: str) -> bytes | None:
        if not self.head():
            return None
        return self._run_bytes("cat-file", "blob", f"HEAD:{path}")

    def staged_files(self) -> list[str]:
        """Paths added/copied/modified in the git index (for pre-commit scanning)."""
        out = self._run("diff", "--cached", "--name-only", "--diff-filter=ACM", "-z")
        return [p for p in out.split("\0") if p]

    def index_content(self, path: str) -> bytes | None:
        """Blob bytes currently staged in the index for `path`."""
        return self._run_bytes("show", f":{path}")

    def worktree_files(self) -> list[str]:
        out = self._run("ls-files", "--cached", "--others", "--exclude-standard", "-z")
        return [p for p in out.split("\0") if p]

    def pickaxe(self, secret: str, path: str) -> list[CommitInfo]:
        """Find commits that changed the number of occurrences of `secret` in `path`."""
        out = self._run(
            "log", "--all", "--format=%H%x09%aI%x09%an%x09%s",
            f"-S{secret}", "--", path,
        )
        commits: list[CommitInfo] = []
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t", 3)
            if len(parts) < 3:
                continue
            commits.append(CommitInfo(
                sha=parts[0], date=parts[1], author=parts[2],
                subject=parts[3] if len(parts) > 3 else "",
            ))
        return commits

    def branches_containing(self, sha: str) -> list[str]:
        out = self._run(
            "for-each-ref", "--contains", sha,
            "--format=%(refname:short)", "refs/heads", "refs/remotes",
        )
        return [line.strip() for line in out.splitlines() if line.strip()]

    def tags_containing(self, sha: str) -> list[str]:
        out = self._run(
            "for-each-ref", "--contains", sha,
            "--format=%(refname:short)", "refs/tags",
        )
        return [line.strip() for line in out.splitlines() if line.strip()]

    def commit_url(self, sha: str) -> str:
        remote = self._run("config", "--get", "remote.origin.url", check=False).strip()
        if not remote:
            return ""
        m = re.match(r"^git@([^:]+):(.+?)(?:\.git)?$", remote)
        if m:
            host, repo = m.group(1), m.group(2)
        else:
            m = re.match(r"^https?://([^/]+)/(.+?)(?:\.git)?$", remote)
            if not m:
                return ""
            host, repo = m.group(1), m.group(2)
        return f"https://{host}/{repo}/commit/{sha}"
