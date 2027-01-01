"""Shared helpers for building throwaway git repositories in tests."""

import os
import shutil
import stat
import subprocess
import tempfile


def remove_tree(path: str) -> None:
    """Delete a temp git repo, clearing Windows read-only object files."""
    def _onerror(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    try:
        shutil.rmtree(path, onerror=_onerror)
    except FileNotFoundError:
        pass


def git(root: str, *args: str) -> None:
    subprocess.run(
        ["git", "-C", root, "-c", "user.name=KeyRake Test",
         "-c", "user.email=test@keyrake.local", *args],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )


def make_repo() -> str:
    root = tempfile.mkdtemp(prefix="keyrake-test-")
    git(root, "init", "-q", "-b", "main")
    return root


def write(root: str, name: str, content: str) -> None:
    full = os.path.join(root, name)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def commit(root: str, message: str) -> str:
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", message)
    return subprocess.run(
        ["git", "-C", root, "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
