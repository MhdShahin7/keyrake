"""Install/uninstall the pre-commit hook that runs `keyrake staged`."""

import os
import stat

MARKER = "# Installed by KeyRake"


class HookError(RuntimeError):
    pass


def hook_path(repo_root: str) -> str:
    git_dir = os.path.join(repo_root, ".git")
    if not os.path.isdir(git_dir):
        raise HookError(f"not a git repository: {repo_root}")
    return os.path.join(git_dir, "hooks", "pre-commit")


def install_hook(repo_root: str, fail_on: str = "high", force: bool = False) -> str:
    target = hook_path(repo_root)
    if os.path.exists(target) and not force:
        raise HookError("pre-commit hook already exists (use --force to replace it)")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    script = (
        "#!/bin/sh\n"
        f"{MARKER} — scans staged blobs before the commit is created.\n"
        f"keyrake staged --fail-on {fail_on} --format console\n"
    )
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(script)
    os.chmod(target, os.stat(target).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return target


def uninstall_hook(repo_root: str) -> str:
    target = hook_path(repo_root)
    if not os.path.isfile(target):
        raise HookError("no pre-commit hook installed")
    with open(target, encoding="utf-8", errors="replace") as fh:
        if MARKER not in fh.read():
            raise HookError("existing pre-commit hook was not installed by KeyRake")
    os.remove(target)
    return target
