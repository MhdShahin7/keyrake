"""Build a deterministic demo git repository with seeded historical secrets.

Tokens are assembled at runtime so KeyRake's own source contains no valid literal
secret and dogfood scans of this repository stay clean.
"""

import os
import shutil
import subprocess
import tempfile


def _git(root: str, *args: str) -> None:
    subprocess.run(
        ["git", "-C", root, "-c", "user.name=KeyRake Demo",
         "-c", "user.email=demo@keyrake.local", *args],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )


def _write(root: str, name: str, content: str) -> None:
    with open(os.path.join(root, name), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def build_demo_repo(base_dir: str | None = None) -> str:
    """Create a temp git repo with 3 secrets spread across history, a tag and a branch."""
    root = tempfile.mkdtemp(prefix="keyrake-demo-", dir=base_dir)
    _git(root, "init", "-q", "-b", "main")

    github_token = "ghp_" + "A" * 32 + "9X2F"
    aws_key = "AKIA" + "B" * 16
    _write(root, "app_config.py", (
        '"""Legacy config committed before secrets moved to the environment."""\n'
        f'GITHUB_TOKEN = "{github_token}"\n'
        f'AWS_ACCESS_KEY_ID = "{aws_key}"\n'
    ))
    _write(root, "README.md", "# Demo repo for KeyRake\n\nContains deliberately fake historical secrets.\n")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "add application config with hardcoded credentials")
    _git(root, "tag", "v0.1.0")

    # Deleting the file in a later commit does NOT remove the blobs from history.
    _git(root, "rm", "-q", "app_config.py")
    google_key = "AIza" + "D" * 35
    _write(root, "config.py", (
        'import os\n'
        f'GOOGLE_API_KEY = "{google_key}"\n'
        'GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n'
    ))
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "remove hardcoded secrets from current tree")

    # A secret living only on an unmerged branch.
    _git(root, "checkout", "-q", "-b", "legacy/stripe")
    stripe_key = "sk_live_" + "C" * 24
    _write(root, "billing.py", f'STRIPE_KEY = "{stripe_key}"\n')
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "add legacy billing integration")
    _git(root, "checkout", "-q", "main")
    return root


def _clear_readonly(func, path, exc_info) -> None:
    """Windows git object files are read-only; clear the flag before retrying."""
    import stat
    os.chmod(path, stat.S_IWRITE)
    func(path)


def cleanup_repo(root: str) -> None:
    try:
        shutil.rmtree(root, onerror=_clear_readonly)
    except FileNotFoundError:
        pass


def write_report_bundle(result, out_dir: str, repo_root: str) -> dict[str, str]:
    """Write every report format for the seeded demo into one folder."""
    import json as _json
    from . import report
    from .sarif import render_sarif

    os.makedirs(out_dir, exist_ok=True)
    paths: dict[str, str] = {}
    for filename, fmt in (
        ("demo-console.txt", "console"),
        ("demo-report.json", "json"),
        ("demo-report.md", "md"),
        ("demo-report.html", "html"),
    ):
        target = os.path.join(out_dir, filename)
        report.write_report(result, fmt, target, no_color=True)
        paths[filename] = target

    sarif_path = os.path.join(out_dir, "demo-report.sarif")
    with open(sarif_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(_json.dumps(render_sarif(result), indent=2, ensure_ascii=False) + "\n")
    paths["demo-report.sarif"] = sarif_path

    with open(os.path.join(out_dir, "DEMO-REPO.txt"), "w", encoding="utf-8") as fh:
        fh.write(
            "Seeded demo repository (contains deliberately fake historical secrets):\n"
            + repo_root + "\n\n"
            "Inspect history with:\n"
            "  git -C \"" + repo_root + "\" log --all --oneline --decorate\n"
        )
    return paths

