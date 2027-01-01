"""Command-line interface for KeyRake."""

import argparse
import sys

from . import __version__, demo, hook, report, scanner
from .gitindex import GitError
from .rules import RULES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keyrake",
        description="Rake secrets out of git history with provenance and a purge runbook.",
    )
    parser.add_argument("--version", action="version", version=f"keyrake {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a repository's full git history")
    p_scan.add_argument("path", nargs="?", default=".", help="path inside the repository (default: .)")
    p_scan.add_argument("--format", choices=["console", "json", "md", "html", "sarif"], default="console")
    p_scan.add_argument("--out", default=None, help="write the report to this file instead of stdout")
    p_scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
    p_scan.add_argument("--ignore-file", default=None, help="allowlist file (default: <repo>/.keyrakeignore)")
    p_scan.add_argument("--include-worktree", action="store_true", help="also scan current working tree files")
    p_scan.add_argument("--max-blob-mb", type=int, default=2, help="skip blobs larger than this (default: 2)")
    p_scan.add_argument("--entropy-base64", type=float, default=scanner.entropy.DEFAULT_BASE64_THRESHOLD)
    p_scan.add_argument("--entropy-hex", type=float, default=scanner.entropy.DEFAULT_HEX_THRESHOLD)
    p_scan.add_argument("--no-color", action="store_true")
    p_scan.add_argument("--summary-md", default="", help="also write a Markdown summary to this path")
    p_scan.add_argument("--write-expressions", action="store_true",
                        help="write local git-filter-repo replacement expressions (contains raw secrets)")

    p_demo = sub.add_parser("demo", help="build a seeded demo repo and scan it")
    p_demo.add_argument("--format", choices=["console", "json", "md", "html", "sarif"], default="console")
    p_demo.add_argument("--out", default=None)
    p_demo.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
    p_demo.add_argument("--cleanup", action="store_true", help="delete the temp demo repo after scanning")
    p_demo.add_argument("--report-dir", default=None,
                        help="write console/json/md/html/sarif demo reports + DEMO-REPO.txt into this folder")

    p_staged = sub.add_parser("staged", help="scan only staged blobs (pre-commit mode)")
    p_staged.add_argument("path", nargs="?", default=".")
    p_staged.add_argument("--format", choices=["console", "json", "md", "html", "sarif"], default="console")
    p_staged.add_argument("--out", default=None)
    p_staged.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
    p_staged.add_argument("--ignore-file", default=None)
    p_staged.add_argument("--no-color", action="store_true")

    p_hook = sub.add_parser("install-hook", help="install or remove the pre-commit hook")
    p_hook.add_argument("path", nargs="?", default=".")
    p_hook.add_argument("--uninstall", action="store_true")
    p_hook.add_argument("--force", action="store_true", help="replace an existing pre-commit hook")
    p_hook.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default="high")

    sub.add_parser("rules", help="list detection rules")
    return parser


def _emit(result, fmt: str, out: str | None, no_color: bool = False) -> None:
    if fmt == "sarif":
        import json as _json
        from .sarif import render_sarif
        content = _json.dumps(render_sarif(result), indent=2, ensure_ascii=False)
        if out:
            with open(out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content + "\n")
        else:
            print(content)
    else:
        report.write_report(result, fmt, out, no_color=no_color)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        for rule in RULES:
            print(f"{rule.id:22s} {rule.severity:8s} {rule.confidence:7s} {rule.provider}")
        return 0

    if args.command == "install-hook":
        try:
            from .gitindex import GitRepo
            repo = GitRepo(args.path)
            target = (hook.uninstall_hook(repo.root) if args.uninstall
                      else hook.install_hook(repo.root, args.fail_on, args.force))
        except (GitError, hook.HookError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"{'Removed' if args.uninstall else 'Installed'} {target}")
        return 0

    if args.command == "staged":
        try:
            result, should_fail = scanner.scan_staged(args.path, scanner.ScanOptions(
                fail_on=args.fail_on, ignore_file=args.ignore_file,
            ))
        except (GitError, OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        _emit(result, args.format, args.out, no_color=args.no_color)
        return 1 if should_fail else 0

    cleanup = False
    demo_root = None
    try:
        if args.command == "demo":
            demo_root = demo.build_demo_repo()
            cleanup = args.cleanup
            path = demo_root
            opts = scanner.ScanOptions(
                fail_on=args.fail_on, ignore_file=None,
                entropy_base64_threshold=scanner.entropy.DEFAULT_BASE64_THRESHOLD,
                entropy_hex_threshold=scanner.entropy.DEFAULT_HEX_THRESHOLD,
            )
            print(f"Demo repo: {demo_root}")
            print(f"Inspect:   git -C \"{demo_root}\" log --all --oneline --decorate")
        else:
            path = args.path
            opts = scanner.ScanOptions(
                fail_on=args.fail_on,
                include_worktree=args.include_worktree,
                max_blob_mb=args.max_blob_mb,
                entropy_base64_threshold=args.entropy_base64,
                entropy_hex_threshold=args.entropy_hex,
                summary_md=args.summary_md,
                write_expressions=args.write_expressions,
            )

        result, should_fail = scanner.scan(path, opts)
        if args.command == "demo" and args.report_dir:
            written = demo.write_report_bundle(result, args.report_dir, demo_root)
            print("Demo report bundle:")
            for filename, target in written.items():
                print(f"  {filename:20s} {target}")
        _emit(result, args.format, args.out, no_color=getattr(args, "no_color", False))
        return 1 if should_fail else 0
    except (GitError, hook.HookError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if cleanup and demo_root:
            demo.cleanup_repo(demo_root)
