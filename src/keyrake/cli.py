"""Command-line interface for KeyRake."""

import argparse
import json
import os
import sys

from . import __version__, demo, hook, report, scanner
from .gitindex import GitError, GitRepo
from .prcomment import context_from_env, format_pr_comment, post_pr_comment
from .purge import PurgeError, purge_fingerprints
from .rules import RULES, get_rule
from .verify import verify_fingerprint

FORMATS = ["console", "json", "md", "html", "sarif", "csv", "junit"]

COMPLETION = {
    "bash": """# keyrake bash completion
_keyrake() {
  local cur prev cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  cmds="scan staged demo verify purge explain init report comment-pr completion rules"
  if [ "$COMP_CWORD" -eq 1 ]; then COMPREPLY=( $(compgen -W "$cmds" -- "$cur") ); return 0; fi
  case "$prev" in
    --format) COMPREPLY=( $(compgen -W "console json md html sarif csv junit" -- "$cur") );;
    --fail-on) COMPREPLY=( $(compgen -W "critical high medium low none" -- "$cur") );;
    completion) COMPREPLY=( $(compgen -W "bash zsh powershell" -- "$cur") );;
  esac
}
complete -F _keyrake keyrake
""",
    "zsh": """# keyrake zsh completion
#compdef keyrake
_arguments '1:command:(scan staged demo verify purge explain init report comment-pr completion rules)' \\
  '*:args:'
""",
    "powershell": """# keyrake PowerShell completion
Register-ArgumentCompleter -Native -CommandName keyrake -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $cmds = 'scan','staged','demo','verify','purge','explain','init','report','comment-pr','completion','rules'
  $cmds | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
""",
}

INIT_WORKFLOW = """name: KeyRake secret scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  keyrake:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: MhdShahin7/keyrake@v1
        id: keyrake
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: keyrake.sarif
      - name: Comment on pull request
        if: github.event_name == 'pull_request'
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: keyrake comment-pr --scan keyrake.json
      - name: Enforce secret gate
        if: steps.keyrake.outputs.exit_code == '1'
        run: exit 1
"""

EXAMPLES = {
    "KR-GITHUB-TOKEN": "ghp_" + "A" * 32 + "9X2F",
    "KR-AWS-ACCESS": "AKIA" + "B" * 16,
    "KR-GOOGLE-API": "AIza" + "D" * 35,
    "KR-STRIPE": "sk_live_" + "C" * 24,
    "KR-SLACK": "xoxb-" + "1234567890-1234567890-abcdefghij",
    "KR-OPENAI": "sk-proj-" + "E" * 40,
    "KR-NPM": "npm_" + "F" * 36,
    "KR-PYPI": "pypi-" + "G" * 50,
    "KR-DISCORD-HOOK": "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrst",
    "KR-DB-URI": "postgres://appuser:example-password@db.internal:5432/app",
    "KR-JWT": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "s" * 43,
    "KR-PRIVATE-KEY": "-----BEGIN OPENSSH PRIVATE KEY-----",
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="keyrake",
                                description="Rake secrets out of git history with provenance and a purge runbook.")
    p.add_argument("--version", action="version", version=f"keyrake {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_scan(sp, staged: bool = False):
        sp.add_argument("path", nargs="?", default=".")
        sp.add_argument("--format", choices=FORMATS, default="console")
        sp.add_argument("--out", default=None)
        sp.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
        sp.add_argument("--ignore-file", default=None)
        sp.add_argument("--no-color", action="store_true")
        if not staged:
            sp.add_argument("--include-worktree", action="store_true")
            sp.add_argument("--include-dangling", action="store_true",
                            help="also scan reflogs and unreachable/dangling objects")
            sp.add_argument("--no-cache", action="store_true", help="ignore the clean-blob cache")
            sp.add_argument("--max-blob-mb", type=int, default=2)
            sp.add_argument("--entropy-base64", type=float, default=scanner.entropy.DEFAULT_BASE64_THRESHOLD)
            sp.add_argument("--entropy-hex", type=float, default=scanner.entropy.DEFAULT_HEX_THRESHOLD)
            sp.add_argument("--summary-md", default="")
            sp.add_argument("--write-expressions", action="store_true")

    add_scan(sub.add_parser("scan", help="scan a repository's full git history"))
    add_scan(sub.add_parser("staged", help="scan staged blobs only (pre-commit)"), staged=True)

    pd = sub.add_parser("demo", help="build a seeded demo repo and scan it")
    pd.add_argument("--format", choices=FORMATS, default="console")
    pd.add_argument("--out", default=None)
    pd.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high")
    pd.add_argument("--cleanup", action="store_true")
    pd.add_argument("--report-dir", default=None)

    pv = sub.add_parser("verify", help="check whether a fingerprint is still reachable in history")
    pv.add_argument("fingerprint")
    pv.add_argument("path", nargs="?", default=".")
    pv.add_argument("--include-dangling", action="store_true")
    pv.add_argument("--json", action="store_true")

    pp = sub.add_parser("purge", help="rewrite history to remove matching secrets (dry-run by default)")
    pp.add_argument("fingerprints", nargs="+")
    pp.add_argument("path", nargs="?", default=".")
    pp.add_argument("--execute", action="store_true", help="actually rewrite local history")
    pp.add_argument("--include-dangling", action="store_true")
    pp.add_argument("--json", action="store_true")

    pe = sub.add_parser("explain", help="explain a detection rule")
    pe.add_argument("rule_id")

    pi = sub.add_parser("init", help="scaffold .keyrakeignore, pre-commit hook and GitHub workflow")
    pi.add_argument("path", nargs="?", default=".")
    pi.add_argument("--force", action="store_true")

    pr = sub.add_parser("report", help="re-render a saved JSON scan report")
    pr.add_argument("scan_json")
    pr.add_argument("--format", choices=FORMATS, default="html")
    pr.add_argument("--out", default=None)

    pc = sub.add_parser("comment-pr", help="post/update the KeyRake comment on a pull request")
    pc.add_argument("--scan", required=True, help="path to keyrake.json")
    pc.add_argument("--dry-run", action="store_true")

    pco = sub.add_parser("completion", help="print shell completion script")
    pco.add_argument("shell", choices=list(COMPLETION))

    sub.add_parser("rules", help="list detection rules")
    sub.add_parser("rules-json", help="dump detection rules as JSON")
    return p


def _emit(result, fmt: str, out: str | None, no_color: bool = False) -> None:
    if fmt == "sarif":
        from .sarif import render_sarif
        content = json.dumps(render_sarif(result), indent=2, ensure_ascii=False)
    else:
        content = report.FORMATS[fmt](result)
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content + ("\n" if not content.endswith("\n") else ""))
    else:
        print(content)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        for rule in RULES:
            print(f"{rule.id:22s} {rule.severity:8s} {rule.confidence:7s} {rule.provider}")
        return 0

    if args.command == "rules-json":
        print(json.dumps([{
            "id": r.id, "provider": r.provider, "severity": r.severity,
            "confidence": r.confidence, "pattern": r.pattern.pattern,
            "rotate_url": r.rotate_url,
        } for r in RULES], indent=2))
        return 0

    if args.command == "completion":
        print(COMPLETION[args.shell])
        return 0

    if args.command == "explain":
        rule = get_rule(args.rule_id)
        if not rule:
            print(f"unknown rule: {args.rule_id}", file=sys.stderr)
            return 2
        print(f"{rule.id} — {rule.provider}")
        print(f"severity {rule.severity}, confidence {rule.confidence}")
        print(f"pattern: {rule.pattern.pattern}")
        if rule.rotate_url:
            print(f"rotate/revoke: {rule.rotate_url}")
        print("safe synthetic example (not a real credential):")
        print("  " + EXAMPLES.get(rule.id, "<provider-shaped example>"))
        print("suppress false positives with .keyrakeignore or a same-line keyrake:ignore comment.")
        return 0

    if args.command == "init":
        root = os.path.abspath(args.path)
        os.makedirs(root, exist_ok=True)
        created = []
        ignore = os.path.join(root, ".keyrakeignore")
        if not os.path.exists(ignore):
            with open(ignore, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("# KeyRake allowlist: rule:KR-..., path:tests/**, sha256:<fingerprint>\n")
            created.append(ignore)
        try:
            created.append(hook.install_hook(root, force=args.force))
        except hook.HookError as exc:
            print(f"hook: {exc}", file=sys.stderr)
        wf_dir = os.path.join(root, ".github", "workflows")
        wf = os.path.join(wf_dir, "keyrake.yml")
        if not os.path.exists(wf) or args.force:
            os.makedirs(wf_dir, exist_ok=True)
            with open(wf, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(INIT_WORKFLOW)
            created.append(wf)
        print("KeyRake init complete:")
        for p in created:
            print("  +", p)
        return 0

    if args.command == "report":
        with open(args.scan_json, encoding="utf-8") as fh:
            data = json.load(fh)
        result = report.from_dict(data)
        _emit(result, args.format, args.out)
        return 0

    if args.command == "comment-pr":
        with open(args.scan, encoding="utf-8") as fh:
            result = report.from_dict(json.load(fh))
        body = format_pr_comment(result)
        if args.dry_run:
            print(body)
            return 0
        token, api_url, repo, pr = context_from_env()
        if not (token and repo and pr):
            print("error: GITHUB_TOKEN/GITHUB_REPOSITORY/PR context missing; use --dry-run locally", file=sys.stderr)
            return 2
        try:
            action, url = post_pr_comment(token, api_url, repo, pr, body)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"PR comment {action}: {url}")
        return 0

    if args.command == "verify":
        try:
            v = verify_fingerprint(args.path, args.fingerprint, args.include_dangling)
        except (GitError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(v.to_dict(), indent=2))
        else:
            print(("CLEAN: fingerprint not reachable in history" if v.clean
                   else f"STILL PRESENT in {len(v.blobs)} blob(s): {v.blobs}"))
        return 0 if v.clean else 1

    if args.command == "purge":
        try:
            pr = purge_fingerprints(
                args.path, args.fingerprints, execute=args.execute,
                include_dangling=args.include_dangling,
            )
        except (GitError, PurgeError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(pr.to_dict(), indent=2))
        else:
            mode = "EXECUTED" if pr.executed else "DRY RUN"
            print(f"KeyRake purge ({mode})")
            for m in pr.planned:
                print(f"  {m['rule_id']} {m['masked']} in {m['path']} ({m['fingerprint'][:12]})")
            for note in pr.notes:
                print("  -", note)
            if pr.executed:
                for v in pr.verifications:
                    print(f"  verify {v['fingerprint'][:12]}: {'clean' if v['clean'] else 'STILL PRESENT'}")
        if pr.executed and not pr.clean:
            return 1
        return 0

    cleanup = False
    demo_root = None
    try:
        if args.command == "demo":
            demo_root = demo.build_demo_repo()
            cleanup = args.cleanup
            path = demo_root
            opts = scanner.ScanOptions(fail_on=args.fail_on, ignore_file=None)
            print(f"Demo repo: {demo_root}")
            print(f"Inspect:   git -C \"{demo_root}\" log --all --oneline --decorate")
        elif args.command == "staged":
            opts = scanner.ScanOptions(fail_on=args.fail_on, ignore_file=args.ignore_file)
            result, should_fail = scanner.scan_staged(args.path, opts)
            _emit(result, args.format, args.out, no_color=args.no_color)
            return 1 if should_fail else 0
        else:
            path = args.path
            opts = scanner.ScanOptions(
                fail_on=args.fail_on,
                ignore_file=args.ignore_file,
                include_worktree=args.include_worktree,
                include_dangling=args.include_dangling,
                use_cache=not args.no_cache,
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
    except (GitError, PurgeError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if cleanup and demo_root:
            demo.cleanup_repo(demo_root)
