"""SARIF 2.1.0 exporter for GitHub code scanning integration."""

from . import __version__
from .report import ScanResult
from .rules import get_rule

LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}


def render_sarif(result: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for item in result.findings:
        f, t = item.finding, item.trail
        rule = get_rule(f.rule_id)
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.provider,
                "shortDescription": {"text": f"{f.provider} credential exposure"},
                "helpUri": rule.rotate_url if rule and rule.rotate_url else "",
                "properties": {"security-severity": str(min(9.9, t.score / 10.0))},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": LEVEL.get(t.risk, "note"),
            "message": {
                "text": (
                    f"{f.provider} secret {f.masked} in {f.path}:{f.line} "
                    f"({t.risk}, {len(t.commits)} commit(s), in_head={t.in_head})"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path.replace("\\", "/")},
                    "region": {"startLine": max(1, f.line)},
                }
            }],
            "partialFingerprints": {"keyrake/sha256": f.fingerprint},
            "properties": {
                "risk": t.risk, "score": t.score, "in_head": t.in_head,
                "introduced_commit": t.introduced.sha if t.introduced else "",
                "branches": t.branches, "tags": t.tags,
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "KeyRake",
                    "version": __version__,
                    "informationUri": "https://github.com/MhdShahin7/keyrake",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "properties": {
                "repo_root": result.repo_root,
                "scanned_blobs": result.scanned_blobs,
                "shallow": result.shallow,
            },
        }],
    }
