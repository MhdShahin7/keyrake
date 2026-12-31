"""Provider secret signatures used by KeyRake.

Each rule names the exact secret substring (via ``group``) so provenance pickaxe
and masked reporting operate on the credential itself, not the whole line.
"""

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Rule:
    id: str
    provider: str
    severity: str          # critical | high | medium | low
    confidence: str        # high | medium | low
    pattern: re.Pattern
    group: int = 0
    rotate_url: str = ""


RULES: tuple[Rule, ...] = (
    Rule(
        "KR-GITHUB-TOKEN", "GitHub", "critical", "high",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
        rotate_url="https://github.com/settings/tokens",
    ),
    Rule(
        "KR-GITHUB-FINE", "GitHub fine-grained PAT", "critical", "high",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
        rotate_url="https://github.com/settings/personal-access-tokens",
    ),
    Rule(
        "KR-AWS-ACCESS", "AWS access key ID", "critical", "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        rotate_url="https://console.aws.amazon.com/iam/home#/security_credentials",
    ),
    Rule(
        "KR-GOOGLE-API", "Google API key", "critical", "high",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        rotate_url="https://console.cloud.google.com/apis/credentials",
    ),
    Rule(
        "KR-STRIPE", "Stripe live key", "critical", "high",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b"),
        rotate_url="https://dashboard.stripe.com/apikeys",
    ),
    Rule(
        "KR-SLACK", "Slack token", "high", "high",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        rotate_url="https://api.slack.com/apps",
    ),
    Rule(
        "KR-OPENAI", "OpenAI API key", "critical", "high",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
        rotate_url="https://platform.openai.com/api-keys",
    ),
    Rule(
        "KR-SENDGRID", "SendGrid API key", "high", "high",
        re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
        rotate_url="https://app.sendgrid.com/settings/api_keys",
    ),
    Rule(
        "KR-NPM", "npm token", "high", "high",
        re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        rotate_url="https://www.npmjs.com/settings/tokens",
    ),
    Rule(
        "KR-PYPI", "PyPI token", "high", "high",
        re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}\b"),
        rotate_url="https://pypi.org/manage/account/token/",
    ),
    Rule(
        "KR-PRIVATE-KEY", "PEM private key", "critical", "high",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    Rule(
        "KR-JWT", "JSON Web Token", "medium", "medium",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    Rule(
        "KR-DISCORD-HOOK", "Discord webhook", "high", "high",
        re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}"),
        rotate_url="https://discord.com/developers/applications",
    ),
    Rule(
        "KR-DB-URI", "Database password in URI", "high", "high",
        re.compile(
            r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://"
            r"[^:/\s]+:([^@\s]{6,})@",
            re.IGNORECASE,
        ),
        group=1,
    ),
    Rule(
        "KR-GENERIC-ASSIGN", "Assigned secret value", "high", "medium",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd|auth[_-]?token)\b"
            r"[\"'\s:=]{1,6}([A-Za-z0-9/+\-_=]{16,})",
        ),
        group=1,
    ),
)

# Documented example keys that must never be reported as leaks.
DOC_EXAMPLES = frozenset({
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "sk_live_EXAMPLE_PLACEHOLDER",
})


def get_rule(rule_id: str) -> Rule | None:
    for rule in RULES:
        if rule.id == rule_id:
            return rule
    return None
