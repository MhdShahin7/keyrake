import unittest

from keyrake.detect import IgnoreSpec, detect_content, mask
from keyrake.rules import RULES, get_rule


class RuleTests(unittest.TestCase):
    def test_known_signatures_match_and_mask(self):
        cases = [
            ("KR-GITHUB-TOKEN", "ghp_" + "A" * 32 + "9X2F"),
            ("KR-AWS-ACCESS", "AKIA" + "B" * 16),
            ("KR-GOOGLE-API", "AIza" + "C" * 35),
            ("KR-STRIPE", "sk_live_" + "D" * 24),
            ("KR-SENDGRID", "SG." + "E" * 22 + "." + "F" * 43),
            ("KR-NPM", "npm_" + "G" * 36),
            ("KR-OPENAI", "sk-proj-" + "H" * 40),
            ("KR-PRIVATE-KEY", "-----BEGIN OPENSSH PRIVATE KEY-----"),
        ]
        for rule_id, value in cases:
            with self.subTest(rule=rule_id):
                findings = detect_content(f'TOKEN = "{value}"\n', "test.py")
                self.assertTrue(any(f.rule_id == rule_id for f in findings))
                hit = next(f for f in findings if f.rule_id == rule_id)
                self.assertNotIn(value, hit.masked)
                self.assertEqual(len(hit.fingerprint), 64)

    def test_doc_examples_and_placeholders_suppressed(self):
        samples = [
            'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
            'TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
            'API_KEY = "${GITHUB_TOKEN}"',
            'SECRET = "process.env.MY_SECRET"',
            'PASSWORD = "changeme-changeme-changeme"',
        ]
        for line in samples:
            with self.subTest(line=line):
                self.assertEqual(detect_content(line + "\n", "cfg.py"), [])

    def test_entropy_does_not_fire_on_prose(self):
        text = 'The quick brown fox jumps over the lazy dog near the river bank.\n'
        self.assertEqual(detect_content(text, "notes.txt"), [])

    def test_high_entropy_with_context_fires(self):
        token = "Q7w9Lm2Pv5Nx8Zr4Tk6Hb3Jf1Ws0Yc9De2"
        findings = detect_content(f'DATA = "{token}"  # auth token\n', "cfg.py")
        self.assertTrue(any(f.rule_id == "KR-ENTROPY" for f in findings))

    def test_inline_and_file_ignore(self):
        token = "ghp_" + "A" * 32 + "9X2F"
        self.assertEqual(detect_content(f'TOKEN = "{token}"  # keyrake:ignore\n', "cfg.py"), [])
        spec = IgnoreSpec(rules={"KR-GITHUB-TOKEN"})
        self.assertEqual(detect_content(f'TOKEN = "{token}"\n', "cfg.py", spec), [])
        spec = IgnoreSpec(paths=["tests/fixtures/*"])
        self.assertEqual(detect_content(f'TOKEN = "{token}"\n', "tests/fixtures/a.py", spec), [])
        findings = detect_content(f'TOKEN = "{token}"\n', "cfg.py", spec)
        self.assertEqual(len(findings), 1)
        spec = IgnoreSpec(fingerprints={findings[0].fingerprint})
        self.assertEqual(detect_content(f'TOKEN = "{token}"\n', "cfg.py", spec), [])

    def test_labeled_sha256_fingerprint_not_flagged(self):
        fp = "a" * 64
        line = f'<dt>sha256</dt><dd>{fp}</dd>'
        self.assertEqual(detect_content(line + "\n", "report.html"), [])
        line2 = f'"fingerprint": "{fp}"'
        self.assertEqual(detect_content(line2 + "\n", "scan.json"), [])

    def test_rule_table_and_mask(self):
        self.assertGreaterEqual(len(RULES), 14)
        self.assertIsNotNone(get_rule("KR-GITHUB-TOKEN"))
        self.assertIsNone(get_rule("KR-DOES-NOT-EXIST"))
        self.assertTrue(mask("ghp_" + "A" * 32 + "9X2F").startswith("ghp_"))
        self.assertTrue(mask("ghp_" + "A" * 32 + "9X2F").endswith("9X2F"))


if __name__ == "__main__":
    unittest.main()
