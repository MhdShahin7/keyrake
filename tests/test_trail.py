import unittest

from keyrake import demo, scanner
from keyrake.trail import RISK_ORDER


class TrailTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()
        self.result, self.should_fail = scanner.scan(
            self.root, scanner.ScanOptions(fail_on="high", ignore_file=None)
        )

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_three_findings_discovered(self):
        ids = {item.finding.rule_id for item in self.result.findings}
        self.assertEqual(ids, {"KR-GITHUB-TOKEN", "KR-AWS-ACCESS", "KR-STRIPE", "KR-GOOGLE-API"})
        self.assertTrue(self.should_fail)
        self.assertFalse(self.result.shallow)

    def test_provenance_and_blast_radius(self):
        by_id = {item.finding.rule_id: item for item in self.result.findings}
        google = by_id["KR-GOOGLE-API"]
        self.assertTrue(google.trail.in_head)
        self.assertEqual(google.trail.risk, "Critical")
        self.assertGreaterEqual(google.trail.score, 75)

        gh = by_id["KR-GITHUB-TOKEN"]
        self.assertEqual(len(gh.trail.commits), 2)
        self.assertIn("v0.1.0", gh.trail.tags)
        self.assertFalse(gh.trail.in_head)
        self.assertTrue(gh.trail.introduced is not None)
        self.assertTrue(gh.trail.commit_url.startswith("https://") or gh.trail.commit_url == "")

        stripe = by_id["KR-STRIPE"]
        self.assertIn("legacy/stripe", stripe.trail.branches)
        self.assertEqual(len(stripe.trail.commits), 1)
        self.assertFalse(stripe.trail.in_head)

    def test_ordered_by_risk_score(self):
        scores = [item.trail.score for item in self.result.findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        risks = [RISK_ORDER[item.trail.risk] for item in self.result.findings]
        self.assertEqual(risks, sorted(risks, reverse=True))


if __name__ == "__main__":
    unittest.main()
