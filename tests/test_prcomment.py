import json
import unittest

from keyrake import demo, report, scanner
from keyrake.prcomment import MARKER, format_pr_comment


class PrCommentTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()
        result, _ = scanner.scan(self.root, scanner.ScanOptions(use_cache=False))
        self.result = result

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_comment_body(self):
        body = format_pr_comment(self.result)
        self.assertIn(MARKER, body)
        self.assertIn("KeyRake secret scan", body)
        self.assertIn("KR-GITHUB-TOKEN", body)
        for secret in ("ghp_" + "A" * 32 + "9X2F", "AKIA" + "B" * 16,
                       "sk_live_" + "C" * 24, "AIza" + "D" * 35):
            self.assertNotIn(secret, body)

    def test_clean_result_comment(self):
        clean = report.ScanResult(repo_root=".", head="", scanned_objects=0,
                                  scanned_blobs=0, duration_s=0.0)
        body = format_pr_comment(clean)
        self.assertIn("No secrets found", body)

    def test_json_roundtrip_for_comment(self):
        data = self.result.to_dict()
        restored = report.from_dict(data)
        self.assertEqual(len(restored.findings), 4)
        body = format_pr_comment(restored)
        self.assertIn("4 finding(s)", body)
        json.dumps(data)


if __name__ == "__main__":
    unittest.main()
