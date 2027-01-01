import json
import unittest

from keyrake import demo, report, scanner


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()
        self.result, _ = scanner.scan(
            self.root, scanner.ScanOptions(fail_on="none", ignore_file=None)
        )
        self.secrets = [
            "ghp_" + "A" * 32 + "9X2F",
            "AKIA" + "B" * 16,
            "sk_live_" + "C" * 24,
            "AIza" + "D" * 35,
        ]

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_no_raw_secret_in_any_renderer(self):
        outputs = [
            report.render_console(self.result, no_color=True),
            report.render_json(self.result),
            report.render_markdown(self.result),
            report.render_html(self.result),
        ]
        for out in outputs:
            for secret in self.secrets:
                self.assertNotIn(secret, out)
        for item in self.result.findings:
            self.assertIn(item.finding.masked, outputs[0])
            self.assertIn(item.finding.masked, outputs[2])

    def test_json_schema(self):
        data = json.loads(report.render_json(self.result))
        self.assertEqual(data["schema"], "keyrake.scan/1")
        self.assertEqual(len(data["findings"]), 4)
        for f in data["findings"]:
            self.assertEqual(set(f) & {"value"}, set())
            self.assertIn("fingerprint", f)
            self.assertIn("risk", f)
            self.assertIn("in_head", f)
            self.assertIn("branches", f)
            self.assertIn("tags", f)

    def test_html_structure(self):
        markup = report.render_html(self.result)
        self.assertIn("<!doctype html>", markup)
        self.assertIn("Exposure map", markup)
        self.assertIn('<details class="finding">', markup)
        self.assertIn("git filter-repo", markup)


if __name__ == "__main__":
    unittest.main()
