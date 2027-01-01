import contextlib
import io
import json
import os
import tempfile
import unittest

from keyrake import cli, demo, report, scanner


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()
        self.result, _ = scanner.scan(self.root, scanner.ScanOptions(use_cache=False))

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_csv_and_junit(self):
        csv_text = report.render_csv(self.result)
        self.assertIn("risk,rule,provider", csv_text)
        self.assertEqual(csv_text.count("\n"), 4)  # header + 4 rows
        junit = report.render_junit(self.result)
        self.assertIn('<testsuite name="KeyRake" tests="4" failures="4"', junit)
        self.assertIn("<failure", junit)

    def test_from_dict_roundtrip(self):
        restored = report.from_dict(self.result.to_dict())
        self.assertEqual(len(restored.findings), 4)
        self.assertEqual(restored.findings[0].trail.risk,
                         self.result.findings[0].trail.risk)

    def test_report_cli_re_renders_json(self):
        tmp = tempfile.mkdtemp(prefix="kr-report-")
        scan_json = os.path.join(tmp, "scan.json")
        out_html = os.path.join(tmp, "out.html")
        with open(scan_json, "w", encoding="utf-8") as fh:
            json.dump(self.result.to_dict(), fh)
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["report", scan_json, "--format", "html", "--out", out_html])
        self.assertEqual(code, 0)
        self.assertIn("Exposure map", open(out_html, encoding="utf-8").read())

    def test_explain_and_rules_json(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["explain", "KR-GITHUB-TOKEN"])
        self.assertEqual(code, 0)
        self.assertIn("ghp_", buf.getvalue())
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            code = cli.main(["rules-json"])
        self.assertEqual(code, 0)
        rules = json.loads(buf2.getvalue())
        self.assertGreaterEqual(len(rules), 15)

    def test_completion(self):
        for shell in ("bash", "zsh", "powershell"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli.main(["completion", shell])
            self.assertEqual(code, 0)
            self.assertGreater(len(buf.getvalue()), 40)

    def test_init_scaffolds(self):
        import subprocess
        tmp = tempfile.mkdtemp(prefix="kr-init-")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp, check=True)
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["init", tmp])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(tmp, ".keyrakeignore")))
        self.assertTrue(os.path.isfile(os.path.join(tmp, ".git", "hooks", "pre-commit")))
        self.assertTrue(os.path.isfile(os.path.join(tmp, ".github", "workflows", "keyrake.yml")))


if __name__ == "__main__":
    unittest.main()
