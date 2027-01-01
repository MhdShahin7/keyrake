import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from keyrake import cli
from tests import helpers


class CliTests(unittest.TestCase):
    def test_rules_command(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("KR-GITHUB-TOKEN", out.getvalue())

    def test_demo_command_json_and_cleanup(self):
        out_path = os.path.join(tempfile.gettempdir(), "keyrake-cli-test.json")
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["demo", "--format", "json", "--out", out_path])
        self.assertEqual(code, 1)  # demo has High+ findings
        with open(out_path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(len(data["findings"]), 3)
        os.remove(out_path)

    def test_demo_report_bundle(self):
        out_dir = tempfile.mkdtemp(prefix="keyrake-bundle-")
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["demo", "--cleanup", "--report-dir", out_dir,
                                 "--format", "json", "--out", os.path.join(out_dir, "chosen.json")])
            self.assertEqual(code, 1)
            for name in ("demo-console.txt", "demo-report.json", "demo-report.md",
                         "demo-report.html", "demo-report.sarif", "DEMO-REPO.txt", "chosen.json"):
                self.assertTrue(os.path.isfile(os.path.join(out_dir, name)), name)
            with open(os.path.join(out_dir, "demo-report.sarif"), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["version"], "2.1.0")
        finally:
            shutil.rmtree(out_dir, ignore_errors=True)

    def test_clean_repo_passes(self):
        root = helpers.make_repo()
        try:
            helpers.write(root, "app.py", 'import os\nTOKEN = os.environ["TOKEN"]\n')
            helpers.commit(root, "clean code")
            with contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["scan", root, "--fail-on", "critical"])
            self.assertEqual(code, 0)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_non_git_path_errors(self):
        empty = tempfile.mkdtemp(prefix="keyrake-nonrepo-")
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = cli.main(["scan", empty])
            self.assertEqual(code, 2)
        finally:
            shutil.rmtree(empty, ignore_errors=True)

    def test_fail_on_gate(self):
        from keyrake import demo, scanner
        root = demo.build_demo_repo()
        try:
            _, fail_critical = scanner.scan(root, scanner.ScanOptions(fail_on="critical", ignore_file=None))
            # Demo findings are Critical (GitHub/AWS) and High (Stripe) or similar; check threshold logic.
            result, _ = scanner.scan(root, scanner.ScanOptions(fail_on="none", ignore_file=None))
            expected = scanner.should_fail(result, "critical")
            self.assertEqual(fail_critical, expected)
            self.assertFalse(scanner.should_fail(result, "none"))
        finally:
            demo.cleanup_repo(root)


if __name__ == "__main__":
    unittest.main()
