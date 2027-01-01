import os
import shutil
import tempfile
import unittest

from keyrake import demo, remediate, scanner


class RemediationTests(unittest.TestCase):
    def setUp(self):
        self.repo_root = demo.build_demo_repo()
        self.result, _ = scanner.scan(
            self.repo_root, scanner.ScanOptions(fail_on="none", ignore_file=None)
        )

    def tearDown(self):
        demo.cleanup_repo(self.repo_root)

    def test_runbook_order_and_commands(self):
        item = self.result.findings[0]
        steps = remediate.runbook(item)
        self.assertGreaterEqual(len(steps), 6)
        self.assertIn("ROTATE FIRST", steps[0])
        self.assertIn("git filter-repo", "\n".join(steps))
        self.assertIn(item.finding.path, "\n".join(steps))

    def test_write_expressions_autogitignores(self):
        tmp = tempfile.mkdtemp(prefix="keyrake-expr-")
        cwd = os.getcwd()
        try:
            os.chdir(tmp)
            path = remediate.write_expressions(self.result.findings, os.path.join(tmp, ".keyrake"))
            self.assertTrue(os.path.isfile(path))
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
            self.assertEqual(body.count("literal:"), len(self.result.findings))
            with open(".gitignore", encoding="utf-8") as fh:
                self.assertIn(".keyrake/", fh.read())
        finally:
            os.chdir(cwd)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
