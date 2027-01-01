import unittest

from keyrake import scanner
from tests import helpers


class DanglingTests(unittest.TestCase):
    def setUp(self):
        self.root = helpers.make_repo()
        helpers.write(self.root, "clean.py", "print('hello')\n")
        helpers.commit(self.root, "initial clean commit")
        helpers.write(self.root, "leak.env", 'TOKEN = "ghp_' + "Z" * 32 + '9X2F"\n')
        helpers.commit(self.root, "commit with secret")
        # Remove the secret commit from the branch; it survives in the reflog.
        helpers.git(self.root, "reset", "--hard", "HEAD~1")

    def tearDown(self):
        helpers.remove_tree(self.root)

    def test_normal_scan_misses_reset_commit(self):
        result, _ = scanner.scan(self.root, scanner.ScanOptions(use_cache=False))
        self.assertEqual(result.findings, [])

    def test_dangling_scan_finds_reflog_secret(self):
        result, fail = scanner.scan(
            self.root, scanner.ScanOptions(use_cache=False, include_dangling=True)
        )
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(fail)
        self.assertTrue(result.dangling)
        self.assertEqual(result.findings[0].finding.rule_id, "KR-GITHUB-TOKEN")


if __name__ == "__main__":
    unittest.main()
