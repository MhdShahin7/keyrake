import os
import subprocess
import unittest

from keyrake import hook, scanner
from tests import helpers


class HookTests(unittest.TestCase):
    def setUp(self):
        self.root = helpers.make_repo()
        helpers.write(self.root, "README.md", "# hook test\n")
        helpers.commit(self.root, "initial")

    def tearDown(self):
        helpers.remove_tree(self.root)

    def test_install_and_uninstall(self):
        path = hook.install_hook(self.root, fail_on="high")
        self.assertTrue(os.path.isfile(path))
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("keyrake staged --fail-on high", body)
        with self.assertRaises(hook.HookError):
            hook.install_hook(self.root)
        self.assertTrue(os.path.isfile(hook.install_hook(self.root, force=True)))
        hook.uninstall_hook(self.root)
        self.assertFalse(os.path.exists(path))

    def test_staged_scan_detects_only_index_blobs(self):
        token = "ghp_" + "A" * 32 + "9X2F"
        helpers.write(self.root, "leak.py", f'TOKEN = "{token}"\n')
        result, fail = scanner.scan_staged(self.root)
        self.assertEqual(result.scanned_blobs, 0)  # untracked, not staged yet
        self.assertFalse(fail)
        helpers.git(self.root, "add", "leak.py")
        result, fail = scanner.scan_staged(self.root)
        self.assertEqual(result.scanned_blobs, 1)
        self.assertTrue(fail)
        self.assertEqual(result.findings[0].finding.rule_id, "KR-GITHUB-TOKEN")

    def test_pre_commit_hook_blocks_bad_commit(self):
        hook.install_hook(self.root, fail_on="high")
        helpers.write(self.root, "leak.py", 'KEY = "AIza' + "D" * 35 + '"\n')
        helpers.git(self.root, "add", "leak.py")
        proc = subprocess.run(
            ["git", "-C", self.root, "-c", "user.name=KeyRake Test",
             "-c", "user.email=test@keyrake.local", "commit", "-m", "bad commit"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("KR-GOOGLE-API", proc.stdout + proc.stderr)

        helpers.git(self.root, "rm", "-q", "--cached", "leak.py")
        os.remove(os.path.join(self.root, "leak.py"))
        helpers.write(self.root, "safe.py", 'import os\nTOKEN = os.environ["TOKEN"]\n')
        helpers.commit(self.root, "clean commit")
        self.assertEqual(subprocess.run(
            ["git", "-C", self.root, "rev-parse", "--verify", "HEAD"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ).returncode, 0)


if __name__ == "__main__":
    unittest.main()
