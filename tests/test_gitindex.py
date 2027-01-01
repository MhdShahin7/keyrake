import os
import shutil
import unittest

from keyrake import demo
from keyrake.gitindex import GitRepo
from tests import helpers


class GitIndexTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()
        self.repo = GitRepo(self.root)

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_repo_metadata(self):
        self.assertFalse(self.repo.is_shallow())
        self.assertTrue(self.repo.head())
        refs = self.repo.refs()
        self.assertIn("refs/tags/v0.1.0", refs)
        self.assertIn("refs/heads/legacy/stripe", refs)

    def test_object_and_blob_stream(self):
        objects = self.repo.object_paths()
        self.assertGreater(len(objects), 6)
        blobs = list(self.repo.iter_blobs())
        self.assertGreaterEqual(len(blobs), 4)
        seen = {sha for sha, _, _ in blobs}
        self.assertEqual(len(seen), len(blobs))  # unique blobs only
        self.assertTrue(any("app_config.py" in paths for _, paths, _ in blobs))

    def test_head_files_and_pickaxe(self):
        self.assertIsNone(self.repo.head_content("app_config.py"))  # deleted in HEAD
        self.assertIsNotNone(self.repo.head_content("config.py"))
        gh = "ghp_" + "A" * 32 + "9X2F"
        commits = self.repo.pickaxe(gh, "app_config.py")
        self.assertEqual(len(commits), 2)  # added in c1, removed in c2
        self.assertIn("v0.1.0", self.repo.tags_containing(commits[-1].sha))

    def test_staged_files_and_index_content(self):
        self.assertEqual(self.repo.staged_files(), [])
        helpers.write(self.root, "new.env", "HELLO=world\n")
        helpers.git(self.root, "add", "new.env")
        self.assertIn("new.env", self.repo.staged_files())
        self.assertEqual(self.repo.index_content("new.env"), b"HELLO=world\n")

    def test_worktree_files(self):
        files = self.repo.worktree_files()
        self.assertIn("README.md", files)
        self.assertIn("config.py", files)

    def test_empty_repo_with_untracked_secret(self):
        from keyrake import scanner
        root = helpers.make_repo()
        try:
            helpers.write(root, "untracked.env",
                          'API_KEY = "ghp_' + "A" * 32 + '9X2F"\n')
            clean, _ = scanner.scan(root, scanner.ScanOptions(fail_on="high"))
            self.assertEqual(clean.findings, [])
            self.assertEqual(clean.head, "")
            res, fail = scanner.scan(
                root, scanner.ScanOptions(fail_on="high", include_worktree=True)
            )
            self.assertEqual(len(res.findings), 1)
            self.assertTrue(fail)
        finally:
            helpers.remove_tree(root)

    def test_missing_repo(self):
        empty = os.path.join(os.environ.get("TEMP", "/tmp"), "keyrake-not-a-repo-test")
        shutil.rmtree(empty, ignore_errors=True)
        os.makedirs(empty, exist_ok=True)
        try:
            with self.assertRaises(Exception):
                GitRepo(empty)
        finally:
            shutil.rmtree(empty, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
