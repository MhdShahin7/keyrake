import json
import os
import shutil
import unittest

from keyrake import demo, scanner
from keyrake.purge import purge_fingerprints
from keyrake.verify import verify_fingerprint


class VerifyPurgeTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()
        result, _ = scanner.scan(self.root, scanner.ScanOptions(use_cache=False))
        self.fps = {item.finding.rule_id: item.finding.fingerprint for item in result.findings}
        self.gh = self.fps["KR-GITHUB-TOKEN"]
        self.stripe = self.fps["KR-STRIPE"]

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_verify_finds_and_clears(self):
        found = verify_fingerprint(self.root, self.gh[:12])
        self.assertFalse(found.clean)
        self.assertGreaterEqual(len(found.blobs), 1)
        clean = verify_fingerprint(self.root, "0" * 16)
        self.assertTrue(clean.clean)
        with self.assertRaises(ValueError):
            verify_fingerprint(self.root, "abc")

    def test_purge_dry_run_does_not_modify(self):
        before = scanner.scan(self.root, scanner.ScanOptions(use_cache=False))[0].findings
        pr = purge_fingerprints(self.root, [self.gh[:12]], execute=False)
        self.assertFalse(pr.executed)
        self.assertEqual(len(pr.planned), 1)
        self.assertTrue(any("DRY RUN" in n for n in pr.notes))
        after = scanner.scan(self.root, scanner.ScanOptions(use_cache=False))[0].findings
        self.assertEqual(len(before), len(after))

    @unittest.skipUnless(shutil.which("git-filter-repo"), "git-filter-repo not installed")
    def test_purge_execute_removes_target_and_keeps_other(self):
        pr = purge_fingerprints(self.root, [self.gh[:12]], execute=True)
        self.assertTrue(pr.executed)
        self.assertTrue(pr.clean)
        self.assertTrue(os.path.isfile(pr.backup_path))
        self.assertTrue(all(v["clean"] for v in pr.verifications))
        # Other secret remains.
        stripe = verify_fingerprint(self.root, self.stripe[:12])
        self.assertFalse(stripe.clean)
        # JSON shape is serialisable.
        json.dumps(pr.to_dict())


if __name__ == "__main__":
    unittest.main()
