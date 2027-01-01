import json
import os
import tempfile
import unittest

from keyrake import demo, scanner
from keyrake.cache import FindingCache, CACHE_VERSION


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_second_scan_uses_clean_blob_cache(self):
        cache_file = os.path.join(self.root, ".keyrake", "cache.json")
        r1, _ = scanner.scan(self.root, scanner.ScanOptions(use_cache=True))
        self.assertEqual(len(r1.findings), 4)
        self.assertTrue(os.path.isfile(cache_file))
        data = json.load(open(cache_file, encoding="utf-8"))
        self.assertEqual(data["version"], CACHE_VERSION)
        self.assertGreater(len(data["clean_blobs"]), 0)

        r2, _ = scanner.scan(self.root, scanner.ScanOptions(use_cache=True))
        self.assertEqual(len(r2.findings), 4)  # secret blobs are never cached clean
        self.assertGreater(r2.cache_hits, 0)

    def test_corrupt_or_old_cache_ignored(self):
        folder = tempfile.mkdtemp(prefix="kr-cache-")
        path = os.path.join(folder, "cache.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"version": "old", "clean_blobs": ["x"]}, fh)
        c = FindingCache(path)
        self.assertEqual(c.clean_blobs, set())
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        c2 = FindingCache(path)
        self.assertEqual(c2.clean_blobs, set())

    def test_disabled_cache(self):
        c = FindingCache(None)
        self.assertFalse(c.enabled)
        c.mark_clean("abc")
        c.save()  # no-op
        self.assertFalse(c.is_clean("abc"))


if __name__ == "__main__":
    unittest.main()
