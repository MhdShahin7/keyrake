import json
import unittest

from keyrake import demo, scanner
from keyrake.sarif import render_sarif


class SarifTests(unittest.TestCase):
    def setUp(self):
        self.root = demo.build_demo_repo()
        self.result, _ = scanner.scan(
            self.root, scanner.ScanOptions(fail_on="none", ignore_file=None)
        )

    def tearDown(self):
        demo.cleanup_repo(self.root)

    def test_valid_sarif_shape(self):
        doc = render_sarif(self.result)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "KeyRake")
        self.assertEqual(len(run["results"]), 4)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 4)
        for res in run["results"]:
            self.assertIn(res["level"], {"error", "warning", "note"})
            self.assertGreaterEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
            self.assertIn("keyrake/sha256", res["partialFingerprints"])

    def test_no_raw_secret_in_sarif(self):
        text = json.dumps(render_sarif(self.result))
        for secret in ("ghp_" + "A" * 32 + "9X2F", "AKIA" + "B" * 16,
                       "sk_live_" + "C" * 24, "AIza" + "D" * 35):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
