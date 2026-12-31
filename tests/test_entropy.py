import unittest

from keyrake import entropy


class EntropyTests(unittest.TestCase):
    def test_shannon_entropy_bounds(self):
        self.assertEqual(entropy.shannon_entropy(""), 0.0)
        self.assertEqual(entropy.shannon_entropy("aaaaaaaa"), 0.0)
        self.assertAlmostEqual(entropy.shannon_entropy("ab"), 1.0)

    def test_high_entropy_thresholds(self):
        self.assertTrue(entropy.is_high_entropy("Q7w9Lm2Pv5Nx8Zr4Tk6Hb3Jf1Ws0Yc9De2"))
        self.assertFalse(entropy.is_high_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
        self.assertFalse(entropy.is_high_entropy("23456789012345678901234567890123"))
        self.assertTrue(entropy.is_high_entropy("9f8e7d6c5b4a3210fedcba9876543210"))

    def test_candidates_and_context(self):
        line = 'token = "Q7w9Lm2Pv5Nx8Zr4Tk6Hb3Jf1Ws0Yc9De2"'
        self.assertIn("Q7w9Lm2Pv5Nx8Zr4Tk6Hb3Jf1Ws0Yc9De2", entropy.candidate_tokens(line))
        self.assertTrue(entropy.has_context(line))
        self.assertFalse(entropy.has_context("the weather is nice today"))


if __name__ == "__main__":
    unittest.main()
