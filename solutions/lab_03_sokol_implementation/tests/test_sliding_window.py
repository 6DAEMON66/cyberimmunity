import math
import unittest

from sliding_window import SlidingWindowAnalyzer, find_outliers


class SlidingWindowTests(unittest.TestCase):
    def test_find_outliers_detects_extreme_value(self):
        self.assertEqual(
            find_outliers([1.0, 1.0, 1.0, 1.0, 20.0]),
            [20.0],
        )

    def test_current_value_is_checked_against_previous_history(self):
        analyzer = SlidingWindowAnalyzer(window_size=10, min_samples=8)

        for _ in range(8):
            is_outlier, _ = analyzer.check_value("alt", 10.0)
            self.assertFalse(is_outlier)

        is_outlier, detail = analyzer.check_value("alt", 100.0)
        self.assertTrue(is_outlier)
        self.assertIn("alt", detail)
        self.assertEqual(len(analyzer.windows["alt"]), 8)

        # Выброс не попал в историю и не сместил последующие границы.
        is_outlier, _ = analyzer.check_value("alt", 10.0)
        self.assertFalse(is_outlier)

    def test_non_finite_value_is_rejected(self):
        analyzer = SlidingWindowAnalyzer()
        is_outlier, _ = analyzer.check_value("speed", math.nan)
        self.assertTrue(is_outlier)


if __name__ == "__main__":
    unittest.main()
