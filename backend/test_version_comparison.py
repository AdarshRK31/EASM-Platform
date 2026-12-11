import unittest

from app.services.version_comparison import (
    compare_versions,
    is_version_affected
)


class TestVersionComparison(unittest.TestCase):

    def test_compare_versions(self):
        self.assertEqual(compare_versions("1.20.1", "1.20.1"), 0)
        self.assertEqual(compare_versions("1.20.1", "1.20.2"), -1)
        self.assertEqual(compare_versions("1.31.10", "1.20.1"), 1)

    def test_inclusive_version_range(self):
        self.assertTrue(
            is_version_affected(
                "1.20.1",
                version_start_including="0.6.18",
                version_end_including="1.20.1"
            )
        )

    def test_version_above_range(self):
        self.assertFalse(
            is_version_affected(
                "1.31.10",
                version_start_including="0.6.18",
                version_end_including="1.20.1"
            )
        )

    def test_exclusive_end_version(self):
        self.assertFalse(
            is_version_affected(
                "1.20.1",
                version_end_excluding="1.20.1"
            )
        )

    def test_exclusive_start_version(self):
        self.assertFalse(
            is_version_affected(
                "1.20.1",
                version_start_excluding="1.20.1"
            )
        )

    def test_version_below_range(self):
        self.assertFalse(
            is_version_affected(
                "0.5.0",
                version_start_including="0.6.18"
            )
        )

    def test_invalid_version(self):
        with self.assertRaises(ValueError):
            compare_versions("unknown", "1.2.3")


if __name__ == "__main__":
    unittest.main()