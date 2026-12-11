
import unittest

from app.services.cpe_matching import parse_cpe, match_cpe


class TestCPEMatching(unittest.TestCase):

    def setUp(self):
        self.asset_cpe = (
            "cpe:2.3:a:f5:nginx_open_source:1.20.1:*:*:*:*:*:*:*"
        )

        self.nvd_match = {
            "criteria": (
                "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*"
            ),
            "vulnerable": True,
            "versionStartIncluding": "0.6.18",
            "versionEndIncluding": "1.20.1"
        }

    def test_parse_cpe(self):
        result = parse_cpe(self.asset_cpe)

        self.assertEqual(
            result,
            ("a", "f5", "nginx_open_source")
        )

    def test_matching_cpe_and_version(self):
        result = match_cpe(
            self.asset_cpe,
            self.nvd_match,
            "1.20.1"
        )

        self.assertTrue(result["matched"])
        self.assertEqual(result["confidence"], "medium")

    def test_version_outside_range(self):
        result = match_cpe(
            self.asset_cpe,
            self.nvd_match,
            "1.31.10"
        )

        self.assertFalse(result["matched"])

    def test_vendor_mismatch(self):
        result = match_cpe(
            self.asset_cpe,
            {
                **self.nvd_match,
                "criteria": (
                    "cpe:2.3:a:other_vendor:nginx_open_source:*:*:*:*:*:*:*:*"
                )
            },
            "1.20.1"
        )

        self.assertFalse(result["matched"])

    def test_not_vulnerable_entry(self):
        result = match_cpe(
            self.asset_cpe,
            {**self.nvd_match, "vulnerable": False},
            "1.20.1"
        )

        self.assertFalse(result["matched"])

    def test_unknown_installed_version(self):
        result = match_cpe(
            self.asset_cpe,
            self.nvd_match
        )

        self.assertTrue(result["matched"])
        self.assertEqual(result["confidence"], "low")

    def test_invalid_cpe(self):
        with self.assertRaises(ValueError):
            parse_cpe("invalid-cpe")

    def test_parse_legacy_cpe(self):
        result = parse_cpe(
            "cpe:/a:igor_sysoev:nginx:1.31.10"
        )

        self.assertEqual(
            result,
            ("a", "igor_sysoev", "nginx")
        )

    def test_match_legacy_asset_cpe(self):
        result = match_cpe(
            "cpe:/a:igor_sysoev:nginx:1.20.1",
            {
                "criteria": (
                    "cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*"
                ),
                "vulnerable": True,
                "versionStartIncluding": "0.6.18",
                "versionEndIncluding": "1.20.1"
            },
            "1.20.1"
        )

        self.assertTrue(result["matched"])


if __name__ == "__main__":
    unittest.main()
