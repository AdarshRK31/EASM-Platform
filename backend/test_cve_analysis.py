
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app.services.cve_analysis import (
    analyze_asset_cves,
    extract_cpe_matches
)


class TestCVEAnalysis(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()

        self.asset = SimpleNamespace(
            id=8,
            cpe_status="mapped",
            cpe="cpe:2.3:a:f5:nginx_open_source:1.20.1:*:*:*:*:*:*:*",
            version="1.20.1",
            product="nginx"
        )

        self.db.query.return_value.filter.return_value.first.return_value = (
            self.asset
        )

        self.nvd_match = {
            "criteria": (
                "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*"
            ),
            "vulnerable": True,
            "versionStartIncluding": "0.6.18",
            "versionEndIncluding": "1.20.1"
        }

        self.cve = {
            "cve_id": "CVE-2021-23017",
            "description": "Test vulnerability",
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [self.nvd_match]
                        }
                    ]
                }
            ]
        }

    def test_asset_not_found(self):
        self.db.query.return_value.filter.return_value.first.return_value = None

        with self.assertRaises(LookupError):
            analyze_asset_cves(self.db, 999)

    def test_unmapped_cpe_is_skipped(self):
        self.asset.cpe_status = "unmapped"

        result = analyze_asset_cves(self.db, 8)

        self.assertEqual(result["status"], "skipped")
        self.assertEqual(result["potential_matches"], 0)

    def test_missing_version_is_skipped(self):
        self.asset.version = None

        result = analyze_asset_cves(self.db, 8)

        self.assertEqual(result["status"], "skipped")
        self.assertIn("version", result["reason"])

    @patch("app.services.cve_analysis.save_vulnerability")
    @patch("app.services.cve_analysis.match_cpe")
    @patch("app.services.cve_analysis.fetch_cves_by_cpe")
    def test_successful_potential_match(
        self,
        mock_fetch,
        mock_match,
        mock_save
    ):
        mock_fetch.return_value = [self.cve]

        mock_match.return_value = {
            "matched": True,
            "confidence": "medium",
            "reason": "CPE and version match."
        }

        mock_save.return_value = SimpleNamespace(
            cve_id="CVE-2021-23017",
            cvss_score=7.5,
            cvss_severity="HIGH",
            match_confidence="medium",
            finding_status="potential"
        )

        result = analyze_asset_cves(self.db, 8)

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["cves_retrieved"], 1)
        self.assertEqual(result["potential_matches"], 1)

        self.assertEqual(
            result["findings"][0]["cve_id"],
            "CVE-2021-23017"
        )

        self.assertEqual(
            result["findings"][0]["finding_status"],
            "potential"
        )

        mock_match.assert_called_once_with(
            asset_cpe=self.asset.cpe,
            nvd_cpe_match=self.nvd_match,
            installed_version=self.asset.version
        )

        mock_save.assert_called_once()

    @patch("app.services.cve_analysis.save_vulnerability")
    @patch("app.services.cve_analysis.match_cpe")
    @patch("app.services.cve_analysis.fetch_cves_by_cpe")
    def test_non_matching_cve_is_not_stored(
        self,
        mock_fetch,
        mock_match,
        mock_save
    ):
        mock_fetch.return_value = [self.cve]

        mock_match.return_value = {
            "matched": False,
            "reason": "Installed version is outside the affected range."
        }

        result = analyze_asset_cves(self.db, 8)

        self.assertEqual(result["potential_matches"], 0)
        mock_save.assert_not_called()

    @patch("app.services.cve_analysis.save_vulnerability")
    @patch("app.services.cve_analysis.match_cpe")
    @patch("app.services.cve_analysis.fetch_cves_by_cpe")
    def test_non_vulnerable_nvd_entry_is_ignored(
        self,
        mock_fetch,
        mock_match,
        mock_save
    ):
        non_vulnerable_match = {
            **self.nvd_match,
            "vulnerable": False
        }

        cve = {
            **self.cve,
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [non_vulnerable_match]
                        }
                    ]
                }
            ]
        }

        mock_fetch.return_value = [cve]

        result = analyze_asset_cves(self.db, 8)

        self.assertEqual(result["potential_matches"], 0)
        mock_match.assert_not_called()
        mock_save.assert_not_called()

    def test_extract_nested_cpe_matches(self):
        nested_match = {
            "criteria": "test-cpe",
            "vulnerable": True
        }

        configurations = [
            {
                "nodes": [
                    {
                        "cpeMatch": [],
                        "children": [
                            {
                                "cpeMatch": [nested_match]
                            }
                        ]
                    }
                ]
            }
        ]

        result = extract_cpe_matches(configurations)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0], nested_match)


if __name__ == "__main__":
    unittest.main(verbosity=2)
