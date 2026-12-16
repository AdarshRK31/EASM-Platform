
import unittest

from app.services.risk_prioritization import calculate_risk_score


class TestRiskPrioritization(unittest.TestCase):

    # Test 1: Critical risk
    def test_critical_risk(self):
        result = calculate_risk_score(9.8, "high", "active", "open")
        self.assertEqual(result["risk_score"], 98.0)
        self.assertEqual(result["priority"], "CRITICAL")

    # Test 2: Medium confidence
    def test_medium_confidence(self):
        result = calculate_risk_score(9.8, "medium", "active", "open")
        self.assertEqual(result["risk_score"], 73.5)
        self.assertEqual(result["priority"], "HIGH")

    # Test 3: Low confidence
    def test_low_confidence(self):
        result = calculate_risk_score(9.8, "low", "active", "open")
        self.assertEqual(result["risk_score"], 49.0)
        self.assertEqual(result["priority"], "MEDIUM")

    # Test 4: Inactive asset
    def test_inactive_asset(self):
        result = calculate_risk_score(9.8, "high", "inactive", "open")
        self.assertEqual(result["risk_score"], 58.8)
        self.assertEqual(result["priority"], "MEDIUM")

    # Test 5: Closed port
    def test_closed_port(self):
        result = calculate_risk_score(9.8, "high", "active", "closed")
        self.assertEqual(result["risk_score"], 58.8)
        self.assertEqual(result["priority"], "MEDIUM")

    # Test 6: Missing CVSS score
    def test_missing_cvss_score(self):
        result = calculate_risk_score(None, "high", "active", "open")
        self.assertIsNone(result["risk_score"])
        self.assertEqual(result["priority"], "UNASSESSED")
        self.assertEqual(result["assessment_status"], "UNASSESSED")
        self.assertIn("CVSS score is missing.", result["assessment_issues"])

    # Test 7: Invalid CVSS score
    def test_invalid_cvss_score(self):
        with self.assertRaises(ValueError):
            calculate_risk_score(11.0, "high", "active", "open")

    # Test 8: Invalid confidence
    def test_invalid_confidence(self):
        with self.assertRaises(ValueError):
            calculate_risk_score(9.0, "unknown", "active", "open")

    # Test 9: Invalid asset status
    def test_invalid_asset_status(self):
        with self.assertRaises(ValueError):
            calculate_risk_score(9.0, "high", "unknown", "open")

    # Test 10: Filtered port
    def test_filtered_port(self):
        result = calculate_risk_score(8.0, "high", "active", "filtered")
        self.assertEqual(result["risk_score"], 60.0)
        self.assertEqual(result["priority"], "MEDIUM")


        # Test 11: Missing match confidence
    def test_missing_confidence(self):
        result = calculate_risk_score(
            9.0, None, "active", "open"
        )

        self.assertIsNone(result["risk_score"])
        self.assertEqual(result["priority"], "UNASSESSED")
        self.assertIn(
            "Match confidence is missing.",
            result["assessment_issues"]
        )

    # Test 12: Missing asset status
    def test_missing_asset_status(self):
        result = calculate_risk_score(
            9.0, "high", None, "open"
        )

        self.assertIsNone(result["risk_score"])
        self.assertEqual(result["priority"], "UNASSESSED")
        self.assertIn(
            "Asset status is missing.",
            result["assessment_issues"]
        )


    # Test 13: Reject NaN CVSS score
    def test_nan_cvss_score(self):
        with self.assertRaises(ValueError):
            calculate_risk_score(
                float("nan"), "high", "active", "open"
            )

    # Test 14: Reject boolean CVSS score
    def test_boolean_cvss_score(self):
        with self.assertRaises(ValueError):
            calculate_risk_score(
                True, "high", "active", "open"
            )


if __name__ == "__main__":
    unittest.main()
