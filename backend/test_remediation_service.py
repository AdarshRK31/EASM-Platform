
import unittest

from app.services.remediation_service import generate_remediation


class TestRemediationService(unittest.TestCase):

    # Test 1: Critical vulnerability
    def test_critical_recommendations(self):
        result = generate_remediation(
            cve_id="CVE-2021-44228",
            cvss_severity="CRITICAL",
            cvss_score=10.0,
            match_confidence="high",
            finding_status="potential"
        )

        self.assertEqual(result["priority"], "CRITICAL")
        self.assertTrue(result["verification_required"])
        self.assertIn(
            "Prioritize immediate security investigation.",
            result["recommendations"]
        )

    # Test 2: High severity
    def test_high_recommendations(self):
        result = generate_remediation(
            cve_id="CVE-2023-0001",
            cvss_severity="HIGH",
            cvss_score=8.0,
            match_confidence="high",
            finding_status="confirmed"
        )

        self.assertEqual(result["priority"], "HIGH")
        self.assertIn(
            "Schedule remediation with high priority.",
            result["recommendations"]
        )

    # Test 3: Medium severity
    def test_medium_recommendations(self):
        result = generate_remediation(
            cve_id="CVE-2023-0002",
            cvss_severity="MEDIUM",
            cvss_score=5.5,
            match_confidence="medium",
            finding_status="potential"
        )

        self.assertEqual(result["priority"], "MEDIUM")
        self.assertTrue(result["verification_required"])

    # Test 4: Low severity
    def test_low_recommendations(self):
        result = generate_remediation(
            cve_id="CVE-2023-0003",
            cvss_severity="LOW",
            cvss_score=2.5,
            match_confidence="high",
            finding_status="confirmed"
        )

        self.assertEqual(result["priority"], "LOW")
        self.assertIn(
            "Review the vendor advisory.",
            result["recommendations"]
        )

    # Test 5: Low confidence requires verification
    def test_low_confidence_verification(self):
        result = generate_remediation(
            cve_id="CVE-2023-0004",
            cvss_severity="HIGH",
            cvss_score=8.0,
            match_confidence="low",
            finding_status="potential"
        )

        self.assertTrue(result["verification_required"])
        self.assertEqual(result["match_confidence"], "low")

    # Test 6: Potential finding remains potential
    def test_potential_finding_status(self):
        result = generate_remediation(
            cve_id="CVE-2023-0005",
            cvss_severity="HIGH",
            cvss_score=8.0,
            match_confidence="medium",
            finding_status="potential"
        )

        self.assertEqual(result["finding_status"], "potential")

    # Test 7: False-positive handling
    def test_false_positive_recommendations(self):
        result = generate_remediation(
            cve_id="CVE-2023-0006",
            cvss_severity="HIGH",
            cvss_score=8.0,
            match_confidence="high",
            finding_status="false_positive"
        )

        self.assertEqual(
            result["finding_status"],
            "false_positive"
        )
        self.assertEqual(
            len(result["recommendations"]),
            2
        )

    # Test 8: Invalid CVSS score
    def test_invalid_cvss_score(self):
        with self.assertRaises(ValueError):
            generate_remediation(
                cve_id="CVE-2023-0007",
                cvss_severity="HIGH",
                cvss_score=11,
                match_confidence="high",
                finding_status="potential"
            )

    # Test 9: Invalid confidence
    def test_invalid_confidence(self):
        with self.assertRaises(ValueError):
            generate_remediation(
                cve_id="CVE-2023-0008",
                cvss_severity="HIGH",
                cvss_score=8.0,
                match_confidence="unknown",
                finding_status="potential"
            )

    # Test 10: Invalid severity
    def test_invalid_severity(self):
        with self.assertRaises(ValueError):
            generate_remediation(
                cve_id="CVE-2023-0009",
                cvss_severity="URGENT",
                cvss_score=8.0,
                match_confidence="high",
                finding_status="potential"
            )


if __name__ == "__main__":
    unittest.main()
