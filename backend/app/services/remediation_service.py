
"""
Remediation recommendation service.

Generates rule-based remediation recommendations
for vulnerability findings.

Recommendations are guidance and do not confirm
that a vulnerability is exploitable.
"""


def generate_remediation(
    cve_id: str,
    cvss_severity: str | None,
    cvss_score: float | None,
    match_confidence: str | None,
    finding_status: str | None,
    description: str | None = None,
    references: list | None = None,
    weaknesses: list | None = None
) -> dict:
    """
    Generate remediation recommendations for a finding.
    """

    severity = (cvss_severity or "UNKNOWN").upper()
    confidence = (match_confidence or "low").lower()
    status = (finding_status or "potential").lower()

    if not cve_id:
        raise ValueError("CVE ID is required.")

    if cvss_score is not None:
        if not isinstance(cvss_score, (int, float)):
            raise ValueError("CVSS score must be numeric.")

        if not 0 <= cvss_score <= 10:
            raise ValueError("CVSS score must be between 0 and 10.")

    valid_severities = {
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "NONE",
        "UNKNOWN"
    }

    if severity not in valid_severities:
        raise ValueError("Invalid CVSS severity.")

    if confidence not in {"high", "medium", "low"}:
        raise ValueError("Invalid match confidence.")

    if status not in {"potential", "confirmed", "false_positive"}:
        raise ValueError("Invalid finding status.")

    recommendations = []
    priority = severity

    # Step 1: Verification recommendations
    recommendations.append(
        "Verify the affected product and exact installed version."
    )

    if confidence != "high" or status == "potential":
        recommendations.append(
            "Validate the vulnerability match before treating "
            "this finding as confirmed."
        )

    # Step 2: Severity-based recommendations
    if severity == "CRITICAL":
        recommendations.extend([
            "Prioritize immediate security investigation.",
            "Check the vendor security advisory for a confirmed fix.",
            "Upgrade to a vendor-confirmed fixed version.",
            "Restrict unnecessary network exposure while remediation "
            "is pending.",
            "Review relevant logs for indicators of compromise."
        ])

    elif severity == "HIGH":
        recommendations.extend([
            "Schedule remediation with high priority.",
            "Apply the vendor-recommended security patch.",
            "Review service exposure and access restrictions."
        ])

    elif severity == "MEDIUM":
        recommendations.extend([
            "Plan remediation during the next maintenance window.",
            "Review affected configurations and security controls."
        ])

    elif severity == "LOW":
        recommendations.extend([
            "Review the vendor advisory.",
            "Apply available security updates according to "
            "your maintenance policy."
        ])

    elif severity == "NONE":
        recommendations.append(
            "Review the vulnerability metadata and determine "
            "whether remediation is applicable."
        )

    else:
        recommendations.append(
            "Review the vulnerability details and obtain a "
            "severity assessment before prioritizing remediation."
        )

    # Step 3: False-positive handling
    if status == "false_positive":
        recommendations = [
            "Review the evidence supporting the false-positive "
            "classification.",
            "Retain the investigation record for audit purposes."
        ]

    # Step 4: Include available advisory references
    advisory_references = references or []

    return {
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "severity": severity,
        "priority": priority,
        "match_confidence": confidence,
        "finding_status": status,
        "verification_required": (
            status == "potential" or confidence != "high"
        ),
        "recommendations": recommendations,
        "advisory_references": advisory_references,
        "description": description,
        "weaknesses": weaknesses or [],
        "disclaimer": (
            "Recommendations are guidance based on available "
            "vulnerability metadata. They do not confirm exploitability."
        )
    }


