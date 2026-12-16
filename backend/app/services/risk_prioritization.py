
"""
Risk prioritization service.

Calculates a platform-specific risk score using:
- CVSS score
- CPE match confidence
- Asset status
- Network port state

This score prioritizes investigation. It does not
confirm vulnerability exploitability.
"""

import math


def calculate_risk_score(
    cvss_score: float | None,
    match_confidence: str | None,
    asset_status: str | None,
    port_state: str | None
) -> dict:
    """
    Calculate a risk score between 0 and 100.

    Incomplete required assessment data produces an
    UNASSESSED result instead of an incorrect LOW score.
    """

    assessment_issues = []

    # 1. Validate CVSS score.
    if cvss_score is None:
        assessment_issues.append("CVSS score is missing.")

    elif (
        isinstance(cvss_score, bool)
        or not isinstance(cvss_score, (int, float))
        or not math.isfinite(cvss_score)
        or not 0 <= cvss_score <= 10
    ):
        raise ValueError(
            "CVSS score must be a finite number between 0 and 10."
        )

    # 2. Validate match confidence.
    confidence_weights = {
        "high": 1.0,
        "medium": 0.75,
        "low": 0.50
    }

    confidence = (
        match_confidence.strip().lower()
        if isinstance(match_confidence, str)
        else ""
    )

    if not confidence:
        assessment_issues.append("Match confidence is missing.")

    elif confidence not in confidence_weights:
        raise ValueError("Invalid match confidence.")

    # 3. Validate asset status.
    asset_weights = {
        "active": 1.0,
        "inactive": 0.60
    }

    status = (
        asset_status.strip().lower()
        if isinstance(asset_status, str)
        else ""
    )

    if not status:
        assessment_issues.append("Asset status is missing.")

    elif status not in asset_weights:
        raise ValueError("Invalid asset status.")

    # 4. Handle incomplete assessment data.
    if assessment_issues:
        return {
            "risk_score": None,
            "priority": "UNASSESSED",
            "cvss_base_score": None,
            "confidence_weight": None,
            "asset_weight": None,
            "exposure_weight": None,
            "finding_status": "potential",
            "assessment_status": "UNASSESSED",
            "assessment_issues": assessment_issues,
            "explanation": (
                "Risk could not be calculated because required "
                "assessment data is incomplete. Supply the missing "
                "information before prioritizing this finding."
            )
        }

    confidence_weight = confidence_weights[confidence]
    asset_weight = asset_weights[status]

    # 5. Determine network exposure multiplier.
    port_weights = {
        "open": 1.0,
        "closed": 0.60,
        "filtered": 0.75,
        "unfiltered": 0.75,
        "open|filtered": 0.75,
        "closed|filtered": 0.75
    }

    state = (
        port_state.strip().lower()
        if isinstance(port_state, str)
        else "unknown"
    )

    # Unknown port state uses a conservative default.
    exposure_weight = port_weights.get(state, 0.75)

    # 6. Calculate final risk score.
    base_score = float(cvss_score) * 10

    risk_score = (
        base_score
        * confidence_weight
        * asset_weight
        * exposure_weight
    )

    risk_score = round(min(risk_score, 100.0), 2)

    # 7. Assign priority.
    if risk_score >= 85:
        priority = "CRITICAL"
    elif risk_score >= 70:
        priority = "HIGH"
    elif risk_score >= 40:
        priority = "MEDIUM"
    else:
        priority = "LOW"

    return {
        "risk_score": risk_score,
        "priority": priority,
        "cvss_base_score": base_score,
        "confidence_weight": confidence_weight,
        "asset_weight": asset_weight,
        "exposure_weight": exposure_weight,
        "finding_status": "potential",
        "assessment_status": "ASSESSED",
        "assessment_issues": [],
        "explanation": (
            "Risk score is a prioritization estimate, "
            "not confirmation of exploitability."
        )
    }
