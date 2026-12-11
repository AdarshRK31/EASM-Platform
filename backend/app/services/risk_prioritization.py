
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


def calculate_risk_score(
    cvss_score: float | None,
    match_confidence: str | None,
    asset_status: str | None,
    port_state: str | None
) -> dict:
    """
    Calculate a risk score between 0 and 100.
    """

    # 1. Validate CVSS score
    if cvss_score is None:
        cvss_score = 0.0

    if not isinstance(cvss_score, (int, float)):
        raise ValueError("CVSS score must be numeric.")

    if not 0 <= cvss_score <= 10:
        raise ValueError("CVSS score must be between 0 and 10.")

    # 2. Determine confidence multiplier
    confidence_weights = {
        "high": 1.0,
        "medium": 0.75,
        "low": 0.50
    }

    confidence = (match_confidence or "low").lower()

    if confidence not in confidence_weights:
        raise ValueError("Invalid match confidence.")

    confidence_weight = confidence_weights[confidence]

    # 3. Determine asset status multiplier
    asset_weights = {
        "active": 1.0,
        "inactive": 0.60
    }

    status = (asset_status or "unknown").lower()

    if status not in asset_weights:
        raise ValueError("Invalid asset status.")

    asset_weight = asset_weights[status]

    # 4. Determine network exposure multiplier
    port_weights = {
        "open": 1.0,
        "closed": 0.60,
        "filtered": 0.75,
        "unfiltered": 0.75,
        "open|filtered": 0.75,
        "closed|filtered": 0.75
    }

    state = (port_state or "unknown").lower()
    exposure_weight = port_weights.get(state, 0.75)

    # 5. Calculate final risk score
    base_score = float(cvss_score) * 10

    risk_score = (
        base_score
        * confidence_weight
        * asset_weight
        * exposure_weight
    )

    risk_score = round(min(risk_score, 100.0), 2)

    # 6. Assign priority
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
        "explanation": (
            "Risk score is a prioritization estimate, "
            "not confirmation of exploitability."
        )
    }
