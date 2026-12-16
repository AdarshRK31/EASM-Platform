
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability
from app.services.cve_analysis import analyze_asset_cves
from app.services.risk_prioritization import calculate_risk_score


router = APIRouter(
    prefix="/vulnerabilities",
    tags=["Vulnerability Management"]
)

# Trigger CVE analysis for an asset
@router.post("/assets/{asset_id}/analyze")
def analyze_asset(
    asset_id: int,
    max_results: int = Query(default=100, ge=1, le=1000),
    db: Session = Depends(get_db)
):
    try:
        result = analyze_asset_cves(
            db=db,
            asset_id=asset_id,
            max_results=max_results
        )

        db.commit()

        return result

    except LookupError as error:
        db.rollback()
        raise HTTPException(
            status_code=404,
            detail=str(error)
        )

    except ValueError as error:
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=502,
            detail="Vulnerability analysis failed. Check the NVD connection and server logs."
        )


# Retrieve all vulnerability findings
@router.get("/")
def get_all_vulnerabilities(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=100),
    asset_id: int | None = None,
    cve_id: str | None = None,
    severity: str | None = None,
    confidence: str | None = None,
    db: Session = Depends(get_db)
):
    query = db.query(Vulnerability)

    if asset_id is not None:
        query = query.filter(
            Vulnerability.asset_id == asset_id
        )

    if cve_id:
        query = query.filter(
            Vulnerability.cve_id == cve_id.upper()
        )

    if severity:
        query = query.filter(
            Vulnerability.cvss_severity == severity.upper()
        )

    if confidence:
        query = query.filter(
            Vulnerability.match_confidence == confidence.lower()
        )

    total = query.count()

    findings = (
        query.order_by(Vulnerability.last_seen.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return {
        "total_vulnerabilities": total,
        "skip": skip,
        "limit": limit,
        "returned_records": len(findings),
        "filters": {
            "asset_id": asset_id,
            "cve_id": cve_id,
            "severity": severity,
            "confidence": confidence
        },
        "vulnerabilities": findings
    }


# Retrieve vulnerabilities belonging to one asset
@router.get("/assets/{asset_id}")
def get_vulnerabilities_by_asset(
    asset_id: int,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db)
):
    asset = db.query(Asset).filter(
        Asset.id == asset_id
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Asset not found"
        )

    query = db.query(Vulnerability).filter(
        Vulnerability.asset_id == asset_id
    )

    total = query.count()

    findings = (
        query.order_by(Vulnerability.last_seen.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return {
        "asset_id": asset_id,
        "total_vulnerabilities": total,
        "skip": skip,
        "limit": limit,
        "returned_records": len(findings),
        "vulnerabilities": findings
    }



# Retrieve vulnerabilities sorted by calculated risk
@router.get("/prioritized")
def get_prioritized_vulnerabilities(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=100),
    priority: str | None = None,
    db: Session = Depends(get_db)
):
    valid_priorities = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
         "UNASSESSED"
    ]

    if priority and priority.upper() not in valid_priorities:
        raise HTTPException(
            status_code=400,
            detail="Invalid priority. Use CRITICAL, HIGH, MEDIUM, LOW, or UNASSESSED."
        )

    # Retrieve vulnerabilities with their associated assets
    records = (
        db.query(Vulnerability, Asset)
        .join(
            Asset,
            Vulnerability.asset_id == Asset.id
        )
        .all()
    )

    prioritized_findings = []

    # Calculate risk for every finding
    for finding, asset in records:

        risk = calculate_risk_score(
            cvss_score=finding.cvss_score,
            match_confidence=finding.match_confidence,
            asset_status=asset.status,
            port_state=asset.port_state
        )

        # Apply optional priority filter
        if priority and risk["priority"] != priority.upper():
            continue

        prioritized_findings.append({
            "id": finding.id,
            "asset_id": asset.id,
            "asset_value": asset.value,
            "cve_id": finding.cve_id,
            "description": finding.description,
            "cvss_score": finding.cvss_score,
            "cvss_severity": finding.cvss_severity,
            "match_confidence": finding.match_confidence,
            "finding_status": finding.finding_status,
            "risk_score": risk["risk_score"],
            "priority": risk["priority"],
            "assessment_status": risk["assessment_status"],
            "assessment_issues": risk["assessment_issues"],
            "risk_factors": {
                "confidence_weight": risk["confidence_weight"],
                "asset_weight": risk["asset_weight"],
                "exposure_weight": risk["exposure_weight"]
            },
            "risk_explanation": risk["explanation"]
        })

    # Sort assessed findings by highest risk first.
    # Keep unassessed findings at the bottom.
    prioritized_findings.sort(
        key=lambda item: (
            item["risk_score"] is not None,
            item["risk_score"] or 0
        ),
        reverse=True
    )

    total = len(prioritized_findings)

    # Apply pagination after sorting
    paginated_findings = prioritized_findings[
        skip:skip + limit
    ]

    return {
        "total_vulnerabilities": total,
        "skip": skip,
        "limit": limit,
        "returned_records": len(paginated_findings),
        "priority_filter": priority.upper() if priority else None,
        "vulnerabilities": paginated_findings
    }


# Retrieve one vulnerability by database ID
@router.get("/{vulnerability_id}")
def get_vulnerability_by_id(
    vulnerability_id: int,
    db: Session = Depends(get_db)
):
    finding = db.query(Vulnerability).filter(
        Vulnerability.id == vulnerability_id
    ).first()

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail="Vulnerability not found"
        )

    return finding
