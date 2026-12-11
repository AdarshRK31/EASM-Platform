
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability
from app.services.remediation_service import generate_remediation


router = APIRouter(
    prefix="/remediation",
    tags=["Remediation Management"]
)


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


# Generate remediation recommendations for a vulnerability
@router.get("/vulnerabilities/{vulnerability_id}")
def get_remediation_recommendations(
    vulnerability_id: int,
    db: Session = Depends(get_db)
):
    # Retrieve vulnerability
    finding = db.query(Vulnerability).filter(
        Vulnerability.id == vulnerability_id
    ).first()

    if finding is None:
        raise HTTPException(
            status_code=404,
            detail="Vulnerability not found"
        )

    # Retrieve associated asset
    asset = db.query(Asset).filter(
        Asset.id == finding.asset_id
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Associated asset not found"
        )

    try:
        # Generate recommendations
        result = generate_remediation(
            cve_id=finding.cve_id,
            cvss_severity=finding.cvss_severity,
            cvss_score=finding.cvss_score,
            match_confidence=finding.match_confidence,
            finding_status=finding.finding_status,
            description=finding.description,
            references=finding.references,
            weaknesses=finding.weaknesses
        )

        return {
            "vulnerability_id": finding.id,
            "asset": {
                "asset_id": asset.id,
                "value": asset.value,
                "product": asset.product,
                "version": asset.version
            },
            "remediation": result
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )
