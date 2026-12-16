
from datetime import datetime, timezone
from io import BytesIO
import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.target import Target
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability

from app.services.report_service import generate_pdf_report
from app.services.risk_prioritization import calculate_risk_score
from app.services.remediation_service import generate_remediation


router = APIRouter(
    prefix="/reports",
    tags=["Security Reports"]
)


def safe_filename(value: str) -> str:
    """Convert a target name into a safe filename component."""
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9.-]+", "-", value)
    return value.strip(".-") or "assessment"


@router.get("/targets/{target_id}/pdf")
def generate_target_pdf_report(
    target_id: int,
    db: Session = Depends(get_db)
):
    # 1. Retrieve the registered target.
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    if target.authorization_confirmed is not True:
        raise HTTPException(
            status_code=403,
            detail="Target authorization has not been confirmed"
        )

    # 2. Retrieve ALL assets belonging to this target.
    assets = (
        db.query(Asset)
        .filter(Asset.target_id == target_id)
        .order_by(Asset.id.asc())
        .all()
    )

    asset_ids = [asset.id for asset in assets]

    # 3. Retrieve vulnerabilities associated with those assets.
    findings = []

    if asset_ids:
        findings = (
            db.query(Vulnerability)
            .filter(Vulnerability.asset_id.in_(asset_ids))
            .order_by(Vulnerability.id.asc())
            .all()
        )

    # 4. Build asset lookup for finding associations.
    asset_lookup = {
        asset.id: asset
        for asset in assets
    }

    # 5. Convert database assets into report dictionaries.
    asset_records = []

    for asset in assets:
        asset_records.append({
            "id": asset.id,
            "target_id": asset.target_id,
            "value": asset.value,
            "asset_type": asset.asset_type,
            "ip_address": asset.ip_address,
            "port": asset.port,
            "protocol": asset.protocol,
            "port_state": asset.port_state,
            "service_name": asset.service_name,
            "product": asset.product,
            "version": asset.version,
            "vendor": asset.vendor,
            "package_name": asset.package_name,
            "package_version": asset.package_version,
            "cpe": asset.cpe,
            "cpe_status": asset.cpe_status,
            "status": asset.status,
            "discovered_at": asset.discovered_at,
            "last_seen": asset.last_seen,
        })

    vulnerability_records = []
    prioritized_findings = []
    remediation_records = []

    # 6. Calculate risk and generate remediation per finding.
    for finding in findings:
        asset = asset_lookup.get(finding.asset_id)

        if asset is None:
            continue

        finding_record = {
            "id": finding.id,
            "finding_id": f"VULN-{finding.id:03d}",
            "asset_id": finding.asset_id,
            "asset_value": asset.value,
            "cve_id": finding.cve_id,
            "description": finding.description,
            "cvss_version": finding.cvss_version,
            "cvss_score": finding.cvss_score,
            "cvss_severity": finding.cvss_severity,
            "cvss_vector": finding.cvss_vector,
            "match_confidence": finding.match_confidence,
            "finding_status": finding.finding_status,
            "first_detected": finding.first_detected,
            "last_seen": finding.last_seen,
            "weaknesses": finding.weaknesses,
            "references": finding.references,
        }

        vulnerability_records.append(finding_record)

        # Calculate platform-specific risk safely.
        try:
            risk = calculate_risk_score(
                cvss_score=finding.cvss_score,
                match_confidence=finding.match_confidence,
                asset_status=asset.status,
                port_state=asset.port_state
            )

        except ValueError as error:
            risk = {
                "risk_score": None,
                "priority": "UNASSESSED",
                "confidence_weight": None,
                "asset_weight": None,
                "exposure_weight": None,
                "finding_status": "potential",
                "assessment_status": "UNASSESSED",
                "assessment_issues": [
                    f"Invalid assessment data: {error}"
                ],
                "explanation": (
                    "Risk could not be calculated because "
                    "assessment metadata is invalid."
                )
            }

        prioritized_findings.append({
            "id": finding.id,
            "finding_id": f"VULN-{finding.id:03d}",
            "asset_id": asset.id,
            "asset_value": asset.value,
            "cve_id": finding.cve_id,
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
                "exposure_weight": risk["exposure_weight"],
            },
            "risk_explanation": risk["explanation"],
        })

                # Generate recommendations safely.
        try:
            remediation = generate_remediation(
                cve_id=finding.cve_id,
                cvss_severity=finding.cvss_severity,
                cvss_score=finding.cvss_score,
                match_confidence=finding.match_confidence,
                finding_status=finding.finding_status,
                description=finding.description,
                references=finding.references,
                weaknesses=finding.weaknesses
            )

        except ValueError:
            remediation = {
                "recommendations": [
                    "Manual review required.",
                    "Remediation recommendations could not be "
                    "generated because vulnerability metadata "
                    "is incomplete or invalid.",
                    "Verify the CVE ID, CVSS score, severity, "
                    "match confidence and finding status."
                ],
                "advisory_references": finding.references or [],
                "verification_required": True,
                "disclaimer": (
                    "Automated remediation was unavailable due "
                    "to incomplete or invalid metadata. "
                    "Manual validation is required."
                )
            }

        remediation_records.append({
            "finding_id": f"VULN-{finding.id:03d}",
            "vulnerability_id": finding.id,
            "asset_id": asset.id,
            "asset_value": asset.value,
            "cve_id": finding.cve_id,
            "priority": risk["priority"],
            "risk_score": risk["risk_score"],
            "match_confidence": finding.match_confidence,
            "recommendations": remediation["recommendations"],
            "advisory_references": remediation["advisory_references"],
            "verification_required": remediation["verification_required"],
            "disclaimer": remediation["disclaimer"],
        })

    # 7. Sort assessed findings by highest risk first.
    # Keep unassessed findings at the bottom.
    prioritized_findings.sort(
        key=lambda item: (
            item["risk_score"] is not None,
            item["risk_score"] or 0
        ),
        reverse=True
    )

    # 8. Assemble report data.
    now = datetime.now(timezone.utc)

    report_data = {
        "target": target.domain,
        "report_id": f"EASM-{target.id}-{now.strftime('%Y%m%d%H%M%S')}",
        "report_date": now,
        "assessment_type": "External Attack Surface and Vulnerability Assessment",
        "engagement_details": {
            "target": target.domain,
            "assessment_type": "External security assessment",
        },
        "scope": {
            "included_assets": [target.domain],
            "authorization_confirmed": target.authorization_confirmed,
        },
        "assets": asset_records,
        "vulnerabilities": vulnerability_records,
        "prioritized_findings": prioritized_findings,
        "remediations": remediation_records,
        "tools_used": [],
            
    }

    # 9. Generate PDF.
    try:
        pdf = generate_pdf_report(report_data)
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="PDF report generation failed"
        )

    # 10. Create a safe, dynamic filename.
    filename_target = safe_filename(target.domain)
    date_string = now.strftime("%Y-%m-%d")

    filename = (
        f"EASM_Assessment_{filename_target}_{date_string}.pdf"
    )

    # 11. Return the PDF as a downloadable response.
    return StreamingResponse(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{filename}"'
            )
        }
    )
