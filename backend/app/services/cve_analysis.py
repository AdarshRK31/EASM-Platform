
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.services.nvd_service import fetch_cves_by_cpe
from app.services.cpe_matching import match_cpe
from app.services.vulnerability_storage import save_vulnerability


def extract_cpe_matches(configurations: list) -> list[dict]:
    """
    Extract CPE match entries from NVD configurations.

    Note: This extracts entries but does not fully evaluate
    nested AND/OR configuration logic.
    """

    matches = []

    def walk(node: dict):
        for item in node.get("cpeMatch", []):
            matches.append(item)

        for child in node.get("children", []):
            walk(child)

    for configuration in configurations:
        for node in configuration.get("nodes", []):
            walk(node)

    return matches


def analyze_asset_cves(
    db: Session,
    asset_id: int,
    max_results: int = 100
) -> dict:
    """
    Retrieve and evaluate potential CVEs for an asset.

    Only validated CPE mappings are eligible.

    Version matching indicates a potential vulnerability,
    not confirmed exploitability.

    The caller controls database commit and rollback.
    """

    # 1. Retrieve asset
    asset = db.query(Asset).filter(
        Asset.id == asset_id
    ).first()

    if not asset:
        raise LookupError(
            f"Asset {asset_id} was not found."
        )

    # 2. Validate CPE mapping
    if asset.cpe_status != "mapped":
        return {
            "asset_id": asset.id,
            "status": "skipped",
            "reason": (
                "Asset CPE mapping is not validated. "
                f"Current status: {asset.cpe_status}."
            ),
            "potential_matches": 0
        }

    if not asset.cpe:
        return {
            "asset_id": asset.id,
            "status": "skipped",
            "reason": "Asset has no CPE identifier.",
            "potential_matches": 0
        }

    # 3. Require a detected software version
    if not asset.version:
        return {
            "asset_id": asset.id,
            "status": "skipped",
            "reason": "Asset has no detected software version.",
            "potential_matches": 0
        }

    # 4. Retrieve CVEs from NVD
    cves = fetch_cves_by_cpe(
        cpe_name=asset.cpe,
        max_results=max_results
    )

    potential_matches = []
    skipped_configurations = 0

    # 5. Evaluate each CVE
    for cve in cves:

        cpe_matches = extract_cpe_matches(
            cve.get("configurations", [])
        )

        best_match = None

        for cpe_match in cpe_matches:

            # Only evaluate entries marked vulnerable by NVD.
            if not cpe_match.get("vulnerable", False):
                continue

            # Pass the complete NVD match dictionary.
            result = match_cpe(
                asset_cpe=asset.cpe,
                nvd_cpe_match=cpe_match,
                installed_version=asset.version
            )

            if not result.get("matched", False):
                continue

            # Keep the strongest available match.
            confidence = result.get("confidence", "low")

            if best_match is None:
                best_match = result

            elif (
                confidence == "high"
                or (
                    confidence == "medium"
                    and best_match.get("confidence") == "low"
                )
            ):
                best_match = result

        if not cpe_matches:
            skipped_configurations += 1

        if best_match is None:
            continue

        # 6. Store as a potential finding
        finding = save_vulnerability(
            db=db,
            asset_id=asset.id,
            cve_data=cve,
            match_confidence=best_match.get(
                "confidence", "low"
            ),
            finding_status="potential"
        )

        potential_matches.append({
            "cve_id": finding.cve_id,
            "cvss_score": finding.cvss_score,
            "severity": finding.cvss_severity,
            "match_confidence": finding.match_confidence,
            "finding_status": finding.finding_status
        })

    # 7. Calculate severity summary
    severity_summary = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "NONE": 0
    }

    for finding in potential_matches:
        severity = finding["severity"]

        if severity in severity_summary:
            severity_summary[severity] += 1

    # 8. Return analysis summary
    return {
        "asset_id": asset.id,
        "status": "completed",
        "product": asset.product,
        "version": asset.version,
        "cpe": asset.cpe,
        "cves_retrieved": len(cves),
        "potential_matches": len(potential_matches),
        "skipped_configurations": skipped_configurations,
        "severity_summary": severity_summary,
        "findings": potential_matches
    }
