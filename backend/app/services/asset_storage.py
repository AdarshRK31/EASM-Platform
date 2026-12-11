
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.asset_history import AssetHistory


def save_asset(
    db: Session,
    target_id: int,
    asset_type: str,
    value: str,
    ip_address: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    port_state: str | None = None,
    service_name: str | None = None,
    product: str | None = None,
    version: str | None = None,
    detection_method: str | None = None,
    detection_confidence: int | str | None = None,
    cpe: list[str] | None = None,
    vendor: str | None = None,
    package_name: str | None = None,
    package_version: str | None = None,
    cpe_status: str | None = None
) -> Asset:
    """
    Save a discovered asset or update its existing record.

    Records changes to important asset properties in AssetHistory.
    Does not commit the transaction.
    The calling function controls commit and rollback.
    """

    # 1. Validate port state
    valid_port_states = {
        "open",
        "closed",
        "filtered",
        "unfiltered",
        "open|filtered",
        "closed|filtered"
    }

    if port_state is not None:
        port_state = port_state.lower()

        if port_state not in valid_port_states:
            raise ValueError("Invalid Nmap port state")

    # 2. Determine asset status
    status_mapping = {
        "open": "active",
        "closed": "inactive",
        "filtered": "unknown",
        "unfiltered": "unknown",
        "open|filtered": "unknown",
        "closed|filtered": "unknown"
    }

    asset_status = (
        status_mapping.get(port_state)
        if port_state is not None
        else None
    )

    # 3. Validate detection confidence
    if detection_confidence is not None:
        try:
            detection_confidence = int(detection_confidence)

            if not 0 <= detection_confidence <= 10:
                raise ValueError

        except (TypeError, ValueError):
            raise ValueError(
                "Invalid Nmap detection confidence"
            )

    # 4. Validate CPE mapping status
    valid_cpe_statuses = {
        "mapped",
        "unmapped",
        "ambiguous",
        "manual_review"
    }

    if cpe_status is not None:
        cpe_status = cpe_status.lower()

        if cpe_status not in valid_cpe_statuses:
            raise ValueError("Invalid CPE mapping status")

    # 5. Convert CPE list to text
    cpe_value = (
        "\n".join(cpe)
        if cpe is not None
        else None
    )

    # 6. Find existing asset
    existing_asset = db.query(Asset).filter(
        Asset.target_id == target_id,
        Asset.asset_type == asset_type,
        Asset.value == value,
        Asset.port == port
    ).first()

    current_time = datetime.now(timezone.utc)

    # 7. Update existing asset and record history
    if existing_asset:

        existing_asset.last_seen = current_time

        updates = {
            "status": asset_status,
            "ip_address": ip_address,
            "protocol": protocol,
            "port_state": port_state,
            "service_name": service_name,
            "product": product,
            "version": version,
            "detection_method": detection_method,
            "detection_confidence": detection_confidence,
            "vendor": vendor,
            "package_name": package_name,
            "package_version": package_version,
            "cpe": cpe_value,
            "cpe_status": cpe_status
        }

        for field_name, new_value in updates.items():

            if new_value is None:
                continue

            previous_value = getattr(
                existing_asset,
                field_name
            )

            if previous_value != new_value:

                history_record = AssetHistory(
                    asset_id=existing_asset.id,
                    target_id=existing_asset.target_id,
                    change_type="field_updated",
                    field_name=field_name,
                    previous_value=(
                        str(previous_value)
                        if previous_value is not None
                        else None
                    ),
                    new_value=str(new_value)
                )

                db.add(history_record)

                setattr(
                    existing_asset,
                    field_name,
                    new_value
                )

        return existing_asset

    # 8. Create new asset
    new_asset = Asset(
        target_id=target_id,
        asset_type=asset_type,
        value=value,
        ip_address=ip_address,
        port=port,
        protocol=protocol,
        port_state=port_state,
        service_name=service_name,
        product=product,
        version=version,
        detection_method=detection_method,
        detection_confidence=detection_confidence,
        vendor=vendor,
        package_name=package_name,
        package_version=package_version,
        cpe=cpe_value,
        cpe_status=cpe_status or "unmapped",
        status=asset_status or "active",
        discovered_at=current_time,
        last_seen=current_time
    )

    db.add(new_asset)

    return new_asset
