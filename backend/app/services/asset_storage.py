
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.asset import Asset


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
    cpe: list[str] | None = None
) -> Asset:
    """
    Save a discovered asset or update its existing record.

    Handles network port states and service information.
    Does not commit the transaction.
    The calling function controls commit and rollback.
    """

    # Validate port state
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

    # Determine asset status from port state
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

    # Find existing asset
    existing_asset = db.query(Asset).filter(
        Asset.target_id == target_id,
        Asset.asset_type == asset_type,
        Asset.value == value,
        Asset.port == port
    ).first()

    current_time = datetime.now(timezone.utc)

    # Convert confidence to integer
    if detection_confidence is not None:
        try:
            detection_confidence = int(detection_confidence)

            if not 0 <= detection_confidence <= 10:
                raise ValueError(
                    "Confidence must be between 0 and 10"
                )

        except (TypeError, ValueError):
            raise ValueError(
                "Invalid Nmap detection confidence"
            )

    # Convert CPE list into newline-separated text
    cpe_value = (
        "\n".join(cpe)
        if cpe is not None
        else None
    )

    if existing_asset:

        existing_asset.last_seen = current_time

        if asset_status is not None:
            existing_asset.status = asset_status

        if ip_address is not None:
            existing_asset.ip_address = ip_address

        if protocol is not None:
            existing_asset.protocol = protocol

        if port_state is not None:
            existing_asset.port_state = port_state

        if service_name is not None:
            existing_asset.service_name = service_name

        if product is not None:
            existing_asset.product = product

        if version is not None:
            existing_asset.version = version

        if detection_method is not None:
            existing_asset.detection_method = detection_method

        if detection_confidence is not None:
            existing_asset.detection_confidence = detection_confidence

        if cpe is not None:
            existing_asset.cpe = cpe_value

        return existing_asset

    # Create new asset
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
        cpe=cpe_value,
        status=asset_status or "active",
        discovered_at=current_time,
        last_seen=current_time
    )

    db.add(new_asset)

    return new_asset
