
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
    cpe: list[str] | None = None
) -> Asset:
    """
    Save a discovered asset or update its existing record.

    Records changes to important asset properties in AssetHistory.
    Does not commit the transaction.
    The calling function controls commit and rollback.
    """

    # -------------------------------------------------
    # 1. VALIDATE PORT STATE
    # -------------------------------------------------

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

    # -------------------------------------------------
    # 2. DETERMINE ASSET STATUS
    # -------------------------------------------------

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

    # -------------------------------------------------
    # 3. VALIDATE DETECTION CONFIDENCE
    # -------------------------------------------------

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

    # -------------------------------------------------
    # 4. CONVERT CPE LIST TO TEXT
    # -------------------------------------------------

    cpe_value = (
        "\n".join(cpe)
        if cpe is not None
        else None
    )

    # -------------------------------------------------
    # 5. FIND EXISTING ASSET
    # -------------------------------------------------

    existing_asset = db.query(Asset).filter(
        Asset.target_id == target_id,
        Asset.asset_type == asset_type,
        Asset.value == value,
        Asset.port == port
    ).first()

    current_time = datetime.now(timezone.utc)

    # -------------------------------------------------
    # 6. UPDATE EXISTING ASSET AND RECORD HISTORY
    # -------------------------------------------------

    if existing_asset:

        # Update last seen timestamp
        existing_asset.last_seen = current_time

        # Fields eligible for update and history tracking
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
            "cpe": cpe_value
        }

        for field_name, new_value in updates.items():

            # Ignore fields not provided by the caller
            if new_value is None:
                continue

            previous_value = getattr(
                existing_asset,
                field_name
            )

            # Record history only when the value changes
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

                # Update the current asset
                setattr(
                    existing_asset,
                    field_name,
                    new_value
                )

        return existing_asset

    # -------------------------------------------------
    # 7. CREATE NEW ASSET
    # -------------------------------------------------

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
