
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
    protocol: str | None = None
) -> Asset:
    """
    Save a discovered asset or update its last_seen timestamp.
    """

    # Check whether this asset already exists
    existing_asset = db.query(Asset).filter(
        Asset.target_id == target_id,
        Asset.asset_type == asset_type,
        Asset.value == value,
        Asset.port == port
    ).first()

    current_time = datetime.now(timezone.utc)

    if existing_asset:

        # Update the existing asset
        existing_asset.last_seen = current_time
        existing_asset.status = "active"

        if ip_address:
            existing_asset.ip_address = ip_address

        if protocol:
            existing_asset.protocol = protocol

        db.commit()
        db.refresh(existing_asset)

        return existing_asset

    # Create a new asset
    new_asset = Asset(
        target_id=target_id,
        asset_type=asset_type,
        value=value,
        ip_address=ip_address,
        port=port,
        protocol=protocol,
        status="active",
        discovered_at=current_time,
        last_seen=current_time
    )

    db.add(new_asset)
    db.commit()
    db.refresh(new_asset)

    return new_asset

