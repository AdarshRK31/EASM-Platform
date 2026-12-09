
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target
from app.services.network_scanning import scan_network_target
from app.services.asset_storage import save_asset


router = APIRouter(
    prefix="/network-scanning",
    tags=["Network Scanning"]
)


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


@router.post("/scan")
def scan_registered_target(
    target_id: int,
    db: Session = Depends(get_db)
):

    # Find the registered target
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Run Nmap against the local lab only
    try:
        results = scan_network_target(
            target="127.0.0.1",
            port=8080
        )

    except (RuntimeError, ValueError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    saved_asset_objects = []
    skipped_hosts = []

    try:

        # Process discovered hosts
        for host in results["hosts"]:

            host_status = host.get(
                "host_status",
                "unknown"
            )

            # Skip hosts that are not confirmed up
            if host_status != "up":

                skipped_hosts.append({
                    "ip_address": host["ip_address"],
                    "host_status": host_status,
                    "message": (
                        "Host is not confirmed up. "
                        "Existing assets were not modified."
                    )
                })

                continue

            # Process discovered ports
            for port_info in host["ports"]:

                asset = save_asset(
                    db=db,
                    target_id=target_id,
                    asset_type="network_service",
                    value=host["ip_address"],
                    ip_address=host["ip_address"],
                    port=port_info["port"],
                    protocol=port_info["protocol"],
                    port_state=port_info["state"],
                    service_name=port_info["service"],
                    product=port_info["product"],
                    version=port_info["version"],
                    detection_method=port_info["method"],
                    detection_confidence=port_info["confidence"],
                    cpe=port_info["cpe"]
                )

                saved_asset_objects.append({
                    "asset": asset,
                    "host_status": host_status,
                    "port_info": port_info,
                    "ip_address": host["ip_address"]
                })

        # Send pending database changes to PostgreSQL
        # This also assigns IDs to newly created assets
        db.flush()

        # Prepare response data
        saved_assets = []

        for item in saved_asset_objects:

            asset = item["asset"]
            port_info = item["port_info"]

            saved_assets.append({
                "asset_id": asset.id,
                "ip_address": item["ip_address"],
                "host_status": item["host_status"],
                "port": port_info["port"],
                "protocol": port_info["protocol"],
                "state": port_info["state"],
                "service": port_info["service"],
                "product": port_info["product"],
                "version": port_info["version"],
                "detection_method": port_info["method"],
                "detection_confidence": asset.detection_confidence,
                "cpe": port_info["cpe"],
                "asset_status": asset.status
            })

        # Commit all scan changes together
        db.commit()

    except Exception:
        # Roll back all uncommitted scan changes
        db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Failed to store network scan results"
        )

    return {
        "message": "Network scan completed successfully",
        "target_id": target_id,
        "total_hosts": results["total_hosts"],
        "total_ports": results["total_ports"],
        "saved_assets": saved_assets,
        "skipped_hosts": skipped_hosts
    }
