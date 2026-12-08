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

    # Run Nmap against the authorized local lab only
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

    # Save discovered network services
    saved_assets = []

    for host in results["hosts"]:

        for port_info in host["ports"]:

            asset = save_asset(
                db=db,
                target_id=target_id,
                asset_type="network_service",
                value=host["ip_address"],
                ip_address=host["ip_address"],
                port=port_info["port"],
                protocol=port_info["protocol"]
            )

            saved_assets.append({
                "asset_id": asset.id,
                "ip_address": host["ip_address"],
                "port": port_info["port"],
                "protocol": port_info["protocol"],
                "state": port_info["state"],
                "service": port_info["service"],
                "product": port_info["product"],
                "version": port_info["version"]
            })

    return {
        "message": "Network scan completed successfully",
        "target_id": target_id,
        "total_hosts": results["total_hosts"],
        "total_ports": results["total_ports"],
        "saved_assets": saved_assets
    }

    