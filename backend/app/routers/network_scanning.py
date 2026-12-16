
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.target import Target
from app.services.network_scanning import scan_network_target


router = APIRouter(
    prefix="/network-scanning",
    tags=["Network Scanning"]
)


# -------------------------------------------------
# 1. LOCAL LAB SCANNING
# -------------------------------------------------

@router.post("/scan-lab")
def scan_local_lab():

    """
    Scan the local Nmap lab service.

    This endpoint is strictly limited to:
        IP: 127.0.0.1
        Port: 8080

    Results are returned for inspection only.
    They are NOT associated with registered targets
    and are NOT stored in the asset database.
    """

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

    return {
        "message": "Local lab scan completed successfully",
        "scan_scope": {
            "ip_address": "127.0.0.1",
            "port": 8080
        },
        "storage": "Results were not saved to registered assets",
        "total_hosts": results["total_hosts"],
        "total_ports": results["total_ports"],
        "hosts": results["hosts"]
    }


# -------------------------------------------------
# 2. REGISTERED TARGET SCANNING
# -------------------------------------------------

@router.post("/scan")
def scan_registered_target(
    target_id: int,
    db: Session = Depends(get_db)
):

    """
    Scan a registered and authorized IP target.

    Registered-target scanning is intentionally disabled
    until dedicated IP scope validation and safe scanning
    controls are implemented.
    """

    # Find registered target
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Check authorization
    if not target.authorization_confirmed:
        raise HTTPException(
            status_code=403,
            detail="Target authorization has not been confirmed"
        )

    # Only IP targets can use the future network scanner.
    if target.target_type != "ip_address":
        raise HTTPException(
            status_code=400,
            detail=(
                "Network scanning requires a registered "
                "IPv4 or IPv6 target"
            )
        )

    # Do not scan localhost and attribute the result
    # to a different registered IP target.
    raise HTTPException(
        status_code=501,
        detail=(
            "Registered IP scanning is not implemented yet. "
            "Use /scan-lab for local lab testing. "
            "No registered target was scanned or modified."
        )
    )
