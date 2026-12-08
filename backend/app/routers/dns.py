
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target
from app.services.dns_discovery import discover_dns
from app.services.asset_storage import save_asset


# Create a router for DNS discovery
router = APIRouter(
    prefix="/dns",
    tags=["DNS Discovery"]
)


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


@router.post("/discover")
def dns_discovery(
    target_id: int,
    db: Session = Depends(get_db)
):

    # Find the registered target
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    # Check whether the target exists
    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Check authorization confirmation
    if not target.authorization_confirmed:
        raise HTTPException(
            status_code=403,
            detail="Target authorization is not confirmed"
        )

    # Perform DNS discovery
    try:
        results = discover_dns(target.domain)

        dns_records = results["records"]
        saved_assets = []

        # Save each DNS record
        for record in dns_records:

            asset = save_asset(
                db=db,
                target_id=target.id,
                asset_type=f"dns_{record['record_type'].lower()}",
                value=record["value"]
            )

            saved_assets.append({
                "asset_id": asset.id,
                "record_type": record["record_type"],
                "value": record["value"]
            })

        return {
            "message": "DNS discovery and storage completed successfully",
            "target_id": target.id,
            "total_dns_records": len(dns_records),
            "total_assets_saved": len(saved_assets),
            "saved_assets": saved_assets,
            "results": results
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )
