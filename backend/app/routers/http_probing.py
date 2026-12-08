
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target
from app.services.http_probing import (
    run_httpx,
    normalize_httpx_results
)
from app.services.asset_storage import save_asset


router = APIRouter(
    prefix="/http-probing",
    tags=["HTTP Probing"]
)


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


@router.post("/scan")
def http_probing(
    target_id: int,
    db: Session = Depends(get_db)
):

    # Retrieve registered target
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Verify authorization confirmation
    if not target.authorization_confirmed:
        raise HTTPException(
            status_code=403,
            detail="Target authorization is not confirmed"
        )

    # Execute HTTP probing
    try:
        url = f"http://{target.domain}"

        raw_results = run_httpx(url)

        normalized_results = normalize_httpx_results(
            raw_results
        )

        saved_assets = []

        # Save each discovered live web service
        for result in normalized_results:

            port_value = result.get("port")

            asset = save_asset(
                db=db,
                target_id=target.id,
                asset_type="web_service",
                value=result["url"],
                ip_address=result.get("ip"),
                port=int(port_value) if port_value else None,
                protocol=result.get("scheme")
            )

            saved_assets.append({
                "asset_id": asset.id,
                "url": asset.value,
                "ip_address": asset.ip_address,
                "port": asset.port,
                "protocol": asset.protocol
            })

        return {
            "message": "HTTP probing and asset storage completed successfully",
            "target_id": target.id,
            "domain": target.domain,
            "total_live_services": len(normalized_results),
            "total_assets_saved": len(saved_assets),
            "saved_assets": saved_assets,
            "results": normalized_results
        }

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )
