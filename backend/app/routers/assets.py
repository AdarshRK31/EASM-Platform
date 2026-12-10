
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.asset import Asset
from app.models.asset_history import AssetHistory


router = APIRouter(
    prefix="/assets",
    tags=["Asset Inventory"]
)


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()



# Retrieve assets with filtering, sorting and pagination
@router.get("/")
def get_all_assets(
    skip: int = 0,
    limit: int = 10,
    target_id: int | None = None,
    asset_type: str | None = None,
    status: str | None = None,
    port_state: str | None = None,
    sort_by: str = "id",
    order: str = "desc",
    db: Session = Depends(get_db)
):

    # Validate pagination
    if skip < 0:
        raise HTTPException(
            status_code=400,
            detail="Skip cannot be negative"
        )

    if limit < 1 or limit > 100:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 100"
        )

    # Allowed sorting fields
    allowed_sort_fields = {
        "id": Asset.id,
        "discovered_at": Asset.discovered_at,
        "last_seen": Asset.last_seen
    }

    if sort_by not in allowed_sort_fields:
        raise HTTPException(
            status_code=400,
            detail="Invalid sort_by field"
        )

    if order not in ["asc", "desc"]:
        raise HTTPException(
            status_code=400,
            detail="Order must be 'asc' or 'desc'"
        )

    # Start database query
    query = db.query(Asset)

    # Apply optional filters
    if target_id is not None:
        query = query.filter(
            Asset.target_id == target_id
        )

    if asset_type:
        query = query.filter(
            Asset.asset_type == asset_type
        )

    if status:
        query = query.filter(
            Asset.status == status
        )

    if port_state:
        query = query.filter(
            Asset.port_state == port_state
        )

    # Count matching records before pagination
    total_assets = query.count()

    # Apply sorting
    sort_column = allowed_sort_fields[sort_by]

    if order == "asc":
        query = query.order_by(sort_column.asc())
    else:
        query = query.order_by(sort_column.desc())

    # Apply pagination
    assets = query.offset(skip).limit(limit).all()

    return {
        "total_assets": total_assets,
        "skip": skip,
        "limit": limit,
        "returned_assets": len(assets),
        "filters": {
            "target_id": target_id,
            "asset_type": asset_type,
            "status": status,
            "port_state": port_state
        },
        "sort_by": sort_by,
        "order": order,
        "assets": assets
    }



# Retrieve assets belonging to a target
# Keep this specific route before /{asset_id}
@router.get("/target/{target_id}")
def get_assets_by_target(
    target_id: int,
    asset_type: str | None = None,
    db: Session = Depends(get_db)
):

    query = db.query(Asset).filter(
        Asset.target_id == target_id
    )

    if asset_type:
        query = query.filter(
            Asset.asset_type == asset_type
        )

    assets = query.order_by(
        Asset.id.desc()
    ).all()

    return {
        "target_id": target_id,
        "asset_type_filter": asset_type,
        "total_assets": len(assets),
        "assets": assets
    }


# Retrieve asset history with pagination
@router.get("/{asset_id}/history")
def get_asset_history(
    asset_id: int,
    skip: int = 0,
    limit: int = 10,
    db: Session = Depends(get_db)
):

    # Validate pagination
    if skip < 0:
        raise HTTPException(
            status_code=400,
            detail="Skip cannot be negative"
        )

    if limit < 1 or limit > 100:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 100"
        )

    # Verify that the asset exists
    asset = db.query(Asset).filter(
        Asset.id == asset_id
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Asset not found"
        )

    # Retrieve total history count
    total_history = db.query(AssetHistory).filter(
        AssetHistory.asset_id == asset_id
    ).count()

    # Retrieve history records
    history_records = (
        db.query(AssetHistory)
        .filter(AssetHistory.asset_id == asset_id)
        .order_by(AssetHistory.observed_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return {
        "asset_id": asset_id,
        "total_history": total_history,
        "skip": skip,
        "limit": limit,
        "returned_records": len(history_records),
        "history": history_records
    }


# Retrieve one asset by ID
@router.get("/{asset_id}")
def get_asset_by_id(
    asset_id: int,
    db: Session = Depends(get_db)
):

    asset = db.query(Asset).filter(
        Asset.id == asset_id
    ).first()

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Asset not found"
        )

    return asset
