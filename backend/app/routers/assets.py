
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.asset import Asset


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


# Retrieve all discovered assets with pagination
@router.get("/")
def get_all_assets(
    skip: int = 0,
    limit: int = 10,
    db: Session = Depends(get_db)
):

    # Validate pagination parameters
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

    # Retrieve total asset count
    total_assets = db.query(Asset).count()

    # Retrieve paginated assets
    assets = db.query(Asset).order_by(
        Asset.id.desc()
    ).offset(skip).limit(limit).all()

    return {
        "total_assets": total_assets,
        "skip": skip,
        "limit": limit,
        "returned_assets": len(assets),
        "assets": assets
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


# Retrieve assets belonging to a target
@router.get("/target/{target_id}")
def get_assets_by_target(
    target_id: int,
    asset_type: str | None = None,
    db: Session = Depends(get_db)
):

    query = db.query(Asset).filter(
        Asset.target_id == target_id
    )

    # Filter by asset type when provided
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
