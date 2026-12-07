from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target
from app.services.dns_discovery import discover_dns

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

        return {
            "message": "DNS discovery completed successfully",
            "target_id": target.id,
            "results": results
        }

    except (ValueError, RuntimeError) as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


        