
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target
from app.services.subdomain_discovery import discover_subdomains


# Create a router for subdomain discovery
router = APIRouter(
    prefix="/subdomains",
    tags=["Subdomain Discovery"]
)


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


# Subdomain discovery endpoint
@router.post("/discover")
def subdomain_discovery(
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

    # Perform subdomain discovery
    try:
        results = discover_subdomains(target.domain)

        return {
            "message": "Subdomain discovery completed successfully",
            "target_id": target.id,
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
