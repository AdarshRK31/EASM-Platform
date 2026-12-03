
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target, TargetCreate


# Create a router for target-related endpoints
router = APIRouter(
    prefix="/targets",
    tags=["Targets"]
)


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


# Register a new target
@router.post("/")
def register_target(
    target: TargetCreate,
    db: Session = Depends(get_db)
):

    # Check whether the domain already exists
    existing_target = db.query(Target).filter(
        Target.domain == target.domain
    ).first()

    if existing_target:
        raise HTTPException(
            status_code=409,
            detail="This target is already registered"
        )

    # Create a new database record
    new_target = Target(
        domain=target.domain,
        authorization_confirmed=target.authorization_confirmed
    )

    db.add(new_target)
    db.commit()
    db.refresh(new_target)

    return {
        "message": "Target registered successfully",
        "target": {
            "id": new_target.id,
            "domain": new_target.domain,
            "authorization_confirmed": new_target.authorization_confirmed,
            "created_at": new_target.created_at
        }
    }


# Get all registered targets
@router.get("/")
def get_targets(db: Session = Depends(get_db)):

    registered_targets = db.query(Target).all()

    return {
        "total_targets": len(registered_targets),
        "targets": [
            {
                "id": target.id,
                "domain": target.domain,
                "authorization_confirmed": target.authorization_confirmed,
                "created_at": target.created_at
            }
            for target in registered_targets
        ]
    }


# Get a specific target by ID
@router.get("/{target_id}")
def get_target(
    target_id: int,
    db: Session = Depends(get_db)
):

    # Search for the target in PostgreSQL
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    # Return an error if the target does not exist
    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Return the target details
    return {
        "id": target.id,
        "domain": target.domain,
        "authorization_confirmed": target.authorization_confirmed,
        "created_at": target.created_at
    }



# Delete a registered target
@router.delete("/{target_id}")
def delete_target(
    target_id: int,
    db: Session = Depends(get_db)
):

    # Find the target in PostgreSQL
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    # Check whether the target exists
    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Store the domain before deletion
    deleted_domain = target.domain

    # Delete the target
    db.delete(target)
    db.commit()

    return {
        "message": "Target deleted successfully",
        "deleted_target": deleted_domain
    }




# Update an existing target
@router.put("/{target_id}")
def update_target(
    target_id: int,
    updated_data: TargetCreate,
    db: Session = Depends(get_db)
):

    # Find the existing target
    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Check whether another target already uses this domain
    existing_target = db.query(Target).filter(
        Target.domain == updated_data.domain,
        Target.id != target_id
    ).first()

    if existing_target:
        raise HTTPException(
            status_code=409,
            detail="Another target already uses this domain"
        )

    # Update target details
    target.domain = updated_data.domain
    target.authorization_confirmed = updated_data.authorization_confirmed

    db.commit()
    db.refresh(target)

    return {
        "message": "Target updated successfully",
        "target": {
            "id": target.id,
            "domain": target.domain,
            "authorization_confirmed": target.authorization_confirmed,
            "created_at": target.created_at
        }
    }


