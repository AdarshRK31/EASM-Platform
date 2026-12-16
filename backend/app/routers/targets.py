
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.target import Target, TargetCreate, classify_target


router = APIRouter(
    prefix="/targets",
    tags=["Targets"]
)


# Register a new target
@router.post("/")
def register_target(
    target: TargetCreate,
    db: Session = Depends(get_db)
):
    # Check whether the target already exists
    existing_target = db.query(Target).filter(
        Target.domain == target.domain
    ).first()

    if existing_target:
        raise HTTPException(
            status_code=409,
            detail="This target is already registered"
        )

    # Automatically classify the target
    target_type = classify_target(target.domain)

    # Create a new database record
    new_target = Target(
        domain=target.domain,
        target_type=target_type,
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
            "target_type": new_target.target_type,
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
                "target_type": target.target_type,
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

    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    return {
        "id": target.id,
        "domain": target.domain,
        "target_type": target.target_type,
        "authorization_confirmed": target.authorization_confirmed,
        "created_at": target.created_at
    }


# Delete a registered target
@router.delete("/{target_id}")
def delete_target(
    target_id: int,
    db: Session = Depends(get_db)
):

    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    deleted_domain = target.domain
    deleted_target_type = target.target_type

    db.delete(target)
    db.commit()

    return {
        "message": "Target deleted successfully",
        "deleted_target": deleted_domain,
        "target_type": deleted_target_type
    }


# Update an existing target
@router.put("/{target_id}")
def update_target(
    target_id: int,
    updated_data: TargetCreate,
    db: Session = Depends(get_db)
):

    target = db.query(Target).filter(
        Target.id == target_id
    ).first()

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # Check for duplicate targets
    existing_target = db.query(Target).filter(
        Target.domain == updated_data.domain,
        Target.id != target_id
    ).first()

    if existing_target:
        raise HTTPException(
            status_code=409,
            detail="Another target already uses this domain"
        )

    # Reclassify the target whenever its domain/IP changes
    target_type = classify_target(updated_data.domain)

    # Update target details
    target.domain = updated_data.domain
    target.target_type = target_type
    target.authorization_confirmed = (
        updated_data.authorization_confirmed
    )

    db.commit()
    db.refresh(target)

    return {
        "message": "Target updated successfully",
        "target": {
            "id": target.id,
            "domain": target.domain,
            "target_type": target.target_type,
            "authorization_confirmed": target.authorization_confirmed,
            "created_at": target.created_at
        }
    }
