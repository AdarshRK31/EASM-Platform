
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target
from app.services.discovery_orchestrator import run_discovery


router = APIRouter(
    prefix="/discovery",
    tags=["Unified Discovery"]
)


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


@router.post("/run")
def start_discovery(
    target_id: int,
    db: Session = Depends(get_db)
):
    """
    Run the complete discovery workflow for a registered target.

    The target must exist and have authorization confirmed.
    """

    # 1. Find registered target
    target = (
        db.query(Target)
        .filter(Target.id == target_id)
        .first()
    )

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Target not found"
        )

    # 2. Verify authorization confirmation
    if not target.authorization_confirmed:
        raise HTTPException(
            status_code=403,
            detail="Target authorization has not been confirmed"
        )

    # 3. Execute discovery workflow
    try:
        result = run_discovery(
            db=db,
            target_id=target.id,
            root_domain=target.domain
        )

        return result

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except RuntimeError as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred during discovery"
        )
