
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import SessionLocal
from app.models.target import Target
from app.services.http_probing import (
    run_httpx,
    normalize_httpx_results
)


router = APIRouter(
    prefix="/http-probing",
    tags=["HTTP Probing"]
)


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

        return {
            "message": "HTTP probing completed successfully",
            "target_id": target.id,
            "domain": target.domain,
            "total_live_services": len(normalized_results),
            "results": normalized_results
        }

    except RuntimeError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )
