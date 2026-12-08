from app.database.connection import SessionLocal
from app.services.asset_storage import save_asset


db = SessionLocal()

try:
    # First insertion
    first_asset = save_asset(
        db=db,
        target_id=1,
        asset_type="web_service",
        value="http://127.0.0.1:8080",
        ip_address="127.0.0.1",
        port=8080,
        protocol="http"
    )

    print("First insertion:")
    print("Asset ID:", first_asset.id)
    print("Asset:", first_asset.value)

    # Save the same asset again
    second_asset = save_asset(
        db=db,
        target_id=1,
        asset_type="web_service",
        value="http://127.0.0.1:8080",
        ip_address="127.0.0.1",
        port=8080,
        protocol="http"
    )

    print("\nSecond insertion:")
    print("Asset ID:", second_asset.id)
    print("Asset:", second_asset.value)

    # Verify duplicate prevention
    assert first_asset.id == second_asset.id

    print("\nSUCCESS: Duplicate asset was not created!")

finally:
    db.close()