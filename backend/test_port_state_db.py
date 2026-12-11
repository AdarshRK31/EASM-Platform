
from app.database.connection import SessionLocal
from app.models.asset import Asset
from app.services.asset_storage import save_asset


test_cases = [
    ("open", "active", 9101),
    ("closed", "inactive", 9102),
    ("filtered", "unknown", 9103),
    ("unfiltered", "unknown", 9104),
    ("open|filtered", "unknown", 9105),
    ("closed|filtered", "unknown", 9106)
]

db = SessionLocal()

try:
    print("Testing PostgreSQL port-state storage:\n")

    for port_state, expected_status, port in test_cases:

        asset = save_asset(
            db=db,
            target_id=2,
            asset_type="network_service_test",
            value="192.0.2.100",
            ip_address="192.0.2.100",
            port=port,
            protocol="tcp",
            port_state=port_state,
            service_name="test-service"
        )

        assert asset.port_state == port_state
        assert asset.status == expected_status

        print(
            f"{port_state:15} -> "
            f"{asset.status:10} PASS"
        )

    print("\nAll database storage tests passed!")

finally:
    # Flush pending ORM changes before bulk deletion
    db.flush()

    # Remove only the synthetic test records
    db.query(Asset).filter(
        Asset.target_id == 2,
        Asset.asset_type == "network_service_test"
    ).delete(synchronize_session=False)

    db.commit()
    db.close()

    print("Synthetic test records cleaned up.")
