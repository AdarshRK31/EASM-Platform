
import unittest
from uuid import uuid4

from app.database.connection import SessionLocal
from app.models.asset import Asset
from app.models.asset_history import AssetHistory
from app.services.asset_storage import save_asset


class TestAssetHistoryDatabase(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.target_id = 1
        self.test_value = f"asset-history-test-{uuid4().hex}"

    def tearDown(self):
        self.db.rollback()
        self.db.close()

    def test_version_change_is_saved_to_history(self):

        # 1. Create a dedicated test asset
        asset = save_asset(
            db=self.db,
            target_id=self.target_id,
            asset_type="network_service",
            value=self.test_value,
            ip_address="127.0.0.1",
            port=18080,
            protocol="tcp",
            service_name="http",
            product="nginx",
            version="1.31.10",
            port_state="open"
        )

        self.db.flush()

        asset_id = asset.id

        self.assertIsNotNone(asset_id)

        # 2. Update the service version
        updated_asset = save_asset(
            db=self.db,
            target_id=self.target_id,
            asset_type="network_service",
            value=self.test_value,
            ip_address="127.0.0.1",
            port=18080,
            protocol="tcp",
            service_name="http",
            product="nginx",
            version="1.32.0",
            port_state="open"
        )

        self.db.flush()

        # 3. Verify current asset version
        self.assertEqual(updated_asset.version, "1.32.0")

        # 4. Retrieve history record from PostgreSQL
        history = (
            self.db.query(AssetHistory)
            .filter(
                AssetHistory.asset_id == asset_id,
                AssetHistory.field_name == "version"
            )
            .first()
        )

        self.assertIsNotNone(history)

        # 5. Verify previous and new values
        self.assertEqual(history.previous_value, "1.31.10")
        self.assertEqual(history.new_value, "1.32.0")
        self.assertEqual(history.change_type, "field_updated")
        self.assertEqual(history.target_id, self.target_id)

        print("\nAsset history integration test passed")
        print("Asset ID:", asset_id)
        print("Previous version:", history.previous_value)
        print("New version:", history.new_value)

    def test_unchanged_version_creates_no_history(self):

        # Create a dedicated test asset
        asset = save_asset(
            db=self.db,
            target_id=self.target_id,
            asset_type="network_service",
            value=self.test_value,
            port=18081,
            version="1.31.10"
        )

        self.db.flush()

        asset_id = asset.id

        # Submit the same version again
        save_asset(
            db=self.db,
            target_id=self.target_id,
            asset_type="network_service",
            value=self.test_value,
            port=18081,
            version="1.31.10"
        )

        self.db.flush()

        # No version history should exist
        history_count = (
            self.db.query(AssetHistory)
            .filter(
                AssetHistory.asset_id == asset_id,
                AssetHistory.field_name == "version"
            )
            .count()
        )

        self.assertEqual(history_count, 0)

        print("\nUnchanged version test passed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
