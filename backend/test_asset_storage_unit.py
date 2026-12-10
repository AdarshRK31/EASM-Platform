
import unittest
from unittest.mock import MagicMock

from app.models.asset import Asset
from app.models.asset_history import AssetHistory
from app.services.asset_storage import save_asset


class TestAssetStorage(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()
        self.query = self.db.query.return_value
        self.filtered_query = self.query.filter.return_value

    def test_create_new_asset(self):

        self.filtered_query.first.return_value = None

        asset = save_asset(
            db=self.db,
            target_id=1,
            asset_type="web_service",
            value="http://127.0.0.1:8080",
            ip_address="127.0.0.1",
            port=8080,
            protocol="http"
        )

        self.assertIsInstance(asset, Asset)
        self.assertEqual(asset.target_id, 1)
        self.assertEqual(asset.status, "active")

        self.db.add.assert_called_once_with(asset)

    def test_new_asset_does_not_create_history(self):

        self.filtered_query.first.return_value = None

        save_asset(
            db=self.db,
            target_id=1,
            asset_type="web_service",
            value="http://127.0.0.1:8080",
            port=8080
        )

        added_objects = [
            call.args[0]
            for call in self.db.add.call_args_list
        ]

        self.assertEqual(len(added_objects), 1)
        self.assertIsInstance(added_objects[0], Asset)

    def test_update_existing_asset(self):

        existing_asset = MagicMock(spec=Asset)

        existing_asset.status = "unknown"
        existing_asset.port_state = None
        existing_asset.ip_address = None
        existing_asset.protocol = None
        existing_asset.service_name = None
        existing_asset.product = None
        existing_asset.version = None
        existing_asset.detection_method = None
        existing_asset.detection_confidence = None
        existing_asset.cpe = None

        self.filtered_query.first.return_value = existing_asset

        asset = save_asset(
            db=self.db,
            target_id=1,
            asset_type="network_service",
            value="127.0.0.1",
            port=8080,
            port_state="open",
            service_name="http",
            product="nginx",
            version="1.31.10"
        )

        self.assertIs(asset, existing_asset)
        self.assertEqual(existing_asset.status, "active")
        self.assertEqual(existing_asset.port_state, "open")
        self.assertEqual(existing_asset.service_name, "http")
        self.assertEqual(existing_asset.product, "nginx")
        self.assertEqual(existing_asset.version, "1.31.10")

    def test_version_change_creates_history(self):

        existing_asset = MagicMock(spec=Asset)

        existing_asset.id = 10
        existing_asset.target_id = 1
        existing_asset.status = "active"
        existing_asset.version = "1.31.10"

        self.filtered_query.first.return_value = existing_asset

        save_asset(
            db=self.db,
            target_id=1,
            asset_type="network_service",
            value="127.0.0.1",
            port=8080,
            version="1.32.0"
        )

        history_records = [
            call.args[0]
            for call in self.db.add.call_args_list
            if isinstance(call.args[0], AssetHistory)
        ]

        self.assertEqual(len(history_records), 1)

        history = history_records[0]

        self.assertEqual(history.asset_id, 10)
        self.assertEqual(history.target_id, 1)
        self.assertEqual(history.field_name, "version")
        self.assertEqual(history.previous_value, "1.31.10")
        self.assertEqual(history.new_value, "1.32.0")
        self.assertEqual(history.change_type, "field_updated")

        self.assertEqual(existing_asset.version, "1.32.0")

    def test_unchanged_value_does_not_create_history(self):

        existing_asset = MagicMock(spec=Asset)

        existing_asset.id = 10
        existing_asset.target_id = 1
        existing_asset.version = "1.31.10"
        existing_asset.status = "active"

        self.filtered_query.first.return_value = existing_asset

        save_asset(
            db=self.db,
            target_id=1,
            asset_type="network_service",
            value="127.0.0.1",
            port=8080,
            version="1.31.10"
        )

        history_records = [
            call.args[0]
            for call in self.db.add.call_args_list
            if isinstance(call.args[0], AssetHistory)
        ]

        self.assertEqual(len(history_records), 0)

    def test_multiple_changes_create_separate_history_records(self):

        existing_asset = MagicMock(spec=Asset)

        existing_asset.id = 10
        existing_asset.target_id = 1
        existing_asset.status = "active"
        existing_asset.version = "1.31.10"
        existing_asset.product = "nginx"

        self.filtered_query.first.return_value = existing_asset

        save_asset(
            db=self.db,
            target_id=1,
            asset_type="network_service",
            value="127.0.0.1",
            port=8080,
            version="1.32.0",
            product="nginx-plus"
        )

        history_records = [
            call.args[0]
            for call in self.db.add.call_args_list
            if isinstance(call.args[0], AssetHistory)
        ]

        self.assertEqual(len(history_records), 2)

        changed_fields = {
            record.field_name for record in history_records
        }

        self.assertEqual(
            changed_fields,
            {"version", "product"}
        )

    def test_closed_port_marks_asset_inactive(self):

        existing_asset = MagicMock(spec=Asset)
        existing_asset.status = "active"
        existing_asset.port_state = "open"

        self.filtered_query.first.return_value = existing_asset

        save_asset(
            db=self.db,
            target_id=1,
            asset_type="network_service",
            value="127.0.0.1",
            port=8080,
            port_state="closed"
        )

        self.assertEqual(existing_asset.status, "inactive")

    def test_filtered_port_marks_asset_unknown(self):

        existing_asset = MagicMock(spec=Asset)
        existing_asset.status = "active"
        existing_asset.port_state = "open"

        self.filtered_query.first.return_value = existing_asset

        save_asset(
            db=self.db,
            target_id=1,
            asset_type="network_service",
            value="127.0.0.1",
            port=8080,
            port_state="filtered"
        )

        self.assertEqual(existing_asset.status, "unknown")

    def test_invalid_port_state_is_rejected(self):

        with self.assertRaisesRegex(
            ValueError,
            "Invalid Nmap port state"
        ):
            save_asset(
                db=self.db,
                target_id=1,
                asset_type="network_service",
                value="127.0.0.1",
                port=8080,
                port_state="invalid"
            )

        self.db.add.assert_not_called()

    def test_detection_confidence_validation(self):

        with self.assertRaisesRegex(
            ValueError,
            "Invalid Nmap detection confidence"
        ):
            save_asset(
                db=self.db,
                target_id=1,
                asset_type="network_service",
                value="127.0.0.1",
                port=8080,
                detection_confidence=15
            )

        self.db.add.assert_not_called()

    def test_cpe_list_is_stored_as_text(self):

        self.filtered_query.first.return_value = None

        cpe_values = [
            "cpe:/a:nginx:nginx:1.31.10",
            "cpe:/o:linux:linux_kernel"
        ]

        asset = save_asset(
            db=self.db,
            target_id=1,
            asset_type="network_service",
            value="127.0.0.1",
            port=8080,
            cpe=cpe_values
        )

        self.assertEqual(
            asset.cpe,
            "\n".join(cpe_values)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
