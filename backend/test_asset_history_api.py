
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routers.assets import router, get_db


app = FastAPI()
app.include_router(router)

client = TestClient(app)


class TestAssetHistoryAPI(unittest.TestCase):

    def setUp(self):
        self.mock_db = MagicMock()

        def override_get_db():
            yield self.mock_db

        app.dependency_overrides[get_db] = override_get_db

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_history_success(self):

        mock_asset = SimpleNamespace(id=8)

        mock_history = SimpleNamespace(
            id=1,
            asset_id=8,
            change_type="field_updated",
            field_name="version",
            previous_value="1.31.10",
            new_value="1.32.0",
            observed_at=datetime.now(timezone.utc)
        )

        asset_query = MagicMock()
        asset_query.filter.return_value.first.return_value = mock_asset

        count_query = MagicMock()
        count_query.filter.return_value.count.return_value = 1

        history_query = MagicMock()
        history_query.filter.return_value.order_by.return_value.offset.return_value.limit.return_value.all.return_value = [
            mock_history
        ]

        self.mock_db.query.side_effect = [
            asset_query,
            count_query,
            history_query
        ]

        response = client.get("/assets/8/history")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["asset_id"], 8)
        self.assertEqual(response.json()["total_history"], 1)
        self.assertEqual(response.json()["returned_records"], 1)
        self.assertEqual(
            response.json()["history"][0]["field_name"],
            "version"
        )

    def test_asset_not_found(self):

        asset_query = MagicMock()
        asset_query.filter.return_value.first.return_value = None

        self.mock_db.query.return_value = asset_query

        response = client.get("/assets/99999/history")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json()["detail"],
            "Asset not found"
        )

    def test_invalid_skip(self):

        response = client.get("/assets/8/history?skip=-1")

        self.assertEqual(response.status_code, 400)

    def test_invalid_limit(self):

        response = client.get("/assets/8/history?limit=101")

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
