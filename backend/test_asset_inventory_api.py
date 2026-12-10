
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routers.assets import router, get_db


app = FastAPI()
app.include_router(router)

client = TestClient(app)


class TestAssetInventoryAPI(unittest.TestCase):

    def setUp(self):
        self.mock_db = MagicMock()

        def override_get_db():
            yield self.mock_db

        app.dependency_overrides[get_db] = override_get_db

        self.mock_query = MagicMock()
        self.mock_query.filter.return_value = self.mock_query
        self.mock_query.order_by.return_value = self.mock_query
        self.mock_query.offset.return_value = self.mock_query
        self.mock_query.limit.return_value = self.mock_query

        self.mock_db.query.return_value = self.mock_query

    def tearDown(self):
        app.dependency_overrides.clear()

    # Test 1: Default asset listing
    def test_get_all_assets(self):

        mock_asset = SimpleNamespace(
            id=8,
            value="127.0.0.1",
            status="active"
        )

        self.mock_query.count.return_value = 1
        self.mock_query.all.return_value = [mock_asset]

        response = client.get("/assets/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total_assets"], 1)
        self.assertEqual(response.json()["returned_assets"], 1)
        self.assertEqual(response.json()["sort_by"], "id")
        self.assertEqual(response.json()["order"], "desc")

    # Test 2: Filter assets by status
    def test_filter_by_status(self):

        mock_asset = SimpleNamespace(
            id=8,
            value="127.0.0.1",
            status="active"
        )

        self.mock_query.count.return_value = 1
        self.mock_query.all.return_value = [mock_asset]

        response = client.get("/assets/?status=active")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["filters"]["status"], "active")
        self.assertEqual(
            response.json()["assets"][0]["status"],
            "active"
        )

    # Test 3: Combined filters and sorting
    def test_combined_filters_and_sorting(self):

        mock_asset = SimpleNamespace(
            id=8,
            value="127.0.0.1",
            status="active",
            target_id=1,
            port_state="open"
        )

        self.mock_query.count.return_value = 1
        self.mock_query.all.return_value = [mock_asset]

        response = client.get(
            "/assets/?target_id=1&status=active"
            "&port_state=open&sort_by=last_seen&order=desc"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["filters"]["target_id"], 1)
        self.assertEqual(response.json()["filters"]["status"], "active")
        self.assertEqual(response.json()["filters"]["port_state"], "open")
        self.assertEqual(response.json()["sort_by"], "last_seen")
        self.assertEqual(response.json()["order"], "desc")

    # Test 4: Invalid sorting field
    def test_invalid_sort_field(self):

        response = client.get("/assets/?sort_by=invalid")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json()["detail"],
            "Invalid sort_by field"
        )

    # Test 5: Invalid sorting order
    def test_invalid_sort_order(self):

        response = client.get("/assets/?order=random")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json()["detail"],
            "Order must be 'asc' or 'desc'"
        )

    # Test 6: Invalid pagination
    def test_invalid_pagination(self):

        response = client.get("/assets/?skip=-1")

        self.assertEqual(response.status_code, 400)

        response = client.get("/assets/?limit=101")

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
