
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from main import app
from app.routers import discovery as discovery_router


class TestDiscoveryAPI(unittest.TestCase):

    def setUp(self):
        self.client = TestClient(app)

        # Mock database session
        self.db = MagicMock()

        # Default registered target
        self.target = SimpleNamespace(
            id=1,
            domain="example.com",
            target_type="root_domain",
            authorization_confirmed=True
        )

        # Configure database query
        query = self.db.query.return_value
        query.filter.return_value.first.return_value = self.target

        # Override database dependency
        def override_get_db():
            yield self.db

        app.dependency_overrides[
            discovery_router.get_db
        ] = override_get_db

    def tearDown(self):
        app.dependency_overrides.clear()

    @patch("app.routers.discovery.run_discovery")
    def test_successful_discovery_request(self, mock_run_discovery):

        mock_run_discovery.return_value = {
            "message": "Discovery workflow completed",
            "target_id": 1,
            "root_domain": "example.com",
            "modules": {
                "subdomain_discovery": {
                    "status": "completed",
                    "total_subdomains": 1,
                    "subdomains": ["api.example.com"]
                },
                "dns_discovery": {
                    "status": "completed",
                    "total_records": 1,
                    "records": []
                },
                "http_probing": {
                    "status": "completed",
                    "total_services": 1,
                    "services": []
                }
            },
            "total_assets_saved": 2,
            "saved_assets": [],
            "errors": []
        }

        response = self.client.post(
            "/discovery/run?target_id=1"
        )

        self.assertEqual(response.status_code, 200)

        data = response.json()

        self.assertEqual(
            data["message"],
            "Discovery workflow completed"
        )

        self.assertEqual(data["target_id"], 1)

        mock_run_discovery.assert_called_once_with(
            db=self.db,
            target_id=1,
            root_domain="example.com",
            target_type="root_domain"
        )

    @patch("app.routers.discovery.run_discovery")
    def test_unauthorized_target(self, mock_run_discovery):

        self.target.authorization_confirmed = False

        response = self.client.post(
            "/discovery/run?target_id=1"
        )

        self.assertEqual(response.status_code, 403)

        self.assertEqual(
            response.json()["detail"],
            "Target authorization has not been confirmed"
        )

        mock_run_discovery.assert_not_called()

    @patch("app.routers.discovery.run_discovery")
    def test_target_not_found(self, mock_run_discovery):

        self.db.query.return_value.filter.return_value.first.return_value = None

        response = self.client.post(
            "/discovery/run?target_id=999"
        )

        self.assertEqual(response.status_code, 404)

        self.assertEqual(
            response.json()["detail"],
            "Target not found"
        )

        mock_run_discovery.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
