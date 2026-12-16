
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from main import app
from app.database.connection import get_db


class TestNetworkScanningAPI(unittest.TestCase):

    def setUp(self):

        self.db = MagicMock()

        app.dependency_overrides[get_db] = lambda: self.db

        self.client = TestClient(app)

    def tearDown(self):

        app.dependency_overrides.clear()

    @patch("app.routers.network_scanning.scan_network_target")
    def test_local_lab_scan(self, mock_scan):

        mock_scan.return_value = {
            "total_hosts": 1,
            "total_ports": 1,
            "hosts": [
                {
                    "ip_address": "127.0.0.1",
                    "host_status": "up",
                    "ports": [
                        {
                            "port": 8080,
                            "protocol": "tcp",
                            "state": "open",
                            "service": "http",
                            "product": "Test Server",
                            "version": "1.0",
                            "method": "nmap",
                            "confidence": 10,
                            "cpe": None
                        }
                    ]
                }
            ]
        }

        response = self.client.post(
            "/network-scanning/scan-lab"
        )

        self.assertEqual(response.status_code, 200)

        data = response.json()

        self.assertEqual(
            data["message"],
            "Local lab scan completed successfully"
        )

        self.assertEqual(data["total_hosts"], 1)
        self.assertEqual(data["total_ports"], 1)

        self.assertEqual(
            data["scan_scope"]["ip_address"],
            "127.0.0.1"
        )

        self.assertIn("hosts", data)

        mock_scan.assert_called_once_with(
            target="127.0.0.1",
            port=8080
        )

        # Local scan must not modify registered assets.
        self.db.commit.assert_not_called()
        self.db.flush.assert_not_called()

    @patch("app.routers.network_scanning.scan_network_target")
    def test_local_lab_scan_failure(self, mock_scan):

        mock_scan.side_effect = RuntimeError(
            "Nmap execution failed"
        )

        response = self.client.post(
            "/network-scanning/scan-lab"
        )

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.json()["detail"],
            "Nmap execution failed"
        )

    def test_target_not_found(self):

        self.db.query.return_value.filter.return_value.first.return_value = None

        response = self.client.post(
            "/network-scanning/scan?target_id=999"
        )

        self.assertEqual(response.status_code, 404)

        self.assertEqual(
            response.json()["detail"],
            "Target not found"
        )

    def test_unauthorized_target(self):

        target = MagicMock()
        target.authorization_confirmed = False
        target.target_type = "ip_address"

        self.db.query.return_value.filter.return_value.first.return_value = target

        response = self.client.post(
            "/network-scanning/scan?target_id=1"
        )

        self.assertEqual(response.status_code, 403)

        self.assertEqual(
            response.json()["detail"],
            "Target authorization has not been confirmed"
        )

    def test_non_ip_target(self):

        target = MagicMock()
        target.authorization_confirmed = True
        target.target_type = "root_domain"

        self.db.query.return_value.filter.return_value.first.return_value = target

        response = self.client.post(
            "/network-scanning/scan?target_id=1"
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            "Network scanning requires",
            response.json()["detail"]
        )

    def test_authorized_ip_target_not_implemented(self):

        target = MagicMock()
        target.authorization_confirmed = True
        target.target_type = "ip_address"

        self.db.query.return_value.filter.return_value.first.return_value = target

        response = self.client.post(
            "/network-scanning/scan?target_id=1"
        )

        self.assertEqual(response.status_code, 501)

        self.assertIn(
            "Registered IP scanning is not implemented yet",
            response.json()["detail"]
        )

        # No registered-target scan or database modification.
        self.db.commit.assert_not_called()
        self.db.flush.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
