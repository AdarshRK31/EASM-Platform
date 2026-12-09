
import unittest
from unittest.mock import MagicMock, patch

from app.services.discovery_orchestrator import (
    run_discovery,
    is_in_authorized_scope
)


class TestDiscoveryOrchestrator(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()
        self.target_id = 1
        self.root_domain = "example.com"

    @patch("app.services.discovery_orchestrator.save_asset")
    @patch("app.services.discovery_orchestrator.run_httpx")
    @patch("app.services.discovery_orchestrator.normalize_httpx_results")
    @patch("app.services.discovery_orchestrator.discover_dns")
    @patch("app.services.discovery_orchestrator.discover_subdomains")
    def test_complete_discovery_workflow(
        self,
        mock_subdomains,
        mock_dns,
        mock_normalize,
        mock_httpx,
        mock_save_asset
    ):
        # Mock subdomain discovery
        mock_subdomains.return_value = {
            "domain": "example.com",
            "total_subdomains": 2,
            "subdomains": [
                "api.example.com",
                "dev.example.com",
                "evil-example.com"
            ]
        }

        # Mock DNS discovery
        mock_dns.return_value = {
            "domain": "example.com",
            "total_records": 1,
            "records": [
                {
                    "domain": "example.com",
                    "record_type": "A",
                    "value": "192.0.2.10"
                }
            ]
        }

        # Mock HTTP probing
        mock_httpx.return_value = [{"mock": "httpx-result"}]

        mock_normalize.return_value = [
            {
                "url": "https://example.com",
                "host": "example.com",
                "ip": "192.0.2.10",
                "port": 443,
                "scheme": "https"
            }
        ]

        # Mock asset storage
        def create_mock_asset(**kwargs):
            asset = MagicMock()
            asset.id = 100 + mock_save_asset.call_count
            asset.value = kwargs["value"]
            return asset

        mock_save_asset.side_effect = create_mock_asset

        # Execute workflow
        result = run_discovery(
            db=self.db,
            target_id=self.target_id,
            root_domain=self.root_domain
        )

        # Verify subdomain filtering
        self.assertEqual(
            result["modules"]["subdomain_discovery"]["subdomains"],
            ["api.example.com", "dev.example.com"]
        )

        # Verify external hostname was rejected
        self.assertNotIn(
            "evil-example.com",
            result["modules"]["subdomain_discovery"]["subdomains"]
        )

        # Verify module statuses
        self.assertEqual(
            result["modules"]["subdomain_discovery"]["status"],
            "completed"
        )

        self.assertEqual(
            result["modules"]["dns_discovery"]["status"],
            "completed"
        )

        self.assertEqual(
            result["modules"]["http_probing"]["status"],
            "completed"
        )

        # Verify assets were saved
        self.assertGreater(result["total_assets_saved"], 0)

        # Verify generated asset IDs are present
        for asset in result["saved_assets"]:
            self.assertIsNotNone(asset["asset_id"])

        # Verify transaction was committed
        self.db.flush.assert_called_once()
        self.db.commit.assert_called_once()
        self.db.rollback.assert_not_called()

    @patch("app.services.discovery_orchestrator.save_asset")
    @patch("app.services.discovery_orchestrator.run_httpx")
    @patch("app.services.discovery_orchestrator.normalize_httpx_results")
    @patch("app.services.discovery_orchestrator.discover_dns")
    @patch("app.services.discovery_orchestrator.discover_subdomains")
    def test_database_rollback_on_unexpected_error(
        self,
        mock_subdomains,
        mock_dns,
        mock_normalize,
        mock_httpx,
        mock_save_asset
    ):
        # Mock subdomain discovery with one valid subdomain
        mock_subdomains.return_value = {
            "domain": "example.com",
            "total_subdomains": 1,
            "subdomains": ["api.example.com"]
        }

        # Mock DNS discovery with no records
        mock_dns.return_value = {
            "domain": "example.com",
            "total_records": 0,
            "records": []
        }

        # Mock HTTP probing with no results
        mock_httpx.return_value = []
        mock_normalize.return_value = []

        # Asset storage succeeds
        mock_asset = MagicMock()
        mock_asset.id = 101
        mock_save_asset.return_value = mock_asset

        # Simulate an unexpected database flush failure
        self.db.flush.side_effect = RuntimeError(
            "Simulated database flush failure"
        )

        # Execute workflow and verify that the error propagates
        with self.assertRaisesRegex(
            RuntimeError,
            "Simulated database flush failure"
        ):
            run_discovery(
                db=self.db,
                target_id=self.target_id,
                root_domain=self.root_domain
            )

        # Verify rollback was triggered
        self.db.flush.assert_called_once()
        self.db.rollback.assert_called_once()

        # Verify commit never happened
        self.db.commit.assert_not_called()

    def test_authorized_scope_validation(self):

        self.assertTrue(
            is_in_authorized_scope(
                "example.com",
                "example.com"
            )
        )

        self.assertTrue(
            is_in_authorized_scope(
                "api.example.com",
                "example.com"
            )
        )

        self.assertFalse(
            is_in_authorized_scope(
                "evil-example.com",
                "example.com"
            )
        )

        self.assertFalse(
            is_in_authorized_scope(
                "example.com.attacker.org",
                "example.com"
            )
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
