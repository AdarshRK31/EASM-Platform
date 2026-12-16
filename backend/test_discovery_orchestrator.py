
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
        mock_subdomains.return_value = {
            "domain": "example.com",
            "total_subdomains": 2,
            "subdomains": [
                "api.example.com",
                "dev.example.com",
                "evil-example.com"
            ]
        }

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

        def create_mock_asset(**kwargs):
            asset = MagicMock()
            asset.id = 100 + mock_save_asset.call_count
            asset.value = kwargs["value"]
            return asset

        mock_save_asset.side_effect = create_mock_asset

        result = run_discovery(
            db=self.db,
            target_id=self.target_id,
            root_domain=self.root_domain,
            target_type="root_domain"
        )

        self.assertEqual(result["target_type"], "root_domain")

        self.assertEqual(
            result["modules"]["subdomain_discovery"]["subdomains"],
            ["api.example.com", "dev.example.com"]
        )

        self.assertNotIn(
            "evil-example.com",
            result["modules"]["subdomain_discovery"]["subdomains"]
        )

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

        self.assertGreater(result["total_assets_saved"], 0)

        for asset in result["saved_assets"]:
            self.assertIsNotNone(asset["asset_id"])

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
        mock_subdomains.return_value = {
            "domain": "example.com",
            "total_subdomains": 1,
            "subdomains": ["api.example.com"]
        }

        mock_dns.return_value = {
            "domain": "example.com",
            "total_records": 0,
            "records": []
        }

        mock_httpx.return_value = []
        mock_normalize.return_value = []

        mock_asset = MagicMock()
        mock_asset.id = 101
        mock_save_asset.return_value = mock_asset

        self.db.flush.side_effect = RuntimeError(
            "Simulated database flush failure"
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "Simulated database flush failure"
        ):
            run_discovery(
                db=self.db,
                target_id=self.target_id,
                root_domain=self.root_domain
            )

        self.db.flush.assert_called_once()
        self.db.rollback.assert_called_once()
        self.db.commit.assert_not_called()

    @patch("app.services.discovery_orchestrator.discover_subdomains")
    def test_unsupported_target_type(self, mock_subdomains):

        with self.assertRaisesRegex(
            ValueError,
            "Unsupported target type"
        ):
            run_discovery(
                db=self.db,
                target_id=self.target_id,
                root_domain=self.root_domain,
                target_type="invalid_type"
            )

        mock_subdomains.assert_not_called()

        self.db.flush.assert_not_called()
        self.db.commit.assert_not_called()
        self.db.rollback.assert_not_called()

    @patch("app.services.discovery_orchestrator.save_asset")
    @patch("app.services.discovery_orchestrator.run_httpx")
    @patch("app.services.discovery_orchestrator.normalize_httpx_results")
    @patch("app.services.discovery_orchestrator.discover_dns")
    @patch("app.services.discovery_orchestrator.discover_subdomains")
    def test_subdomain_target_uses_exact_scope(
        self,
        mock_subdomains,
        mock_dns,
        mock_normalize,
        mock_httpx,
        mock_save_asset
    ):
        mock_dns.return_value = {
            "domain": "api.example.com",
            "total_records": 1,
            "records": [
                {
                    "domain": "api.example.com",
                    "record_type": "A",
                    "value": "192.0.2.10"
                },
                {
                    "domain": "admin.example.com",
                    "record_type": "A",
                    "value": "192.0.2.20"
                }
            ]
        }

        mock_normalize.return_value = [
            {
                "url": "https://api.example.com",
                "host": "api.example.com",
                "ip": "192.0.2.10",
                "port": 443,
                "scheme": "https"
            },
            {
                "url": "https://admin.example.com",
                "host": "admin.example.com",
                "ip": "192.0.2.20",
                "port": 443,
                "scheme": "https"
            }
        ]

        def create_mock_asset(**kwargs):
            asset = MagicMock()
            asset.id = 100 + mock_save_asset.call_count
            asset.value = kwargs["value"]
            return asset

        mock_save_asset.side_effect = create_mock_asset

        result = run_discovery(
            db=self.db,
            target_id=self.target_id,
            root_domain="api.example.com",
            target_type="subdomain"
        )

        mock_subdomains.assert_not_called()
        mock_dns.assert_called_once_with("api.example.com")

        self.assertEqual(mock_httpx.call_count, 2)

        for call in mock_httpx.call_args_list:
            self.assertIn(
                call.args[0],
                (
                    "http://api.example.com",
                    "https://api.example.com"
                )
            )

        self.assertNotIn(
            "192.0.2.20",
            [asset["value"] for asset in result["saved_assets"]]
        )

        self.assertEqual(result["target_type"], "subdomain")
        self.db.commit.assert_called_once()
        self.db.rollback.assert_not_called()

    @patch("app.services.discovery_orchestrator.discover_subdomains")
    def test_ip_address_workflow_not_implemented(self, mock_subdomains):

        with self.assertRaisesRegex(
            ValueError,
            "has not been implemented yet"
        ):
            run_discovery(
                db=self.db,
                target_id=self.target_id,
                root_domain="192.168.1.10",
                target_type="ip_address"
            )

        mock_subdomains.assert_not_called()

        self.db.flush.assert_not_called()
        self.db.commit.assert_not_called()
        self.db.rollback.assert_not_called()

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
