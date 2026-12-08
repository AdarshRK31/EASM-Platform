
from unittest.mock import patch

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


# Simulated DNS discovery results
mock_results = {
    "domain": "example.com",
    "total_records": 3,
    "records": [
        {
            "domain": "example.com",
            "record_type": "A",
            "value": "192.0.2.10"
        },
        {
            "domain": "example.com",
            "record_type": "MX",
            "value": "mail.example.com"
        },
        {
            "domain": "example.com",
            "record_type": "NS",
            "value": "ns1.example.com"
        }
    ]
}


# Mock DNS discovery so no external queries are performed
with patch(
    "app.routers.dns.discover_dns",
    return_value=mock_results
):

    # First discovery
    first_response = client.post(
        "/dns/discover",
        params={"target_id": 1}
    )

    print("First DNS discovery:")
    print("HTTP Status:", first_response.status_code)
    print(first_response.json())

    assert first_response.status_code == 200
    assert first_response.json()["total_assets_saved"] == 3

    # Second discovery
    second_response = client.post(
        "/dns/discover",
        params={"target_id": 1}
    )

    print("\nSecond DNS discovery:")
    print("HTTP Status:", second_response.status_code)
    print(second_response.json())

    assert second_response.status_code == 200
    assert second_response.json()["total_assets_saved"] == 3

    # Verify the same asset IDs were reused
    first_ids = {
        item["asset_id"]
        for item in first_response.json()["saved_assets"]
    }

    second_ids = {
        item["asset_id"]
        for item in second_response.json()["saved_assets"]
    }

    assert first_ids == second_ids

    print("\nSUCCESS: DNS records saved without duplicates!")
