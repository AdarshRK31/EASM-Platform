
from unittest.mock import patch

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

# Simulated Subfinder results
mock_results = {
    "domain": "example.com",
    "total_subdomains": 3,
    "subdomains": [
        "api.example.com",
        "dev.example.com",
        "www.example.com"
    ]
}

# Mock discovery so no external domain is scanned
with patch(
    "app.routers.subdomains.discover_subdomains",
    return_value=mock_results
):

    # First discovery
    first_response = client.post(
        "/subdomains/discover",
        params={"target_id": 1}
    )

    print("First discovery:")
    print(first_response.status_code)
    print(first_response.json())

    assert first_response.status_code == 200
    assert first_response.json()["total_assets_saved"] == 3

    # Second discovery using the same results
    second_response = client.post(
        "/subdomains/discover",
        params={"target_id": 1}
    )

    print("\nSecond discovery:")
    print(second_response.status_code)
    print(second_response.json())

    assert second_response.status_code == 200
    assert second_response.json()["total_assets_saved"] == 3

    # Verify that the same asset IDs were reused
    first_ids = {
        item["asset_id"]
        for item in first_response.json()["saved_assets"]
    }

    second_ids = {
        item["asset_id"]
        for item in second_response.json()["saved_assets"]
    }

    assert first_ids == second_ids

    print("\nSUCCESS: Subdomains were saved without duplicates!")
