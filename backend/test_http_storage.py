
from unittest.mock import patch

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


# Simulated ProjectDiscovery HTTPX results
mock_results = [
    {
        "url": "http://127.0.0.1:8080",
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "port": "8080",
        "scheme": "http",
        "status_code": 200,
        "title": "Welcome to nginx!",
        "webserver": "nginx/1.31.10",
        "technologies": ["Nginx"],
        "content_type": "text/html",
        "content_length": 615,
        "response_time": "120ms",
        "discovered_at": "2026-12-08T10:00:00Z"
    }
]


# Mock HTTPX execution and normalization
with patch(
    "app.routers.http_probing.run_httpx",
    return_value=[{"simulated": "HTTPX result"}]
), patch(
    "app.routers.http_probing.normalize_httpx_results",
    return_value=mock_results
):

    # First HTTP probing request
    first_response = client.post(
        "/http-probing/scan",
        params={"target_id": 1}
    )

    print("First HTTP probing:")
    print("HTTP Status:", first_response.status_code)
    print(first_response.json())

    assert first_response.status_code == 200
    assert first_response.json()["total_assets_saved"] == 1

    # Second HTTP probing request
    second_response = client.post(
        "/http-probing/scan",
        params={"target_id": 1}
    )

    print("\nSecond HTTP probing:")
    print("HTTP Status:", second_response.status_code)
    print(second_response.json())

    assert second_response.status_code == 200
    assert second_response.json()["total_assets_saved"] == 1

    # Check that the same asset ID was reused
    first_id = first_response.json()["saved_assets"][0]["asset_id"]
    second_id = second_response.json()["saved_assets"][0]["asset_id"]

    assert first_id == second_id

    print("\nSUCCESS: HTTP services saved without duplicates!")
