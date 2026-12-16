
from unittest.mock import patch

from fastapi.testclient import TestClient
from main import app


client = TestClient(app)

mock_results = {
    "domain": "example.com",
    "total_subdomains": 3,
    "subdomains": [
        "api.example.com",
        "dev.example.com",
        "www.example.com"
    ]
}


# Simulate Subfinder output without contacting external domains
with patch(
    "app.routers.subdomains.discover_subdomains",
    return_value=mock_results
) as mocked_discovery:

    response = client.post(
        "/subdomains/discover",
        params={"target_id": 1}
    )

    print("HTTP Status:", response.status_code)
    print("API Response:")
    print(response.json())

    assert response.status_code == 200

    assert response.json()["results"]["total_subdomains"] == 3

    mocked_discovery.assert_called_once_with("example.com")

    print("\nSubdomain API integration test passed!")
