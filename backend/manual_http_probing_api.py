
from unittest.mock import patch

from fastapi.testclient import TestClient
from main import app


client = TestClient(app)


# Redirect the test to our local Nginx lab.
# Only the URL argument is changed; HTTPX itself runs normally.
def redirect_to_local_lab(url: str):
    return real_run_httpx("http://127.0.0.1:8080")


from app.services.http_probing import run_httpx as real_run_httpx


with patch(
    "app.routers.http_probing.run_httpx",
    side_effect=redirect_to_local_lab
):

    response = client.post(
        "/http-probing/scan",
        params={"target_id": 1}
    )

    print("HTTP Status:", response.status_code)
    print("\nAPI Response:")
    print(response.json())

    assert response.status_code == 200

    body = response.json()

    assert body["total_live_services"] == 1
    assert body["results"][0]["status_code"] == 200
    assert body["results"][0]["port"] == "8080"
    assert "Nginx" in body["results"][0]["technologies"][0]

    print("\nReal local HTTP probing API test passed!")
