
def test_register_target(client):
    payload = {
        "domain": "easm-test.example.com",
        "authorization_confirmed": True
    }

    # Register the target.
    response = client.post("/targets/", json=payload)

    assert response.status_code == 200

    response_data = response.json()

    assert response_data["message"] == "Target registered successfully"
    assert response_data["target"]["domain"] == "easm-test.example.com"
    assert response_data["target"]["authorization_confirmed"] is True

    # Verify that the target can be retrieved in the same test transaction.
    list_response = client.get("/targets/")

    assert list_response.status_code == 200
    assert list_response.json()["total_targets"] == 1
    assert list_response.json()["targets"][0]["domain"] == "easm-test.example.com"
