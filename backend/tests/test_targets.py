
import pytest


def test_register_target(client):
    payload = {
        "domain": "easm-test.example.com",
        "authorization_confirmed": True
    }

    response = client.post("/targets/", json=payload)

    assert response.status_code == 200

    response_data = response.json()

    assert response_data["message"] == "Target registered successfully"
    assert response_data["target"]["domain"] == "easm-test.example.com"
    assert response_data["target"]["target_type"] == "subdomain"
    assert response_data["target"]["authorization_confirmed"] is True

    # Verify target listing
    list_response = client.get("/targets/")

    assert list_response.status_code == 200
    assert list_response.json()["total_targets"] == 1
    assert list_response.json()["targets"][0]["domain"] == "easm-test.example.com"
    assert list_response.json()["targets"][0]["target_type"] == "subdomain"


@pytest.mark.parametrize(
    "domain, expected_type",
    [
        ("example.com", "root_domain"),
        ("api.example.com", "subdomain"),
        ("192.168.1.10", "ip_address"),
        ("2001:db8::1", "ip_address"),
    ]
)
def test_target_classification(client, domain, expected_type):
    response = client.post(
        "/targets/",
        json={
            "domain": domain,
            "authorization_confirmed": True
        }
    )

    assert response.status_code == 200

    data = response.json()["target"]

    assert data["domain"] == domain
    assert data["target_type"] == expected_type


@pytest.mark.parametrize(
    "invalid_domain",
    [
        "invalid_domain",
        "999.999.999.999",
        "-example.com",
    ]
)
def test_invalid_target_rejected(client, invalid_domain):
    response = client.post(
        "/targets/",
        json={
            "domain": invalid_domain,
            "authorization_confirmed": True
        }
    )

    assert response.status_code == 422


def test_target_authorization_required(client):
    response = client.post(
        "/targets/",
        json={
            "domain": "example.com",
            "authorization_confirmed": False
        }
    )

    assert response.status_code == 422


def test_duplicate_target_rejected(client):
    payload = {
        "domain": "example.com",
        "authorization_confirmed": True
    }

    first_response = client.post("/targets/", json=payload)
    second_response = client.post("/targets/", json=payload)

    assert first_response.status_code == 200
    assert second_response.status_code == 409


def test_update_target_reclassifies_target(client):
    # Register a root domain
    create_response = client.post(
        "/targets/",
        json={
            "domain": "example.com",
            "authorization_confirmed": True
        }
    )

    assert create_response.status_code == 200

    target_id = create_response.json()["target"]["id"]

    # Update it to a subdomain
    update_response = client.put(
        f"/targets/{target_id}",
        json={
            "domain": "api.example.com",
            "authorization_confirmed": True
        }
    )

    assert update_response.status_code == 200

    updated_target = update_response.json()["target"]

    assert updated_target["domain"] == "api.example.com"
    assert updated_target["target_type"] == "subdomain"


def test_get_target_includes_classification(client):
    create_response = client.post(
        "/targets/",
        json={
            "domain": "example.com",
            "authorization_confirmed": True
        }
    )

    target_id = create_response.json()["target"]["id"]

    response = client.get(f"/targets/{target_id}")

    assert response.status_code == 200
    assert response.json()["domain"] == "example.com"
    assert response.json()["target_type"] == "root_domain"
