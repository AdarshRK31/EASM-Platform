from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from main import app
from app.routers.remediation import get_db


client = TestClient(app)


def override_get_db():
    db = MagicMock()
    try:
        yield db
    finally:
        pass


app.dependency_overrides[get_db] = override_get_db


def mock_finding():
    finding = MagicMock()
    finding.id = 1
    finding.asset_id = 10
    finding.cve_id = "CVE-2021-44228"
    finding.cvss_severity = "CRITICAL"
    finding.cvss_score = 10.0
    finding.match_confidence = "high"
    finding.finding_status = "potential"
    finding.description = "Test vulnerability description"
    finding.references = []
    finding.weaknesses = []
    return finding


def mock_asset():
    asset = MagicMock()
    asset.id = 10
    asset.value = "127.0.0.1:8080"
    asset.product = "nginx"
    asset.version = "1.31.10"
    return asset


@patch("app.routers.remediation.generate_remediation")
def test_remediation_success(mock_generate):
    db = next(override_get_db())

    finding = mock_finding()
    asset = mock_asset()

    db.query.return_value.filter.return_value.first.side_effect = [
        finding,
        asset
    ]

    mock_generate.return_value = {
        "cve_id": "CVE-2021-44228",
        "priority": "Critical",
        "recommendations": [
            "Verify the affected product and version",
            "Review the vendor security advisory"
        ]
    }

    app.dependency_overrides[get_db] = lambda: (yield db)

    response = client.get("/remediation/vulnerabilities/1")

    assert response.status_code == 200
    assert response.json()["vulnerability_id"] == 1
    assert response.json()["asset"]["product"] == "nginx"
    assert response.json()["remediation"]["priority"] == "Critical"


def test_remediation_vulnerability_not_found():
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = None

    app.dependency_overrides[get_db] = lambda: (yield db)

    response = client.get("/remediation/vulnerabilities/999")

    assert response.status_code == 404
    assert response.json()["detail"] == "Vulnerability not found"


def test_remediation_asset_not_found():
    db = MagicMock()
    finding = mock_finding()

    db.query.return_value.filter.return_value.first.side_effect = [
        finding,
        None
    ]

    app.dependency_overrides[get_db] = lambda: (yield db)

    response = client.get("/remediation/vulnerabilities/1")

    assert response.status_code == 404
    assert response.json()["detail"] == "Associated asset not found"


@patch("app.routers.remediation.generate_remediation")
def test_remediation_invalid_data(mock_generate):
    db = MagicMock()
    finding = mock_finding()
    asset = mock_asset()

    db.query.return_value.filter.return_value.first.side_effect = [
        finding,
        asset
    ]

    mock_generate.side_effect = ValueError("Invalid CVSS score")

    app.dependency_overrides[get_db] = lambda: (yield db)

    response = client.get("/remediation/vulnerabilities/1")

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid CVSS score"