
from unittest.mock import patch
from app.models.target import Target
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability
from io import BytesIO
from pypdf import PdfReader


def register_test_target(client):
    response = client.post(
        "/targets/",
        json={
            "domain": "easm-report-test.example.com",
            "authorization_confirmed": True
        }
    )

    assert response.status_code == 200
    return response.json()["target"]["id"]


def test_generate_pdf_report(client):
    target_id = register_test_target(client)

    response = client.get(
        f"/reports/targets/{target_id}/pdf"
    )

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert "attachment;" in response.headers["content-disposition"]
    assert response.content.startswith(b"%PDF-")


def test_generate_report_for_missing_target(client):
    response = client.get("/reports/targets/999999/pdf")

    assert response.status_code == 404
    assert response.json()["detail"] == "Target not found"


def test_pdf_generation_failure(client):
    target_id = register_test_target(client)

    with patch(
        "app.routers.reports.generate_pdf_report",
        side_effect=Exception("Simulated PDF generation failure")
    ):
        response = client.get(
            f"/reports/targets/{target_id}/pdf"
        )

    assert response.status_code == 500
    assert response.json()["detail"] == "PDF report generation failed"




def test_generate_pdf_with_asset_and_vulnerability(client, db_session):
    # Create an authorized test target.
    target = Target(
        domain="easm-vulnerability-test.example.com",
        authorization_confirmed=True
    )

    db_session.add(target)
    db_session.flush()

    # Create a synthetic web-service asset.
    asset = Asset(
        target_id=target.id,
        asset_type="network_service",
        value="127.0.0.1:8080",
        ip_address="127.0.0.1",
        port=8080,
        protocol="tcp",
        port_state="open",
        service_name="http",
        product="Test Web Server",
        version="1.0",
        status="active"
    )

    db_session.add(asset)
    db_session.flush()

    # Create a synthetic vulnerability record.
    vulnerability = Vulnerability(
        asset_id=asset.id,
        cve_id="TEST-CVE-0001",
        description="Synthetic vulnerability for PDF testing.",
        cvss_version="3.1",
        cvss_score=9.8,
        cvss_severity="CRITICAL",
        match_confidence="high",
        finding_status="potential",
        weaknesses=["CWE-000"]
    )

    db_session.add(vulnerability)
    db_session.commit()

    # Generate the PDF through the actual API.
    response = client.get(
        f"/reports/targets/{target.id}/pdf"
    )

    # Verify PDF response.
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF-")
    assert len(response.content) > 1000

    # Extract text from the generated PDF.
    pdf_reader = PdfReader(BytesIO(response.content))

    assert len(pdf_reader.pages) >= 1

    pdf_text = "\n".join(
        page.extract_text() or ""
        for page in pdf_reader.pages
    )

    # Verify report content.
    assert "External Attack Surface" in pdf_text
    assert "TEST-CVE-0001" in pdf_text
    assert "127.0.0.1" in pdf_text
    assert "Test Web Server" in pdf_text
    assert "Synthetic vulnerability" in pdf_text



def test_pdf_generation_with_missing_cvss(client, db_session):
    # Create an authorized synthetic target.
    target = Target(
        domain="easm-missing-cvss.example.com",
        authorization_confirmed=True
    )

    db_session.add(target)
    db_session.flush()

    # Create a synthetic asset.
    asset = Asset(
        target_id=target.id,
        asset_type="network_service",
        value="127.0.0.1:8080",
        ip_address="127.0.0.1",
        port=8080,
        protocol="tcp",
        port_state="open",
        service_name="http",
        product="Test Web Server",
        version="1.0",
        status="active"
    )

    db_session.add(asset)
    db_session.flush()

    # Create a vulnerability with missing CVSS data.
    vulnerability = Vulnerability(
        asset_id=asset.id,
        cve_id="TEST-CVE-MISSING-001",
        description="Synthetic finding with missing CVSS score.",
        cvss_version=None,
        cvss_score=None,
        cvss_severity=None,
        match_confidence="high",
        finding_status="potential"
    )

    db_session.add(vulnerability)
    db_session.commit()

    # Generate the PDF through the actual API.
    response = client.get(
        f"/reports/targets/{target.id}/pdf"
    )

    assert response.status_code == 200
    assert response.content.startswith(b"%PDF-")

    # Verify the generated PDF contains the finding.
    pdf_reader = PdfReader(BytesIO(response.content))

    pdf_text = "\n".join(
        page.extract_text() or ""
        for page in pdf_reader.pages
    )

    assert "TEST-CVE-MISSING-001" in pdf_text
    assert "Synthetic finding with missing CVSS score" in pdf_text
