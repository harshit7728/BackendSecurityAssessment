import pytest
from app import create_app
from app.engine import validate_origin, ScanConfigurationError, csv_report

def test_rejects_non_loopback_targets():
    with pytest.raises(ScanConfigurationError):
        validate_origin("https://example.com")
    with pytest.raises(ScanConfigurationError):
        validate_origin("http://192.0.2.10:8081")

def test_accepts_loopback_origin():
    assert validate_origin("http://127.0.0.1:8081") == "http://127.0.0.1:8081"

def test_health_endpoint():
    client = create_app({"TESTING": True}).test_client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "healthy"

def test_api_rejects_invalid_target():
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/scans", json={
        "target_origin": "https://example.com", "mode": "public"
    })
    assert response.status_code == 400

def test_csv_formula_guard():
    scan = {"results": [{
        "check_id": "WEB-001", "title": "=1+1", "resource": "/catalog",
        "auth_context": "public", "status": "pass", "evidence": "",
        "explanation": "", "remediation": ""
    }]}
    content = csv_report(scan)
    assert "'=1+1" in content

def test_api_rejects_missing_json():
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/scans", data="not-json")
    assert response.status_code == 400
