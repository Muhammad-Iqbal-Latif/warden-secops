import os
import sys

os.environ["SKIP_AUTO_INIT"] = "1"
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from app import create_app


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_intel.db"
    app = create_app({"DATABASE_URL": f"sqlite:///{db_file}", "SEED_DATA": True})
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_health_ready_and_metrics(client):
    assert client.get("/health").status_code == 200
    ready_resp = client.get("/ready")
    assert ready_resp.status_code == 200
    assert ready_resp.get_json()["database"] == "connected"

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert b"warden_http_requests_total" in metrics_resp.data
    assert b"warden_open_vulnerabilities_total" in metrics_resp.data


def test_seeded_vulnerabilities_and_summary(client):
    vulns = client.get("/api/vulnerabilities").get_json()
    assert len(vulns) >= 5
    assert any(v["cve_id"] == "CVE-2025-31042" for v in vulns)

    summary = client.get("/api/summary").get_json()
    assert summary["total_vulnerabilities"] == len(vulns)
    assert summary["total_assets"] >= 4
    assert 0 <= summary["posture_score"] <= 100


def test_create_filter_patch_and_delete_vulnerability(client):
    payload = {
        "cve_id": "CVE-2026-90001",
        "title": "Test Buffer Overread in TLS Parser",
        "affected_component": "openssl",
        "severity": "CRITICAL",
        "cvss_score": 9.1,
        "attack_vector": "NETWORK",
        "remediation": "Upgrade OpenSSL to 3.4.1 immediately.",
    }
    create_resp = client.post("/api/vulnerabilities", json=payload)
    assert create_resp.status_code == 201
    created = create_resp.get_json()
    assert created["cve_id"] == "CVE-2026-90001"
    assert created["status"] == "OPEN"

    # Duplicate CVE must fail with 409
    dup_resp = client.post("/api/vulnerabilities", json=payload)
    assert dup_resp.status_code == 409

    # Filter by search query & severity
    filtered = client.get("/api/vulnerabilities?severity=CRITICAL&q=openssl").get_json()
    assert len(filtered) == 1
    assert filtered[0]["id"] == created["id"]

    # Transition status to PATCHED
    patch_resp = client.patch(f"/api/vulnerabilities/{created['id']}", json={"status": "PATCHED"})
    assert patch_resp.status_code == 200
    assert patch_resp.get_json()["status"] == "PATCHED"

    # Delete record
    del_resp = client.delete(f"/api/vulnerabilities/{created['id']}")
    assert del_resp.status_code == 200
    assert del_resp.get_json()["deleted"] is True


def test_invalid_vulnerability_rejected(client):
    bad_resp = client.post(
        "/api/vulnerabilities",
        json={
            "cve_id": "CVE-2026-11111",
            "title": "Bad Score",
            "affected_component": "nginx",
            "severity": "HIGH",
            "cvss_score": 14.2,
            "remediation": "None",
        },
    )
    assert bad_resp.status_code == 400


def test_assets_list_and_create(client):
    assets = client.get("/api/assets").get_json()
    assert len(assets) >= 4

    resp = client.post(
        "/api/assets",
        json={
            "asset_code": "SIEM-05",
            "hostname": "siem-05.warden.internal",
            "zone": "SOC-CORE",
            "software_stack": "openssh, nginx",
            "exposure": "INTERNAL",
            "owner": "BlueTeam",
        },
    )
    assert resp.status_code == 201
    assert resp.get_json()["asset_code"] == "SIEM-05"
