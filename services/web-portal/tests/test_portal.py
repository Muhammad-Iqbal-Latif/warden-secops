import os
import sys
from unittest.mock import MagicMock, patch

os.environ["SKIP_AUTO_INIT"] = "1"
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from app import create_app


def _mock_upstream_get(url, **kwargs):
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    if url.endswith("/ready"):
        resp.json.return_value = {"status": "ready", "database": "connected"}
    elif url.endswith("/api/summary"):
        resp.json.return_value = {
            "total_vulnerabilities": 4,
            "open_vulnerabilities": 2,
            "mitigating_vulnerabilities": 1,
            "patched_vulnerabilities": 1,
            "by_severity": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 1},
            "total_assets": 2,
            "posture_score": 68,
        }
    elif url.endswith("/api/stats"):
        resp.json.return_value = {
            "total_scans": 3,
            "critical_scans": 1,
            "total_incidents": 2,
            "active_incidents": 1,
            "triage_incidents": 1,
        }
    elif url.endswith("/api/vulnerabilities"):
        resp.json.return_value = [
            {
                "id": 1,
                "cve_id": "CVE-2025-31042",
                "title": "OpenSSH Pre-Auth Desync",
                "affected_component": "openssh",
                "severity": "CRITICAL",
                "cvss_score": 9.8,
                "attack_vector": "NETWORK",
                "status": "OPEN",
                "remediation": "Upgrade OpenSSH.",
            }
        ]
    elif url.endswith("/api/assets"):
        resp.json.return_value = [
            {
                "id": 1,
                "asset_code": "EDGE-GW-01",
                "hostname": "edge-gw-01.warden.internal",
                "zone": "DMZ-NORTH",
                "software_stack": "nginx, openssh",
                "exposure": "EXTERNAL",
                "owner": "NetSec-Alpha",
            }
        ]
    elif url.endswith("/api/incidents"):
        resp.json.return_value = [
            {
                "id": 1,
                "incident_code": "INC-2026-0041",
                "title": "SSH Probe Spike",
                "severity": "CRITICAL",
                "status": "TRIAGE",
                "source_target": "edge-gw-01.warden.internal",
                "analyst_notes": "Blocked source IP.",
            }
        ]
    elif url.endswith("/api/scans"):
        resp.json.return_value = []
    else:
        resp.json.return_value = {}
    return resp


@pytest.fixture()
def client():
    app = create_app(
        {
            "INTEL_SERVICE_URL": "http://intel-mock:5001",
            "SCANNER_SERVICE_URL": "http://scanner-mock:5002",
            "APP_VERSION": "v1.0.0-test",
        }
    )
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@patch("app.requests.get", side_effect=_mock_upstream_get)
def test_health_ready_and_metrics(mock_get, client):
    h = client.get("/health")
    assert h.status_code == 200
    assert h.get_json()["version"] == "v1.0.0-test"

    r = client.get("/ready")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ready"

    m = client.get("/metrics")
    assert m.status_code == 200
    assert b"warden_http_requests_total" in m.data


@patch("app.requests.get", side_effect=_mock_upstream_get)
def test_pages_render_properly(mock_get, client):
    dash = client.get("/")
    assert dash.status_code == 200
    assert b"WARDEN" in dash.data
    assert b"Defense Readiness Index" in dash.data
    assert b"v1.0.0-test" in dash.data

    vulns = client.get("/vulnerabilities")
    assert vulns.status_code == 200
    assert b"CVE-2025-31042" in vulns.data

    scanner = client.get("/scanner")
    assert scanner.status_code == 200
    assert b"Asset Vulnerability Audit" in scanner.data

    incidents = client.get("/incidents")
    assert incidents.status_code == 200
    assert b"INC-2026-0041" in incidents.data


@patch("app.requests.get", side_effect=_mock_upstream_get)
def test_api_overview_proxy(mock_get, client):
    resp = client.get("/api/overview")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["intel"]["posture_score"] == 68
    assert data["scanner"]["total_scans"] == 3
