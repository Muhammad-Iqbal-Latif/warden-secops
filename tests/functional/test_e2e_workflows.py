import uuid
import requests
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import Select, WebDriverWait


def test_command_dashboard_loads_with_live_services_and_palette(driver, base_url):
    driver.get(f"{base_url}/")
    wait = WebDriverWait(driver, 10)
    wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, "[data-testid='posture-score']")))

    assert "WARDEN" in driver.title
    score_text = driver.find_element(By.CSS_SELECTOR, "[data-testid='posture-score']").text.strip()
    assert score_text.isdigit()
    assert 0 <= int(score_text) <= 100

    # Verify all 3 backend dependency pills show healthy ("ok")
    for testid in ("health-intel", "health-scanner", "health-db"):
        pill = driver.find_element(By.CSS_SELECTOR, f"[data-testid='{testid}']")
        assert "ok" in pill.get_attribute("class")

    # Verify strict Navy / Sand White / Tangerine 3-color design palette
    body_bg = driver.execute_script("return getComputedStyle(document.body).backgroundColor;")
    topbar_bg = driver.execute_script(
        "return getComputedStyle(document.querySelector('.topbar')).backgroundColor;"
    )
    cta_bg = driver.execute_script(
        "return getComputedStyle(document.querySelector('[data-testid=\"cta-launch-audit\"]')).backgroundColor;"
    )
    assert body_bg == "rgb(245, 239, 230)"      # Sand White (#F5EFE6)
    assert topbar_bg == "rgb(11, 29, 57)"       # Deep Navy (#0B1D39)
    assert cta_bg == "rgb(242, 100, 25)"        # Signal Tangerine (#F26419)


def test_cve_ledger_full_crud_workflow(driver, base_url):
    unique_cve = f"CVE-2026-{uuid.uuid4().hex[:5].upper()}"
    driver.get(f"{base_url}/vulnerabilities")

    driver.find_element(By.ID, "cve_id").send_keys(unique_cve)
    driver.find_element(By.ID, "title").send_keys("Automated Selenium Verification Advisory")
    driver.find_element(By.ID, "affected_component").send_keys("nginx")
    Select(driver.find_element(By.ID, "severity")).select_by_value("CRITICAL")
    cvss_input = driver.find_element(By.ID, "cvss_score")
    cvss_input.clear()
    cvss_input.send_keys("9.3")
    driver.find_element(By.ID, "remediation").send_keys("Apply security patch and reload ingress.")
    driver.find_element(By.CSS_SELECTOR, "[data-testid='btn-submit-vuln']").click()

    wait = WebDriverWait(driver, 10)
    row = wait.until(
        EC.presence_of_element_located((By.CSS_SELECTOR, f"[data-testid='vuln-row-{unique_cve}']"))
    )
    assert unique_cve in row.text

    # Filter ledger for our created CVE
    driver.find_element(By.ID, "filter-q").send_keys(unique_cve)
    driver.find_element(By.CSS_SELECTOR, "[data-testid='btn-filter-vulns']").click()
    wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, f"[data-testid='vuln-row-{unique_cve}']")))

    # Transition status from OPEN -> PATCHED
    driver.find_element(By.CSS_SELECTOR, f"[data-testid='btn-patch-{unique_cve}']").click()
    status_badge = wait.until(
        EC.presence_of_element_located((By.CSS_SELECTOR, f"[data-testid='status-{unique_cve}']"))
    )
    assert status_badge.text.strip().upper() == "PATCHED"

    # Purge test record cleanly
    driver.find_element(By.CSS_SELECTOR, f"[data-testid='btn-delete-{unique_cve}']").click()
    wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, "[data-testid='flash-messages']")))
    remaining = driver.find_elements(By.CSS_SELECTOR, f"[data-testid='vuln-row-{unique_cve}']")
    assert len(remaining) == 0


def test_cross_service_asset_audit_workflow(driver, base_url):
    driver.get(f"{base_url}/scanner")
    wait = WebDriverWait(driver, 10)

    host_input = wait.until(EC.presence_of_element_located((By.ID, "audit-target-host")))
    host_input.clear()
    host_input.send_keys("edge-gw-01.warden.internal")
    stack_input = driver.find_element(By.ID, "audit-software-stack")
    stack_input.clear()
    stack_input.send_keys("openssh, nginx")
    driver.find_element(By.CSS_SELECTOR, "[data-testid='btn-run-audit']").click()

    dossier = wait.until(
        EC.presence_of_element_located((By.CSS_SELECTOR, "[data-testid='audit-result-dossier']"))
    )
    assert "CVE-2025-31042" in dossier.text
    verdict = driver.find_element(By.CSS_SELECTOR, "[data-testid='audit-verdict']").text
    assert any(level in verdict for level in ("CRITICAL", "HIGH"))

    history = driver.find_element(By.CSS_SELECTOR, "[data-testid='scan-history-table']").text
    assert "edge-gw-01.warden.internal" in history


def test_ioc_inspection_and_incident_escalation_workflow(driver, base_url):
    driver.get(f"{base_url}/scanner")
    wait = WebDriverWait(driver, 10)

    ioc_box = wait.until(EC.presence_of_element_located((By.ID, "ioc-indicator")))
    ioc_box.clear()
    ioc_box.send_keys("198.51.100.66")
    driver.find_element(By.ID, "ioc-auto-escalate").click()
    driver.find_element(By.CSS_SELECTOR, "[data-testid='btn-run-ioc']").click()

    ioc_dossier = wait.until(
        EC.presence_of_element_located((By.CSS_SELECTOR, "[data-testid='ioc-result-dossier']"))
    )
    assert "CRITICAL" in ioc_dossier.text
    assert "TI-IP-101" in ioc_dossier.text

    # Navigate to Incident Desk and verify escalated incident is present
    driver.find_element(By.CSS_SELECTOR, "[data-testid='nav-incidents']").click()
    table = wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, "[data-testid='incident-table']")))
    assert "198.51.100.66" in table.text


def test_prometheus_metrics_and_health_endpoints(base_url):
    health = requests.get(f"{base_url}/health", timeout=5)
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"

    metrics = requests.get(f"{base_url}/metrics", timeout=5)
    assert metrics.status_code == 200
    assert "warden_http_requests_total" in metrics.text
    assert "warden_http_request_duration_seconds" in metrics.text


def test_intentional_failure_screenshot_demo(driver, base_url):
    """Temporary demo test to verify Stage 5d failure screenshot capture and Stage 5e deployment gating."""
    driver.get(f"{base_url}/")
    WebDriverWait(driver, 10).until(
        EC.presence_of_element_located((By.CSS_SELECTOR, "[data-testid='posture-score']"))
    )
    assert "EXPECTED_BROKEN_TITLE_FOR_STAGE_5D_DEMO" in driver.title
