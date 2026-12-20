import os
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests
from selenium import webdriver
from selenium.webdriver.chrome.options import Options as ChromeOptions
from selenium.webdriver.firefox.options import Options as FirefoxOptions

SCREENSHOT_DIR = Path(os.getenv("SCREENSHOT_DIR", "screenshots"))
SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)


def wait_for_service(url: str, timeout: int = 60) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            resp = requests.get(f"{url.rstrip('/')}/ready", timeout=3)
            if resp.status_code == 200:
                return
            last_err = f"HTTP {resp.status_code}: {resp.text}"
        except requests.RequestException as exc:
            last_err = str(exc)
        time.sleep(1.5)
    raise RuntimeError(f"Application at {url} did not become ready in {timeout}s ({last_err})")


@pytest.fixture(scope="session")
def base_url() -> str:
    url = os.getenv("APP_BASE_URL", "http://localhost:5000").rstrip("/")
    wait_for_service(url)
    return url


@pytest.fixture(scope="function")
def driver(request):
    remote_url = os.getenv("SELENIUM_REMOTE_URL", "").strip()
    browser_choice = os.getenv("SELENIUM_BROWSER", "chrome").strip().lower()

    if remote_url:
        options = ChromeOptions()
        options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--window-size=1440,960")
        web_driver = webdriver.Remote(command_executor=remote_url, options=options)
    elif browser_choice == "firefox":
        options = FirefoxOptions()
        options.add_argument("--headless")
        options.add_argument("--width=1440")
        options.add_argument("--height=960")
        web_driver = webdriver.Firefox(options=options)
    else:
        options = ChromeOptions()
        options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--window-size=1440,960")
        web_driver = webdriver.Chrome(options=options)

    web_driver.implicitly_wait(6)
    yield web_driver

    rep_call = getattr(request.node, "rep_call", None)
    capture_all = os.getenv("CAPTURE_ALL_SCREENSHOTS", "0") == "1"
    if (rep_call and rep_call.failed) or capture_all:
        status_tag = "FAILED" if (rep_call and rep_call.failed) else "PASSED"
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_name = request.node.name.replace("/", "_").replace(" ", "_")
        path = SCREENSHOT_DIR / f"{status_tag}_{safe_name}_{ts}.png"
        try:
            web_driver.save_screenshot(str(path))
            print(f"[SELENIUM SCREENSHOT SAVED] {path}")
        except Exception as exc:
            print(f"[SELENIUM SCREENSHOT ERROR] {exc}")

    web_driver.quit()


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)
