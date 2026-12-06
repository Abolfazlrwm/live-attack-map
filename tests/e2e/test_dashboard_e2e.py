"""Browser end-to-end tests for the dashboard (Playwright).

Skipped unless Playwright is installed. To run locally:

    pip install playwright
    python -m playwright install chromium      # or reuse an installed browser:
    E2E_BROWSER_CHANNEL=msedge pytest tests/e2e  # channel: chrome, msedge, ...

Set ``E2E_SCREENSHOT_DIR`` to save a screenshot of the running dashboard.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

REPO_ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.e2e

# Basemap tiles come from the internet; their failures are not dashboard bugs.
IGNORED_ERROR_FRAGMENTS = ("arcgisonline", "net::ERR_", "Failed to load resource")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    port = _free_port()
    env = {
        **os.environ,
        "HOST": "127.0.0.1",
        "PORT": str(port),
        "SEED_DEMO": "1",
        "SEED_COUNT": "40",
        "SEED_DRIP_SECONDS": "0.5",
        "LOG_PATH": str(tmp_path_factory.mktemp("logs") / "attacks.jsonl"),
        "SECRET_KEY": "e2e-only",
    }
    process = subprocess.Popen(
        [sys.executable, "-m", "dashboard.app"],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 30
    while True:
        try:
            with urllib.request.urlopen(f"{base_url}/healthz", timeout=2):  # noqa: S310
                break
        except OSError:
            if process.poll() is not None or time.monotonic() > deadline:
                process.kill()
                pytest.fail("dashboard did not start")
            time.sleep(0.2)
    yield base_url
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as playwright:
        channel = os.getenv("E2E_BROWSER_CHANNEL") or None
        instance = playwright.chromium.launch(channel=channel, headless=True)
        yield instance
        instance.close()


@pytest.fixture
def page(browser, server):
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    page.problems = []
    page.on(
        "console",
        lambda message: page.problems.append(message.text) if message.type == "error" else None,
    )
    page.on("pageerror", lambda error: page.problems.append(f"pageerror: {error}"))
    page.add_init_script(
        "window.__cspViolations = [];"
        "document.addEventListener('securitypolicyviolation', (event) =>"
        " window.__cspViolations.push(event.violatedDirective + ' ' + event.blockedURI));"
    )
    page.goto(server)
    yield page
    context.close()


def _real_problems(page) -> list[str]:
    return [
        problem
        for problem in page.problems
        if not any(fragment in problem for fragment in IGNORED_ERROR_FRAGMENTS)
    ]


def test_dashboard_goes_live_under_the_strict_csp(page):
    page.wait_for_function(
        "document.getElementById('link-label').textContent.includes('LIVE')", timeout=20_000
    )
    page.wait_for_function("document.querySelectorAll('#feed .row').length > 0", timeout=20_000)
    page.wait_for_function("Number(document.getElementById('total').textContent) > 0")

    assert page.evaluate("window.__cspViolations") == []
    assert _real_problems(page) == []
    assert page.locator(".leaflet-container").count() == 1
    assert page.locator("#timeline-chart").count() == 1

    screenshot_dir = os.getenv("E2E_SCREENSHOT_DIR")
    if screenshot_dir:
        page.wait_for_timeout(2500)
        page.screenshot(path=str(Path(screenshot_dir) / "dashboard.png"))


def test_map_click_launches_a_simulated_attack_in_demo_mode(page):
    page.wait_for_function(
        "document.getElementById('link-label').textContent.includes('LIVE')", timeout=20_000
    )
    page.wait_for_function("document.body.classList.contains('interactive')")
    page.locator("#map").click(position={"x": 420, "y": 260})
    page.wait_for_selector(".toast", timeout=5_000)
    page.wait_for_function(
        "[...document.querySelectorAll('#feed .row .cc')].some((el) => el.textContent === 'SIM')",
        timeout=10_000,
    )
    assert page.evaluate("window.__cspViolations") == []
    assert _real_problems(page) == []
