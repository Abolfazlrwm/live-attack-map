"""Browser end-to-end tests for the dashboard (Playwright).

Skipped unless Playwright is installed. To run locally:

    pip install playwright
    python -m playwright install chromium      # or reuse an installed browser:
    E2E_BROWSER_CHANNEL=msedge pytest -m e2e    # channel: chrome, msedge, ...

Set ``E2E_SCREENSHOT_DIR`` to save a screenshot of the running dashboard.
"""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

REPO_ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.e2e

# Basemap tiles come from the internet; their failures are not dashboard bugs.
IGNORED_ERROR_FRAGMENTS = ("arcgisonline", "net::ERR_", "Failed to load resource")
AUTH_USER, AUTH_PASSWORD = "analyst", "e2e-password-123"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def _dashboard(tmp_dir: Path, **overrides: str):
    port = _free_port()
    env = {
        **os.environ,
        "HOST": "127.0.0.1",
        "PORT": str(port),
        "SEED_DEMO": "1",
        "SEED_COUNT": "40",
        "SEED_DRIP_SECONDS": "0.5",
        "LOG_PATH": str(tmp_dir / "attacks.jsonl"),
        "SECRET_KEY": "e2e-only",
        **overrides,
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
    try:
        while True:
            try:
                with urllib.request.urlopen(f"{base_url}/healthz", timeout=2):  # noqa: S310
                    break
            except (OSError, urllib.error.URLError):
                if process.poll() is not None or time.monotonic() > deadline:
                    pytest.fail("dashboard did not start")
                time.sleep(0.2)
        yield base_url
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with _dashboard(tmp_path_factory.mktemp("demo")) as base_url:
        yield base_url


@pytest.fixture(scope="module")
def protected_server(tmp_path_factory):
    with _dashboard(
        tmp_path_factory.mktemp("auth"),
        DASHBOARD_USERNAME=AUTH_USER,
        DASHBOARD_PASSWORD=AUTH_PASSWORD,
    ) as base_url:
        yield base_url


@pytest.fixture(scope="module")
def private_offline_server(tmp_path_factory):
    with _dashboard(
        tmp_path_factory.mktemp("private"),
        BASEMAP="offline",
        CREDENTIAL_DISPLAY="hidden",
        MASK_SOURCE_IPS="1",
    ) as base_url:
        yield base_url


@pytest.fixture(scope="module")
def poll_server(tmp_path_factory):
    with _dashboard(tmp_path_factory.mktemp("poll"), STREAM_MODE="poll", SEED_SPREAD="5") as url:
        yield url


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as playwright:
        channel = os.getenv("E2E_BROWSER_CHANNEL") or None
        instance = playwright.chromium.launch(channel=channel, headless=True)
        yield instance
        instance.close()


def _open(browser, url: str, **context_options):
    context = browser.new_context(viewport={"width": 1440, "height": 900}, **context_options)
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
    response = page.goto(url)
    return context, page, response


@pytest.fixture
def page(browser, server):
    context, page, _response = _open(browser, server)
    yield page
    context.close()


def _real_problems(page) -> list[str]:
    return [
        problem
        for problem in page.problems
        if not any(fragment in problem for fragment in IGNORED_ERROR_FRAGMENTS)
    ]


def _wait_until_live(page) -> None:
    page.wait_for_function(
        "() => document.getElementById('link-label').textContent.includes('LIVE')", timeout=20_000
    )


def test_dashboard_goes_live_under_the_strict_csp(page):
    _wait_until_live(page)
    page.wait_for_function(
        "() => document.querySelectorAll('#feed .row').length > 0", timeout=20_000
    )
    page.wait_for_function("() => Number(document.getElementById('total').textContent) > 0")

    assert page.evaluate("() => window.__cspViolations") == []
    assert _real_problems(page) == []
    assert page.locator(".leaflet-container").count() == 1
    assert page.locator("#timeline-chart").count() == 1
    assert page.locator("#demo-badge").is_visible()
    first_time = page.locator("#feed .row .t").first.text_content()
    assert len(first_time) == 8
    assert first_time.count(":") == 2  # HH:MM:SS (UTC)
    page.wait_for_function("() => document.querySelectorAll('#top-clients li .v').length > 0")

    screenshot_dir = os.getenv("E2E_SCREENSHOT_DIR")
    if screenshot_dir:
        page.wait_for_timeout(6000)  # let start-up toasts fade
        page.screenshot(path=str(Path(screenshot_dir) / "dashboard.png"))


def test_export_link_downloads_csv(page, server):
    _wait_until_live(page)
    with page.expect_download() as download_info:
        page.locator("a[href='/api/export?format=csv']").click()
    download = download_info.value
    assert download.suggested_filename.startswith("attacks-")
    assert download.suggested_filename.endswith(".csv")
    header = Path(download.path()).read_text(encoding="utf-8").splitlines()[0]
    assert header.startswith("timestamp,src_ip,src_port,username,password")


def test_map_click_launches_a_simulated_attack_in_demo_mode(page):
    _wait_until_live(page)
    page.wait_for_function("() => document.body.classList.contains('interactive')")
    page.locator("#map").click(position={"x": 420, "y": 260})
    page.wait_for_selector(".toast", timeout=5_000)
    page.wait_for_function(
        "() => [...document.querySelectorAll('#feed .row .cc')]"
        ".some((el) => el.textContent === 'SIM')",
        timeout=10_000,
    )
    assert page.evaluate("() => window.__cspViolations") == []
    assert _real_problems(page) == []


def test_protected_dashboard_rejects_anonymous_visitors(browser, protected_server):
    # Chromium aborts a 401 navigation without credentials instead of showing
    # it, so check the challenge through the browser's HTTP client.
    context = browser.new_context()
    response = context.request.get(protected_server)
    assert response.status == 401
    assert response.headers["www-authenticate"].startswith("Basic")
    assert context.request.get(f"{protected_server}/api/attacks").status == 401
    assert context.request.get(f"{protected_server}/healthz").status == 200
    context.close()


def test_protected_dashboard_streams_with_credentials(browser, protected_server):
    # Cached Basic credentials must reach the Socket.IO handshake as well.
    context, page, response = _open(
        browser,
        protected_server,
        http_credentials={"username": AUTH_USER, "password": AUTH_PASSWORD},
    )
    assert response.status == 200
    _wait_until_live(page)
    page.wait_for_function(
        "() => document.querySelectorAll('#feed .row').length > 0", timeout=20_000
    )
    assert _real_problems(page) == []
    context.close()


def test_offline_private_mode_makes_no_third_party_requests(browser, private_offline_server):
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    external = []
    page.on(
        "request",
        lambda request: (
            external.append(request.url)
            if not request.url.startswith(private_offline_server)
            else None
        ),
    )
    page.goto(private_offline_server)
    _wait_until_live(page)
    page.wait_for_function("() => document.body.classList.contains('offline-basemap')")
    # Natural Earth country outlines drawn as vector paths, no tiles at all.
    page.wait_for_function(
        "() => document.querySelectorAll('.leaflet-overlay-pane path').length > 100", timeout=20_000
    )
    page.wait_for_function(
        "() => document.querySelectorAll('#feed .row').length > 0", timeout=20_000
    )
    assert external == []
    assert page.locator("#passwords-panel").is_hidden()
    # No password reaches the DOM (offered public keys are not secrets and stay visible).
    assert page.locator("#feed .row .cred i:not(.key)").count() == 0
    assert page.locator("#feed .row .ip").first.text_content().endswith("/24")
    screenshot_dir = os.getenv("E2E_SCREENSHOT_DIR")
    if screenshot_dir:
        page.wait_for_timeout(2500)
        page.screenshot(path=str(Path(screenshot_dir) / "dashboard-offline.png"))
    context.close()


def test_origin_hotspots_persist_on_the_map(page):
    _wait_until_live(page)
    page.wait_for_function(
        "() => document.querySelectorAll('path.hotspot').length > 0", timeout=20_000
    )
    hotspot = page.locator("path.hotspot").first
    hotspot.hover(force=True)
    tooltip = page.locator(".leaflet-tooltip").filter(has_text="attempt")
    tooltip.first.wait_for(timeout=5_000)
    assert "attempt" in tooltip.first.text_content()
    assert _real_problems(page) == []


def test_hold_parks_events_and_resume_shows_them(page):
    # Regression: events that arrived during HOLD were dropped from the feed for good.
    _wait_until_live(page)
    page.wait_for_function("() => document.querySelectorAll('#feed .row').length > 0")
    page.locator("#hold").click()
    frozen = page.locator("#feed .row").first.text_content()
    # The button counts the events parked while held (demo traffic keeps arriving).
    page.wait_for_function(
        "() => Number(document.getElementById('hold').textContent.split('·')[1]) >= 2",
        timeout=20_000,
    )
    assert page.locator("#feed .row").first.text_content() == frozen  # still frozen

    page.locator("#hold").click()  # RESUME
    page.locator(".toast", has_text="Resumed").wait_for(timeout=5_000)
    assert page.locator("#feed .row").first.text_content() != frozen
    assert page.locator("#hold").text_content() == "HOLD"


def test_fingerprint_and_key_panels_fill_from_the_stream(page):
    _wait_until_live(page)
    page.wait_for_function(
        "() => document.querySelectorAll('#top-fingerprints li .v').length > 0", timeout=20_000
    )
    label = page.locator("#top-fingerprints li .k").first.text_content()
    assert "…" in label  # short HASSH, full value in the tooltip
    page.wait_for_selector("#keys-panel:not([hidden]) #top-keys li .v", timeout=30_000)
    assert "SHA256:" in page.locator("#top-keys li .k").first.text_content()
    page.wait_for_selector("#feed .row .cred i.key", timeout=30_000)
    assert _real_problems(page) == []


def test_poll_stream_works_without_socket_io(browser, poll_server):
    # STREAM_MODE=poll (the Vercel entry's default): no Socket.IO session at all,
    # so it cannot break when requests reach different serverless instances.
    context, page, _response = _open(browser, poll_server)
    socket_requests = []
    page.on(
        "request",
        lambda request: (
            socket_requests.append(request.url) if "/socket.io/" in request.url else None
        ),
    )
    _wait_until_live(page)
    page.wait_for_function("() => document.querySelectorAll('#feed .row').length > 0")
    assert page.evaluate("() => document.body.dataset.stream") == "poll"
    assert page.locator("#stream-source").text_content() == "polling"
    page.wait_for_function("() => document.querySelectorAll('#top-fingerprints li .v').length > 0")

    page.locator("#map").click(position={"x": 420, "y": 260})
    page.wait_for_function(
        "() => [...document.querySelectorAll('#feed .row .cc')]"
        ".some((el) => el.textContent === 'SIM')",
        timeout=10_000,
    )
    page.wait_for_timeout(2500)  # at least one more poll cycle
    assert page.locator("#link-label").text_content() == "LINK LIVE"
    assert socket_requests == []
    assert page.evaluate("() => window.__cspViolations") == []
    assert _real_problems(page) == []
    context.close()
