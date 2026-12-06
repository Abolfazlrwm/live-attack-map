"""HTTP hardening, CSP compatibility of the page, and vendored-asset integrity."""

from __future__ import annotations

import hashlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from dashboard import app as app_module
from dashboard.app import app
from dashboard.config import ConfigError, Settings
from dashboard.security import content_security_policy, parse_frame_ancestors

DASHBOARD = Path(app_module.__file__).parent
STATIC = DASHBOARD / "static"
FIRST_PARTY_JS = sorted((STATIC / "js").glob("*.js"))


class _TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.inline_script_or_style = False
        self._open: str | None = None

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._open = tag

    def handle_data(self, data):
        if self._open in {"script", "style"} and data.strip():
            self.inline_script_or_style = True

    def handle_endtag(self, tag):
        self._open = None


def _page() -> tuple[str, _TagCollector]:
    html = app.test_client().get("/").get_data(as_text=True)
    collector = _TagCollector()
    collector.feed(html)
    return html, collector


def test_responses_carry_security_headers():
    response = app.test_client().get("/")
    csp = response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert "object-src 'none'" in csp
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["Cache-Control"] == "no-cache"
    # API responses are hardened too.
    assert app.test_client().get("/api/config").headers["X-Content-Type-Options"] == "nosniff"


def test_page_is_compatible_with_the_strict_policy():
    _html, page = _page()
    assert not page.inline_script_or_style, "inline <script>/<style> would be blocked by CSP"
    for tag, attrs in page.tags:
        assert "style" not in attrs, f"inline style attribute on <{tag}>"
        assert not any(name.startswith("on") for name in attrs), f"inline handler on <{tag}>"


def test_page_loads_no_third_party_scripts_styles_or_fonts():
    html, page = _page()
    sources = [attrs.get("src") for tag, attrs in page.tags if tag == "script"]
    styles = [
        attrs.get("href")
        for tag, attrs in page.tags
        if tag == "link" and attrs.get("rel") == "stylesheet"
    ]
    assert sources
    assert styles
    for url in sources + styles:
        assert url.startswith("/static/"), url
    for host in ("unpkg.com", "cdn.socket.io", "jsdelivr", "googleapis", "gstatic"):
        assert host not in html


def test_versioned_assets_are_served_with_long_lived_caching():
    _html, page = _page()
    urls = [attrs.get("src") for tag, attrs in page.tags if tag == "script"]
    urls += [
        attrs.get("href")
        for tag, attrs in page.tags
        if tag == "link" and attrs.get("rel") == "stylesheet"
    ]
    client = app.test_client()
    for url in urls:
        assert "?v=" in url
        response = client.get(url)
        assert response.status_code == 200, url
        assert response.headers["Cache-Control"] == "public, max-age=31536000, immutable"
        response.close()


def test_fonts_referenced_by_css_exist():
    css = (STATIC / "css" / "fonts.css").read_text(encoding="utf-8")
    fonts = re.findall(r"url\('\.\./(vendor/fonts/[^']+)'\)", css)
    assert len(fonts) == 10
    for font in fonts:
        assert (STATIC / font).is_file(), font


def test_vendored_files_match_the_manifest():
    manifest = json.loads((STATIC / "vendor" / "MANIFEST.json").read_text(encoding="utf-8"))
    assert {"leaflet", "socket.io-client", "chart.js"} <= set(manifest)
    for package, entry in manifest.items():
        assert entry["integrity"].startswith("sha512-"), package
        for relative, digest in entry["files"].items():
            data = (STATIC / "vendor" / relative).read_bytes()
            assert hashlib.sha256(data).hexdigest() == digest, f"{package}: {relative} was modified"
        assert any("LICENSE" in name for name in entry["files"]), f"{package} ships no license"


@pytest.mark.parametrize("path", FIRST_PARTY_JS, ids=lambda path: path.name)
def test_first_party_js_has_no_dangerous_sinks(path):
    source = path.read_text(encoding="utf-8")
    for sink in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    ):
        assert sink not in source, f"{path.name} uses {sink}"


def test_dom_code_writes_text_with_text_content():
    assert "textContent" in (STATIC / "js" / "app.js").read_text(encoding="utf-8")


def test_offline_basemap_policy_allows_no_third_party_images():
    policy = content_security_policy(tile_origins=())
    assert "img-src 'self' data:;" in policy
    assert "arcgisonline" not in policy
    assert Settings.from_env({"BASEMAP": "offline"}).basemap == "offline"
    with pytest.raises(ConfigError, match="BASEMAP"):
        Settings.from_env({"BASEMAP": "satellite"})


def test_frame_ancestors_is_validated_and_applied():
    assert parse_frame_ancestors(None) is None
    assert parse_frame_ancestors("   ") is None
    assert parse_frame_ancestors("'self'  https://example.com") == "'self' https://example.com"
    assert parse_frame_ancestors("https://*.example.com:443") == "https://*.example.com:443"
    for bad in ("'self'; script-src *", "https://a.example,https://b.example", "'unsafe-inline'"):
        with pytest.raises(ValueError, match="frame-ancestors"):
            parse_frame_ancestors(bad)
    with pytest.raises(ConfigError, match="FRAME_ANCESTORS"):
        Settings.from_env({"FRAME_ANCESTORS": "x; y"})

    assert "frame-ancestors" not in content_security_policy()
    policy = content_security_policy(frame_ancestors="'none'")
    assert policy.endswith("frame-ancestors 'none'")
