"""CSV/JSON export and Prometheus metrics."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

import pytest

from dashboard import app as app_module
from dashboard.app import app, socketio
from dashboard.config import Settings
from dashboard.export import EXPORT_FIELDS, spreadsheet_safe, to_csv, to_json
from dashboard.metrics import Metric, render
from dashboard.privacy import PrivacyPolicy


def _record(**fields):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": "203.0.113.7",
        "src_port": 40000,
        "username": "root",
        "password": "toor",
        "country": "Chile",
        "lat": -33.45,
        "lon": -70.66,
        **fields,
    }


@pytest.mark.parametrize(
    "payload",
    [
        '=HYPERLINK("http://x")',
        "+cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(A1)",
        "\tx",
        "\rx",
        # Missing before 2.3.0 (OWASP list): line feed and full-width variants.
        "\n=1+1",
        "\uff1dHYPERLINK(1)",
        "\uff0bcmd",
        "\uff0d1+1",
        "\uff20SUM(A1)",
    ],
)
def test_formula_prefixes_are_neutralised(payload):
    assert spreadsheet_safe(payload) == "'" + payload


def test_nul_in_a_credential_does_not_break_the_csv_export():
    # Regression (found by the Hypothesis suite on Python 3.10): csv.writer raised
    # "need to escape" for NUL, so one such SSH attempt made every export fail.
    body = to_csv([{"username": "root", "password": "pass\x00word"}], ("username", "password"))
    assert list(csv.reader(io.StringIO(body)))[1] == ["root", "pass\\x00word"]


def test_csv_cell_starting_with_a_line_feed_is_neutralised():
    body = to_csv([{"password": "\n=HYPERLINK(1)"}], ("password",))
    assert list(csv.reader(io.StringIO(body)))[1] == ["'\n=HYPERLINK(1)"]


def test_csv_keeps_numbers_numeric_and_quotes_correctly():
    body = to_csv([{"username": 'a,"b"', "lat": -33.45, "src_port": 22, "demo": True}])
    rows = list(csv.reader(io.StringIO(body)))
    assert rows[0] == list(EXPORT_FIELDS)
    row = dict(zip(rows[0], rows[1], strict=True))
    assert row["username"] == 'a,"b"'
    assert row["lat"] == "-33.45"  # numeric cell, not prefixed
    assert row["src_port"] == "22"
    assert row["demo"] == "true"
    assert row["password"] == ""


def test_json_export_restricts_fields():
    body = to_json([{"username": "root", "secret_extra": 1}], ("username",))
    assert body.strip() == '[\n  {\n    "username": "root"\n  }\n]'


def test_export_endpoint_serves_csv_attachment():
    app_module.queue_record(_record(username="=cmd|' /C calc'!A0"))
    response = app.test_client().get("/api/export")
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert response.headers["Content-Disposition"].startswith('attachment; filename="attacks-')
    assert response.headers["Cache-Control"] == "no-store"
    rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert rows[0]["username"] == "'=cmd|' /C calc'!A0"
    assert rows[0]["lat"] == "-33.45"


def test_export_endpoint_serves_json_and_validates_arguments():
    app_module.queue_record(_record())
    app_module.queue_record(_record(username="admin"))
    client = app.test_client()
    rows = client.get("/api/export?format=json&limit=1").get_json()
    assert [row["username"] for row in rows] == ["admin"]
    assert client.get("/api/export?format=xlsx").status_code == 400
    assert client.get("/api/export?limit=all").status_code == 400


def test_export_respects_hidden_credentials(monkeypatch):
    monkeypatch.setattr(app_module, "_privacy", PrivacyPolicy("hidden"))
    app_module.queue_record(_record())
    header = app.test_client().get("/api/export").get_data(as_text=True).splitlines()[0]
    assert "password" not in header.split(",")


def test_metrics_are_off_by_default():
    assert Settings.from_env({}).metrics_enabled is False
    assert app.test_client().get("/metrics").status_code == 404


def test_metrics_exposition(monkeypatch):
    monkeypatch.setattr(app_module, "settings", Settings.from_env({"METRICS_ENABLED": "1"}))
    app_module.queue_record(_record())
    app_module.queue_record(_record(demo=True))
    socket = socketio.test_client(app)

    response = app.test_client().get("/metrics")
    assert response.status_code == 200
    assert response.headers["Content-Type"].startswith("text/plain; version=0.0.4")
    body = response.get_data(as_text=True)
    assert "# TYPE live_attack_map_events_total counter" in body
    assert 'live_attack_map_events_total{source="honeypot"} 1' in body
    assert 'live_attack_map_events_total{source="demo"} 1' in body
    assert "live_attack_map_connected_clients 1" in body
    assert 'live_attack_map_auth_attempts_total{method="password"} 2' in body
    assert 'live_attack_map_auth_attempts_total{method="publickey"} 0' in body
    assert 'live_attack_map_geo_lookups_total{result="hit"}' in body
    assert 'live_attack_map_build_info{version="' in body
    socket.disconnect()


def test_metric_rendering_escapes_label_values():
    text = render([Metric("x", "gauge", "help").add(1.5, label='a"b\\c\nd')])
    assert 'live_attack_map_x{label="a\\"b\\\\c\\nd"} 1.5' in text
