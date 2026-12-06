"""Credential and address redaction (dashboard.privacy) and its use by the app."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from dashboard import app as app_module
from dashboard.app import app, socketio
from dashboard.privacy import PrivacyPolicy, mask_ip, mask_secret


@pytest.mark.parametrize(
    ("raw", "masked"),
    [
        ("", ""),
        ("a", "*"),
        ("ab", "**"),
        ("abc", "a**"),
        ("12345", "1****"),
        ("P@ssw0rd", "P******d"),
    ],
)
def test_mask_secret(raw, masked):
    assert mask_secret(raw) == masked
    assert len(mask_secret(raw)) == len(raw)


def test_mask_ip():
    assert mask_ip("203.0.113.77") == "203.0.113.0/24"
    assert mask_ip("2001:db8:abcd:12::1") == "2001:db8:abcd::/48"
    assert mask_ip("not-an-ip") == "not-an-ip"


def test_full_policy_returns_records_untouched():
    record = {"password": "secret", "src_ip": "203.0.113.7"}
    assert PrivacyPolicy().apply(record) is record


def test_policies_redact_copies_not_originals():
    record = {"password": "secret", "src_ip": "203.0.113.7", "username": "root"}
    masked = PrivacyPolicy("masked", mask_ips=True).apply(record)
    assert masked == {"password": "s****t", "src_ip": "203.0.113.0/24", "username": "root"}
    hidden = PrivacyPolicy("hidden").apply(record)
    assert "password" not in hidden
    assert record["password"] == "secret"  # the source record is never mutated


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError, match="credentials"):
        PrivacyPolicy("partial")


def _record(**fields):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": "203.0.113.77",
        "src_port": 40000,
        "username": "root",
        "password": "hunter22",
        "lat": 1.0,
        "lon": 2.0,
        **fields,
    }


def test_hidden_credentials_never_leave_the_server(monkeypatch):
    monkeypatch.setattr(app_module, "_privacy", PrivacyPolicy("hidden", mask_ips=True))
    client = socketio.test_client(app)
    client.get_received()

    app_module.queue_record(_record())

    streamed = [item["args"][0] for item in client.get_received() if item["name"] == "attack"]
    api = app.test_client().get("/api/attacks").get_json()
    for record in (*streamed, *api):
        assert "password" not in record
        assert record["src_ip"] == "203.0.113.0/24"
    stats = app.test_client().get("/api/stats").get_json()
    assert stats["top"]["passwords"] == []
    assert stats["unique_sources"] == 1  # still counted from the raw address
    config = app.test_client().get("/api/config").get_json()
    assert config["credentials"] == "hidden"
    assert config["mask_ips"] is True
    client.disconnect()


def test_masked_credentials_keep_exact_counts(monkeypatch):
    monkeypatch.setattr(app_module, "_privacy", PrivacyPolicy("masked"))
    app_module.queue_record(_record(password="hunter22"))
    app_module.queue_record(_record(password="hunter22"))
    app_module.queue_record(_record(password="hammer99"))
    top = app.test_client().get("/api/stats").get_json()["top"]["passwords"]
    assert top == [{"key": "h******2", "count": 2}, {"key": "h******9", "count": 1}]
    assert app.test_client().get("/api/attacks?limit=1").get_json()[0]["password"] == "h******9"


def test_event_ids_are_stable_within_a_process_and_distinct_per_event():
    record = _record(src_port=1)
    first = app_module.enrich(record)
    same = app_module.enrich(dict(record))
    other = app_module.enrich({**record, "src_port": 2})
    assert len(first["id"]) == 16
    assert same["id"] == first["id"]  # replays of the same event de-duplicate
    assert first["id"] != other["id"]
