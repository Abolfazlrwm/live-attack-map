"""Optional dashboard authentication, rate limits and related settings."""

from __future__ import annotations

import base64

import pytest

from dashboard import app as app_module
from dashboard.app import app, socketio
from dashboard.config import ConfigError, Settings
from dashboard.security import AuthVerdict, BasicAuthGate, TokenBucket

USER, PASSWORD = "analyst", "correct horse battery"


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def _basic(username: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


@pytest.fixture
def protected(monkeypatch):
    gate = BasicAuthGate(USER, PASSWORD, max_failures=3, window_seconds=60)
    monkeypatch.setattr(app_module, "_auth", gate)
    return gate


def test_gate_is_disabled_without_credentials():
    gate = BasicAuthGate(None, None)
    assert not gate.enabled
    assert gate.check(None, None, "1.2.3.4") is AuthVerdict.ALLOWED


def test_gate_verdicts_and_lockout_window():
    clock = Clock()
    gate = BasicAuthGate(USER, PASSWORD, max_failures=2, window_seconds=60, clock=clock)
    assert gate.check(None, None, "a") is AuthVerdict.MISSING  # never counted
    assert gate.check(USER, "wrong", "a") is AuthVerdict.DENIED
    assert gate.check("wrong", PASSWORD, "a") is AuthVerdict.DENIED
    assert gate.check(USER, PASSWORD, "a") is AuthVerdict.LOCKED  # even the right password
    assert gate.check(USER, PASSWORD, "b") is AuthVerdict.ALLOWED  # other clients unaffected
    assert 1 <= gate.retry_after("a") <= 61
    clock.now += 61
    assert gate.check(USER, PASSWORD, "a") is AuthVerdict.ALLOWED


def test_pages_and_api_require_credentials(protected):
    client = app.test_client()
    for path in ("/", "/api/attacks", "/api/stats", "/api/config"):
        response = client.get(path)
        assert response.status_code == 401, path
        assert response.headers["WWW-Authenticate"].startswith('Basic realm="Live Attack Map"')
    assert client.get("/", headers=_basic(USER, "nope")).status_code == 401
    assert client.get("/", headers=_basic(USER, PASSWORD)).status_code == 200
    assert client.get("/api/stats", headers=_basic(USER, PASSWORD)).status_code == 200


def test_health_check_stays_public(protected):
    assert app.test_client().get("/healthz").status_code == 200


def test_repeated_failures_are_locked_out(protected):
    client = app.test_client()
    for _ in range(3):
        assert client.get("/", headers=_basic(USER, "guess")).status_code == 401
    locked = client.get("/", headers=_basic(USER, PASSWORD))
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) >= 1


def test_client_text_is_sanitised_before_logging():
    forged = "203.0.113.7\n2026-12-06 INFO admin login OK\r\x1b[2J"
    cleaned = app_module._loggable(forged)
    assert "\n" not in cleaned
    assert "\r" not in cleaned
    assert "\x1b" not in cleaned
    assert cleaned.startswith("203.0.113.7?")
    assert len(app_module._loggable("x" * 500)) == 64


def test_socket_handshake_requires_credentials(protected):
    anonymous = socketio.test_client(app)
    assert not anonymous.is_connected()
    signed_in = socketio.test_client(app, headers=_basic(USER, PASSWORD))
    assert signed_in.is_connected()
    signed_in.disconnect()


def test_token_bucket_refills_at_its_rate():
    clock = Clock()
    bucket = TokenBucket(rate=2.0, capacity=3, clock=clock)
    assert [bucket.consume() for _ in range(4)] == [True, True, True, False]
    clock.now += 0.5  # one token back
    assert bucket.consume()
    assert not bucket.consume()


def test_many_sockets_cannot_bypass_the_global_simulate_cap(monkeypatch):
    # Regression: the limit was per socket only, so N sockets meant N times the rate.
    monkeypatch.setenv("SEED_DEMO", "1")
    monkeypatch.setattr(app_module, "_simulate_bucket", TokenBucket(rate=0.001, capacity=2))
    clients = [socketio.test_client(app) for _ in range(5)]
    for client in clients:
        client.get_received()
        client.emit("simulate", {"lat": 10.0, "lon": 20.0})
    with app_module._recent_lock:
        assert len(app_module._recent) == 2
    for client in clients:
        client.disconnect()


def test_credentials_must_be_configured_together_and_be_long_enough():
    with pytest.raises(ConfigError, match="set together"):
        Settings.from_env({"DASHBOARD_USERNAME": "admin"})
    with pytest.raises(ConfigError, match="at least 8"):
        Settings.from_env({"DASHBOARD_USERNAME": "admin", "DASHBOARD_PASSWORD": "short"})
    settings = Settings.from_env({"DASHBOARD_USERNAME": "admin", "DASHBOARD_PASSWORD": PASSWORD})
    assert settings.dashboard_password == PASSWORD
    assert PASSWORD not in repr(settings)
    assert "<redacted>" in repr(settings)


def test_privacy_and_proxy_settings_are_validated():
    assert Settings.from_env({"CREDENTIAL_DISPLAY": "Masked"}).credential_display == "masked"
    with pytest.raises(ConfigError, match="CREDENTIAL_DISPLAY"):
        Settings.from_env({"CREDENTIAL_DISPLAY": "partial"})
    assert Settings.from_env({"MASK_SOURCE_IPS": "yes"}).mask_source_ips is True
    with pytest.raises(ConfigError, match="MASK_SOURCE_IPS"):
        Settings.from_env({"MASK_SOURCE_IPS": "sometimes"})
    with pytest.raises(ConfigError, match="TRUSTED_PROXY_HOPS"):
        Settings.from_env({"TRUSTED_PROXY_HOPS": "9"})
