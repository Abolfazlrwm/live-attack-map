from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from dashboard import __version__
from dashboard import app as app_module
from dashboard.app import app, socketio
from dashboard.geo import UNKNOWN
from dashboard.records import parse_timestamp as parse_ts
from dashboard.tailer import LogTailer


def _record(**overrides):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": "8.8.8.8",
        "src_port": 12345,
        "username": "root",
        "password": "toor",
        "success": False,
        "country": "United States",
        "lat": 37.751,
        "lon": -97.822,
    }
    record.update(overrides)
    return record


def test_index_serves_dashboard():
    client = app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Live Attack Map" in resp.data


def test_healthz():
    resp = app.test_client().get("/healthz")
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["status"] == "ok"
    assert payload["version"] == __version__


def test_config_serves_target():
    payload = app.test_client().get("/api/config").get_json()
    assert set(payload["target"]) == {"lat", "lon", "label"}
    assert payload["target"]["label"] == "Honeypot"
    assert payload["max_recent"] >= 50


def test_api_attacks_and_limits():
    with app_module._recent_lock:
        app_module._recent.append(_record())
    client = app.test_client()
    assert len(client.get("/api/attacks").get_json()) == 1
    assert client.get("/api/attacks?limit=0").get_json()[0]["username"] == "root"
    assert client.get("/api/attacks?limit=nope").status_code == 400


def test_timeline_returns_buckets():
    app_module.queue_record(_record())
    resp = app.test_client().get("/api/timeline?minutes=5")
    assert resp.status_code == 200
    data = resp.get_json()
    assert len(data) == 5
    assert sum(item["count"] for item in data) == 1
    assert all("time" in item and "count" in item for item in data)


def test_timeline_rejects_invalid_minutes():
    client = app.test_client()
    assert client.get("/api/timeline?minutes=zero").status_code == 400
    assert client.get("/api/timeline?minutes=0").status_code == 400
    assert client.get("/api/timeline?minutes=9999").status_code == 400


def test_history_is_emitted_only_to_new_client():
    with app_module._recent_lock:
        app_module._recent.append(_record())

    first = socketio.test_client(app)
    first_events = [item for item in first.get_received() if item["name"] == "attack"]
    assert len(first_events) == 1

    second = socketio.test_client(app)
    second_events = [item for item in second.get_received() if item["name"] == "attack"]
    assert len(second_events) == 1

    # Connecting the second browser must not re-broadcast history to the first.
    assert [item for item in first.get_received() if item["name"] == "attack"] == []
    first.disconnect()
    second.disconnect()


def test_protocol_2_clients_get_one_history_batch_and_a_stats_snapshot():
    for index in range(3):
        app_module.queue_record(_record(username=f"user{index}"))

    client = socketio.test_client(app, auth={"protocol": 2})
    received = client.get_received()
    names = [item["name"] for item in received]
    assert names == ["history", "stats"]  # no per-event replay storm
    history = received[0]["args"][0]
    assert [record["username"] for record in history] == ["user0", "user1", "user2"]
    assert all(record["id"] for record in history)
    assert received[1]["args"][0]["total"] == 3

    # Live events still arrive individually afterwards.
    app_module.queue_record(_record(username="live"))
    live = [item for item in client.get_received() if item["name"] == "attack"]
    assert [item["args"][0]["username"] for item in live] == ["live"]
    client.disconnect()


def test_dashboard_page_has_the_new_panels():
    html = app.test_client().get("/").get_data(as_text=True)
    for element in ('id="top-clients"', 'id="demo-badge"', 'id="passwords-panel"', 'role="log"'):
        assert element in html
    assert "/api/export?format=csv" in html
    assert 'data-world-atlas="/static/vendor/world-atlas/countries-110m.json?v=' in html


def test_frontend_has_no_untrusted_innerhtml_sink():
    # The client script moved out of the template into static/js; check both.
    dashboard = Path(app_module.__file__).parent
    template = (dashboard / "templates" / "index.html").read_text(encoding="utf-8")
    script = (dashboard / "static" / "js" / "app.js").read_text(encoding="utf-8")
    for source in (template, script):
        assert "innerHTML" not in source
        assert "insertAdjacentHTML" not in source
    assert "textContent" in script


def test_queue_record_skips_network_for_seeded_coordinates(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("seeded records must not hit the geolocation API")

    monkeypatch.setattr(app_module, "geolocate", fail)
    app_module.queue_record(_record())
    with app_module._recent_lock:
        assert len(app_module._recent) == 1
    assert app_module._geo_queue.empty()


def test_queue_record_marks_reserved_ip(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("reserved IPs must not hit the geolocation API")

    monkeypatch.setattr(app_module, "geolocate", fail)
    app_module.queue_record(_record(src_ip="10.0.0.7", country=None, lat=None, lon=None))
    with app_module._recent_lock:
        saved = app_module._recent[-1]
    assert saved["country"] == "Private / reserved"
    assert app_module._geo_queue.empty()


def test_queue_record_defers_public_lookup(monkeypatch):
    monkeypatch.setattr(app_module, "geolocate", lambda _ip: dict(UNKNOWN))
    app_module.queue_record(_record(lat=None, lon=None, country=None))
    assert app_module._geo_queue.qsize() == 1
    with app_module._recent_lock:
        assert len(app_module._recent) == 0


def test_next_demo_record_is_a_synthetic_attack():
    record = app_module._next_demo_record()
    assert record["demo"] is True
    assert record["lat"] is not None
    assert record["lon"] is not None
    assert record["src_ip"]


def test_demo_mode_flag_follows_env(monkeypatch):
    monkeypatch.setenv("SEED_DEMO", "true")
    assert app_module._demo_mode() is True
    monkeypatch.setenv("SEED_DEMO", "")
    assert app_module._demo_mode() is False


def test_config_exposes_interactive_flag(monkeypatch):
    monkeypatch.setenv("SEED_DEMO", "1")
    assert app.test_client().get("/api/config").get_json()["interactive"] is True
    monkeypatch.setenv("SEED_DEMO", "")
    assert app.test_client().get("/api/config").get_json()["interactive"] is False


def test_simulate_turns_a_click_into_a_demo_attack(monkeypatch):
    monkeypatch.setenv("SEED_DEMO", "1")
    client = socketio.test_client(app)
    client.get_received()  # drain the history replay from on_connect

    client.emit("simulate", {"lat": 48.85, "lon": 2.35})
    with app_module._recent_lock:
        added = app_module._recent[-1]
    assert added["country"] == "Simulated"
    assert added["lat"] == 48.85
    assert added["demo"] is True

    # per-client rate limit: an immediate second click must be ignored
    with app_module._recent_lock:
        before = len(app_module._recent)
    client.emit("simulate", {"lat": 10.0, "lon": 10.0})
    with app_module._recent_lock:
        assert len(app_module._recent) == before

    # malformed payloads are dropped, not crashing the handler
    client.emit("simulate", {"lat": "abc", "lon": 5})
    client.emit("simulate", {"lat": 999.0, "lon": 0.0})
    client.emit("simulate", None)
    with app_module._recent_lock:
        assert len(app_module._recent) == before
    client.disconnect()


def test_simulate_is_disabled_without_demo_mode():
    client = socketio.test_client(app)
    client.get_received()
    with app_module._recent_lock:
        before = len(app_module._recent)
    client.emit("simulate", {"lat": 48.85, "lon": 2.35})
    with app_module._recent_lock:
        assert len(app_module._recent) == before
    client.disconnect()


def _write_log(path, count, *, start=None):
    start = start or datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    with path.open("w", encoding="utf-8") as handle:
        for index in range(count):
            stamp = (start + timedelta(minutes=index)).isoformat()
            record = _record(timestamp=stamp, username=f"user{index}", src_ip="10.0.0.1")
            handle.write(json.dumps(record) + "\n")


def test_history_replay_is_chronological(tmp_path, monkeypatch):
    # Regression: the replay used to publish newest-first, so the buffer, the
    # live feed and /api/attacks?limit=N all served the *oldest* records.
    log_path = tmp_path / "attacks.jsonl"
    _write_log(log_path, 3)
    monkeypatch.setattr(app_module, "_tailer", LogTailer(log_path))

    assert app_module.replay_history() == 3
    with app_module._recent_lock:
        assert [record["username"] for record in app_module._recent] == ["user0", "user1", "user2"]
    newest = app.test_client().get("/api/attacks?limit=1").get_json()
    assert [record["username"] for record in newest] == ["user2"]


def test_history_replay_keeps_the_newest_records_when_the_log_is_larger(tmp_path, monkeypatch):
    log_path = tmp_path / "attacks.jsonl"
    _write_log(log_path, app_module.MAX_RECENT + 25)
    monkeypatch.setattr(app_module, "_tailer", LogTailer(log_path))

    assert app_module.replay_history() == app_module.MAX_RECENT
    with app_module._recent_lock:
        assert app_module._recent[0]["username"] == "user25"
        assert app_module._recent[-1]["username"] == f"user{app_module.MAX_RECENT + 24}"


def test_records_appended_during_startup_are_tailed_once(tmp_path, monkeypatch):
    log_path = tmp_path / "attacks.jsonl"
    _write_log(log_path, 2)
    tailer = LogTailer(log_path)
    monkeypatch.setattr(app_module, "_tailer", tailer)
    app_module.replay_history()

    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(_record(username="late")) + "\n")
    assert [json.loads(line)["username"] for line in tailer.read_new_lines()] == ["late"]


def test_load_recent_returns_the_newest_records_oldest_first(tmp_path, monkeypatch):
    log_path = tmp_path / "attacks.jsonl"
    _write_log(log_path, 10)
    monkeypatch.setattr(app_module, "LOG_PATH", log_path)
    assert [record["username"] for record in app_module.load_recent(3)] == [
        "user7",
        "user8",
        "user9",
    ]

    # Lines that are not JSON objects are skipped rather than crashing start-up.
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n[1, 2]\n")
    assert [record["username"] for record in app_module.load_recent(3)] == ["user9"]


def test_demo_history_is_published_in_memory_and_never_written_to_the_log(tmp_path, monkeypatch):
    # Regression: demo seeding appended 60 fabricated rows to LOG_PATH (often
    # the real honeypot log) on every restart.
    log_path = tmp_path / "attacks.jsonl"
    monkeypatch.setattr(app_module, "LOG_PATH", log_path)

    assert app_module.seed_demo_history() == app_module.settings.seed_count
    with app_module._recent_lock:
        records = list(app_module._recent)
    assert len(records) == app_module.settings.seed_count
    assert all(record["demo"] is True for record in records)
    stamps = [app_module.parse_timestamp(record["timestamp"]) for record in records]
    assert stamps == sorted(stamps)
    assert not log_path.exists()


def test_background_services_seed_demo_data_without_main(tmp_path, monkeypatch):
    # Regression: SEED_DEMO only seeded inside main(), so WSGI servers such as
    # gunicorn (the Docker/Render default) started with an empty demo map.
    started = []
    monkeypatch.setenv("SEED_DEMO", "1")
    monkeypatch.setitem(app_module.app.config, "TESTING", False)
    monkeypatch.setattr(app_module, "_services_started", threading.Event())
    monkeypatch.setattr(app_module, "_tailer", LogTailer(tmp_path / "missing.jsonl"))
    monkeypatch.setattr(
        app_module.socketio, "start_background_task", lambda target: started.append(target)
    )

    app_module.start_background_services()
    app_module.start_background_services()  # idempotent

    with app_module._recent_lock:
        assert len(app_module._recent) == app_module.settings.seed_count
    # every worker exactly once, including the demo stream
    assert started == [
        app_module._geo_worker,
        app_module._tail_worker,
        app_module._demo_worker,
        app_module._stats_worker,
    ]


class _StopLoop(BaseException):
    """Escapes a worker's endless loop; BaseException bypasses `except Exception`."""


def _stop_after(calls: int):
    state = {"calls": 0}

    def fake_sleep(_seconds):
        state["calls"] += 1
        if state["calls"] >= calls:
            raise _StopLoop

    return fake_sleep


def test_tail_worker_survives_unexpected_errors(monkeypatch):
    # Regression: only OSError was caught, so any other error ended the live
    # stream for good while the page still showed LINK LIVE.
    polls = iter([RuntimeError("boom"), [json.dumps(_record(username="after-error"))]])

    def flaky_read():
        outcome = next(polls, [])
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(app_module._tailer, "read_new_lines", flaky_read)
    monkeypatch.setattr(app_module.socketio, "sleep", _stop_after(2))
    with pytest.raises(_StopLoop):
        app_module._tail_worker()
    with app_module._recent_lock:
        assert [record["username"] for record in app_module._recent] == ["after-error"]


def test_demo_worker_survives_unexpected_errors(monkeypatch):
    outcomes = iter([RuntimeError("boom"), _record(username="demo-after-error")])

    def flaky_record(origin=None):
        outcome = next(outcomes)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(app_module, "_next_demo_record", flaky_record)
    monkeypatch.setattr(app_module.socketio, "sleep", _stop_after(2))
    with pytest.raises(_StopLoop):
        app_module._demo_worker()
    with app_module._recent_lock:
        assert [record["username"] for record in app_module._recent] == ["demo-after-error"]


def test_malformed_coordinates_are_geolocated_instead_of_plotted(monkeypatch):
    monkeypatch.setattr(app_module, "geolocate", lambda _ip: dict(UNKNOWN))
    app_module.queue_record(_record(lat="not-a-number", lon=float("nan")))
    assert app_module._geo_queue.qsize() == 1  # resolved by the provider, not sent as NaN


def test_timeline_and_totals_count_beyond_the_replay_buffer():
    # Regression: with more events than MAX_RECENT in the window, the timeline
    # (and the browser's "Total events") only ever saw the newest MAX_RECENT.
    now = datetime.now(timezone.utc)
    events = app_module.MAX_RECENT + 400
    for index in range(events):
        stamp = (now - timedelta(seconds=index * 1.9)).isoformat()
        app_module.queue_record(
            _record(timestamp=stamp, src_ip=f"10.0.{index // 250}.{index % 250}")
        )

    series = app.test_client().get("/api/timeline?minutes=30").get_json()
    assert sum(point["count"] for point in series) == events
    stats = app.test_client().get("/api/stats").get_json()
    assert stats["total"] == events
    assert stats["unique_sources"] == events
    with app_module._recent_lock:
        assert len(app_module._recent) == app_module.MAX_RECENT  # buffer stays bounded


def test_stats_endpoint_reports_panels():
    app_module.queue_record(_record(username="root", password="toor", country="Chile"))
    app_module.queue_record(_record(username="root", password="", country="Chile"))
    app_module.queue_record(_record(username="admin", password="toor", country="Peru"))
    stats = app.test_client().get("/api/stats").get_json()
    assert stats["total"] == 3
    assert stats["countries"] == 2
    assert stats["last_60s"] == 3
    assert stats["top"]["usernames"][0] == {"key": "root", "count": 2}
    assert stats["top"]["passwords"][0] == {"key": "toor", "count": 2}
    assert {"key": "", "count": 1} in stats["top"]["passwords"]  # blank passwords are counted
    assert stats["top"]["countries"][0] == {"key": "Chile", "count": 2}
    assert len(stats["timeline"]) == 30


def test_stats_worker_pushes_snapshots(monkeypatch):
    pushed = []
    monkeypatch.setattr(app_module.socketio, "emit", lambda event, data: pushed.append(event))
    monkeypatch.setattr(app_module.socketio, "sleep", _stop_after(1))
    with pytest.raises(_StopLoop):
        app_module._stats_worker()
    assert pushed == ["stats"]


def test_tooling_indicators_flow_to_stats_and_export():
    fingerprint = "0123456789abcdef0123456789abcdef"
    key = "SHA256:" + "Q" * 43
    app_module.queue_record(
        _record(auth_method="password", hassh=fingerprint, client_version="SSH-2.0-Go")
    )
    key_attempt = _record(
        auth_method="publickey", hassh=fingerprint, key_type="ssh-ed25519", key_fingerprint=key
    )
    del key_attempt["password"]
    app_module.queue_record(key_attempt)

    top = app.test_client().get("/api/stats").get_json()["top"]
    assert top["fingerprints"] == [{"key": fingerprint, "count": 2, "client": "SSH-2.0-Go"}]
    assert top["keys"] == [{"key": key, "count": 1, "type": "ssh-ed25519"}]

    csv_text = app.test_client().get("/api/export?format=csv").get_data(as_text=True)
    header, *rows = csv_text.splitlines()
    assert header.endswith("auth_method,hassh,key_type,key_fingerprint")
    assert rows[-1].endswith(f"publickey,{fingerprint},ssh-ed25519,{key}")


@pytest.fixture
def poll_demo(monkeypatch):
    """The dashboard as the serverless entry runs it: poll stream + demo schedule."""
    monkeypatch.setenv("SEED_DEMO", "1")
    monkeypatch.setattr(
        app_module,
        "settings",
        app_module.Settings.from_env(
            {"STREAM_MODE": "poll", "SEED_SPREAD": "10", "SEED_DRIP_SECONDS": "5"}
        ),
    )
    monkeypatch.setattr(app_module._demo_schedule, "published_until", None)


def test_poll_demo_backfills_then_publishes_only_new_scheduled_events(poll_demo):
    now = 1_796_000_000.0
    assert app_module.publish_scheduled_demo(now) == pytest.approx(120, abs=1)  # 10 min / 5 s
    assert app_module.publish_scheduled_demo(now) == 0  # nothing new
    assert app_module.publish_scheduled_demo(now + 60) == pytest.approx(12, abs=1)
    with app_module._recent_lock:
        stamps = [parse_ts(record["timestamp"]) for record in app_module._recent]
    assert stamps == sorted(stamps)
    # Idle for longer than the window: catch up with the window only, not hours.
    published = app_module.publish_scheduled_demo(now + 3 * 3600)
    assert published == pytest.approx(120, abs=1)


def test_poll_demo_events_get_the_same_id_in_every_instance(poll_demo):
    now = 1_796_000_000.0
    app_module.publish_scheduled_demo(now)
    with app_module._recent_lock:
        first = [record["id"] for record in app_module._recent]
    # A second "instance": fresh buffer, same clock -> same events, same ids.
    with app_module._recent_lock:
        app_module._recent.clear()
    app_module._demo_schedule.published_until = None
    app_module.publish_scheduled_demo(now)
    with app_module._recent_lock:
        assert [record["id"] for record in app_module._recent] == first


def test_attacks_since_returns_only_newer_events(poll_demo):
    client = app.test_client()
    old = _record(timestamp="2026-12-07T10:00:00+00:00", username="old")
    new = _record(timestamp="2026-12-07T10:00:05+00:00", username="new")
    app_module.queue_record(old)
    app_module.queue_record(new)
    rows = client.get("/api/attacks?since=2026-12-07T10:00:05Z").get_json()
    assert [row["username"] for row in rows] == ["new"]
    assert client.get("/api/attacks?since=yesterday").status_code == 400


def test_config_reports_the_stream_mode(poll_demo):
    assert app.test_client().get("/api/config").get_json()["stream"] == "poll"


def test_simulate_endpoint_returns_the_created_event(poll_demo):
    client = app.test_client()
    created = client.post("/api/simulate", json={"lat": 10.5, "lon": -20.25})
    assert created.status_code == 201
    record = created.get_json()
    assert (record["lat"], record["lon"], record["country"]) == (10.5, -20.25, "Simulated")
    assert record["id"]
    again = client.post("/api/simulate", json={"lat": 1, "lon": 1})
    assert again.status_code == 429  # one launch per client per 1.2 s
    assert again.headers["Retry-After"] == "2"
    assert client.post("/api/simulate", json={"lat": 99, "lon": 0}).status_code in (400, 429)
    assert client.post("/api/simulate", data="lat=1").status_code in (400, 429)


def test_simulate_endpoint_is_absent_outside_demo_mode(monkeypatch):
    monkeypatch.setenv("SEED_DEMO", "0")
    assert app.test_client().post("/api/simulate", json={"lat": 1, "lon": 1}).status_code == 404
