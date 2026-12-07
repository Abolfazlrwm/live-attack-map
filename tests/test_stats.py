"""Server-side aggregates (dashboard.stats)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from dashboard.stats import TIMELINE_MAX_MINUTES, AttackStats, TopCounter

NOON = datetime(2026, 12, 6, 12, 0, 30, tzinfo=timezone.utc).timestamp()


class Clock:
    def __init__(self, now: float = NOON) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _at(seconds_ago: float, **fields) -> dict:
    stamp = datetime.fromtimestamp(NOON - seconds_ago, tz=timezone.utc).isoformat()
    return {"timestamp": stamp, "src_ip": "203.0.113.7", "username": "root", **fields}


def test_top_counter_orders_by_count_then_key():
    counter = TopCounter()
    for key in ["b", "a", "b", "c", "a", "b"]:
        counter.add(key)
    assert counter.top(2) == [("b", 3), ("a", 2)]


def test_top_counter_memory_is_bounded_and_keeps_heavy_hitters():
    counter = TopCounter(max_keys=100)
    for _ in range(50):
        counter.add("123456")
    for index in range(10_000):  # a flood of unique attacker-chosen strings
        counter.add(f"unique-{index}")
    assert len(counter) <= 100
    assert counter.pruned
    assert counter.top(1) == [("123456", 50)]


def test_timeline_buckets_by_event_time():
    clock = Clock()
    stats = AttackStats(clock=clock)
    stats.add(_at(5))
    stats.add(_at(65))
    stats.add(_at(65))
    stats.add(_at(29 * 60 + 10))  # still inside a 30-minute window
    stats.add(_at(31 * 60))  # outside it
    series = stats.timeline(30)
    assert len(series) == 30
    assert [point["count"] for point in series[-2:]] == [2, 1]
    assert series[-1]["time"] == "12:00"
    assert sum(point["count"] for point in series) == 4
    assert stats.total == 5


def test_last_60s_decays_with_time():
    clock = Clock()
    stats = AttackStats(clock=clock)
    stats.add(_at(1))
    stats.add(_at(30))
    stats.add(_at(90))  # too old to count toward the rate
    assert stats.last_60s() == 2
    clock.now += 45
    assert stats.last_60s() == 1
    clock.now += 60
    assert stats.last_60s() == 0


def test_unparseable_or_future_timestamps_count_as_now():
    clock = Clock()
    stats = AttackStats(clock=clock)
    stats.add({"timestamp": "yesterday-ish"})
    stats.add({"timestamp": "2099-01-01T00:00:00+00:00"})
    assert stats.timeline(1)[0]["count"] == 2
    assert stats.last_60s() == 2


def test_unique_sources_are_capped():
    stats = AttackStats(clock=Clock(), max_unique_sources=3)
    for index in range(5):
        stats.add({"src_ip": f"198.51.100.{index}"})
    snapshot = stats.snapshot()
    assert snapshot["unique_sources"] == 3
    assert snapshot["unique_sources_capped"] is True


def test_snapshot_shape_and_password_labels():
    stats = AttackStats(clock=Clock())
    stats.add(_at(1, password="hunter2", country="Chile", client_version="SSH-2.0-Go", demo=True))
    stats.add(_at(2, password="hunter2", country="Chile"))
    snapshot = stats.snapshot(password_label=str.upper)
    assert snapshot["total"] == 2
    assert snapshot["demo_total"] == 1
    assert snapshot["top"]["passwords"] == [{"key": "HUNTER2", "count": 2}]
    assert snapshot["top"]["clients"] == [{"key": "SSH-2.0-Go", "count": 1}]
    assert stats.snapshot(password_label=None)["top"]["passwords"] == []
    assert snapshot["version"] == 2


def test_old_minute_buckets_are_pruned():
    clock = Clock()
    stats = AttackStats(clock=clock)
    for minute in range(TIMELINE_MAX_MINUTES + 200):
        clock.now = NOON + minute * 60
        stats.add({"timestamp": None})
    assert len(stats._minutes) <= TIMELINE_MAX_MINUTES + 60


def test_timeline_rejects_out_of_range_windows():
    stats = AttackStats(clock=Clock())
    with pytest.raises(ValueError, match="minutes"):
        stats.timeline(0)
    with pytest.raises(ValueError, match="minutes"):
        stats.timeline(TIMELINE_MAX_MINUTES + 1)


def test_country_total_counts_real_countries_only():
    # Regression: "Unknown", "Private / reserved" and the demo's "Simulated"
    # label were counted as countries (3 placeholder events showed "3 countries").
    stats = AttackStats(clock=Clock())
    for country in ("Private / reserved", "Unknown", "Simulated", "", None):
        stats.add(_at(1, country=country))
    assert stats.snapshot()["countries"] == 0

    stats.add(_at(1, country="Chile"))
    stats.add(_at(1, country="Chile"))
    stats.add(_at(1, country="Peru"))
    snapshot = stats.snapshot()
    assert snapshot["countries"] == 2
    # The top list still shows where unlocated events come from.
    keys = {row["key"] for row in snapshot["top"]["countries"]}
    assert {"Unknown", "Private / reserved", "Chile", "Peru"} <= keys


def test_fingerprints_and_offered_keys_are_ranked_with_context():
    stats = AttackStats(clock=Clock())
    go, libssh = "a" * 32, "b" * 32
    for _ in range(3):
        stats.add(_at(1, hassh=go, client_version="SSH-2.0-Go"))
    stats.add(_at(1, hassh=libssh, client_version="SSH-2.0-libssh_0.9.6"))
    stats.add(_at(1, key_fingerprint="SHA256:k1", key_type="ssh-rsa"))
    stats.add(_at(1, key_fingerprint="SHA256:k1", key_type="ssh-rsa"))
    stats.add(_at(1))  # neither indicator

    top = stats.snapshot()["top"]
    assert top["fingerprints"] == [
        {"key": go, "count": 3, "client": "SSH-2.0-Go"},
        {"key": libssh, "count": 1, "client": "SSH-2.0-libssh_0.9.6"},
    ]
    assert top["keys"] == [{"key": "SHA256:k1", "count": 2, "type": "ssh-rsa"}]


def test_indicator_labels_stay_bounded():
    stats = AttackStats(clock=Clock())
    stats.MAX_INDICATORS = 8
    stats.reset()
    for index in range(100):
        stats.add(_at(1, hassh=f"{index:032x}", client_version=f"SSH-2.0-bot{index}"))
    assert len(stats._fingerprints) <= 8
    assert len(stats._fingerprint_clients) <= 9


def test_attempts_are_counted_per_authentication_method():
    stats = AttackStats(clock=Clock())
    stats.add(_at(1, auth_method="password", password="x"))
    stats.add(_at(1, password="legacy"))  # logged before 2.3.0: no auth_method
    stats.add(_at(1, auth_method="publickey", key_fingerprint="SHA256:k"))
    stats.add(_at(1, auth_method="keyboard-interactive"))
    assert stats.snapshot()["auth_methods"] == {"password": 2, "publickey": 1, "other": 1}
