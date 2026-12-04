from __future__ import annotations

import ipaddress
import json
import random
from datetime import datetime, timedelta, timezone

from tools.seed import make_attack, random_ip, seed_attacks


def test_seed_ips_are_globally_routable():
    rng = random.Random(1234)
    for _ in range(500):
        assert ipaddress.ip_address(random_ip(rng)).is_global


def test_seed_attacks_writes_demo_records(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    written = seed_attacks(count=5, log_path=log_path)
    assert written == 5
    lines = log_path.read_text().strip().splitlines()
    assert len(lines) == 5
    record = json.loads(lines[0])
    assert record["demo"] is True
    assert record["success"] is False
    assert ipaddress.ip_address(record["src_ip"]).is_global


def test_seed_attacks_default_keeps_timestamps_current(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    seed_attacks(count=3, log_path=log_path)
    record = json.loads(log_path.read_text().strip().splitlines()[0])
    stamp = datetime.fromisoformat(record["timestamp"])
    assert (datetime.now(timezone.utc) - stamp).total_seconds() < 10


def test_seed_attacks_can_spread_timestamps_over_a_window(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    seed_attacks(count=20, log_path=log_path, spread_minutes=30)
    stamps = [json.loads(line)["timestamp"] for line in log_path.read_text().strip().splitlines()]
    parsed = [datetime.fromisoformat(stamp) for stamp in stamps]
    assert len(set(stamps)) == len(stamps)  # scattered, not all identical
    now = datetime.now(timezone.utc)
    assert all(now - timedelta(minutes=31) <= stamp <= now for stamp in parsed)


def test_make_attack_can_pin_origin_coordinates():
    record = make_attack(origin={"lat": 10.5, "lon": -20.25})
    assert record["lat"] == 10.5
    assert record["lon"] == -20.25
    assert record["country"] == "Simulated"
    assert record["country_code"] == "SIM"
    assert record["demo"] is True
    assert ipaddress.ip_address(record["src_ip"]).is_global
