from __future__ import annotations

import ipaddress
import json
import os
import random
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dashboard.demo import generate_history, scheduled_attacks
from tools.seed import make_attack, random_ip, seed_attacks

REPO_ROOT = Path(__file__).resolve().parent.parent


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


def test_demo_records_carry_an_ssh_client_banner():
    record = make_attack(random.Random(3))
    assert record["client_version"].startswith("SSH-2.0-")


def test_generate_history_is_chronological_and_reproducible():
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    first = generate_history(25, 30, rng=random.Random(7), now=now)
    second = generate_history(25, 30, rng=random.Random(7), now=now)
    assert first == second
    stamps = [datetime.fromisoformat(record["timestamp"]) for record in first]
    assert stamps == sorted(stamps)
    assert all(now - timedelta(minutes=30) <= stamp <= now for stamp in stamps)
    assert generate_history(0, 30) == []


def test_seed_script_runs_as_a_plain_script(tmp_path):
    # `python tools/seed.py` must keep working now that it imports the package.
    log_path = tmp_path / "demo.jsonl"
    result = subprocess.run(
        [sys.executable, "tools/seed.py", "--count", "3", "--log", str(log_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert len(log_path.read_text(encoding="utf-8").splitlines()) == 3


def test_demo_traffic_includes_fingerprints_and_key_attempts():
    rng = random.Random(11)
    records = [make_attack(rng) for _ in range(400)]
    assert all(len(record["hassh"]) == 32 for record in records)
    keys = [record for record in records if record["auth_method"] == "publickey"]
    passwords = [record for record in records if record["auth_method"] == "password"]
    assert 20 < len(keys) < 120  # about 15 %
    assert all("password" not in record and record["key_fingerprint"] for record in keys)
    assert all("password" in record for record in passwords)
    # The same banner always maps to the same synthetic fingerprint.
    by_client = {}
    for record in records:
        by_client.setdefault(record["client_version"], set()).add(record["hassh"])
    assert all(len(values) == 1 for values in by_client.values())


def test_demo_schedule_is_identical_in_every_process():
    # Serverless instances share nothing: the same window must yield the same events.
    start, end = 1_796_000_000.0, 1_796_000_000.0 + 600
    first = scheduled_attacks(start, end, 5.0)
    second = scheduled_attacks(start, end, 5.0)
    assert first == second
    assert 119 <= len(first) <= 121  # one event per 5-second slot
    stamps = [datetime.fromisoformat(record["timestamp"]).timestamp() for record in first]
    assert stamps == sorted(stamps)
    assert all(start < stamp <= end for stamp in stamps)
    assert all(record["demo"] is True for record in first)
    # Consecutive windows neither drop nor repeat an event.
    middle = start + 301.7
    assert scheduled_attacks(start, middle, 5.0) + scheduled_attacks(middle, end, 5.0) == first
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import json; from dashboard.demo import scheduled_attacks;"
            f"print(json.dumps(scheduled_attacks({start}, {end}, 5.0)))",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONHASHSEED": "12345"},
    )
    assert json.loads(result.stdout) == first  # another process, another hash seed
