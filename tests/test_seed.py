from __future__ import annotations

import ipaddress
import json
import random

from tools.seed import random_ip, seed_attacks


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
