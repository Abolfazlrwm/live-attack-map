"""Synthetic attack traffic for demos, screenshots and local testing.

Every record carries ``"demo": true``. The dashboard publishes demo traffic
straight into its in-memory stream; it never writes it to the honeypot's log,
so collected attack data is not mixed with fabricated rows. Writing demo
records to a file is an explicit, separate action (:func:`seed_attacks`, used by
``python tools/seed.py``) for exercising the log-tailing path.

Usage:
    python -m dashboard.demo --count 50 --spread 30 --log logs/demo.jsonl
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .records import SIMULATED_COUNTRY

CITIES = [
    {"country": "Russia", "country_code": "RU", "city": "Moscow", "lat": 55.7558, "lon": 37.6173},
    {"country": "China", "country_code": "CN", "city": "Shenzhen", "lat": 22.5431, "lon": 114.0579},
    {
        "country": "Brazil",
        "country_code": "BR",
        "city": "Sao Paulo",
        "lat": -23.5505,
        "lon": -46.6333,
    },
    {"country": "Germany", "country_code": "DE", "city": "Berlin", "lat": 52.5200, "lon": 13.4050},
    {"country": "India", "country_code": "IN", "city": "New Delhi", "lat": 28.6139, "lon": 77.2090},
    {
        "country": "Indonesia",
        "country_code": "ID",
        "city": "Jakarta",
        "lat": -6.2088,
        "lon": 106.8456,
    },
    {"country": "Nigeria", "country_code": "NG", "city": "Lagos", "lat": 6.5244, "lon": 3.3792},
    {
        "country": "South Korea",
        "country_code": "KR",
        "city": "Seoul",
        "lat": 37.5665,
        "lon": 126.9780,
    },
    {"country": "Egypt", "country_code": "EG", "city": "Cairo", "lat": 30.0444, "lon": 31.2357},
    {"country": "Colombia", "country_code": "CO", "city": "Bogota", "lat": 4.7110, "lon": -74.0721},
    {"country": "Vietnam", "country_code": "VN", "city": "Hanoi", "lat": 21.0278, "lon": 105.8342},
    {"country": "Iran", "country_code": "IR", "city": "Isfahan", "lat": 32.6539, "lon": 51.6660},
]

USERNAMES = [
    "root",
    "admin",
    "ubuntu",
    "oracle",
    "postgres",
    "user",
    "test",
    "pi",
    "guest",
    "support",
]
PASSWORDS = [
    "123456",
    "password",
    "admin",
    "root",
    "toor",
    "1234",
    "qwerty",
    "letmein",
    "12345",
    "P@ssw0rd",
]
#: Client identification strings commonly recorded by SSH honeypots.
CLIENT_VERSIONS = [
    "SSH-2.0-Go",
    "SSH-2.0-libssh_0.9.6",
    "SSH-2.0-libssh2_1.10.0",
    "SSH-2.0-OpenSSH_7.4",
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
    "SSH-2.0-paramiko_3.4.0",
    "SSH-2.0-PuTTY_Release_0.80",
]
DEFAULT_LOG = Path("logs/attacks.jsonl")
#: Share of demo attempts that offer a public key instead of a password.
PUBLICKEY_SHARE = 0.15


def _demo_hassh(client_version: str) -> str:
    """A stable, clearly synthetic HASSH value per demo client banner.

    Derived from the banner text, so it is *not* the real fingerprint of the
    named tool; it only gives the demo a realistic fingerprint distribution.
    """
    return hashlib.md5(f"demo:{client_version}".encode(), usedforsecurity=False).hexdigest()


def _demo_key_fingerprint(seed: str) -> str:
    digest = hashlib.sha256(f"demo-key:{seed}".encode()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


#: A few synthetic "botnet keys" (type, fingerprint) that demo bots offer.
DEMO_KEYS = [
    ("ssh-rsa", _demo_key_fingerprint("rsa-1")),
    ("ssh-rsa", _demo_key_fingerprint("rsa-2")),
    ("ssh-ed25519", _demo_key_fingerprint("ed25519-1")),
    ("ecdsa-sha2-nistp256", _demo_key_fingerprint("ecdsa-1")),
]


def random_ip(rng: random.Random | None = None) -> str:
    """Return a source IP that looks like real internet traffic.

    A naive random octet draw lands in loopback, private, or CGNAT ranges
    every few records, and the dashboard would then label those demo rows
    "Private / reserved" instead of plotting them. Draw and filter instead.
    """
    rng = rng or random
    while True:
        octets = (
            rng.randint(1, 223),
            rng.randint(0, 255),
            rng.randint(0, 255),
            rng.randint(1, 254),
        )
        ip = ".".join(str(octet) for octet in octets)
        if ipaddress.ip_address(ip).is_global:
            return ip


def make_attack(rng: random.Random | None = None, origin: dict | None = None) -> dict:
    """Return one synthetic attack record.

    ``origin`` pins the source coordinates instead of drawing a demo city —
    used by the interactive demo so a map click can attack from anywhere.
    """
    rng = rng or random
    city = rng.choice(CITIES)
    client_version = rng.choice(CLIENT_VERSIONS)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": random_ip(rng),
        "src_port": rng.randint(1024, 65535),
        "username": rng.choice(USERNAMES),
        "auth_method": "password",
        "password": rng.choice(PASSWORDS),
        "success": False,
        "client_version": client_version,
        "hassh": _demo_hassh(client_version),
        "country": city["country"],
        "country_code": city["country_code"],
        "city": city["city"],
        "lat": city["lat"],
        "lon": city["lon"],
        "demo": True,
    }
    if rng.random() < PUBLICKEY_SHARE:
        key_type, fingerprint = rng.choice(DEMO_KEYS)
        del record["password"]
        record.update(
            {"auth_method": "publickey", "key_type": key_type, "key_fingerprint": fingerprint}
        )
    if origin is not None:
        record.update(
            {
                "country": SIMULATED_COUNTRY,
                "country_code": "SIM",
                "city": "-",
                "lat": float(origin["lat"]),
                "lon": float(origin["lon"]),
            }
        )
    return record


def generate_history(
    count: int,
    spread_minutes: int = 0,
    *,
    rng: random.Random | None = None,
    now: datetime | None = None,
) -> list[dict]:
    """Return ``count`` synthetic records in chronological order.

    With ``spread_minutes`` > 0, timestamps are scattered over the most recent
    window instead of all landing on "now", so the per-minute timeline shows a
    believable distribution right after a demo instance boots.
    """
    rng = rng or random
    now = now or datetime.now(timezone.utc)
    stamped: list[tuple[datetime, dict]] = []
    for _ in range(max(0, count)):
        record = make_attack(rng)
        moment = now
        if spread_minutes > 0:
            moment = now - timedelta(seconds=rng.uniform(0, spread_minutes * 60))
        record["timestamp"] = moment.isoformat()
        stamped.append((moment, record))
    stamped.sort(key=lambda item: item[0])
    return [record for _moment, record in stamped]


#: Seed of the clock-driven demo schedule used by stateless (serverless) hosts.
SCHEDULE_SEED = "live-attack-map/demo-schedule/v1"


def scheduled_attack(slot: int, slot_seconds: float, *, seed: str = SCHEDULE_SEED) -> dict:
    """The synthetic attack of time slot ``slot``: identical in every process.

    Time is cut into slots of ``slot_seconds``; each slot holds exactly one
    event at a pseudo-random offset. The generator is seeded with the slot
    number only (``random.Random`` seeds strings through SHA-512, independent
    of ``PYTHONHASHSEED``), so separate serverless instances that never talk
    to each other publish the same events with the same content and time.
    """
    rng = random.Random(f"{seed}:{slot}")  # noqa: S311 - reproducible demo data, not secrecy
    record = make_attack(rng)
    moment = (slot + rng.random()) * slot_seconds
    record["timestamp"] = datetime.fromtimestamp(moment, tz=timezone.utc).isoformat()
    return record


def scheduled_attacks(
    start: float, end: float, slot_seconds: float, *, seed: str = SCHEDULE_SEED
) -> list[dict]:
    """Scheduled events with ``start < time <= end`` (Unix seconds), oldest first."""
    if slot_seconds <= 0:
        raise ValueError("slot_seconds must be positive")
    records = []
    for slot in range(int(start // slot_seconds), int(end // slot_seconds) + 1):
        record = scheduled_attack(slot, slot_seconds, seed=seed)
        moment = datetime.fromisoformat(record["timestamp"]).timestamp()
        if start < moment <= end:
            records.append(record)
    return records


def seed_attacks(count: int = 60, log_path: Path = DEFAULT_LOG, spread_minutes: int = 0) -> int:
    """Append demo records to ``log_path`` and return the number written.

    This is the explicit "write demo data to a file" path. Point it at a
    dedicated file rather than a production honeypot log.
    """
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    records = generate_history(count, spread_minutes)
    with log_path.open("a", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return len(records)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Write synthetic demo attacks to a JSONL file")
    parser.add_argument("--count", type=int, default=60)
    parser.add_argument(
        "--spread",
        type=int,
        default=30,
        help="scatter timestamps over the last N minutes (0 = now)",
    )
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG)
    args = parser.parse_args(argv)
    written = seed_attacks(args.count, args.log, spread_minutes=args.spread)
    print(f"[*] Seeded {written} demo attacks -> {args.log}")


if __name__ == "__main__":
    main()
