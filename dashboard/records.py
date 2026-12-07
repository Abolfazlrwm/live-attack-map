"""Normalisation of attack records before they reach the live stream.

The JSONL log is the integration point: the bundled honeypot writes it, but so
can other sensors, scripts, or a hand-edited file. Everything read from it is
treated as untrusted input and coerced into a bounded, well-typed shape before
it is buffered and broadcast to every connected browser. The log itself is
never modified.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone

#: Maximum length per known text field (the honeypot already truncates the
#: credentials to these limits at capture time).
TEXT_LIMITS = {
    "timestamp": 64,
    "src_ip": 64,
    "username": 256,
    "password": 1024,
    "client_version": 256,
    "auth_method": 16,
    "hassh": 32,
    "key_type": 64,
    "key_fingerprint": 64,
    "country": 128,
    "country_code": 8,
    "city": 128,
    "asn": 16,
    "org": 256,
}
BOOLEAN_FIELDS = ("success", "demo")
#: ``country`` values that label an event without naming a real country:
#: no geodata, a private/reserved address, or a click in the interactive demo.
UNKNOWN_COUNTRY = "Unknown"
RESERVED_COUNTRY = "Private / reserved"
SIMULATED_COUNTRY = "Simulated"
PLACEHOLDER_COUNTRIES = frozenset({UNKNOWN_COUNTRY, RESERVED_COUNTRY, SIMULATED_COUNTRY})
#: Extra scalar fields from other sensors are kept, within these bounds.
MAX_EXTRA_FIELDS = 16
MAX_EXTRA_TEXT = 256
_EXTRA_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
#: Shapes of the two tooling indicators; anything else is dropped, not shown.
_HASSH = re.compile(r"^[0-9a-f]{32}$")
_KEY_FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
_INDICATOR_PATTERNS = {"hassh": _HASSH, "key_fingerprint": _KEY_FINGERPRINT}
_RESERVED_KEYS = {"target", "id"}


def coordinate(value: object, limit: float) -> float | None:
    """Return ``value`` as a float if it is a finite number within ``±limit``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError:
            return None
    if not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or abs(number) > limit:
        return None
    return number


def parse_timestamp(value: object) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime.

    Accepts a trailing ``Z`` (not understood by ``fromisoformat`` before
    Python 3.11); naive timestamps are taken to be UTC.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _port(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if isinstance(value, int) and 0 <= value <= 65535:
        return value
    return None


def _text(value: object, limit: int) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        return ""
    return str(value)[:limit]


def _is_plain_scalar(value: object) -> bool:
    """JSON null, booleans, integers and finite floats."""
    if isinstance(value, float):
        return math.isfinite(value)
    return value is None or isinstance(value, (bool, int))


def normalize_record(raw: dict) -> dict:
    """Coerce a log record into the shape the dashboard publishes.

    * Known text fields become strings, truncated to :data:`TEXT_LIMITS`.
    * ``hassh`` (32 lowercase hex digits) and ``key_fingerprint``
      (``SHA256:`` + 43 base64 characters) survive only in that shape.
    * ``src_port`` becomes an int in 0..65535 or ``None``.
    * ``lat``/``lon`` survive only as a finite, in-range pair; otherwise both
      are dropped so the record is geolocated (or shown unplotted) instead of
      sending ``NaN`` coordinates to the map.
    * Unknown scalar fields are kept (bounded) so other sensors can add
      context; nested values and keys that are not simple identifiers are
      dropped, as are the dashboard-owned ``target`` and ``id`` keys.
    """
    record: dict = {}
    for key, limit in TEXT_LIMITS.items():
        if key in raw:
            record[key] = _text(raw[key], limit)
    for key, pattern in _INDICATOR_PATTERNS.items():
        if key in record and not pattern.match(record[key]):
            del record[key]
    if "src_port" in raw:
        record["src_port"] = _port(raw["src_port"])
    for key in BOOLEAN_FIELDS:
        if key in raw:
            record[key] = raw[key] is True

    lat = coordinate(raw.get("lat"), 90.0)
    lon = coordinate(raw.get("lon"), 180.0)
    if lat is not None and lon is not None:
        record["lat"], record["lon"] = lat, lon

    extras = 0
    for key, value in raw.items():
        if extras >= MAX_EXTRA_FIELDS:
            break
        if key in record or key in TEXT_LIMITS or key in _RESERVED_KEYS:
            continue
        if key in {"src_port", "lat", "lon", *BOOLEAN_FIELDS}:
            continue
        if not isinstance(key, str) or not _EXTRA_KEY.match(key):
            continue
        if isinstance(value, str):
            record[key] = value[:MAX_EXTRA_TEXT]
        elif _is_plain_scalar(value):
            record[key] = value
        else:
            continue
        extras += 1
    return record


def has_coordinates(record: dict) -> bool:
    return record.get("lat") is not None and record.get("lon") is not None


def is_real_country(country: object) -> bool:
    """True for a country name, False for empty values and placeholder labels."""
    return isinstance(country, str) and bool(country) and country not in PLACEHOLDER_COUNTRIES
