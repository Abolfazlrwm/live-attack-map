"""Normalisation of untrusted log records (dashboard.records)."""

from __future__ import annotations

import math

import pytest

from dashboard.records import (
    MAX_EXTRA_FIELDS,
    TEXT_LIMITS,
    coordinate,
    has_coordinates,
    normalize_record,
)


def test_well_formed_honeypot_record_is_unchanged():
    raw = {
        "timestamp": "2026-12-06T12:00:00+00:00",
        "src_ip": "203.0.113.7",
        "src_port": 51234,
        "username": "admin",
        "password": "123456",
        "success": False,
    }
    assert normalize_record(raw) == raw


@pytest.mark.parametrize(
    ("lat", "lon"),
    [("abc", 1.0), (math.nan, 1.0), (1.0, math.inf), (91.0, 0.0), (0.0, 181.0), (True, 1.0)],
)
def test_invalid_coordinates_are_dropped_as_a_pair(lat, lon):
    record = normalize_record({"src_ip": "8.8.8.8", "lat": lat, "lon": lon})
    assert "lat" not in record
    assert "lon" not in record
    assert not has_coordinates(record)


def test_numeric_strings_are_accepted_as_coordinates():
    record = normalize_record({"lat": "48.85", "lon": "2.35"})
    assert (record["lat"], record["lon"]) == (48.85, 2.35)
    assert coordinate("-90", 90.0) == -90.0


def test_oversized_and_odd_typed_fields_are_bounded():
    record = normalize_record(
        {
            "username": "u" * 10_000,
            "password": 12345,
            "country": {"nested": "object"},
            "src_port": "70000",
            "success": "yes",
        }
    )
    assert len(record["username"]) == TEXT_LIMITS["username"]
    assert record["password"] == "12345"
    assert record["country"] == ""
    assert record["src_port"] is None
    assert record["success"] is False  # only a real JSON true counts


def test_extra_fields_are_kept_within_bounds():
    raw = {f"field_{index}": index for index in range(MAX_EXTRA_FIELDS + 10)}
    raw.update({"bad key!": 1, "nested": {"a": 1}, "target": "spoofed", "id": "spoofed"})
    record = normalize_record(raw)
    assert len(record) == MAX_EXTRA_FIELDS
    assert "bad key!" not in record
    assert "nested" not in record
    assert "target" not in record
    assert "id" not in record


HASSH = "ec7378c1a92f5a8dde7e8b7a1ddf33d1"
KEY = "SHA256:" + "A" * 43


def test_tooling_indicators_are_kept_only_in_their_documented_shape():
    kept = normalize_record(
        {
            "auth_method": "publickey",
            "hassh": HASSH,
            "key_type": "ssh-ed25519",
            "key_fingerprint": KEY,
        }
    )
    assert kept == {
        "auth_method": "publickey",
        "hassh": HASSH,
        "key_type": "ssh-ed25519",
        "key_fingerprint": KEY,
    }
    for bad in (HASSH.upper(), HASSH[:-1], "<script>" + HASSH[8:], 42):
        assert "hassh" not in normalize_record({"hassh": bad})
    for bad in ("MD5:aa:bb", KEY + "=", "SHA256:" + "!" * 43):
        assert "key_fingerprint" not in normalize_record({"key_fingerprint": bad})
