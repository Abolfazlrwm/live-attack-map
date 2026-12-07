"""Property-based tests (Hypothesis) for the code that parses untrusted input.

Everything the honeypot and the log hand to the dashboard is attacker-controlled
or may come from another sensor. These tests generate thousands of arbitrary
inputs to check the invariants the example-based tests only sample.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import tempfile
from pathlib import Path

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from dashboard.export import FORMULA_PREFIXES, spreadsheet_safe, to_csv  # noqa: E402
from dashboard.privacy import mask_secret  # noqa: E402
from dashboard.records import MAX_EXTRA_FIELDS, TEXT_LIMITS, normalize_record  # noqa: E402
from dashboard.stats import AttackStats  # noqa: E402
from dashboard.tailer import LogTailer  # noqa: E402
from honeypot.server import hassh  # noqa: E402

JSON_SCALARS = st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=300)
JSON_VALUES = st.recursive(
    JSON_SCALARS,
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(), children),
    max_leaves=8,
)
KNOWN_KEYS = st.sampled_from(
    [*TEXT_LIMITS, "src_port", "lat", "lon", "success", "demo", "target", "id"]
)
RECORDS = st.dictionaries(KNOWN_KEYS | st.text(max_size=40), JSON_VALUES, max_size=40)


@given(RECORDS)
def test_normalize_record_always_returns_a_bounded_well_typed_record(raw):
    record = normalize_record(raw)
    for key, limit in TEXT_LIMITS.items():
        if key in record:
            assert isinstance(record[key], str)
            assert len(record[key]) <= limit
    if "src_port" in record:
        assert record["src_port"] is None or 0 <= record["src_port"] <= 65535
    assert ("lat" in record) == ("lon" in record)
    if "lat" in record:
        assert math.isfinite(record["lat"])
        assert abs(record["lat"]) <= 90
        assert math.isfinite(record["lon"])
        assert abs(record["lon"]) <= 180
    if "hassh" in record:
        assert re.fullmatch(r"[0-9a-f]{32}", record["hassh"])
    assert "target" not in record
    assert "id" not in record
    extras = set(record) - set(TEXT_LIMITS) - {"src_port", "lat", "lon", "success", "demo"}
    assert len(extras) <= MAX_EXTRA_FIELDS
    for key in extras:
        assert not isinstance(record[key], (dict, list))
    json.dumps(record, allow_nan=False)  # always serialisable for the browser


@given(st.binary(max_size=2048))
def test_hassh_never_raises_on_arbitrary_bytes(payload):
    result = hassh(payload)
    assert result is None or re.fullmatch(r"[0-9a-f]{32}", result)


@given(st.text(max_size=200))
def test_exported_text_never_starts_a_formula(value):
    safe = spreadsheet_safe(value)
    assert not safe.startswith(FORMULA_PREFIXES)
    assert safe in (value, "'" + value)
    escaped = spreadsheet_safe(value.replace("\x00", "\\x00"))  # what the export writes
    # The CSV cell round-trips to exactly that text.
    body = to_csv([{"username": value}], ("username",))
    rows = list(csv.reader(io.StringIO(body, newline="")))
    assert rows[1] == [escaped]


@given(st.text(max_size=200))
def test_masked_secrets_keep_length_and_reveal_at_most_two_characters(secret):
    masked = mask_secret(secret)
    assert len(masked) == len(secret)
    revealed = sum(1 for a, b in zip(masked, secret, strict=True) if a == b and a != "*")
    assert revealed <= 2


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    st.lists(
        st.text(alphabet=st.characters(blacklist_characters="\n\r"), max_size=30), max_size=20
    ),
    st.lists(st.integers(min_value=1, max_value=40), min_size=1, max_size=10),
)
def test_tailer_delivers_every_complete_line_once_whatever_the_write_boundaries(lines, cuts):
    payload = "".join(f"{json.dumps(line)}\n" for line in lines).encode()
    chunks, position = [], 0
    for cut in cuts * (len(payload) // max(1, sum(cuts)) + 1):
        if position >= len(payload):
            break
        chunks.append(payload[position : position + cut])
        position += cut
    chunks.append(payload[position:])

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "attacks.jsonl"
        path.write_bytes(b"")
        tailer = LogTailer(path, start_at_end=False)
        received = []
        for chunk in chunks:
            with path.open("ab") as handle:
                handle.write(chunk)
            received += tailer.read_new_lines()
        received += tailer.read_new_lines()

    expected = [json.dumps(line) for line in lines if json.dumps(line).strip()]
    assert received == expected


@given(st.lists(RECORDS, max_size=30))
def test_stats_total_matches_the_number_of_events(raw_records):
    stats = AttackStats()
    for raw in raw_records:
        stats.add(normalize_record(raw))
    snapshot = stats.snapshot()
    assert snapshot["total"] == len(raw_records)
    assert sum(snapshot["auth_methods"].values()) == len(raw_records)
    assert snapshot["countries"] <= len(raw_records)
    json.dumps(snapshot, allow_nan=False)
