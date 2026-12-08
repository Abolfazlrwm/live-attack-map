"""Coverage-guided fuzzing (Atheris/libFuzzer) of every parser of untrusted input.

The honeypot hands attacker-controlled bytes to ``hassh()`` (the client's
KEXINIT); the dashboard normalises records from a log that other sensors may
write and exports attacker-chosen credentials to CSV. Each fuzz input is
routed to one target and checked against the invariants the dashboard relies
on; a violated invariant or any unexpected exception is a crash.

Run (Linux, CPython 3.12-3.14):

    pip install --require-hashes -r requirements-dev-lock.txt   # includes atheris
    python fuzz/fuzz_untrusted_input.py -max_total_time=60 fuzz/corpus

CI runs it for a fixed time on every change; the property-based tests in
tests/test_properties.py cover the same invariants on every platform.
"""

from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path

import atheris

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

with atheris.instrument_imports():
    from dashboard.export import FORMULA_PREFIXES, to_csv
    from dashboard.records import MAX_EXTRA_FIELDS, TEXT_LIMITS, normalize_record
    from honeypot.server import hassh

HASSH_SHAPE = re.compile(r"[0-9a-f]{32}")


def check_hassh(data: bytes) -> None:
    result = hassh(data)
    if result is not None and not HASSH_SHAPE.fullmatch(result):
        raise AssertionError(f"malformed fingerprint {result!r}")


def check_record(text: str) -> None:
    try:
        raw = json.loads(text)
    except (ValueError, RecursionError):
        return
    if not isinstance(raw, dict):
        return
    record = normalize_record(raw)
    for key, limit in TEXT_LIMITS.items():
        if key in record and (not isinstance(record[key], str) or len(record[key]) > limit):
            raise AssertionError(f"{key} escaped its bound")
    if ("lat" in record) != ("lon" in record):
        raise AssertionError("half a coordinate pair")
    for key in ("lat", "lon"):
        if key in record and not math.isfinite(record[key]):
            raise AssertionError("non-finite coordinate")
    extras = set(record) - set(TEXT_LIMITS) - {"src_port", "lat", "lon", "success", "demo"}
    if len(extras) > MAX_EXTRA_FIELDS or {"id", "target"} & set(record):
        raise AssertionError("unexpected fields survived")
    json.dumps(record, allow_nan=False)


def check_csv(text: str) -> None:
    body = to_csv([{"username": text}], ("username",))
    cell = body.split("\r\n", 1)[1]
    cell = cell[1:] if cell.startswith('"') else cell
    if cell.startswith(FORMULA_PREFIXES):
        raise AssertionError(f"formula survived: {text!r}")


def test_one_input(data: bytes) -> None:
    provider = atheris.FuzzedDataProvider(data)
    target = provider.ConsumeIntInRange(0, 2)
    if target == 0:
        check_hassh(provider.ConsumeBytes(provider.remaining_bytes()))
    elif target == 1:
        check_record(provider.ConsumeUnicodeNoSurrogates(provider.remaining_bytes()))
    else:
        check_csv(provider.ConsumeUnicodeNoSurrogates(provider.remaining_bytes()))


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
