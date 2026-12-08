"""Check every version pinned in the lock files against the OSV database.

pip-audit evaluates environment markers, so it only sees the packages the
*current* interpreter would install. The universal locks also pin versions
for other interpreters (for example a package used only on Python 3.10), and
OpenSSF Scorecard reports those too. This script queries https://osv.dev for
every ``name==version`` line in each lock, whatever its marker, and exits
non-zero if any pin has a known vulnerability.

Usage:
    python tools/audit_locks.py [requirements-lock.txt requirements-dev-lock.txt ...]
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
DEFAULT_LOCKS = ("requirements-lock.txt", "requirements-dev-lock.txt")
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)\s*(?:;\s*([^\\]+?))?\s*\\?$")


def parse_pins(text: str) -> list[tuple[str, str, str]]:
    """``(name, version, marker)`` for every pinned requirement line."""
    pins = []
    for line in text.splitlines():
        match = PIN.match(line.strip())
        if match:
            name, version, marker = match.groups()
            pins.append((name.lower(), version, (marker or "").strip()))
    return pins


def query_osv(pins: list[tuple[str, str, str]]) -> list[list[str]]:
    """Vulnerability ids for each pin, in order (one batched request)."""
    queries = [
        {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
        for name, version, _marker in pins
    ]
    request = urllib.request.Request(
        OSV_BATCH_URL,
        data=json.dumps({"queries": queries}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - fixed https URL
        results = json.load(response)["results"]
    return [[vuln["id"] for vuln in result.get("vulns", [])] for result in results]


def main(argv: list[str] | None = None) -> int:
    paths = [Path(arg) for arg in (argv if argv is not None else sys.argv[1:])] or [
        Path(name) for name in DEFAULT_LOCKS
    ]
    pins = sorted({pin for path in paths for pin in parse_pins(path.read_text(encoding="utf-8"))})
    findings = [(pin, ids) for pin, ids in zip(pins, query_osv(pins), strict=True) if ids]
    for (name, version, marker), ids in findings:
        where = f" ({marker})" if marker else ""
        print(f"VULNERABLE {name}=={version}{where}: {', '.join(ids)}")
    print(f"checked {len(pins)} pins in {', '.join(map(str, paths))}: {len(findings)} vulnerable")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
