"""CSV and JSON export of buffered attack events.

Exports contain the same redacted public view the live stream carries. CSV
cells that a spreadsheet would evaluate as a formula (``=HYPERLINK(...)``,
``+cmd|...``, ``@SUM(...)``, a leading tab, carriage return or line feed, and
the full-width forms U+FF1D/U+FF0B/U+FF0D/U+FF20 that some spreadsheets
normalise) are prefixed with an apostrophe, following OWASP's CSV-injection
guidance: usernames, passwords and client banners are attacker-controlled, and
analysts open these files in Excel or LibreOffice. Numbers stay numeric, so
negative coordinates are not altered.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Sequence

EXPORT_FIELDS: tuple[str, ...] = (
    "timestamp",
    "src_ip",
    "src_port",
    "username",
    "password",
    "client_version",
    "country",
    "country_code",
    "city",
    "lat",
    "lon",
    "asn",
    "org",
    "demo",
    "id",
    # Added in 2.3.0; appended so existing CSV column positions are unchanged.
    "auth_method",
    "hassh",
    "key_type",
    "key_fingerprint",
)
#: OWASP CSV Injection list, including line feed and the full-width variants.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n", "\uff1d", "\uff0b", "\uff0d", "\uff20")
FORMATS = ("csv", "json")


def spreadsheet_safe(value: str) -> str:
    """Neutralise text a spreadsheet would interpret as a formula."""
    return "'" + value if value.startswith(FORMULA_PREFIXES) else value


def _cell(value: object) -> object:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    # SSH credentials may contain NUL. Python 3.10's csv module cannot write it at
    # all (one such attempt made every CSV export fail), and spreadsheets truncate
    # at it; write it as the same \x00 escape the honeypot uses for raw bytes.
    return spreadsheet_safe(str(value).replace("\x00", "\\x00"))


def to_csv(records: Iterable[dict], fields: Sequence[str] = EXPORT_FIELDS) -> str:
    """RFC 4180 CSV with a header row; one line per record."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(fields)
    for record in records:
        writer.writerow([_cell(record.get(field)) for field in fields])
    return buffer.getvalue()


def to_json(records: Iterable[dict], fields: Sequence[str] = EXPORT_FIELDS) -> str:
    """A JSON array of records restricted to ``fields`` (missing ones omitted)."""
    rows = [{field: record[field] for field in fields if field in record} for record in records]
    return json.dumps(rows, ensure_ascii=False, indent=2) + "\n"
