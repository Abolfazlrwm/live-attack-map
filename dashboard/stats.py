"""Running aggregates for the dashboard: totals, top-N lists and per-minute counts.

The browser used to derive every counter from its own 500-event buffer, so
"Total events" froze at 500 and the 30-minute timeline silently dropped
everything older than the newest ``MAX_RECENT`` records. These aggregates are
kept server-side over every event the dashboard processes (the replayed log
history plus live traffic), in bounded memory:

* per-minute buckets for the last 24 hours and per-second buckets for the last
  minute;
* top-N counters with a hard cap on distinct keys, so a flood of unique,
  attacker-chosen usernames or passwords cannot grow memory without bound;
* an exact unique-source count up to ``max_unique_sources`` addresses;
* a count of distinct real countries: placeholder labels such as "Unknown" or
  "Private / reserved" appear in the top list but are not countries;
* top client fingerprints (HASSH) with the banner last seen for each, and top
  public keys offered by attackers with their key type.
"""

from __future__ import annotations

import heapq
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone

from .records import UNKNOWN_COUNTRY, is_real_country, parse_timestamp

TIMELINE_MAX_MINUTES = 1440
RATE_WINDOW_SECONDS = 60
DEFAULT_TIMELINE_MINUTES = 30
DEFAULT_TOP_N = 6
#: Authentication methods counted separately; anything else is "other".
AUTH_METHODS = ("password", "publickey")


class TopCounter:
    """Counts keys with a hard cap on distinct keys (approximate heavy hitters).

    When the cap is exceeded the least frequent half is discarded, so the
    frequent keys that top-N lists show keep their counts while memory stays
    bounded. ``pruned`` records that the long tail was trimmed at least once.
    """

    def __init__(self, max_keys: int = 5000) -> None:
        if max_keys < 2:
            raise ValueError("max_keys must be at least 2")
        self.max_keys = max_keys
        self.pruned = False
        self._counts: dict[str, int] = {}

    def add(self, key: str) -> None:
        self._counts[key] = self._counts.get(key, 0) + 1
        if len(self._counts) > self.max_keys:
            keep = heapq.nlargest(self.max_keys // 2, self._counts.items(), key=lambda kv: kv[1])
            self._counts = dict(keep)
            self.pruned = True

    def top(self, n: int) -> list[tuple[str, int]]:
        """The ``n`` most frequent keys, ties broken alphabetically."""
        return heapq.nsmallest(n, self._counts.items(), key=lambda kv: (-kv[1], kv[0]))

    def __len__(self) -> int:
        return len(self._counts)

    def __contains__(self, key: object) -> bool:
        return key in self._counts


def _minute_label(minute: int) -> str:
    return datetime.fromtimestamp(minute * 60, tz=timezone.utc).strftime("%H:%M")


class AttackStats:
    """Thread-safe aggregates over every published attack event."""

    #: Distinct fingerprints and keys tracked (with one label each).
    MAX_INDICATORS = 1000

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        max_unique_sources: int = 100_000,
        max_keys: int = 5000,
    ) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self.max_unique_sources = max_unique_sources
        self.max_keys = max_keys
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.started_at = self._clock()
            self.total = 0
            self.demo_total = 0
            self.version = 0
            self._minutes: dict[int, int] = {}
            self._seconds: dict[int, int] = {}
            self._sources: set[str] = set()
            self._sources_capped = False
            self._countries = TopCounter(1000)
            self._real_countries: set[str] = set()
            self._usernames = TopCounter(self.max_keys)
            self._passwords = TopCounter(self.max_keys)
            self._clients = TopCounter(1000)
            self._methods: dict[str, int] = {}
            self._fingerprints = TopCounter(self.MAX_INDICATORS)
            self._keys = TopCounter(self.MAX_INDICATORS)
            # Display context per indicator: the banner seen with a HASSH,
            # the algorithm of a key. Pruned together with the counters.
            self._fingerprint_clients: dict[str, str] = {}
            self._key_types: dict[str, str] = {}

    def _event_time(self, value: object, now: float) -> float:
        parsed = parse_timestamp(value)
        if parsed is None:
            return now
        # Clock skew must not park events in a future bucket nobody sees yet.
        return min(parsed.timestamp(), now)

    def _prune(self, now: float) -> None:
        if len(self._minutes) > TIMELINE_MAX_MINUTES + 60:
            oldest = int(now // 60) - TIMELINE_MAX_MINUTES
            self._minutes = {m: c for m, c in self._minutes.items() if m > oldest}
        if len(self._seconds) > 2 * RATE_WINDOW_SECONDS:
            oldest = int(now) - RATE_WINDOW_SECONDS
            self._seconds = {s: c for s, c in self._seconds.items() if s > oldest}

    def add(self, record: dict) -> None:
        now = self._clock()
        moment = self._event_time(record.get("timestamp"), now)
        with self._lock:
            self.total += 1
            if record.get("demo") is True:
                self.demo_total += 1
            if now - moment < TIMELINE_MAX_MINUTES * 60:
                minute = int(moment // 60)
                self._minutes[minute] = self._minutes.get(minute, 0) + 1
            if now - moment < RATE_WINDOW_SECONDS:
                second = int(moment)
                self._seconds[second] = self._seconds.get(second, 0) + 1

            source = record.get("src_ip")
            if source and source not in self._sources:
                if len(self._sources) < self.max_unique_sources:
                    self._sources.add(source)
                else:
                    self._sources_capped = True

            country = record.get("country") or UNKNOWN_COUNTRY
            self._countries.add(country)
            if is_real_country(country) and len(self._real_countries) < 1000:
                self._real_countries.add(country)
            self._usernames.add(record.get("username") or "")
            if "password" in record:
                self._passwords.add(record.get("password") or "")
            method = record.get("auth_method")
            if method not in AUTH_METHODS:
                # Records from before 2.3.0 carry no method; they were passwords.
                method = "password" if "password" in record else "other"
            self._methods[method] = self._methods.get(method, 0) + 1
            client = record.get("client_version")
            if client:
                self._clients.add(client)
            self._add_indicator(
                self._fingerprints, self._fingerprint_clients, record.get("hassh"), client
            )
            self._add_indicator(
                self._keys, self._key_types, record.get("key_fingerprint"), record.get("key_type")
            )
            self._prune(now)
            self.version += 1

    @staticmethod
    def _add_indicator(
        counter: TopCounter, labels: dict[str, str], key: object, label: object
    ) -> None:
        if not isinstance(key, str) or not key:
            return
        counter.add(key)
        if isinstance(label, str) and label:
            labels[key] = label
        if len(labels) > counter.max_keys:
            for stale in [name for name in labels if name not in counter]:
                del labels[stale]

    def _last_window(self, now: float) -> int:
        return sum(
            count for second, count in self._seconds.items() if now - second < RATE_WINDOW_SECONDS
        )

    def last_60s(self) -> int:
        now = self._clock()
        with self._lock:
            return self._last_window(now)

    def timeline(self, minutes: int = DEFAULT_TIMELINE_MINUTES) -> list[dict[str, object]]:
        """Per-minute counts for the last ``minutes`` minutes, oldest first."""
        if not 1 <= minutes <= TIMELINE_MAX_MINUTES:
            raise ValueError(f"minutes must be between 1 and {TIMELINE_MAX_MINUTES}")
        current = int(self._clock() // 60)
        with self._lock:
            return [
                {"time": _minute_label(minute), "count": self._minutes.get(minute, 0)}
                for minute in range(current - minutes + 1, current + 1)
            ]

    def snapshot(
        self,
        *,
        timeline_minutes: int = DEFAULT_TIMELINE_MINUTES,
        top_n: int = DEFAULT_TOP_N,
        password_label: Callable[[str], str] | None = str,
    ) -> dict[str, object]:
        """Everything the dashboard panels show, as one JSON-ready dictionary.

        ``password_label`` maps a raw password to its displayed form; pass
        ``None`` to leave passwords out of the snapshot entirely.
        """
        timeline = self.timeline(timeline_minutes)
        now = self._clock()
        with self._lock:

            def rows(counter: TopCounter, label: Callable[[str], str] = str) -> list[dict]:
                return [{"key": label(key), "count": count} for key, count in counter.top(top_n)]

            top = {
                "countries": rows(self._countries),
                "usernames": rows(self._usernames),
                "passwords": rows(self._passwords, password_label) if password_label else [],
                "clients": rows(self._clients),
                "fingerprints": [
                    {"key": key, "count": count, "client": self._fingerprint_clients.get(key, "")}
                    for key, count in self._fingerprints.top(top_n)
                ],
                "keys": [
                    {"key": key, "count": count, "type": self._key_types.get(key, "")}
                    for key, count in self._keys.top(top_n)
                ],
            }
            return {
                "total": self.total,
                "demo_total": self.demo_total,
                "unique_sources": len(self._sources),
                "unique_sources_capped": self._sources_capped,
                "countries": len(self._real_countries),
                "last_60s": self._last_window(now),
                "auth_methods": {
                    name: self._methods.get(name, 0) for name in (*AUTH_METHODS, "other")
                },
                "top": top,
                "timeline": timeline,
                "since": datetime.fromtimestamp(self.started_at, tz=timezone.utc).isoformat(),
                "version": self.version,
            }
