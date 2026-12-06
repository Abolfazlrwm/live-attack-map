"""IP geolocation with caching, validation, and graceful fallback.

Only globally routable addresses are sent to the third-party service. Private,
loopback, link-local, multicast, and reserved addresses never leave the host.

The default provider is ipwho.is over HTTPS: the honeypot feeds attacker IPs
into this module, so sending them to a third party over plain HTTP (ip-api.com's
free tier) would disclose which addresses are attacking the site to anyone who
can observe the traffic. ipwho.is offers the same lookup over HTTPS for free.

Lookups go through a :class:`Geolocator`, which adds an LRU cache, a short
negative cache for failures, and exponential backoff while a provider is down,
so an outage costs at most one request per backoff window instead of one
request per attacking address.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Protocol

import requests

from . import __version__

logger = logging.getLogger(__name__)

API_URL = "https://ipwho.is/{ip}"
#: How long a successful answer is reused.
CACHE_TTL_SECONDS = 24 * 60 * 60
#: How long a failed or empty answer is reused before the address is retried.
FAILURE_TTL_SECONDS = 5 * 60
CACHE_MAX_ENTRIES = 10_000
#: Back-off window after a provider-wide failure; doubles up to the maximum.
BACKOFF_INITIAL_SECONDS = 30.0
BACKOFF_MAX_SECONDS = 15 * 60.0

UNKNOWN: dict[str, object] = {
    "country": "Unknown",
    "country_code": "",
    "city": "",
    "lat": None,
    "lon": None,
    "asn": "",
    "org": "",
}
RESERVED: dict[str, object] = {**UNKNOWN, "country": "Private / reserved"}


class GeoLookupError(Exception):
    """A provider could not answer.

    ``outage`` marks provider-wide trouble (network errors, HTTP errors,
    unreadable responses) that should pause further lookups; a provider that
    answered but has no data for one address is not an outage.
    """

    def __init__(self, message: str, *, outage: bool) -> None:
        super().__init__(message)
        self.outage = outage


class GeoProvider(Protocol):
    """Resolves one public IP address to the :data:`UNKNOWN`-shaped record."""

    name: str

    def lookup(self, ip: str, timeout: float) -> dict[str, object]:
        """Return location data or raise :class:`GeoLookupError`."""
        ...


def is_public_ip(value: str) -> bool:
    """Return True only for a valid, globally routable unicast address."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def _coordinate(value: object, limit: float) -> float | None:
    """Accept only a finite number within ``[-limit, limit]``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or abs(number) > limit:
        return None
    return number


def _text(value: object, max_length: int = 128) -> str:
    return value.strip()[:max_length] if isinstance(value, str) else ""


def normalize(data: dict[str, object]) -> dict[str, object]:
    """Coerce a provider answer into the stable shape the dashboard relies on."""
    lat = _coordinate(data.get("lat"), 90.0)
    lon = _coordinate(data.get("lon"), 180.0)
    if lat is None or lon is None:
        lat = lon = None
    return {
        "country": _text(data.get("country")) or "Unknown",
        "country_code": _text(data.get("country_code"), 8).upper(),
        "city": _text(data.get("city")),
        "lat": lat,
        "lon": lon,
        "asn": _text(data.get("asn"), 16),
        "org": _text(data.get("org")),
    }


class IpWhoIsProvider:
    """https://ipwho.is — free, keyless, HTTPS."""

    name = "ipwhois"

    def lookup(self, ip: str, timeout: float) -> dict[str, object]:
        try:
            response = requests.get(
                API_URL.format(ip=ip),
                timeout=timeout,
                headers={"User-Agent": f"live-attack-map/{__version__}"},
            )
            response.raise_for_status()
            data = response.json()
        except (requests.RequestException, ValueError) as exc:
            raise GeoLookupError(f"ipwho.is request failed: {exc}", outage=True) from exc

        if not isinstance(data, dict):
            raise GeoLookupError("ipwho.is returned a non-object response", outage=True)
        if data.get("success") is not True:
            raise GeoLookupError(
                f"ipwho.is has no answer for {ip}: {data.get('message', 'unknown error')}",
                outage=False,
            )

        connection = data.get("connection")
        connection = connection if isinstance(connection, dict) else {}
        asn = str(connection.get("asn") or "").strip()
        return {
            "country": data.get("country"),
            "country_code": data.get("country_code"),
            "city": data.get("city"),
            "lat": data.get("latitude"),
            "lon": data.get("longitude"),
            "asn": f"AS{asn}" if asn.isdigit() and int(asn) > 0 else "",
            "org": connection.get("org") or connection.get("isp"),
        }


class Geolocator:
    """Caching, back-off aware front end for a :class:`GeoProvider`."""

    def __init__(
        self,
        provider: GeoProvider,
        *,
        ttl: float = CACHE_TTL_SECONDS,
        failure_ttl: float = FAILURE_TTL_SECONDS,
        max_entries: int = CACHE_MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        self.provider = provider
        self.ttl = ttl
        self.failure_ttl = failure_ttl
        self.max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, tuple[float, dict[str, object]]] = OrderedDict()
        self._backoff = 0.0
        self._suspended_until = 0.0
        self.counters = {"hit": 0, "miss": 0, "error": 0, "suspended": 0, "skipped": 0}

    @property
    def suspended(self) -> bool:
        with self._lock:
            return self._clock() < self._suspended_until

    def clear(self) -> None:
        """Forget cached answers and any provider back-off."""
        with self._lock:
            self._cache.clear()
            self._backoff = 0.0
            self._suspended_until = 0.0

    def _cached(self, ip: str) -> dict[str, object] | None:
        with self._lock:
            entry = self._cache.get(ip)
            if entry is None:
                return None
            expires_at, result = entry
            if expires_at <= self._clock():
                del self._cache[ip]
                return None
            self._cache.move_to_end(ip)
            self.counters["hit"] += 1
            return dict(result)

    def _store(self, ip: str, result: dict[str, object], ttl: float) -> None:
        with self._lock:
            self._cache[ip] = (self._clock() + ttl, dict(result))
            self._cache.move_to_end(ip)
            while len(self._cache) > self.max_entries:
                self._cache.popitem(last=False)

    def _begin_lookup(self) -> bool:
        """Return False while the provider is backing off after an outage."""
        with self._lock:
            if self._clock() < self._suspended_until:
                self.counters["suspended"] += 1
                return False
            self.counters["miss"] += 1
            return True

    def _record_outage(self, error: GeoLookupError) -> None:
        with self._lock:
            self.counters["error"] += 1
            self._backoff = min(BACKOFF_MAX_SECONDS, self._backoff * 2 or BACKOFF_INITIAL_SECONDS)
            self._suspended_until = self._clock() + self._backoff
            backoff = self._backoff
        logger.warning(
            "Geolocation provider %s unavailable (%s); pausing lookups for %.0f s",
            self.provider.name,
            error,
            backoff,
        )

    def _record_success(self) -> None:
        with self._lock:
            self._backoff = 0.0

    def lookup(self, ip: str, timeout: float = 2.0) -> dict[str, object]:
        """Resolve an IP address, always returning the :data:`UNKNOWN` shape.

        Non-public addresses never reach the provider. While the provider is
        backing off, answers are ``Unknown`` and deliberately not cached, so
        those addresses are retried once the provider recovers.
        """
        ip = ip.strip()
        if not is_public_ip(ip):
            with self._lock:
                self.counters["skipped"] += 1
            return dict(RESERVED)

        cached = self._cached(ip)
        if cached is not None:
            return cached
        if not self._begin_lookup():
            return dict(UNKNOWN)

        try:
            result = normalize(self.provider.lookup(ip, timeout))
        except GeoLookupError as error:
            if error.outage:
                self._record_outage(error)
            else:
                with self._lock:
                    self.counters["error"] += 1
            result, ttl = dict(UNKNOWN), self.failure_ttl
        else:
            self._record_success()
            ttl = self.ttl if result["lat"] is not None else self.failure_ttl
        self._store(ip, result, ttl)
        return dict(result)


_default = Geolocator(IpWhoIsProvider())


def configure(provider: GeoProvider, **options: float) -> Geolocator:
    """Replace the process-wide geolocator (used once at start-up)."""
    global _default
    _default = Geolocator(provider, **options)
    return _default


def get_geolocator() -> Geolocator:
    return _default


def geolocate(ip: str, timeout: float = 2.0) -> dict[str, object]:
    """Resolve ``ip`` with the process-wide geolocator."""
    return _default.lookup(ip, timeout)


def clear_cache() -> None:
    """Clear the process-wide cache and back-off state. Primarily for tests."""
    _default.clear()
