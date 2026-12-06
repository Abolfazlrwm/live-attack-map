from __future__ import annotations

import pytest

from dashboard import geo
from dashboard.config import ConfigError, Settings


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


def _ipwho_payload(**overrides):
    """A representative https://ipwho.is/<ip> response body."""
    payload = {
        "ip": "8.8.8.8",
        "success": True,
        "country": "Russia",
        "country_code": "RU",
        "city": "Moscow",
        "latitude": 55.7558,
        "longitude": 37.6173,
        "connection": {"asn": 12345, "org": "Example ISP", "isp": "Example ISP"},
    }
    payload.update(overrides)
    return payload


def test_geolocate_success(monkeypatch):
    payload = _ipwho_payload()
    captured = {}

    def fake_get(url, **kwargs):
        captured["url"] = url
        return FakeResponse(payload)

    monkeypatch.setattr(geo.requests, "get", fake_get)
    result = geo.geolocate("8.8.8.8")
    assert result["country"] == "Russia"
    assert result["country_code"] == "RU"
    assert result["city"] == "Moscow"
    assert result["lat"] == 55.7558
    assert result["lon"] == 37.6173
    assert result["asn"] == "AS12345"
    assert result["org"] == "Example ISP"
    # the provider must be contacted over HTTPS (no attacker-IP leakage)
    assert captured["url"].startswith("https://")


def test_geolocate_maps_missing_optional_fields(monkeypatch):
    def fake_get(url, **kwargs):
        return FakeResponse({"success": True, "country": "Nowhere"})

    monkeypatch.setattr(geo.requests, "get", fake_get)
    result = geo.geolocate("8.8.8.8")
    assert result["country"] == "Nowhere"
    assert result["country_code"] == ""
    assert result["asn"] == ""
    assert result["org"] == ""


def test_geolocate_private_ip_never_calls_network(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("private addresses must not be sent to the geo provider")

    monkeypatch.setattr(geo.requests, "get", fail)
    result = geo.geolocate("10.0.0.1")
    assert result["country"] == "Private / reserved"
    assert result["lat"] is None
    assert geo.geolocate("::1")["country"] == "Private / reserved"


def test_geolocate_fallback(monkeypatch):
    class Boom:
        def raise_for_status(self):
            raise geo.requests.RequestException("nope")

        def json(self):
            raise ValueError

    monkeypatch.setattr(geo.requests, "get", lambda *a, **k: Boom())
    assert geo.geolocate("8.8.4.4") == geo.UNKNOWN


def test_geolocate_provider_failure_is_unknown(monkeypatch):
    # ipwho.is answers {"success": false, ...} instead of raising on bad input
    monkeypatch.setattr(
        geo.requests,
        "get",
        lambda *a, **k: FakeResponse({"success": False, "message": "Invalid IP"}),
    )
    assert geo.geolocate("8.8.4.4") == geo.UNKNOWN


def test_geolocation_cache(monkeypatch):
    calls = 0

    def fake_get(*args, **kwargs):
        nonlocal calls
        calls += 1
        return FakeResponse(_ipwho_payload(country="Chile", latitude=-33.4, longitude=-70.6))

    monkeypatch.setattr(geo.requests, "get", fake_get)
    assert geo.geolocate("1.1.1.1")["country"] == "Chile"
    assert geo.geolocate("1.1.1.1")["country"] == "Chile"
    assert calls == 1


def test_is_public_ip():
    assert geo.is_public_ip("8.8.8.8")
    assert not geo.is_public_ip("192.168.1.10")
    assert not geo.is_public_ip("127.0.0.1")
    assert not geo.is_public_ip("not-an-ip")
    assert not geo.is_public_ip("224.0.0.251")  # multicast is not an attacker
    assert geo.is_public_ip("2606:4700:4700::1111")


class FakeClock:
    def __init__(self):
        self.now = 1_000.0

    def __call__(self):
        return self.now


class ScriptedProvider:
    """A provider whose answers are queued per call and whose calls are counted."""

    name = "scripted"

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def lookup(self, ip, timeout):
        self.calls.append(ip)
        answer = self.answers.pop(0) if self.answers else {"country": "Chile", "lat": 1, "lon": 2}
        if isinstance(answer, Exception):
            raise answer
        return answer


def test_failures_are_cached_briefly_not_for_a_day():
    # Regression: a transient failure used to pin "Unknown" for 24 hours.
    clock = FakeClock()
    provider = ScriptedProvider(geo.GeoLookupError("no data", outage=False))
    locator = geo.Geolocator(provider, clock=clock)

    assert locator.lookup("8.8.8.8")["country"] == "Unknown"
    clock.now += geo.FAILURE_TTL_SECONDS - 1
    assert locator.lookup("8.8.8.8")["country"] == "Unknown"
    assert provider.calls == ["8.8.8.8"]  # still served from the negative cache

    clock.now += 2
    assert locator.lookup("8.8.8.8")["country"] == "Chile"
    assert provider.calls == ["8.8.8.8", "8.8.8.8"]


def test_successful_answers_are_cached_for_the_full_ttl():
    clock = FakeClock()
    provider = ScriptedProvider()
    locator = geo.Geolocator(provider, clock=clock)
    locator.lookup("8.8.8.8")
    clock.now += geo.CACHE_TTL_SECONDS - 1
    locator.lookup("8.8.8.8")
    assert len(provider.calls) == 1
    clock.now += 2
    locator.lookup("8.8.8.8")
    assert len(provider.calls) == 2


def test_outage_pauses_lookups_with_exponential_backoff():
    clock = FakeClock()
    provider = ScriptedProvider(
        geo.GeoLookupError("timeout", outage=True),
        geo.GeoLookupError("timeout", outage=True),
    )
    locator = geo.Geolocator(provider, clock=clock)

    assert locator.lookup("1.1.1.1")["country"] == "Unknown"
    assert locator.suspended
    # Other addresses are not sent while the provider is down...
    assert locator.lookup("9.9.9.9")["country"] == "Unknown"
    assert provider.calls == ["1.1.1.1"]

    # ...and are retried (not negatively cached) once the window passes.
    clock.now += geo.BACKOFF_INITIAL_SECONDS + 0.1
    assert locator.lookup("9.9.9.9")["country"] == "Unknown"  # second outage
    clock.now += geo.BACKOFF_INITIAL_SECONDS + 0.1
    assert locator.suspended  # the window doubled
    clock.now += geo.BACKOFF_INITIAL_SECONDS
    assert locator.lookup("8.8.4.4")["country"] == "Chile"
    assert not locator.suspended
    assert locator.counters["suspended"] == 1


def test_answer_without_data_is_not_treated_as_an_outage():
    provider = ScriptedProvider(geo.GeoLookupError("reserved range", outage=False))
    locator = geo.Geolocator(provider, clock=FakeClock())
    locator.lookup("8.8.8.8")
    assert not locator.suspended
    assert locator.lookup("1.1.1.1")["country"] == "Chile"


def test_cache_evicts_the_least_recently_used_address():
    provider = ScriptedProvider()
    locator = geo.Geolocator(provider, max_entries=2, clock=FakeClock())
    locator.lookup("1.1.1.1")
    locator.lookup("8.8.8.8")
    locator.lookup("1.1.1.1")  # refresh: 8.8.8.8 becomes the eviction candidate
    locator.lookup("9.9.9.9")
    provider.calls.clear()
    locator.lookup("1.1.1.1")
    locator.lookup("8.8.8.8")
    assert provider.calls == ["8.8.8.8"]


def test_provider_coordinates_are_validated():
    provider = ScriptedProvider(
        {"country": "Atlantis", "lat": "north", "lon": 37.6},
        {"country": "Nowhere", "lat": 91.0, "lon": 0.0},
        {"country": "Inf", "lat": float("inf"), "lon": 1.0},
    )
    locator = geo.Geolocator(provider, clock=FakeClock())
    for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        result = locator.lookup(ip)
        assert (result["lat"], result["lon"]) == (None, None)


def test_ipwhois_accepts_a_string_asn(monkeypatch):
    payload = _ipwho_payload(connection={"asn": "13335", "isp": "Cloudflare"})
    monkeypatch.setattr(geo.requests, "get", lambda *a, **k: FakeResponse(payload))
    result = geo.geolocate("1.1.1.1")
    assert result["asn"] == "AS13335"
    assert result["org"] == "Cloudflare"


class FakeReader:
    """Stands in for maxminddb.Reader: a dict lookup with optional failure."""

    def __init__(self, records, error=None):
        self.records = records
        self.error = error

    def get(self, ip):
        if self.error:
            raise self.error
        return self.records.get(ip)


GEOLITE_CITY = {
    "city": {"names": {"en": "London", "de": "London"}},
    "country": {"iso_code": "GB", "names": {"en": "United Kingdom"}},
    "location": {"latitude": 51.5142, "longitude": -0.0931, "accuracy_radius": 10},
}


def test_maxmind_provider_maps_geolite_records():
    provider = geo.MaxMindProvider(
        FakeReader({"81.2.69.142": GEOLITE_CITY}),
        FakeReader(
            {
                "81.2.69.142": {
                    "autonomous_system_number": 20712,
                    "autonomous_system_organization": "Andrews & Arnold Ltd",
                }
            }
        ),
    )
    result = geo.Geolocator(provider, clock=FakeClock()).lookup("81.2.69.142")
    assert result == {
        "country": "United Kingdom",
        "country_code": "GB",
        "city": "London",
        "lat": 51.5142,
        "lon": -0.0931,
        "asn": "AS20712",
        "org": "Andrews & Arnold Ltd",
    }


def test_maxmind_provider_falls_back_to_registered_country_without_asn_db():
    record = {"registered_country": {"iso_code": "DE", "names": {"en": "Germany"}}}
    provider = geo.MaxMindProvider(FakeReader({"8.8.8.8": record}))
    result = geo.Geolocator(provider, clock=FakeClock()).lookup("8.8.8.8")
    assert (result["country"], result["country_code"], result["asn"]) == ("Germany", "DE", "")
    assert result["lat"] is None  # country-level records have no point to plot


def test_maxmind_miss_is_unknown_and_a_broken_database_is_an_outage():
    locator = geo.Geolocator(geo.MaxMindProvider(FakeReader({})), clock=FakeClock())
    assert locator.lookup("8.8.8.8")["country"] == "Unknown"
    assert not locator.suspended

    broken = geo.MaxMindProvider(FakeReader({}, error=RuntimeError("corrupt database")))
    locator = geo.Geolocator(broken, clock=FakeClock())
    assert locator.lookup("8.8.8.8")["country"] == "Unknown"
    assert locator.suspended


def test_maxmind_keeps_asn_data_for_addresses_missing_from_the_city_database():
    asn = FakeReader(
        {
            "1.128.0.0": {
                "autonomous_system_number": 1221,
                "autonomous_system_organization": "Telstra",
            }
        }
    )
    provider = geo.MaxMindProvider(FakeReader({}), asn)
    result = geo.Geolocator(provider, clock=FakeClock()).lookup("1.128.0.0")
    assert (result["country"], result["asn"], result["org"]) == ("Unknown", "AS1221", "Telstra")


def test_null_provider_never_resolves_and_never_touches_the_network(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("GEO_PROVIDER=none must not make requests")

    monkeypatch.setattr(geo.requests, "get", fail)
    locator = geo.Geolocator(geo.create_provider("none"), clock=FakeClock())
    assert locator.lookup("8.8.8.8") == geo.UNKNOWN


def test_create_provider_validates_its_arguments():
    assert isinstance(geo.create_provider("ipwhois"), geo.IpWhoIsProvider)
    with pytest.raises(ValueError, match="City database"):
        geo.create_provider("maxmind")
    with pytest.raises(ValueError, match="unknown geolocation provider"):
        geo.create_provider("whois.example")


def test_geo_settings_are_validated(tmp_path):
    with pytest.raises(ConfigError, match="requires GEOIP_CITY_DB"):
        Settings.from_env({"GEO_PROVIDER": "maxmind"})
    with pytest.raises(ConfigError, match="does not point to a file"):
        Settings.from_env({"GEO_PROVIDER": "maxmind", "GEOIP_CITY_DB": str(tmp_path / "x")})
    database = tmp_path / "GeoLite2-City.mmdb"
    database.write_bytes(b"placeholder")
    settings = Settings.from_env({"GEO_PROVIDER": "MaxMind", "GEOIP_CITY_DB": str(database)})
    assert (settings.geo_provider, settings.geoip_city_db) == ("maxmind", database)
    with pytest.raises(ConfigError, match="GEO_PROVIDER must be one of"):
        Settings.from_env({"GEO_PROVIDER": "ip-api"})
