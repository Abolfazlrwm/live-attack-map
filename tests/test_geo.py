from __future__ import annotations

from dashboard import geo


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
