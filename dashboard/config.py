"""Validated runtime configuration for the dashboard, read from the environment.

Every variable is parsed once at start-up. A malformed value stops the process
with a message that names the variable and the accepted values, instead of a
bare ``ValueError`` raised from deep inside an import.
"""

from __future__ import annotations

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .geo import PROVIDERS as GEO_PROVIDERS
from .privacy import CREDENTIAL_MODES
from .security import parse_frame_ancestors

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})
LOG_LEVELS = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG")
BASEMAPS = ("tiles", "offline")
STREAM_MODES = ("socketio", "poll")
MIN_PASSWORD_LENGTH = 8


class ConfigError(ValueError):
    """An environment variable holds a value the dashboard cannot use."""


class Env:
    """Typed accessors over an environment mapping.

    An unset or blank variable means "use the default" everywhere, which keeps
    ``FOO=`` in a compose file or ``.env`` from turning into a parse error.
    """

    def __init__(self, environ: Mapping[str, str]) -> None:
        self._environ = environ

    def raw(self, name: str) -> str | None:
        value = self._environ.get(name)
        if value is None:
            return None
        value = value.strip()
        return value or None

    def text(self, name: str, default: str) -> str:
        value = self.raw(name)
        return default if value is None else value

    def flag(self, name: str, default: bool = False) -> bool:
        value = self.raw(name)
        if value is None:
            return default
        lowered = value.lower()
        if lowered in TRUE_VALUES:
            return True
        if lowered in FALSE_VALUES:
            return False
        raise ConfigError(f"{name} must be a boolean (1/0, true/false, yes/no), got {value!r}")

    def choice(self, name: str, default: str, choices: tuple[str, ...]) -> str:
        value = self.raw(name)
        if value is None:
            return default
        lowered = value.lower()
        for option in choices:
            if option.lower() == lowered:
                return option
        raise ConfigError(f"{name} must be one of {', '.join(choices)}; got {value!r}")

    def items(self, name: str) -> tuple[str, ...]:
        value = self.raw(name) or ""
        return tuple(item.strip() for item in value.split(",") if item.strip())

    def _bounded(
        self,
        name: str,
        value: float,
        minimum: float | None,
        maximum: float | None,
        clamp: bool,
    ) -> float:
        if minimum is not None and value < minimum:
            if not clamp:
                raise ConfigError(f"{name} must be >= {minimum}, got {value}")
            value = minimum
        if maximum is not None and value > maximum:
            if not clamp:
                raise ConfigError(f"{name} must be <= {maximum}, got {value}")
            value = maximum
        return value

    def integer(
        self,
        name: str,
        default: int,
        *,
        minimum: int | None = None,
        maximum: int | None = None,
        clamp: bool = False,
    ) -> int:
        value = self.raw(name)
        if value is None:
            return default
        try:
            parsed = int(value)
        except ValueError:
            raise ConfigError(f"{name} must be an integer, got {value!r}") from None
        return int(self._bounded(name, parsed, minimum, maximum, clamp))

    def number(
        self,
        name: str,
        default: float,
        *,
        minimum: float | None = None,
        maximum: float | None = None,
        clamp: bool = False,
    ) -> float:
        value = self.raw(name)
        if value is None:
            return default
        try:
            parsed = float(value)
        except ValueError:
            raise ConfigError(f"{name} must be a number, got {value!r}") from None
        if not math.isfinite(parsed):
            raise ConfigError(f"{name} must be a finite number, got {value!r}")
        return float(self._bounded(name, parsed, minimum, maximum, clamp))


@dataclass(frozen=True)
class Settings:
    """Dashboard settings. Field docs mirror the README configuration table."""

    host: str = "0.0.0.0"
    port: int = 8080
    log_path: Path = Path("logs/attacks.jsonl")
    log_level: str = "INFO"
    #: In-memory replay/API buffer; out-of-range values are clamped to 50..5000.
    max_recent: int = 500
    target_lat: float = 35.6892
    target_lon: float = 51.3890
    target_label: str = "Honeypot"
    cors_allowed_origins: tuple[str, ...] = ()
    secret_key: str | None = None
    seed_count: int = 60
    seed_spread_minutes: int = 30
    #: Mean seconds between synthetic demo events; values below 0.5 are clamped.
    seed_drip_seconds: float = 5.0
    #: CSP frame-ancestors sources allowed to embed the dashboard (None = any).
    frame_ancestors: str | None = None
    #: Optional HTTP Basic credentials protecting the dashboard, API and stream.
    dashboard_username: str | None = None
    dashboard_password: str | None = None
    #: Reverse proxies in front of the app whose X-Forwarded-* headers are trusted.
    trusted_proxy_hops: int = 0
    #: How captured passwords are shown: full, masked or hidden.
    credential_display: str = "full"
    #: Reduce source addresses to their /24 (IPv4) or /48 (IPv6) network.
    mask_source_ips: bool = False
    #: Geolocation backend: ipwhois (HTTPS API), maxmind (local .mmdb) or none.
    geo_provider: str = "ipwhois"
    geoip_city_db: Path | None = None
    geoip_asn_db: Path | None = None
    #: Serve Prometheus metrics at /metrics.
    metrics_enabled: bool = False
    #: "tiles" (Esri, falls back to the built-in map if unreachable) or "offline".
    basemap: str = "tiles"
    #: How browsers receive events: "socketio" (push; needs one long-lived
    #: process) or "poll" (stateless REST polling for serverless hosts).
    stream_mode: str = "socketio"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        env = Env(os.environ if environ is None else environ)
        try:
            frame_ancestors = parse_frame_ancestors(env.raw("FRAME_ANCESTORS"))
        except ValueError as error:
            raise ConfigError(f"FRAME_ANCESTORS: {error}") from None
        username = env.raw("DASHBOARD_USERNAME")
        password = env.raw("DASHBOARD_PASSWORD")
        if bool(username) != bool(password):
            raise ConfigError("DASHBOARD_USERNAME and DASHBOARD_PASSWORD must be set together")
        if password and len(password) < MIN_PASSWORD_LENGTH:
            raise ConfigError(
                f"DASHBOARD_PASSWORD must be at least {MIN_PASSWORD_LENGTH} characters"
            )
        geo_provider = env.choice("GEO_PROVIDER", cls.geo_provider, GEO_PROVIDERS)
        city_db = env.raw("GEOIP_CITY_DB")
        asn_db = env.raw("GEOIP_ASN_DB")
        if geo_provider == "maxmind":
            if not city_db:
                raise ConfigError("GEO_PROVIDER=maxmind requires GEOIP_CITY_DB (a .mmdb file)")
            for name, value in (("GEOIP_CITY_DB", city_db), ("GEOIP_ASN_DB", asn_db)):
                if value and not Path(value).is_file():
                    raise ConfigError(f"{name} does not point to a file: {value}")
        return cls(
            host=env.text("HOST", cls.host),
            port=env.integer("PORT", cls.port, minimum=1, maximum=65535),
            log_path=Path(env.text("LOG_PATH", str(cls.log_path))),
            log_level=env.choice("LOG_LEVEL", cls.log_level, LOG_LEVELS),
            max_recent=env.integer(
                "MAX_RECENT", cls.max_recent, minimum=50, maximum=5000, clamp=True
            ),
            target_lat=env.number("TARGET_LAT", cls.target_lat, minimum=-90.0, maximum=90.0),
            target_lon=env.number("TARGET_LON", cls.target_lon, minimum=-180.0, maximum=180.0),
            target_label=env.text("TARGET_LABEL", cls.target_label),
            cors_allowed_origins=env.items("CORS_ALLOWED_ORIGINS"),
            secret_key=env.raw("SECRET_KEY"),
            seed_count=env.integer("SEED_COUNT", cls.seed_count, minimum=0, maximum=5000),
            seed_spread_minutes=env.integer(
                "SEED_SPREAD", cls.seed_spread_minutes, minimum=0, maximum=1440
            ),
            seed_drip_seconds=env.number(
                "SEED_DRIP_SECONDS", cls.seed_drip_seconds, minimum=0.5, clamp=True
            ),
            frame_ancestors=frame_ancestors,
            dashboard_username=username,
            dashboard_password=password,
            trusted_proxy_hops=env.integer("TRUSTED_PROXY_HOPS", 0, minimum=0, maximum=5),
            credential_display=env.choice(
                "CREDENTIAL_DISPLAY", cls.credential_display, CREDENTIAL_MODES
            ),
            mask_source_ips=env.flag("MASK_SOURCE_IPS", default=False),
            geo_provider=geo_provider,
            geoip_city_db=Path(city_db) if city_db else None,
            geoip_asn_db=Path(asn_db) if asn_db else None,
            metrics_enabled=env.flag("METRICS_ENABLED", default=False),
            basemap=env.choice("BASEMAP", cls.basemap, BASEMAPS),
            stream_mode=env.choice("STREAM_MODE", cls.stream_mode, STREAM_MODES),
        )

    def __repr__(self) -> str:
        # Never let the password or secret key end up in a log line or traceback.
        hidden = {"dashboard_password", "secret_key"}
        fields = ", ".join(
            f"{name}={'<redacted>' if name in hidden and value else value!r}"
            for name, value in self.__dict__.items()
        )
        return f"Settings({fields})"


def demo_mode_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """True when ``SEED_DEMO`` asks for synthetic traffic.

    Read on every call (not cached in :class:`Settings`) because the dashboard
    consults it per request; unknown values mean "off" rather than an error so
    a typo can never inject synthetic data into a real deployment.
    """
    value = (os.environ if environ is None else environ).get("SEED_DEMO", "")
    return value.strip().lower() in TRUE_VALUES
