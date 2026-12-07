"""Real-time attack dashboard: follows the honeypot log and streams events.

Configuration is read once from the environment (see :mod:`dashboard.config`);
an invalid value raises :class:`~dashboard.config.ConfigError` naming the
variable before any socket is opened.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import queue
import random
import secrets
import threading
import time
from collections import deque
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, abort, jsonify, render_template, request, url_for
from flask_socketio import SocketIO, emit
from werkzeug.middleware.proxy_fix import ProxyFix

from . import __version__, geo
from .config import ConfigError, Settings, demo_mode_enabled
from .demo import generate_history, make_attack
from .export import EXPORT_FIELDS, FORMATS, to_csv, to_json
from .geo import geolocate, is_public_ip
from .metrics import CONTENT_TYPE as METRICS_CONTENT_TYPE
from .metrics import Metric, render
from .privacy import PrivacyPolicy
from .records import (
    RESERVED_COUNTRY,
    UNKNOWN_COUNTRY,
    has_coordinates,
    normalize_record,
    parse_timestamp,
)
from .security import (
    TILE_ORIGINS,
    AuthVerdict,
    BasicAuthGate,
    TokenBucket,
    content_security_policy,
    security_headers,
)
from .stats import TIMELINE_MAX_MINUTES, AttackStats
from .tailer import LogTailer, read_tail

logger = logging.getLogger(__name__)

__all__ = ["app", "main", "parse_timestamp", "socketio"]

#: Seconds between pushes of the aggregate ``stats`` event to browsers.
STATS_PUSH_SECONDS = 2.0
#: A quiet dashboard still refreshes this often so the timeline keeps moving.
STATS_IDLE_PUSH_SECONDS = 15.0
#: Simulated demo launches allowed per Socket.IO client (seconds between clicks).
SIMULATE_CLIENT_INTERVAL = 1.2
#: Global cap on simulated launches across all clients (sustained rate, burst).
SIMULATE_GLOBAL_RATE = 3.0
SIMULATE_GLOBAL_BURST = 10
#: Endpoints reachable without dashboard credentials (container health checks).
PUBLIC_ENDPOINTS = frozenset({"healthz"})

settings = Settings.from_env()
try:
    geo.configure(
        geo.create_provider(
            settings.geo_provider, city_db=settings.geoip_city_db, asn_db=settings.geoip_asn_db
        )
    )
except (RuntimeError, ValueError, OSError) as _error:
    raise ConfigError(f"GEO_PROVIDER={settings.geo_provider}: {_error}") from _error

app = Flask(__name__)
if not settings.secret_key:
    logger.warning("SECRET_KEY is unset; using an ephemeral key (sessions will not persist)")
app.config["SECRET_KEY"] = settings.secret_key or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

socketio = SocketIO(
    app,
    cors_allowed_origins=list(settings.cors_allowed_origins) or None,
    async_mode="threading",
)
if settings.trusted_proxy_hops:
    # Wraps the Socket.IO middleware too, so handshakes see the real client IP.
    hops = settings.trusted_proxy_hops
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops)

LOG_PATH = settings.log_path
MAX_RECENT = settings.max_recent
TARGET = {
    "lat": settings.target_lat,
    "lon": settings.target_lon,
    "label": settings.target_label,
}

_recent: deque[dict] = deque(maxlen=MAX_RECENT)
_recent_lock = threading.Lock()
_geo_queue: queue.Queue[dict] = queue.Queue(maxsize=MAX_RECENT)
_services_lock = threading.Lock()
#: Set once the background workers run; they must start exactly once per process.
_services_started = threading.Event()
_tailer = LogTailer(LOG_PATH)
_started_at = time.time()
_stats = AttackStats()
_privacy = PrivacyPolicy(settings.credential_display, settings.mask_source_ips)
_auth = BasicAuthGate(settings.dashboard_username, settings.dashboard_password)
_simulate_bucket = TokenBucket(SIMULATE_GLOBAL_RATE, SIMULATE_GLOBAL_BURST)
_EVENT_ID_KEY = secrets.token_bytes(16)
_clients_lock = threading.Lock()
_connected_clients = 0
_security_headers = security_headers(
    content_security_policy(
        frame_ancestors=settings.frame_ancestors,
        tile_origins=TILE_ORIGINS if settings.basemap == "tiles" else (),
    )
)


@functools.cache
def _asset_digest(filename: str) -> str:
    return hashlib.sha256((Path(app.static_folder) / filename).read_bytes()).hexdigest()[:12]


def asset_url(filename: str) -> str:
    """URL of a static asset with a content hash, safe to cache for a year."""
    return url_for("static", filename=filename, v=_asset_digest(filename))


app.jinja_env.globals["asset"] = asset_url


def _parse_records(lines: Iterable[str]) -> list[dict]:
    """Decode JSONL lines, skipping anything that is not a JSON object."""
    records: list[dict] = []
    for line in lines:
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def load_recent(limit: int = 50) -> list[dict]:
    """Return the newest ``limit`` records, oldest first.

    Only the tail of the log is read, so start-up time no longer grows with
    the size of a long-running honeypot's log.
    """
    lines, _offset, _identity = read_tail(LOG_PATH, max(1, limit))
    return _parse_records(lines)


def replay_history() -> int:
    """Publish the newest ``MAX_RECENT`` log records in chronological order.

    The tailer is primed at the same byte offset the history ends at, so
    records appended during start-up are neither lost nor duplicated.
    Returns the number of records replayed.
    """
    records = _parse_records(_tailer.prime(MAX_RECENT))
    for record in records:
        queue_record(record)
    return len(records)


def enrich(record: dict) -> dict:
    """Attach presentation-only fields; never mutate the source record in place.

    ``id`` identifies the event for client-side de-duplication. It is a keyed
    hash with a per-process random key: an unkeyed hash of the raw record
    would let anyone brute-force a hidden password or a masked address offline.
    """
    enriched = dict(record)
    enriched["target"] = dict(TARGET)
    material = json.dumps(record, sort_keys=True, default=str).encode("utf-8", "surrogatepass")
    enriched["id"] = hashlib.blake2s(material, key=_EVENT_ID_KEY, digest_size=8).hexdigest()
    return enriched


def _publish(record: dict) -> None:
    """Count the raw event, then buffer and broadcast its public (redacted) view."""
    enriched = enrich(record)
    _stats.add(enriched)
    public = _privacy.apply(enriched)
    with _recent_lock:
        _recent.append(public)
    socketio.emit("attack", public)


def stats_snapshot() -> dict:
    """The aggregate panel data sent to browsers and served by ``/api/stats``."""
    return _stats.snapshot(password_label=_privacy.password_label())


def queue_record(record: dict) -> None:
    """Publish immediately when possible, otherwise resolve geodata off-thread.

    Records are normalised first (see :func:`dashboard.records.normalize_record`),
    so malformed or oversized fields from the log never reach the browsers.
    """
    record = normalize_record(record)
    located = has_coordinates(record)
    if located or not is_public_ip(record.get("src_ip", "")):
        if not located and not record.get("country"):
            record = {**record, "country": RESERVED_COUNTRY}
        _publish(record)
        return
    try:
        _geo_queue.put_nowait(record)
    except queue.Full:
        _publish({**record, "country": UNKNOWN_COUNTRY})


def _geo_worker() -> None:
    while True:
        record = _geo_queue.get()
        try:
            result = geolocate(str(record.get("src_ip", "")))
            _publish({**record, **result})
        except Exception:  # a resolver failure must never kill the stream
            logger.exception("Geolocation worker failed")
            _publish({**record, "country": UNKNOWN_COUNTRY})
        finally:
            _geo_queue.task_done()


def _tail_worker() -> None:
    """Follow the log forever; one bad poll must never stop the live stream."""
    while True:
        try:
            for record in _parse_records(_tailer.read_new_lines()):
                queue_record(record)
        except Exception:
            logger.exception("Unable to process the attack log; retrying")
        socketio.sleep(1)


def _demo_mode() -> bool:
    """True when SEED_DEMO asks for the synthetic traffic stream."""
    return demo_mode_enabled()


def _next_demo_record(origin: dict | None = None) -> dict:
    """One synthetic attack record for demo deployments."""
    return make_attack(origin=origin)


def seed_demo_history() -> int:
    """Publish ``SEED_COUNT`` synthetic records spread over the last ``SEED_SPREAD`` minutes.

    Demo history goes straight into the in-memory stream. It is never written
    to ``LOG_PATH``, which may be a real honeypot's log, so every restart of a
    demo deployment no longer appends another batch of fabricated rows to
    collected data. Returns the number of records published.
    """
    records = generate_history(settings.seed_count, settings.seed_spread_minutes)
    for record in records:
        queue_record(record)
    return len(records)


def _demo_worker() -> None:
    """Keep demo deployments alive: drip synthetic attacks while people watch.

    The pace jitters around SEED_DRIP_SECONDS so the map feels organic instead
    of metronome-regular.
    """
    pace = settings.seed_drip_seconds
    while True:
        try:
            queue_record(_next_demo_record())
        except Exception:
            logger.exception("Demo stream iteration failed; continuing")
        socketio.sleep(pace * random.uniform(0.4, 1.8))  # noqa: S311 - pacing jitter, not crypto


def _stats_worker() -> None:
    """Push aggregates to every browser, at most every ``STATS_PUSH_SECONDS``.

    A push happens when events arrived, while the last-60s rate is still
    decaying, and otherwise every ``STATS_IDLE_PUSH_SECONDS`` so the timeline
    keeps rolling on a quiet dashboard.
    """
    last_version = -1
    last_rate = 0
    last_push = 0.0
    while True:
        try:
            now = time.monotonic()
            changed = _stats.version != last_version or last_rate > 0
            if changed or now - last_push >= STATS_IDLE_PUSH_SECONDS:
                snapshot = stats_snapshot()
                socketio.emit("stats", snapshot)
                last_version = int(snapshot["version"])
                last_rate = int(snapshot["last_60s"])
                last_push = now
        except Exception:
            logger.exception("Stats broadcast failed; retrying")
        socketio.sleep(STATS_PUSH_SECONDS)


def start_background_services() -> None:
    """Start the log follower and geolocation worker exactly once per process.

    Runs on the first HTTP request or Socket.IO connection, so it behaves the
    same under ``python -m dashboard.app``, gunicorn and serverless entries.
    """
    if app.config.get("TESTING"):
        return
    with _services_lock:
        if _services_started.is_set():
            return
        _services_started.set()
        # Start draining geolocation before the replay fills the queue.
        socketio.start_background_task(_geo_worker)
        replayed = replay_history()
        socketio.start_background_task(_tail_worker)
        seeded = 0
        if _demo_mode():
            seeded = seed_demo_history()
            socketio.start_background_task(_demo_worker)
        socketio.start_background_task(_stats_worker)
        logger.info(
            "Dashboard background services started (log=%s, replayed=%d, demo seeded=%d)",
            LOG_PATH,
            replayed,
            seeded,
        )


def _client_address() -> str:
    return request.remote_addr or "unknown"


def _loggable(value: str, limit: int = 64) -> str:
    """Strip control characters from client-controlled text before logging.

    With TRUSTED_PROXY_HOPS the client address comes from X-Forwarded-For,
    so it must not be able to forge or split log lines.
    """
    cleaned = "".join(char if char.isprintable() else "?" for char in value[:limit])
    return cleaned.replace("\r", "?").replace("\n", "?")


def _authorization() -> tuple[str | None, str | None]:
    credentials = request.authorization
    if credentials is None or credentials.type != "basic":
        return None, None
    return credentials.username, credentials.password


@app.before_request
def _gate_and_start_services():
    start_background_services()
    if not _auth.enabled or request.endpoint in PUBLIC_ENDPOINTS:
        return None
    client = _client_address()
    verdict = _auth.check(*_authorization(), client)
    if verdict is AuthVerdict.ALLOWED:
        return None
    if verdict is AuthVerdict.LOCKED:
        response = jsonify(error="too many failed sign-in attempts; try again later")
        response.status_code = 429
        response.headers["Retry-After"] = str(_auth.retry_after(client))
        return response
    if verdict is AuthVerdict.DENIED:
        logger.warning("Rejected dashboard credentials from %s", _loggable(client))
    return Response(
        "Authentication required.\n",
        status=401,
        headers={"WWW-Authenticate": _auth.challenge},
        mimetype="text/plain",
    )


@app.after_request
def _harden_response(response):
    for name, value in _security_headers.items():
        response.headers.setdefault(name, value)
    if request.endpoint == "static" and request.args.get("v"):
        # Content-hashed URL: a changed file gets a new URL, so cache forever.
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    return response


@app.get("/")
def index():
    response = app.make_response(render_template("index.html"))
    # Always revalidate the page so a deploy's new asset hashes are picked up.
    response.headers["Cache-Control"] = "no-cache"
    return response


@app.get("/healthz")
def healthz():
    return jsonify(
        status="ok",
        version=__version__,
        uptime_seconds=round(time.time() - _started_at, 1),
        recent_events=len(_recent),
    )


@app.get("/api/config")
def config():
    return jsonify(
        target=dict(TARGET),
        max_recent=MAX_RECENT,
        version=__version__,
        interactive=_demo_mode(),
        demo=_demo_mode(),
        credentials=_privacy.credentials,
        mask_ips=_privacy.mask_ips,
        geo_provider=geo.get_geolocator().provider.name,
        basemap=settings.basemap,
    )


@app.get("/api/attacks")
def attacks():
    try:
        limit = int(request.args.get("limit", str(MAX_RECENT)))
    except ValueError:
        return jsonify(error="limit must be an integer"), 400
    limit = max(1, min(limit, MAX_RECENT))
    with _recent_lock:
        values = list(_recent)[-limit:]
    return jsonify(values)


@app.get("/api/timeline")
def timeline():
    """Attack counts bucketed per minute, for the last ``minutes`` (default 30).

    Served from the running aggregates, so every processed event counts, not
    only the newest ``MAX_RECENT`` still held in the replay buffer.
    """
    try:
        minutes = int(request.args.get("minutes", "30"))
    except ValueError:
        return jsonify(error="minutes must be an integer"), 400
    if not 1 <= minutes <= TIMELINE_MAX_MINUTES:
        return jsonify(error=f"minutes must be between 1 and {TIMELINE_MAX_MINUTES}"), 400
    return jsonify(_stats.timeline(minutes))


@app.get("/api/stats")
def stats():
    """Totals, unique sources, top lists, last-60s rate and a 30-minute timeline."""
    return jsonify(stats_snapshot())


@app.get("/api/export")
def export():
    """Download buffered events as CSV (default) or JSON, redacted like the stream."""
    fmt = request.args.get("format", "csv").lower()
    if fmt not in FORMATS:
        return jsonify(error=f"format must be one of {', '.join(FORMATS)}"), 400
    try:
        limit = int(request.args.get("limit", str(MAX_RECENT)))
    except ValueError:
        return jsonify(error="limit must be an integer"), 400
    limit = max(1, min(limit, MAX_RECENT))
    with _recent_lock:
        records = list(_recent)[-limit:]
    fields = tuple(
        field for field in EXPORT_FIELDS if field != "password" or _privacy.credentials != "hidden"
    )
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    body = to_csv(records, fields) if fmt == "csv" else to_json(records, fields)
    mimetype = "text/csv" if fmt == "csv" else "application/json"
    response = Response(body, mimetype=mimetype)
    response.headers["Content-Disposition"] = f'attachment; filename="attacks-{stamp}.{fmt}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/metrics")
def metrics():
    """Prometheus metrics (only when ``METRICS_ENABLED`` is set)."""
    if not settings.metrics_enabled:
        abort(404)
    snapshot = stats_snapshot()
    locator = geo.get_geolocator()
    live_events = int(snapshot["total"]) - int(snapshot["demo_total"])
    methods = Metric("auth_attempts_total", "counter", "Login attempts by authentication method")
    for method, count in snapshot["auth_methods"].items():
        methods.add(count, method=method)
    lookups = Metric("geo_lookups_total", "counter", "Geolocation lookups by outcome")
    for outcome, count in locator.counters.items():
        lookups.add(count, result=outcome)
    families = [
        Metric("build_info", "gauge", "Dashboard version").add(1, version=__version__),
        Metric("uptime_seconds", "gauge", "Seconds since the dashboard started").add(
            round(time.time() - _started_at, 1)
        ),
        Metric("events_total", "counter", "Attack events processed, by origin")
        .add(live_events, source="honeypot")
        .add(int(snapshot["demo_total"]), source="demo"),
        methods,
        Metric("events_last_minute", "gauge", "Events in the last 60 seconds").add(
            int(snapshot["last_60s"])
        ),
        Metric("unique_sources", "gauge", "Distinct source addresses seen").add(
            int(snapshot["unique_sources"])
        ),
        Metric("buffered_events", "gauge", "Events held for replay and the API").add(len(_recent)),
        Metric("geo_queue_depth", "gauge", "Events waiting for geolocation").add(
            _geo_queue.qsize()
        ),
        lookups,
        Metric("geo_provider_suspended", "gauge", "1 while the provider backs off").add(
            1 if locator.suspended else 0, provider=locator.provider.name
        ),
        Metric("connected_clients", "gauge", "Open Socket.IO connections").add(_connected_clients),
    ]
    return Response(render(families), mimetype=None, content_type=METRICS_CONTENT_TYPE)


@socketio.on("connect")
def on_connect(auth=None):
    """Replay history to the new client only, then let it follow the stream.

    Clients that send ``auth={"protocol": 2}`` (the bundled dashboard) get one
    ``history`` batch plus a ``stats`` snapshot. Any other client keeps the
    documented behaviour: history replayed as individual ``attack`` events.
    """
    global _connected_clients
    if _auth.enabled and _auth.check(*_authorization(), _client_address()) is not (
        AuthVerdict.ALLOWED
    ):
        # Flask-SocketIO turns this into a rejected handshake for the client.
        raise ConnectionRefusedError("authentication required")
    start_background_services()
    with _clients_lock:
        _connected_clients += 1
    sid = request.sid
    with _recent_lock:
        history = list(_recent)
    # ``emit`` applies to the current client only. Broadcasting history here
    # would duplicate every old event for every already-connected visitor.
    if isinstance(auth, dict) and auth.get("protocol") == 2:
        emit("history", history, to=sid)
        emit("stats", stats_snapshot(), to=sid)
        return
    for record in history:
        emit("attack", record, to=sid)


_sim_lock = threading.Lock()
_last_simulate: dict[str, float] = {}


@socketio.on("simulate")
def on_simulate(data) -> None:
    """Demo-only: turn a map click into a synthetic attack from that spot.

    Every field except the coordinates is generated server-side. Each client
    may launch once per ``SIMULATE_CLIENT_INTERVAL`` seconds, and a global
    token bucket caps the total, so opening many sockets cannot flood the
    feed either.
    """
    if not _demo_mode() or not isinstance(data, dict):
        return
    try:
        lat = float(data["lat"])
        lon = float(data["lon"])
    except (KeyError, TypeError, ValueError):
        return
    if not (-85.0 <= lat <= 85.0 and -180.0 <= lon <= 180.0):
        return
    now = time.time()
    with _sim_lock:
        if now - _last_simulate.get(request.sid, 0.0) < SIMULATE_CLIENT_INTERVAL:
            return
        _last_simulate[request.sid] = now
        if len(_last_simulate) > 512:
            stale = [sid for sid, stamp in _last_simulate.items() if now - stamp > 60.0]
            for sid in stale:
                _last_simulate.pop(sid, None)
    if not _simulate_bucket.consume():
        return
    queue_record(_next_demo_record(origin={"lat": lat, "lon": lon}))


@socketio.on("disconnect")
def on_disconnect() -> None:
    global _connected_clients
    with _clients_lock:
        _connected_clients = max(0, _connected_clients - 1)
    with _sim_lock:
        _last_simulate.pop(request.sid, None)


def main() -> None:
    logging.basicConfig(level=settings.log_level)
    start_background_services()
    logger.info("Dashboard listening on http://%s:%s", settings.host, settings.port)
    socketio.run(
        app, host=settings.host, port=settings.port, debug=False, allow_unsafe_werkzeug=True
    )


if __name__ == "__main__":
    main()
