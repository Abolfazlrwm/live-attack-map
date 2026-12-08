# Live Attack Map

<p align="center"><img src="assets/banner.png" alt="live attack map banner" width="100%"></p>

[![CI](https://github.com/Abolfazlrwm/live-attack-map/actions/workflows/ci.yml/badge.svg)](https://github.com/Abolfazlrwm/live-attack-map/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Abolfazlrwm/live-attack-map/actions/workflows/codeql.yml/badge.svg)](https://github.com/Abolfazlrwm/live-attack-map/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Abolfazlrwm/live-attack-map/badge)](https://scorecard.dev/viewer/?uri=github.com/Abolfazlrwm/live-attack-map)
[![Live demo](https://img.shields.io/badge/🔴_LIVE_demo-live--attack--map.vercel.app-E25D50?style=flat&labelColor=1a1b26)](https://live-attack-map.vercel.app)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%E2%80%933.15-blue.svg)](pyproject.toml)
[![Container image](https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-2496ED.svg)](https://github.com/Abolfazlrwm/live-attack-map/pkgs/container/live-attack-map)

> A fake SSH honeypot that records **real** brute-force attempts from the internet
> and streams them to a **real-time animated world map** — with exact statistics,
> privacy controls and a dashboard that runs fully offline if it has to.

<p align="center"><img src="assets/dashboard.png" alt="Live Attack Map dashboard: world map with attack beams, statistics, timeline and live feed" width="100%"></p>

## Contents

- [Highlights](#highlights)
- [Live demo](#live-demo)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Security and privacy](#security-and-privacy)
- [HTTP API, Socket.IO and data format](#http-api-socketio-and-data-format)
- [Monitoring](#monitoring)
- [Development](#development)
- [Architecture and project layout](#architecture-and-project-layout)
- [Troubleshooting](#troubleshooting)
- [Responsible use and data handling](#responsible-use-and-data-handling)

## Highlights

- **Real SSH handshake** (paramiko) — scanners and botnets treat it like any other
  server. Every password attempt is recorded with source address, username,
  password (byte-exact, even when it is not valid UTF-8) and the client's SSH
  banner (`client_version`, e.g. `SSH-2.0-Go`). It never grants access, opens a
  shell or runs a command.
- **Fingerprints the tooling, not just the traffic** — each connection gets a
  [HASSH](https://github.com/salesforce/hassh) fingerprint of the client's SSH algorithm
  preferences (unlike the banner, hard to fake), and public keys that bots offer are
  recorded by their OpenSSH `SHA256:` fingerprint. Both are ranked on the dashboard, so
  one botnet shows up as one fingerprint however many addresses it uses.
- **Live dashboard** — animated attack beams, persistent origin hotspots sized by
  volume, a 30-minute per-minute timeline, threat-pressure gauge, top countries /
  usernames / passwords / SSH clients / fingerprints / offered keys and a live feed
  (HOLD freezes it without losing events). Counters and charts come from server-side aggregates over every
  event, not from the browser's buffer.
- **Privacy and security controls** — optional login, password masking or
  hiding, source-address masking, a strict Content-Security-Policy, self-hosted
  scripts and fonts (no CDN, no Google Fonts), and offline geolocation from a
  MaxMind database so attacker addresses never leave the host.
- **Works without the internet** — a built-in Natural Earth map replaces the
  online tiles automatically when they cannot load (outages, regional blocking,
  isolated networks), or always with `BASEMAP=offline`.
- **Export** the recent events as CSV or JSON (spreadsheet formula injection is
  neutralised) and scrape **Prometheus metrics** into the bundled
  Prometheus/Grafana/Loki stack.
- **Operator-friendly honeypot** — per-IP connection caps, IPv6/dual-stack
  listening, log rotation with retention (on by default in Compose), a health check,
  a quiet log (no traceback per port scan), clean shutdown on `SIGTERM`.
- **Verifiable supply chain** — multi-arch container images on GHCR with SBOM, signed
  build provenance for every release artifact, SHA-pinned CI actions and an OpenSSF
  Scorecard.
- **Demo mode** for showcases: synthetic traffic, clearly badged as demo data and
  never written to the attack log; map clicks launch rate-limited simulated attacks.

## Live demo

**[▶ live-attack-map.vercel.app](https://live-attack-map.vercel.app)** — the dashboard
in demo mode (synthetic traffic), deployed automatically from `main` through the Vercel
GitHub integration; every pull request gets its own preview deployment. Click anywhere
on the map to launch a simulated attack from that spot.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Abolfazlrwm/live-attack-map)
[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FAbolfazlrwm%2Flive-attack-map&env=SEED_DEMO&project-name=live-attack-map&repository-name=live-attack-map)

On Vercel the dashboard runs with `STREAM_MODE=poll`: serverless instances share no
memory and Socket.IO sessions cannot survive a request landing on another instance, so
browsers poll the REST API and every instance publishes the same clock-driven demo
schedule.

Both buttons deploy the **dashboard in demo mode** ([`render.yaml`](render.yaml),
[`api/index.py`](api/index.py) + [`vercel.json`](vercel.json)). The honeypot itself
needs a raw TCP port, which free web platforms do not offer — run it on any VPS with
`docker compose up` to watch **real** attacks instead of synthetic ones.

## Quick start

### Docker (recommended)

```bash
git clone https://github.com/Abolfazlrwm/live-attack-map.git
cd live-attack-map
docker compose up --build
```

Open **http://localhost:8080**. The Compose quick start publishes both ports on loopback
only, hides passwords, masks source addresses and enables demo events. Set `SEED_DEMO=0`
for real-only data. To accept SSH connections from outside this host, explicitly set
`HONEYPOT_BIND_IP` to the sensor interface address. These are Compose defaults; direct
Python and wheel installs still use the application defaults in the table below.

### Pre-built image

Every release is published as a multi-arch image (linux/amd64, linux/arm64):

```bash
docker pull ghcr.io/abolfazlrwm/live-attack-map:latest
gh attestation verify oci://ghcr.io/abolfazlrwm/live-attack-map:latest -R Abolfazlrwm/live-attack-map
```

To use it with Compose, replace `build: .` with
`image: ghcr.io/abolfazlrwm/live-attack-map:<version>` in both services.

### Manual — Linux / macOS

```bash
git clone https://github.com/Abolfazlrwm/live-attack-map.git && cd live-attack-map
python3 -m venv .venv && source .venv/bin/activate
pip install --require-hashes -r requirements-lock.txt
python -m honeypot.server --port 2222 &
SEED_DEMO=1 python -m dashboard.app
```

### Manual — Windows (PowerShell)

```powershell
git clone https://github.com/Abolfazlrwm/live-attack-map.git; cd live-attack-map
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install --require-hashes -r requirements-lock.txt
Start-Process python -ArgumentList "-m","honeypot.server","--port","2222"
$env:SEED_DEMO = "1"; python -m dashboard.app
```

Try the honeypot from another terminal with `ssh -p 2222 root@localhost`: every
password you type shows up in the live feed and the statistics. Local addresses are
never geolocated, so they are listed as "Private / reserved" rather than plotted. To
exercise the log-tailing path without SSH, append synthetic records to the file the
dashboard reads: `python tools/seed.py --count 60 --log logs/attacks.jsonl`.

### As a package

```bash
pip install "live-attack-map[geoip] @ git+https://github.com/Abolfazlrwm/live-attack-map"
live-attack-map-honeypot --port 2222 &
live-attack-map-dashboard
```

`live-attack-map-seed` writes demo records to a file, like `tools/seed.py`.

## Configuration

### Dashboard (environment variables)

Every value is validated at start-up; an invalid one stops the dashboard with a
message naming the variable (for example `MAX_RECENT must be an integer, got 'lots'`).

| Variable | Default | Description |
|---|---|---|
| `HOST` / `PORT` | `0.0.0.0` / `8080` | Bind address and port (`PORT` is also honoured by gunicorn in Docker) |
| `LOG_PATH` | `logs/attacks.jsonl` | Attack log written by the honeypot |
| `MAX_RECENT` | `500` | Events kept for replay, `/api/attacks` and export (clamped to 50–5000) |
| `TARGET_LAT` / `TARGET_LON` / `TARGET_LABEL` | `35.6892` / `51.3890` / `Honeypot` | Map marker for the honeypot |
| `DASHBOARD_USERNAME` / `DASHBOARD_PASSWORD` | unset | Require HTTP Basic authentication (password ≥ 8 characters) |
| `CREDENTIAL_DISPLAY` | `full` | `full`, `masked` (`P******d`) or `hidden` (passwords never leave the server) |
| `MASK_SOURCE_IPS` | off | Show source addresses as their /24 (IPv4) or /48 (IPv6) network |
| `GEO_PROVIDER` | `ipwhois` | `ipwhois` (HTTPS API), `maxmind` (local database) or `none` |
| `GEOIP_CITY_DB` / `GEOIP_ASN_DB` | unset | GeoLite2/GeoIP2 City (required for `maxmind`) and optional ASN `.mmdb` files |
| `BASEMAP` | `tiles` | `tiles` (Esri, automatic offline fallback) or `offline` (built-in map, no third-party requests) |
| `STREAM_MODE` | `socketio` | `socketio` (push; one long-lived process) or `poll` (stateless REST polling for serverless hosts; the Vercel entry's default) |
| `METRICS_ENABLED` | off | Serve Prometheus metrics at `/metrics` |
| `TRUSTED_PROXY_HOPS` | `0` | Reverse proxies whose `X-Forwarded-*` headers are trusted (0–5) |
| `FRAME_ANCESTORS` | unset (any) | CSP `frame-ancestors` sources allowed to embed the dashboard, e.g. `'self'` |
| `CORS_ALLOWED_ORIGINS` | same origin | Comma-separated origins allowed to open Socket.IO connections |
| `SECRET_KEY` | random per process | Flask secret; set a stable random value in production |
| `SEED_DEMO` | off | Generate synthetic demo traffic (in memory only) |
| `SEED_COUNT` / `SEED_SPREAD` | `60` / `30` | Demo events published at start-up, spread over the last N minutes |
| `SEED_DRIP_SECONDS` | `5` | Mean seconds between live demo events (min 0.5) |
| `LOG_LEVEL` | `INFO` | Python logging level |
| `GUNICORN_THREADS` | `24` | Worker threads in the Docker image (one worker process by design) |

Booleans accept `1/0`, `true/false`, `yes/no`, `on/off`.

### Honeypot (command line)

| Option | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | Bind address; `::` listens on IPv6 and IPv4 |
| `--port` | `2222` | SSH port |
| `--log` | `logs/attacks.jsonl` | Attack log (JSON lines) |
| `--host-key` | `data/ssh_host_rsa_key` | Persistent host key (generated on first start) |
| `--max-connections` | `50` | Concurrent connections overall |
| `--max-per-ip` | `10` | Concurrent connections per source address (`0` = unlimited) |
| `--timeout` | `20` | Seconds per connection (banner, auth and session) |
| `--max-log-mb` | `0` | Rotate the log at this size (`0` = never) |
| `--log-backups` | `5` | Rotated files kept; the oldest is deleted beyond this |
| `--log-level` | `INFO` | Diagnostic output; `DEBUG` also shows each aborted handshake and paramiko's own log |

Compose runs the honeypot with `--max-log-mb 100 --log-backups 5` (about 600 MB at most).

## Security and privacy

A dashboard that is reachable from the internet shows everything the honeypot
captured. For a real deployment:

```bash
DASHBOARD_USERNAME=analyst
DASHBOARD_PASSWORD=<long random password>
SECRET_KEY=<long random value>
CREDENTIAL_DISPLAY=masked        # or hidden
MASK_SOURCE_IPS=1                # if addresses count as personal data for you
GEO_PROVIDER=maxmind             # keep attacker addresses on the host
GEOIP_CITY_DB=/data/GeoLite2-City.mmdb
FRAME_ANCESTORS='self'
```

- **Authentication** covers the page, assets, API, export, metrics and the Socket.IO
  handshake; `/healthz` stays public for health checks. After 10 failed attempts in
  5 minutes a client is locked out (HTTP 429 with `Retry-After`).
- **Redaction** happens once on the server, so the live stream, history replay,
  `/api/attacks` and exports all carry the same view. Aggregates count the raw values.
- **Browser hardening**: a strict CSP (`script-src 'self'`, no inline script or style),
  `nosniff`, a strict referrer policy and self-hosted, hash-verified third-party assets.
- Terminate **TLS** at a reverse proxy (Caddy, nginx, Traefik) that forwards WebSocket
  upgrades, and set `TRUSTED_PROXY_HOPS=1` so lockouts see real client addresses.

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for deployment details and a reverse-proxy
example, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## HTTP API, Socket.IO and data format

| Endpoint | Description |
|---|---|
| `GET /` | Dashboard |
| `GET /healthz` | Liveness: status, version, uptime, buffered events (never requires auth) |
| `GET /api/config` | Map target, buffer size, version, demo/privacy/geo/basemap settings |
| `GET /api/attacks?limit=N&since=T` | Newest N buffered events, oldest first; `since` keeps events at or after an ISO 8601 time |
| `GET /api/stats` | Totals, unique sources, last-60s rate, top lists, 30-minute timeline |
| `GET /api/timeline?minutes=M` | Events per minute for the last M minutes (1–1440) |
| `GET /api/export?format=csv\|json&limit=N` | Download buffered events |
| `POST /api/simulate` | Demo mode: launch a simulated attack from `{"lat", "lon"}` (poll stream) |
| `GET /metrics` | Prometheus metrics (with `METRICS_ENABLED=1`) |

Socket.IO: clients that connect with `auth: {protocol: 2}` receive one `history`
batch and a `stats` snapshot, then `attack` events and `stats` updates (at most every
2 seconds). Other clients get the history replayed as individual `attack` events.

Each attempt is one JSON line in the honeypot log:

```json
{"timestamp": "2026-12-06T17:42:10.512000+00:00", "src_ip": "203.0.113.7", "src_port": 51234,
 "username": "admin", "auth_method": "password", "password": "123456", "success": false,
 "client_version": "SSH-2.0-Go", "hassh": "0a07365cc01fa9fc82608ba4019af499"}
```

Public-key attempts carry `"auth_method": "publickey"`, `key_type` and `key_fingerprint`
instead of `password`. The dashboard adds `country`, `country_code`, `city`, `lat`, `lon`, `asn`, `org`, an
event `id` and the map `target` in memory; the log file is never modified. Full
reference: [docs/API.md](docs/API.md).

## Monitoring

The optional stack includes a provisioned **Live Attack Map → Sensor health** dashboard:
scrape availability, viewer count, lookup backlog, and attempts per minute split by
sensor and demo. Grafana and Prometheus bind only to localhost; Loki and node-exporter
have no published ports. Alloy sends Loki **one fixed marker per observed log line**,
not its fields. It needs no Docker socket.

Set `GRAFANA_PASSWORD_FILE` to an absolute path to a private file containing your chosen
Grafana admin password, outside the checkout. Then start the two Compose files together:

```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build
```

Open **http://localhost:3000**. If upgrading an existing install, first read the
[monitoring migration notes](docs/OPERATIONS.md#monitoring): existing Grafana passwords
and data already in Loki are not changed automatically.

## Development

```bash
make install-dev     # hash-pinned runtime + dev tools, then the package (editable)
make lint            # ruff check + format check
make test            # pytest (unit, integration, a real SSH handshake over TCP)
make coverage        # with a 90% floor (CI enforces it)
make test-js         # node --test: pure client logic
make audit           # pip-audit on the hash-pinned lock
make lock            # regenerate both lock files with uv
python -m playwright install chromium
make test-e2e        # browser tests: strict-CSP run, auth, offline mode, export, HOLD
pre-commit install   # ruff and hygiene checks before every commit
python fuzz/fuzz_untrusted_input.py -max_total_time=60 fuzz/corpus   # Linux, CPython 3.12-3.14
```

Browser assets are vendored from pinned npm releases with
`python tools/vendor_assets.py`, which verifies each tarball's registry integrity and
records SHA-256 digests in `dashboard/static/vendor/MANIFEST.json`; a test fails if a
vendored file drifts. CI runs the test suite on Python 3.10–3.15 and every other check
above once, plus actionlint, a clean wheel install, Docker smoke tests of both services,
a Compose monitoring integration test, CodeQL and OpenSSF Scorecard. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Architecture and project layout

```mermaid
graph LR
    A[Internet scanners] -->|SSH attempt| B(Honeypot<br/>paramiko)
    B -->|JSON line| C[(attacks.jsonl)]
    C -->|tail| D[Dashboard<br/>Flask + Socket.IO]
    D -->|geolocate| G{{ipwho.is / MaxMind / none}}
    D -->|history, attack, stats| E[Browser<br/>Leaflet + Chart.js]
    D -->|REST / export / metrics| F[API clients, Prometheus]
```

```text
honeypot/server.py        SSH honeypot: handshake, credential/key capture, HASSH, limits, rotation
dashboard/app.py          Flask + Socket.IO app: routes, stream, background workers
dashboard/config.py       validated settings from environment variables
dashboard/tailer.py       rotation-safe JSONL follower with exact start-up hand-over
dashboard/records.py      normalisation of untrusted log records
dashboard/geo.py          geolocation providers, cache, back-off
dashboard/stats.py        bounded server-side aggregates
dashboard/privacy.py      credential and address redaction
dashboard/security.py     CSP/headers, Basic auth gate, token bucket
dashboard/export.py       CSV/JSON export
dashboard/metrics.py      Prometheus exposition
dashboard/demo.py         synthetic demo traffic
dashboard/static/         app.js, core.js (pure logic), CSS, vendored libraries and fonts
tools/                    seed.py (demo records to a file), vendor_assets.py
tests/                    pytest suite, tests/js (Node), tests/e2e (Playwright)
api/index.py              Vercel serverless entry (demo dashboard)
```

How the pieces interact (threads, start-up hand-over, protocol): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Troubleshooting

- **The map has no background** — the tile server is unreachable or blocked; the
  dashboard switches to its built-in map after a few failed tiles. Set
  `BASEMAP=offline` to skip the tiles altogether.
- **`ConfigError: ...` at start-up** — the message names the variable and the accepted values.
- **Everything shows as "Unknown"** — the geolocation provider is unreachable and
  backing off (check `/metrics` or the logs), or `GEO_PROVIDER=none`.
- **Live updates stop behind a proxy** — the proxy must forward WebSocket upgrades;
  Socket.IO falls back to long-polling otherwise. Run a single dashboard process.

More in [docs/OPERATIONS.md](docs/OPERATIONS.md#troubleshooting).

## Responsible use and data handling

This is a defensive security and threat-intelligence tool. Run it only on
infrastructure you own or are explicitly authorized to monitor. The honeypot never
grants shell access or executes attacker commands; it records authentication attempts
and rejects them.

**Treat `logs/attacks.jsonl` as sensitive data.** It holds submitted usernames and
passwords in plaintext — some may be real credentials leaked elsewhere — alongside
source addresses and timestamps. Restrict access to the file and its backups, enable
the dashboard's authentication and redaction before exposing it, set a retention
period (`--max-log-mb` and `--log-backups` rotate and delete old data), and redact
credentials and personal data before sharing records or screenshots.

With the default provider, globally routable source addresses are sent to ipwho.is
over HTTPS (private, loopback, link-local, multicast and reserved addresses never
are); `GEO_PROVIDER=maxmind` or `none` keeps them on the host. Geolocation is
approximate and is not attribution: addresses are shared, reassigned and spoofed.

## Roadmap

- [x] Attack timeline chart
- [x] CSV / JSON export of attack data
- [x] Offline geolocation and an offline basemap
- [x] HASSH client fingerprints and offered public keys
- [x] Origin hotspots on the map
- [ ] Telegram / email / webhook alerting on new attackers
- [ ] Additional fake services (HTTP, FTP, Telnet)
- [ ] Attack origin heatmap (time-of-day analysis)

## Contributing and license

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). For a security or
release review, use the [OpenSSF evidence worksheet](docs/OPENSSF.md) and the
[artifact verification commands](SECURITY.md#verifying-a-release). Released under the
[MIT License](LICENSE) © 2026 [Abolfazlrwm](https://github.com/Abolfazlrwm). Bundled
third-party assets keep their own licenses (see `dashboard/static/vendor/`).
