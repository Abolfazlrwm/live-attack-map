# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.4.2] - 2026-12-08

### Security
- Coverage-guided fuzzing: `fuzz/fuzz_untrusted_input.py` (Atheris/libFuzzer) exercises
  HASSH parsing of arbitrary KEXINIT bytes, record normalisation and CSV export against
  their invariants; CI fuzzes for 90 seconds on every change (1.7 million inputs in a
  local 40-second run, no findings). Atheris is hash-pinned in the dev lock.
- Releases now carry their signed SLSA provenance as an asset
  (`live-attack-map-vX.Y.Z.intoto.jsonl`), next to the attestation in GitHub's store.

## [2.4.1] - 2026-12-08

Supply-chain release; no functional change.

### Security
- Every dependency is installed hash-verified: `requirements-lock.txt` is now a universal,
  SHA-256-pinned lock (same versions as 2.4.0), and the new `requirements-dev-lock.txt`
  pins the test, lint, audit and build tools. The Docker image, CI and the release
  workflow install with `pip install --require-hashes`; `make lock` regenerates both.
- `tools/audit_locks.py` checks every pin of both locks against OSV for every Python
  version, not only the interpreter running the audit. It caught a vulnerable `filelock`
  that the universal dev lock pinned for Python 3.10 only (44 advisories); pip-audit is
  no longer installed on 3.10, where it is never run.
- actionlint is installed from a hash-pinned wheel instead of a download-and-run script.

### Changed
- The README no longer links the Render demo, which is not redeployed from `main` and
  still served 1.0.1; the Vercel demo deploys from `main` automatically, and pull
  requests get preview deployments with demo data.

## [2.4.0] - 2026-12-07

### Fixed
- **Vercel demo kept reconnecting.** Vercel routes each request to any of several
  instances, but a Socket.IO session lives in one process: long-polls that reached
  another instance failed with "unknown sid" (HTTP 400; 18 failures and 9 reconnects in
  30 s on the live demo), and every instance showed different random demo data.

### Added
- `STREAM_MODE=poll`: a stateless stream for serverless hosts, and the default of the
  Vercel entry. Browsers poll `GET /api/attacks?since=<timestamp>` and `/api/stats`; map
  clicks use the new `POST /api/simulate`, which returns the created event.
- Deterministic, clock-driven demo schedule (`dashboard.demo.scheduled_attacks`): every
  instance publishes the same demo events with the same ids, without shared state.
- `since` parameter for `GET /api/attacks`; `stream` in `/api/config`; the footer shows
  the active stream.

Socket.IO remains the default everywhere else and is unchanged.

## [2.3.1] - 2026-12-07

### Security
- Dependency lower bounds now exclude releases with published advisories: `flask>=3.1.3`
  (CVE-2026-27205), `paramiko>=5.0` (CVE-2026-44405), `requests>=2.33.0`
  (CVE-2024-35195, CVE-2024-47081, CVE-2026-25645). The locked versions were already
  patched, but `pip install live-attack-map` could keep an older, vulnerable release
  that satisfied the previous bounds. CI now audits the lowest allowed versions too.
- The Docker base image is pinned by digest.

### Fixed
- On Python 3.10, one SSH attempt with a NUL byte in the username or password made
  every CSV export fail with HTTP 500 (`csv` cannot write NUL there) while the record
  was buffered. NUL is now exported as `\x00`. Found by the new property-based tests.

### Tests
- Property-based tests (Hypothesis) for record normalisation, HASSH parsing, CSV export,
  secret masking, the log tailer and the aggregates.
- The Compose monitoring test raises explicitly on timeout (CodeQL `py/mixed-returns`).

## [2.3.0] - 2026-12-07

Threat-intelligence and supply-chain release. Every defect below was reproduced on
2.2.0 before it was fixed and ships with a regression test (docs/AUDIT.md, findings
32–41). The log format and the APIs only gain fields; nothing is removed or renamed.

### Added
- **HASSH client fingerprints.** Every attempt records `hassh`, the fingerprint of the
  client's SSH algorithm preferences. It identifies the library or bot behind an attack
  across sources and, unlike the banner, is hard to fake. New "Client fingerprints ·
  HASSH" panel and `top.fingerprints` in `/api/stats`.
- **Public-key attempts.** The honeypot offers `publickey,password` like a stock OpenSSH
  server and records each key a bot offers (`auth_method: "publickey"`, `key_type`,
  OpenSSH-style `key_fingerprint`), once per connection; every key is rejected. New
  "Offered SSH keys" panel, `top.keys`, and keys in the live feed. Every record now
  carries `auth_method`.
- **Origin hotspots** on the map: one marker per origin, sized by attempt count, with a
  "city, country · N attempts" tooltip. The map no longer goes blank between beams.
- `live_attack_map_auth_attempts_total{method}` metric, `auth_methods` in `/api/stats`
  and a Grafana panel for attempts per authentication method.
- Honeypot `--log-level` option.
- Container image for every release on `ghcr.io/abolfazlrwm/live-attack-map`
  (linux/amd64 and linux/arm64) with SBOM and provenance; signed build-provenance
  attestations for the wheel, sdist and image; opt-in PyPI trusted publishing.
- Compose: honeypot health check, and log rotation at 100 MB with five backups by default.

### Fixed
- Records written just before a log rotation were lost: the tailer jumped to the new file
  without finishing the renamed one (up to one poll interval per rotation).
- "Countries" counted the placeholders `Unknown`, `Private / reserved` and `Simulated`
  as countries.
- paramiko logged every scanner that hung up during the handshake as an ERROR with a
  ~20-line traceback (45 error lines for two probes), burying real errors.
- HOLD discarded every event received while it was on; RESUME now shows them.
- The honeypot leaked a client socket when the SSH transport could not be set up.

### Security
- CSV export now neutralises the complete OWASP list of formula prefixes: a leading line
  feed and the full-width `＝ ＋ － ＠` were exported unescaped.
- GitHub Actions are pinned to full commit SHAs, checkouts no longer persist the job
  token, workflows are checked with actionlint and shellcheck, and an OpenSSF Scorecard
  workflow reports supply-chain posture.

### Changed
- Compose now publishes the sensor and dashboard on loopback by default, with password
  display disabled and source IPs masked. Configure `HONEYPOT_BIND_IP` for remote collection.
- Monitoring now provisions a sensor-health dashboard and replaces Promtail with Alloy.
  Only fixed event markers go to Loki; there is no Docker socket mount or container-wide
  discovery. Grafana needs an operator-supplied bootstrap secret. See the migration notes
  in [the operations guide](docs/OPERATIONS.md#monitoring) before upgrading.
- The monitoring collector follows an attack log that is created after it starts, as on
  every fresh install, or re-created during rotation. A static Alloy target missing at
  start-up was skipped for good, so Loki received nothing until the collector was
  restarted. The honeypot now also creates the empty log as soon as it starts.
- `vercel deploy` now uploads an allow-list only (`.vercelignore`). The Vercel CLI does
  not read `.gitignore`, so deploying from a checkout that had run the honeypot uploaded
  its SSH host key (`data/`), attack logs (`logs/`) and `.env` with the demo.
- Line endings are normalised to LF (`.gitattributes`); pre-commit hooks mirror the CI
  lint checks. Python 3.15 is listed in the package classifiers.

## [2.2.0] - 2026-12-06

A hardening release built on the unreleased dashboard redesign. Defects found in the
engineering audit (docs/AUDIT.md) were reproduced on 2.1.0 before being fixed and ship
with regression tests. Nothing is removed and every new setting defaults to the previous
behaviour; see docs/OPERATIONS.md#upgrading-from-21x.

### Security
- The page no longer loads scripts, styles or fonts from unpkg, cdn.socket.io, jsDelivr
  or Google Fonts (no Subresource Integrity, one visitor IP leak per CDN). All assets are
  vendored from pinned npm releases, verified against registry integrity and checked by
  the test-suite against `static/vendor/MANIFEST.json`.
- Strict Content-Security-Policy (`script-src 'self'`, no inline script or style) plus
  `nosniff`, `Referrer-Policy`, `Permissions-Policy` and COOP headers on every response.
  `FRAME_ANCESTORS` optionally restricts embedding.
- Optional HTTP Basic authentication (`DASHBOARD_USERNAME`/`DASHBOARD_PASSWORD`) for the
  page, API, export, metrics and the Socket.IO handshake, with constant-time comparison
  and lockout after 10 failures in 5 minutes. `TRUSTED_PROXY_HOPS` makes lockouts and logs
  see real client addresses behind a reverse proxy.
- Credential and address redaction: `CREDENTIAL_DISPLAY=full|masked|hidden` and
  `MASK_SOURCE_IPS`, applied server-side to the stream, replay, API and exports.
- Simulated demo launches are capped globally (3/s, bursts of 10); before, opening more
  sockets multiplied the per-socket limit.
- Client addresses are sanitised before logging (a forged `X-Forwarded-For` could split
  log lines). Event ids are keyed hashes, so they leak nothing about hidden fields.
- Multicast addresses are never sent to the geolocation provider.

### Fixed
- History replay published log records newest-first: `/api/attacks?limit=N` returned the
  oldest events, the live feed listed the oldest rows on top, and a full buffer evicted
  the newest history.
- Records written while the dashboard started could be lost between the history read and
  the first tail poll; a log deleted and re-created after start-up skipped its first
  records.
- `SEED_DEMO` seeded nothing under gunicorn (Docker, Render), and under the development
  server it appended 60 synthetic rows to the real honeypot log on every restart.
- "Total events" froze at 500 and the timeline only counted the newest `MAX_RECENT`
  events (900 attacks in 30 minutes showed as 500).
- A failed geolocation was cached for 24 hours; a provider outage now triggers back-off
  instead of one failing request per attacking address.
- Passwords that are not valid UTF-8 were logged as a Python bytes repr (`b'\xff...'`).
- A malformed environment variable crashed the import with a bare `ValueError`;
  out-of-range values (`TARGET_LAT=91`, `PORT=0`) were accepted.
- The log-tail and demo workers died on the first unexpected error while the page kept
  showing LINK LIVE; malformed log records (non-numeric coordinates, huge fields) reached
  the browser.
- The wheel shipped neither the HTML template nor the `tools` package, so an installed
  dashboard answered every page with `TemplateNotFound` and crashed in demo mode.
- The live feed showed local time next to a UTC clock and a UTC chart axis.
- The client animated every replayed event on connect (up to 500 beams and timers) and
  rebuilt all top lists per event; background tabs accumulated animations.
- Secondary text failed WCAG AA contrast (2.7:1); it now meets 4.5:1 on every surface.
- The demo map is no longer blank: CARTO started rejecting unauthenticated tile requests
  ("API KEY REQUIRED"), so the basemap switched to the Esri dark gray canvas.
- Demo instances no longer show "0 attacks in the last 60 s" a few minutes after boot.

### Added
- `GET /api/stats` and the `stats` Socket.IO event: server-side aggregates over every
  processed event in bounded memory (totals, unique sources, last-60s rate, top
  countries/usernames/passwords/SSH clients, timeline).
- `GET /api/export?format=csv|json` with spreadsheet formula-injection protection, and
  export buttons in the header.
- `GET /metrics` (Prometheus, `METRICS_ENABLED=1`), scraped by the bundled monitoring stack.
- Offline geolocation from MaxMind GeoLite2/GeoIP2 databases (`GEO_PROVIDER=maxmind`,
  `GEOIP_CITY_DB`, `GEOIP_ASN_DB`) or none at all (`GEO_PROVIDER=none`).
- Built-in Natural Earth basemap used automatically when tiles cannot load, or always
  with `BASEMAP=offline` (no third-party requests).
- Honeypot: the client's SSH banner (`client_version`), per-IP connection caps
  (`--max-per-ip`, default 10), IPv6/dual-stack listening (`--host ::`), opt-in log
  rotation with retention (`--max-log-mb`, `--log-backups`) and clean `SIGTERM` shutdown.
- Socket.IO protocol 2: one `history` batch and a `stats` snapshot on connect.
  Clients that do not opt in keep the per-event replay.
- Dashboard: DEMO DATA badge, SSH clients panel, connection-loss notices, keyboard
  shortcut that ignores typing, ARIA live regions.
- Interactive demo map: with `SEED_DEMO`, clicking the map launches a simulated attack
  from that spot; the server generates every field except the coordinates.
- Demo deployments stay alive with a synthetic stream (`SEED_DRIP_SECONDS`), and seeded
  history is spread over the last 30 minutes (`SEED_SPREAD`).
- Operations-console redesign: graphite-slate theme with amber/ember accents, UTC clock,
  link indicator, crosshair target, curved attack beams with impact rings, threat-pressure
  gauge, stream hold (H), boot splash, meter bars and a credentials column.
- One-click "Deploy with Vercel" button and serverless entry next to the Render blueprint.
- Console entry points: `live-attack-map-dashboard`, `live-attack-map-honeypot`,
  `live-attack-map-seed`; `geoip`, `dev` and `e2e` extras.

### Changed
- `docker-compose.yml` runs the dashboard with gunicorn (it used the Werkzeug development
  server); the image binds `$PORT` via `gunicorn.conf.py` and only `logs/` and `data/` are
  writable by the unprivileged user.
- Runtime dependencies are locked in `requirements-lock.txt` for Docker, CI and releases;
  Dependabot also tracks the Docker base image.
- Start-up reads only the tail of the attack log: 1776 ms -> 5 ms on a 189 MB log.
- The geolocation cache is a true LRU; provider answers are validated.
- CI covers Python 3.10-3.14 with a 90% coverage floor, Node unit tests, Playwright
  browser tests, pip-audit, a clean wheel install, a Docker smoke test and CodeQL.
  Releases verify the tag against the package version and run the suite first.

## [2.1.0] - 2026-12-03

### Fixed
- The CI branch filter has been malformed since the workflow was introduced
  (`ain]` instead of `[main]`), so pushes to main never ran CI and the badge
  said nothing about the state of the branch.
- The log tailer no longer drops the first records of a log that appears after
  the dashboard started (fresh deploys boot the honeypot and dashboard together;
  its first poll used to jump past everything the file already contained).
- The browser no longer double-counts the replayed history buffer after a
  Socket.IO reconnect; replays are de-duplicated client-side.
- Demo seeding only produces globally routable source IPs, so demo traffic no
  longer lands in the "Private / reserved" bucket on the map.
- The geolocation provider now receives the real package version in its
  User-Agent instead of a hardcoded `1.x`.
- Version metadata lives in one place (`dashboard/__init__.py`); the packaged
  distribution, `/healthz` and the changelog stay in sync.

### Added
- Release pipeline: pushing a `vX.Y.Z` tag builds the sdist/wheel and publishes
  a GitHub Release with the matching changelog section.
- Responsive dashboard layout below 820px (the panel stacks under the map),
  an inline SVG favicon, and an explicit `(empty)` row for blank password
  attempts.
- CI runs the suite on Python 3.10, 3.11 and 3.12 with pip caching.
- Complete packaging metadata (license, authors, keywords, project URLs) and a
  `serve` extra for gunicorn.

## [2.0.0] - 2026-11-20

### Added
- Attacks-per-minute timeline chart (Chart.js) backed by `GET /api/timeline`.
- Optional monitoring stack: Loki, Grafana, Prometheus and Promtail via
  `docker-compose.monitoring.yml`.

## [1.0.1] - 2026-10-30

### Fixed
- The dashboard now calls `socketio.run()` and stays running instead of exiting
  immediately.
- Attacker-controlled usernames, passwords, IPs, and country names are rendered
  with `textContent`/DOM nodes; the previous `innerHTML` sinks are gone.
- The map target is loaded from `/api/config`, so `TARGET_LAT`, `TARGET_LON`,
  and `TARGET_LABEL` now affect the UI.
- History replay is emitted only to the newly connected Socket.IO client
  instead of being broadcast to every visitor again.
- The log tailer reads bytes, waits for newline-terminated lines, and recovers
  from rotation and truncation without skipping records.
- Geolocation runs in a background worker and skips private, loopback,
  link-local, and reserved addresses.
- `SECRET_KEY` is never the hard-coded `change-me` value, and wildcard CORS is
  no longer enabled by default.
- The honeypot caps concurrent connections and enforces banner, auth, channel,
  and session timeouts.

### Added
- `/healthz` endpoint with version, uptime, and buffered-event count.
- `/api/config` endpoint for target marker configuration.
- Configurable demo seeding in Docker (`SEED_DEMO`, `SEED_COUNT`).
- Regression tests for XSS sinks, per-client history, partial lines, rotation,
  reserved IPs, geolocation caching, and connection limits.

## [1.0.0] - 2026-08-08

### Added
- Fake SSH honeypot (paramiko) that logs every credential attempt
- Real-time dashboard with Leaflet attack map and WebSocket streaming
- IP geolocation with caching (ip-api)
- Demo seeding tool for local testing and screenshots
- Docker + docker-compose deployment
- CI pipeline (GitHub Actions): ruff lint + pytest
- Unit tests for honeypot, geolocation and dashboard API
