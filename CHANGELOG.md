# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Interactive demo map: when `SEED_DEMO` is on, clicking anywhere on the map
  launches a simulated attack from that spot toward the honeypot. The server
  generates every field except the clicked coordinates and rate-limits each
  client, so real deployments stay clean and the feed cannot be flooded.
- Phosphor-green terminal theme for the dashboard (green-tinted Esri basemap,
  red threat traces), replacing the carbon-and-amber palette.
- One-click "Deploy with Vercel" button next to the Render blueprint.
- Demo deployments now stay alive: alongside `SEED_DEMO`, the dashboard runs a
  synthetic attack stream (one record every few seconds, jittered by
  `SEED_DRIP_SECONDS`) so the map keeps moving while people watch.
- Seeded records are spread over the last 30 minutes (`SEED_SPREAD`) instead of
  all sharing one timestamp, so the per-minute chart shows a believable
  distribution right after a demo instance boots.
- Dashboard redesign: an operations-console layout — UTC clock, link status
  indicator, crosshair target marker with impact rings, meter bars in the top
  lists and a credentials column in the live feed. Feed and counters behave
  exactly as before, including reconnect de-duplication.

### Fixed
- The demo map is no longer blank: CARTO started rejecting unauthenticated
  tile requests ("API KEY REQUIRED"), so the basemap switched to the Esri
  dark gray canvas (base + reference labels), which needs no API key.
- Demo instances no longer show "0 attacks in the last 60 s" a few minutes
  after boot, because every seeded record previously shared the same timestamp.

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
