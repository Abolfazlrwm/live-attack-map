# HTTP API, Socket.IO protocol and data format

All endpoints return JSON unless noted. When `DASHBOARD_USERNAME`/`DASHBOARD_PASSWORD`
are set, every endpoint except `/healthz` requires HTTP Basic authentication:

| Status | Meaning |
|---|---|
| `401` + `WWW-Authenticate: Basic realm="Live Attack Map"` | Missing or wrong credentials |
| `429` + `Retry-After: <seconds>` | 10 failed attempts within 5 minutes from this client |

Every response carries `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy`, `Permissions-Policy` and `Cross-Origin-Opener-Policy` headers.

## Endpoints

### `GET /healthz`

Liveness probe; never requires authentication.

```json
{"status": "ok", "version": "2.3.0", "uptime_seconds": 812.4, "recent_events": 500}
```

### `GET /api/config`

```json
{
  "target": {"lat": 35.6892, "lon": 51.389, "label": "Honeypot"},
  "max_recent": 500,
  "version": "2.3.0",
  "interactive": false,
  "demo": false,
  "credentials": "full",
  "mask_ips": false,
  "geo_provider": "ipwhois",
  "basemap": "tiles",
  "stream": "socketio"
}
```

`interactive` and `demo` are true when `SEED_DEMO` is on. `credentials` is
`full`, `masked` or `hidden`; `geo_provider` is `ipwhois`, `maxmind` or `none`;
`basemap` is `tiles` or `offline`; `stream` is `socketio` or `poll` (`STREAM_MODE`).

### `GET /api/attacks?limit=N&since=T`

The newest `N` buffered events (default and maximum `MAX_RECENT`; values below 1
become 1), **oldest first**. With `since` (ISO 8601), only events whose timestamp is
at or after `T` are returned: pass the newest timestamp you have and de-duplicate by
`id`. `400` if `limit` is not an integer or `since` is not a timestamp. Records follow the
[event schema](#event-schema) after redaction.

### `GET /api/stats`

Aggregates over every event the dashboard has processed since it started (the
replayed log history plus live traffic), not just the buffer:

```json
{
  "total": 18233,
  "demo_total": 0,
  "unique_sources": 812,
  "unique_sources_capped": false,
  "countries": 64,
  "last_60s": 37,
  "auth_methods": {"password": 17311, "publickey": 922, "other": 0},
  "top": {
    "countries": [{"key": "China", "count": 4210}],
    "usernames": [{"key": "root", "count": 9120}],
    "passwords": [{"key": "123456", "count": 1022}],
    "clients": [{"key": "SSH-2.0-Go", "count": 6631}],
    "fingerprints": [{"key": "0a07365cc01fa9fc82608ba4019af499", "count": 6420, "client": "SSH-2.0-Go"}],
    "keys": [{"key": "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcd", "count": 311, "type": "ssh-rsa"}]
  },
  "timeline": [{"time": "21:14", "count": 41}],
  "since": "2026-12-06T21:00:02.118000+00:00",
  "version": 18233
}
```

- Top lists hold up to 6 entries; an empty-string key is a blank attempt.
- `countries` counts real countries only; the placeholders `Unknown`, `Private / reserved`
  and `Simulated` appear in `top.countries` but not in the total (2.3.0).
- `fingerprints` ranks HASSH client fingerprints, each with the last client banner seen
  with it; `keys` ranks public keys offered by attackers (OpenSSH SHA256 fingerprint and
  key type). Both track up to 1,000 distinct values.
- `auth_methods` counts attempts per method; records from before 2.3.0 carry no method
  and count as `password` when they include one.
- `passwords` keys are masked under `CREDENTIAL_DISPLAY=masked` and the list is empty
  under `hidden`; counts are always exact.
- `timeline` covers the last 30 minutes, one bucket per UTC minute, oldest first.
- `unique_sources` is exact up to 100,000 addresses; `unique_sources_capped` says
  when the cap was reached.
- Distinct usernames, passwords and client banners are capped at 5,000 tracked keys
  each (the least frequent half is dropped when full), so the counts of rare keys
  are approximate on very busy honeypots while frequent keys stay exact.

### `GET /api/timeline?minutes=M`

Events per UTC minute for the last `M` minutes (1–1440, default 30), oldest first:
`[{"time": "21:14", "count": 41}, ...]`. `400` for a non-integer or out-of-range `M`.

### `GET /api/export?format=csv|json&limit=N`

Downloads the newest `N` buffered events (default `MAX_RECENT`) as an attachment
named `attacks-YYYYMMDDTHHMMSSZ.csv|json`, with `Cache-Control: no-store`.

- Columns / keys: `timestamp, src_ip, src_port, username, password, client_version,
  country, country_code, city, lat, lon, asn, org, demo, id, auth_method, hassh,
  key_type, key_fingerprint` (`password` is omitted entirely under
  `CREDENTIAL_DISPLAY=hidden`). The last four were appended in 2.3.0, so earlier
  column positions are unchanged.
- CSV is RFC 4180 UTF-8. Text cells starting with `=`, `+`, `-`, `@`, tab, carriage
  return, line feed or the full-width `＝ ＋ － ＠` are prefixed with `'` so spreadsheets
  do not evaluate attacker-supplied formulas (OWASP CSV Injection); numeric cells are
  left numeric.
- `400` for an unknown `format` or a non-integer `limit`.

### `POST /api/simulate`

Demo mode only (`404` otherwise). Body `{"lat": <-85..85>, "lon": <-180..180>}` as JSON;
returns `201` with the created event (redacted like the stream). The limits of the
Socket.IO `simulate` event apply per client address: `429` with `Retry-After` when
exceeded, `400` for an invalid body. Poll-stream clients use it because their next poll
may be answered by another serverless instance.

### `GET /metrics`

Prometheus text format 0.0.4, only when `METRICS_ENABLED=1` (`404` otherwise).

| Metric | Type | Labels |
|---|---|---|
| `live_attack_map_build_info` | gauge | `version` |
| `live_attack_map_uptime_seconds` | gauge | |
| `live_attack_map_events_total` | counter | `source` = `honeypot` / `demo` |
| `live_attack_map_auth_attempts_total` | counter | `method` = `password` / `publickey` / `other` |
| `live_attack_map_events_last_minute` | gauge | |
| `live_attack_map_unique_sources` | gauge | |
| `live_attack_map_buffered_events` | gauge | |
| `live_attack_map_geo_queue_depth` | gauge | |
| `live_attack_map_geo_lookups_total` | counter | `result` = `hit` / `miss` / `error` / `suspended` / `skipped` |
| `live_attack_map_geo_provider_suspended` | gauge | `provider` |
| `live_attack_map_connected_clients` | gauge | |

## Poll stream (`STREAM_MODE=poll`)

For hosts that route each request to any of several instances (Vercel). The bundled
page calls `GET /api/attacks` once (history), then `GET /api/attacks?since=<newest
timestamp>` every 2 s (15 s while hidden) and `GET /api/stats` every 4 s. With
`SEED_DEMO`, each request publishes the demo events due from a deterministic,
clock-driven schedule (one per `SEED_DRIP_SECONDS` slot, back-filling `SEED_SPREAD`
minutes), and demo event ids use a fixed public key, so every instance returns the same
events with the same ids.

## Socket.IO

The server speaks the Socket.IO v5 protocol (python-socketio 5); the bundled page uses
socket.io-client 4. The handshake is subject to the same authentication as HTTP.

### Connecting

| Client sends | Server replies with |
|---|---|
| `auth: {"protocol": 2}` | one `history` event (array of buffered events, oldest first) and one `stats` event |
| anything else | the buffered events replayed one by one as `attack` events (protocol 1, unchanged since v1.0.1) |

History is sent to the connecting client only, never broadcast.

### Server → client

| Event | Payload | When |
|---|---|---|
| `attack` | one event | every new event, broadcast |
| `stats` | the `/api/stats` object | at most every 2 s while events arrive or the last-minute rate is decaying, otherwise every 15 s |
| `history` | array of events | on connect, protocol 2 only |

Clients should de-duplicate by `id`: an event can appear in `history` and as an
`attack` around the moment of connecting.

### Client → server

| Event | Payload | Notes |
|---|---|---|
| `simulate` | `{"lat": <-85..85>, "lon": <-180..180>}` | Demo mode only. The server generates every other field. Limited to one launch per client every 1.2 s and 3 per second (bursts of 10) across all clients; invalid payloads are ignored. |

## Event schema

The honeypot writes one JSON object per line to `LOG_PATH`:

| Field | Type | Notes |
|---|---|---|
| `timestamp` | string | ISO 8601 with UTC offset |
| `src_ip` | string | IPv4 or IPv6; IPv4 peers of a dual-stack listener are logged as plain IPv4 |
| `src_port` | integer | |
| `username` | string | Up to 256 characters |
| `auth_method` | string | `password` or `publickey` (2.3.0; absent in older logs) |
| `password` | string | Password attempts only. Up to 1024 characters; bytes that are not valid UTF-8 are written as `\xNN` escapes |
| `key_type`, `key_fingerprint` | string | Public-key attempts only: e.g. `ssh-ed25519` and the OpenSSH-style `SHA256:<43 base64 characters>` fingerprint of the offered key. Each key is recorded once per connection |
| `success` | boolean | Always `false`: the honeypot never accepts a login or a key |
| `client_version` | string | The client's SSH identification string, up to 256 characters (omitted when unknown) |
| `hassh` | string | [HASSH](https://github.com/salesforce/hassh) fingerprint of the client: MD5 (32 hex digits) of the key-exchange, encryption, MAC and compression algorithms in its `SSH_MSG_KEXINIT`. It identifies the SSH library or bot behind a connection and, unlike the banner, is hard to fake |

Example lines (illustrative values, not real fingerprints of these tools):

```json
{"timestamp": "2026-12-07T17:42:10.512000+00:00", "src_ip": "203.0.113.7", "src_port": 51234, "username": "admin", "auth_method": "password", "password": "123456", "success": false, "client_version": "SSH-2.0-Go", "hassh": "0a07365cc01fa9fc82608ba4019af499"}
{"timestamp": "2026-12-07T17:42:11.002000+00:00", "src_ip": "203.0.113.7", "src_port": 51236, "username": "root", "auth_method": "publickey", "key_type": "ssh-rsa", "key_fingerprint": "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcd", "success": false, "client_version": "SSH-2.0-Go", "hassh": "0a07365cc01fa9fc82608ba4019af499"}
```

Other sensors may write the same file. The dashboard normalises every record it reads:
known text fields are truncated to the limits above, `hassh` and `key_fingerprint` are
dropped unless they have exactly the shape described, `src_port` must be an integer in
0–65535, `lat`/`lon` survive only as a finite in-range pair, and up to 16 extra scalar
fields with identifier-like names are passed through. The file itself is never modified.

Fields added by the dashboard in memory:

| Field | Description |
|---|---|
| `country`, `country_code`, `city`, `lat`, `lon`, `asn`, `org` | Geolocation (`"Private / reserved"` for non-public addresses, `"Unknown"` when the provider has no answer) |
| `id` | 16-hex-digit event identifier for de-duplication; keyed per process, so it is stable within a dashboard run only |
| `target` | The map marker (`lat`, `lon`, `label`) |
| `demo` | `true` on synthetic events (`SEED_DEMO`, map clicks); `country` is `"Simulated"` and `country_code` `"SIM"` for clicks |

Redaction (`CREDENTIAL_DISPLAY`, `MASK_SOURCE_IPS`) applies to every event the server
sends or exports.
