# Architecture

Live Attack Map is two independent processes joined by one append-only file:

```text
            ┌───────────────────────┐   JSON lines   ┌──────────────────────────────┐
 Internet ─▶│ honeypot (paramiko)   │ ─────────────▶ │ dashboard (Flask + Socket.IO)│ ─▶ browsers
  :2222     │ accept loop + threads │ attacks.jsonl  │ 1 process, background tasks  │    API clients
            └───────────────────────┘                └──────────────────────────────┘    Prometheus
```

The file is the only interface. The honeypot works without the dashboard (and the
other way round), other sensors can write the same format, and the log is the
durable record; the dashboard keeps only bounded in-memory state.

## Honeypot (`honeypot/server.py`)

- `create_listener()` binds with `socket.create_server` (`--host ::` gives dual-stack
  IPv6/IPv4; `SO_REUSEADDR` only on POSIX). `serve()` polls `accept()` once a second
  so `SIGTERM` stops it cleanly.
- `ConnectionLimiter` caps concurrent connections overall (`--max-connections`) and per
  source address (`--max-per-ip`). Over the cap the socket is closed immediately.
- Each connection runs in its own thread: paramiko performs the SSH handshake with a
  persistent RSA host key and an OpenSSH banner. `FakeSSHServer` advertises
  `publickey,password` like a stock OpenSSH server, rejects every attempt (at most 6 —
  passwords and distinct keys together — are recorded per connection) and refuses every
  channel, so no shell, exec or forwarding is ever possible.
- **Fingerprinting.** `SensorTransport` (a `paramiko.Transport` subclass) copies the
  client's first `SSH_MSG_KEXINIT` in `_parse_kex_init`, before paramiko discards it at
  the key switch. `hassh()` parses its name-lists and computes the HASSH fingerprint;
  offered public keys are fingerprinted OpenSSH-style (`SHA256:…`). The hook relies on a
  paramiko internal, so a test with a real client compares the server's fingerprint with
  the KEXINIT bytes that client sent.
- **Logging.** paramiko reports every aborted handshake (port scans, banner grabs) as an
  ERROR with a traceback; `configure_logging()` silences it unless `--log-level DEBUG`
  and the honeypot logs one DEBUG line per aborted session instead.
- `AttackLog` serialises writes from all threads with one lock and optionally rotates
  by size, logrotate-style (`attacks.jsonl.1`, `.2`, …). A rename that fails (Windows
  file locks) is retried on the next write.

## Dashboard (`dashboard/`)

One Python process (one gunicorn worker with a thread pool in Docker). Socket.IO
sessions, the replay buffer and the aggregates live in memory, which is why the
dashboard must not run with several worker processes.

### Start-up

`start_background_services()` runs once, on the first HTTP request or Socket.IO
connection, so it behaves the same under the development server, gunicorn and the
Vercel entry:

1. start the geolocation worker;
2. `replay_history()`: `LogTailer.prime(MAX_RECENT)` reads the last records **backwards
   from the end of the file** (cost independent of log size) and positions the tailer at
   the exact byte where that history ends, so a record written during start-up is
   delivered once — not lost, not duplicated;
3. start the tail worker (polls once a second; follows rotation and truncation). When
   the log is renamed away, the tailer first finishes the rotated file — found as
   `<name>.1` and accepted only if its device and inode match the file it was
   following — so records written just before a rotation are not lost;
4. in demo mode, publish `SEED_COUNT` synthetic records from memory and start the
   demo stream;
5. start the stats broadcaster.

Every worker loop catches and logs unexpected errors and continues, so one bad record
or a transient failure cannot silently end the live stream.

### Event pipeline

```text
log line ─▶ _parse_records ─▶ queue_record ─▶ normalize_record (records.py)
                                   │
          coordinates or non-public address? ──yes──▶ _publish
                                   │no
                                   ▼
                            geo queue ─▶ geo worker ─▶ Geolocator (cache, back-off) ─▶ _publish

_publish: enrich (target, keyed id) ─▶ stats.add(raw) ─▶ privacy.apply ─▶ buffer + emit("attack")
```

- **Normalisation** (`records.py`) treats the log as untrusted input: bounded strings,
  integer ports, finite in-range coordinates, limited extra fields.
- **Geolocation** (`geo.py`): `Geolocator` wraps a provider (ipwho.is, MaxMind or none)
  with an LRU cache (24 h for answers, 5 min for failures) and exponential back-off
  (30 s → 15 min) while the provider is down. Non-public addresses are never sent.
- **Aggregates** (`stats.py`) count the *raw* event: per-minute buckets (24 h),
  per-second buckets (last minute), capped top-N counters (including HASSH fingerprints
  and offered keys), per-method totals and a capped unique-source set. Memory stays
  bounded however much traffic arrives.
- **Redaction** (`privacy.py`) produces the public view exactly once; the buffer,
  stream, replay, API and export all use it.

### Delivery

- Browsers connect with Socket.IO protocol 2 and receive one `history` batch plus a
  `stats` snapshot, then `attack` events and throttled `stats` pushes (≤ every 2 s).
- REST endpoints read the same buffer and aggregates. See [API.md](API.md).
- `security.py` adds the CSP and other headers, the optional Basic-auth gate (also
  enforced on the Socket.IO handshake) and the token bucket for demo launches.

## Browser client (`dashboard/static/`)

- `js/core.js` holds pure logic (de-duplication keys, arcs, antimeridian handling,
  pressure levels, formatting, animation progress) and is unit-tested with Node.
- `js/app.js` wires Leaflet, Chart.js and Socket.IO. One `requestAnimationFrame` loop
  drives every beam, dot and ring; hidden tabs and HOLD start no animations; panels
  render at most once per frame from the server's `stats`.
- **Origin hotspots** keep one circle per origin (0.1° grid, ≈ city) sized by the square
  root of its count, for the 400 most recent origins; they are rebuilt from `history` on
  every (re)connect, so the map shows where attacks come from between beams.
- **HOLD** freezes the feed and map but parks incoming events (the newest 40, or the
  reconnect history) and shows them on RESUME.
- All attacker-controlled text is inserted with `textContent`. The page has no inline
  script or style, so it runs under `script-src 'self'; style-src 'self'`.
- Third-party code and fonts are vendored (`static/vendor`, verified against
  `MANIFEST.json`). The basemap is Esri tiles with an automatic fallback to a built-in
  Natural Earth map (`BASEMAP=offline` uses only the built-in map).

### Serverless mode (`STREAM_MODE=poll`)

Socket.IO keeps each session in one process. On Vercel, requests of one session reach
different instances, and the 2.3.1 deployment showed it: long-polls answered by another
instance failed with "unknown sid" (HTTP 400) and the page reconnected every few seconds.
`api/index.py` therefore selects the poll stream: browsers poll `/api/attacks?since=` and
`/api/stats`, and map clicks use `POST /api/simulate`. Demo traffic comes from
`demo.scheduled_attacks()`, a schedule derived only from the clock (one event per slot,
`random.Random` seeded with the slot number), published on every request under a lock;
demo ids use a fixed key. Instances never communicate, yet any of them returns the same
events with the same ids.

## Limits and trade-offs

- **Single process.** Horizontal scaling would need a message queue for Socket.IO and
  shared aggregates; a honeypot dashboard rarely needs it.
- **Aggregates are per process.** They cover the replayed history (`MAX_RECENT`
  records) plus everything since start-up, not the entire log.
- **Approximate long tails.** Counters for rare usernames/passwords are approximate
  once more than 5,000 distinct values are seen; heavy hitters stay exact.
- **Polling tailer.** The log is checked once a second, which bounds live latency at
  roughly one second plus geolocation time.
