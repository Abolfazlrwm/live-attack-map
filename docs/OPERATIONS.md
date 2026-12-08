# Operations guide

## Deploying with Docker Compose

`docker-compose.yml` runs two containers from one image: the honeypot (port 2222) and
the dashboard (port 8080, gunicorn). Both share `./logs`; the honeypot keeps its host
key in `./data`. Containers run as uid 1000, so the bind-mounted directories must be
writable by that uid (`sudo chown -R 1000:1000 logs data`).

For a real deployment, edit the dashboard environment:

```yaml
    environment:
      LOG_PATH: /app/logs/attacks.jsonl
      TARGET_LAT: "52.52"
      TARGET_LON: "13.40"
      TARGET_LABEL: Berlin sensor
      SEED_DEMO: "0"
      DASHBOARD_USERNAME: analyst
      DASHBOARD_PASSWORD: ${DASHBOARD_PASSWORD}   # from an .env file, never committed
      SECRET_KEY: ${SECRET_KEY}
      CREDENTIAL_DISPLAY: masked
      TRUSTED_PROXY_HOPS: "1"                     # behind one reverse proxy
      FRAME_ANCESTORS: "'self'"
      METRICS_ENABLED: "1"
```

The dashboard is already published only on loopback. The SSH listener also defaults
to loopback in Compose: set `HONEYPOT_BIND_IP` to the intended sensor address only
when you want external connections. Non-Compose installations have different defaults.

### Exposing the honeypot on port 22

Attackers mostly probe port 22. **Move your real SSH daemon to another port and confirm
you can log in through it before you take over port 22.** Then publish the honeypot on
22, either in Compose (`ports: ["22:2222"]`) or with a redirect on the host:

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
```

### Log retention

Compose runs the honeypot with `--max-log-mb 100 --log-backups 5` (about 600 MB at most;
the oldest file is deleted when a sixth would be created). Outside Compose the honeypot
appends forever unless you pass these options. The dashboard follows rotations and
finishes the rotated file first, so records written at the moment of rotation are not
lost. External `logrotate` with `create` (not `copytruncate`, which can lose lines) works
as well.

### Health and logging

The Compose honeypot is healthy while port 2222 answers with an SSH banner (`docker
compose ps`). The probe disconnects before authenticating, so it is never recorded.
Port scanners and banner grabbers abort most handshakes; those sessions are logged only
at `--log-level DEBUG`, one line each, so `docker compose logs honeypot` shows real
problems instead of paramiko tracebacks.

## Reverse proxy

Terminate TLS in front of the dashboard and forward WebSocket upgrades. Socket.IO
falls back to long-polling if upgrades are blocked, which works but costs more.

Caddy:

```caddyfile
attacks.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 120s;
}
```

Set `TRUSTED_PROXY_HOPS` to the number of proxies in front of the app (usually 1).
Leave it at 0 without a proxy: otherwise clients could spoof their address in
`X-Forwarded-For` and evade the login lockout.

## Offline geolocation (MaxMind GeoLite2)

1. Create a free MaxMind account and download **GeoLite2-City** (and optionally
   **GeoLite2-ASN**) in `.mmdb` format, ideally with `geoipupdate` on a schedule.
2. Mount the files read-only and point the dashboard at them:

```yaml
    volumes:
      - ./geoip:/geoip:ro
    environment:
      GEO_PROVIDER: maxmind
      GEOIP_CITY_DB: /geoip/GeoLite2-City.mmdb
      GEOIP_ASN_DB: /geoip/GeoLite2-ASN.mmdb
```

The Docker image already includes `maxminddb`; for a pip install use the `geoip` extra.
Restart the dashboard after the database files are updated.

## Isolated networks

`BASEMAP=offline` draws the built-in Natural Earth map and removes the tile server from
the Content-Security-Policy; with `GEO_PROVIDER=maxmind` (or `none`) the dashboard makes
no outbound request at all. Fonts, scripts and map data are served by the dashboard.

## Monitoring

1. Put a strong, unique Grafana admin password in a file **outside the checkout**.
   Set `GRAFANA_PASSWORD_FILE` to its absolute host path. The file is mounted only
   into Grafana as a Compose secret; the container user must be able to read it.
   Restrict its parent directory and use a suitable read ACL rather than making it public.
2. Start the overlay in the **same project** as the dashboard. Keep the original project
   name if upgrading so that the existing named volumes remain attached:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build
   ```

3. Sign in to `http://localhost:3000` as `admin`. Under **Live Attack Map → Sensor health**,
   `Sensor availability = 1` means Prometheus successfully scraped `dashboard:8080/metrics`.
   In Explore, `{job="honeypot"}` in Loki now returns fixed markers at observation time,
   not raw events or precise sensor timestamps. The collector tails new lines on first
   start and persists its offsets in `alloy-data`. It re-checks the log path every five
   seconds, so a log that is created after the collector starts, or re-created after
   rotation, is still followed. Use Prometheus for attempt counts.

**Upgrade from the Promtail stack:** stop the old Promtail container before starting
Alloy. Otherwise the old collector can keep forwarding raw data. If the old monitoring
services were launched in a *different* project, stop them and plan volume reuse before
starting the overlay; do not use `down -v`. The new collector neither backfills historical
lines nor purges Loki. Previously shipped secrets may still exist in Loki and its backups.
**Rotate an existing Grafana admin password via Grafana**: the bootstrap secret applies
to a fresh database; changing the file does not change an existing login.

Prometheus is on localhost:9090; Loki and node-exporter have no published ports.
If the dashboard requires a login, mount its password file read-only into Prometheus
and configure the `live-attack-map` scrape job:

```yaml
    basic_auth:
      username: analyst
      password_file: /etc/prometheus/dashboard-password
```

Useful alerts: `live_attack_map_geo_provider_suspended == 1` (geolocation down),
`rate(live_attack_map_events_total{source="honeypot"}[1h]) == 0` (sensor silent),
`live_attack_map_geo_queue_depth > 100` (lookups falling behind).

## Render and Vercel demos

- **Render** (`render.yaml`) builds the Docker image and runs gunicorn on the `$PORT`
  Render provides, with `/healthz` as the health check. Free instances sleep when idle.
- **Vercel** (`api/index.py`, `vercel.json`) runs the dashboard as a serverless
  function with `STREAM_MODE=poll`: requests may reach any instance, so the page polls the
  REST API instead of holding a Socket.IO session, and every instance publishes the same
  clock-driven demo schedule. Set `SEED_DEMO=1` for the production and preview environments.
  The project is connected to the GitHub repository: every push to `main` deploys to
  production and every pull request gets a preview URL (posted on the PR). Manual
  `vercel deploy --prod` remains possible and uses the same `.vercelignore` allow-list;
  roll back with `vercel rollback <deployment>` or Instant Rollback in the dashboard.
  `vercel deploy` uploads only the files allow-listed in `.vercelignore` (the CLI does not
  read `.gitignore`), so a checkout that has run the honeypot never ships its SSH host
  key, attack logs or `.env`.

Both are demo-only: neither platform can expose the honeypot's raw TCP port.

## Upgrading from 2.2.x

- New record fields: `auth_method` on every attempt, `hassh` when the handshake got far
  enough, and `key_type`/`key_fingerprint` on public-key attempts (which have no
  `password`). Consumers of the JSONL log should ignore unknown fields; the dashboard
  reads old and new records alike.
- The honeypot now offers public-key authentication as well as passwords, as OpenSSH does.
  Bots that try keys first are now recorded; every key is still rejected.
- CSV exports gain four trailing columns (`auth_method, hassh, key_type,
  key_fingerprint`); existing column positions are unchanged.
- Compose rotates the attack log at 100 MB (five backups). Remove `--max-log-mb` from the
  honeypot command if you need to keep everything, and plan disk space accordingly.
- Prefer the published image (`ghcr.io/abolfazlrwm/live-attack-map:2.3.0`) over local
  builds on servers; verify it with `gh attestation verify` (see SECURITY.md).

## Upgrading from 2.1.x

- Demo mode no longer writes synthetic records to `LOG_PATH`. Records written by
  earlier versions carry `"demo": true` and can be removed with
  `grep -v '"demo": true' attacks.jsonl > clean.jsonl` (stop the honeypot first and
  keep a backup).
- `docker-compose.yml` runs the dashboard with gunicorn instead of the development
  server; the Dockerfile reads `$PORT` through `gunicorn.conf.py`.
- The page loads no external scripts, fonts or styles. If you customised
  `index.html`, move inline `<script>`/`<style>` into `dashboard/static/` (the CSP
  blocks inline code).
- Third-party Socket.IO clients keep receiving the history as individual `attack`
  events; send `auth: {protocol: 2}` to receive one `history` batch instead.
- All new settings are optional and default to the previous behaviour.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `ConfigError: <VARIABLE> ...` at start-up | An environment variable has an invalid value; the message names it and the accepted values. |
| Map background missing or replaced by the built-in map | The tile server is unreachable or blocked from your network. The fallback is automatic; use `BASEMAP=offline` to skip tiles. |
| Events listed but not plotted | Their location is unknown: private/reserved addresses, `GEO_PROVIDER=none`, or the provider is backing off after failures (`live_attack_map_geo_provider_suspended`, warnings in the log). |
| `LINK DOWN` / `AUTH REQUIRED` in the header | The Socket.IO connection failed or the credentials were refused. Check the proxy's WebSocket settings and that only one dashboard process serves the site. |
| Counters reset after a restart | Aggregates live in memory and are rebuilt from the last `MAX_RECENT` log records at start-up. |
| Honeypot exits with `PermissionError` on the log | The container user (uid 1000) cannot write `./logs` or `./data`: `sudo chown -R 1000:1000 logs data`. |
| Login keeps failing with 429 | Lockout after 10 failures in 5 minutes; wait for `Retry-After`. Behind a proxy, make sure `TRUSTED_PROXY_HOPS` is set, or every visitor shares the proxy's address. |
| Rotation warnings on Windows | Another process held the log open during rotation; the honeypot retries on the next write. |
