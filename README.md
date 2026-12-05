# Live Attack Map

<p align="center"><img src="assets/banner.png" alt="live attack map banner" width="100%"></p>

[![CI](https://github.com/Abolfazlrwm/live-attack-map/actions/workflows/ci.yml/badge.svg)](https://github.com/Abolfazlrwm/live-attack-map/actions)
[![Live demo](https://img.shields.io/badge/🔴_LIVE_demo-live--attack--map--demo.onrender.com-E25D50?style=flat&labelColor=1a1b26)](https://live-attack-map-demo.onrender.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg)](docker-compose.yml)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

<p align="center"><img src="assets/demo.gif" alt="live attack map demo" width="100%"></p>

> A fake SSH honeypot that logs **real** brute-force attempts from the internet
> and streams them to a **real-time animated world map** dashboard.

## 🚀 One-click live demo

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Abolfazlrwm/live-attack-map)
[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FAbolfazlrwm%2Flive-attack-map&env=SEED_DEMO&project-name=live-attack-map&repository-name=live-attack-map)

**Don't want to deploy anything? [▶ Watch the running demo right now](https://live-attack-map-demo.onrender.com)**
(free Render instance, seeded traffic — it sleeps when idle, first load wakes it in ~30s).
The demo is interactive: **click anywhere on the map and a simulated attack launches
from that spot** toward the honeypot.

Or roll your own demo: the included [`render.yaml`](render.yaml) blueprint deploys
the dashboard with seeded synthetic traffic to Render's free plan, and the map is
alive about a minute after you click. A serverless Vercel demo is also included
([`api/index.py`](api/index.py) + [`vercel.json`](vercel.json)) — it serves the
dashboard in demo mode only, since serverless platforms cannot host the raw-TCP
honeypot:

```bash
npm i -g vercel
vercel link
vercel env add SEED_DEMO production   # enter "true"
vercel deploy --prod
```

A live instance of exactly that demo: **[live-attack-map.vercel.app](https://live-attack-map.vercel.app)**.

The SSH honeypot itself needs a raw TCP port, which free web plans don't expose —
run it on any VPS with `docker compose up` and point `LOG_PATH` at the dashboard
to watch **real** attacks instead of seeded ones.

## ✨ Features

- **Real SSH handshake** — speaks the genuine SSH protocol (paramiko), so real
  scanners and botnets treat it like any other server
- **Credential harvesting** — every username/password attempt is captured to a JSON log
- **Live geolocation** — attacker IPs mapped to countries over HTTPS (ipwho.is, cached 24h; private and reserved ranges never leave the host)
- **Real-time dashboard** — WebSocket streaming with animated attack lines
- **Timeline chart** — attacks per minute over the last 30 minutes
- **Statistics panel** — top countries, usernames, passwords, unique IPs
- **Demo mode** — synthetic events are clearly separate from collected honeypot traffic; 60 seeded attacks and a slow stream keep demo deployments active, and map clicks launch rate-limited simulated events
- **Optional monitoring stack** — Loki, Grafana, Prometheus and Promtail, one command away
- **One-command deploy** — `docker compose up`

## 🏗️ Architecture

```mermaid
graph LR
    A[Internet scanners] -->|SSH attempt| B(Fake SSH honeypot)
    B -->|JSON line| C[(attacks.jsonl)]
    C --> D[Dashboard backend]
    D -->|WebSocket| E[Leaflet map + stats panel]
    D -->|REST| F[/api/attacks/]
```

## 🚀 Quick Start

### Docker (fastest — one command)

```bash
git clone https://github.com/Abolfazlrwm/live-attack-map.git && cd live-attack-map && docker compose up --build
```

Then open **http://localhost:8080**. The checked-in Compose configuration sets `SEED_DEMO=1`, so this quick start deliberately shows synthetic demo events; it does not claim those events are live attacks. For real collection, disable demo seeding and expose the honeypot only on infrastructure you control.

### Manual — Windows (PowerShell)

```powershell
git clone https://github.com/Abolfazlrwm/live-attack-map.git
cd live-attack-map
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Start-Process python -ArgumentList "-m","honeypot.server","--port","2222"
Start-Process python -ArgumentList "-m","dashboard.app"
Start-Sleep -Seconds 2
python tools/seed.py --count 60
```

### Manual — Linux / macOS

```bash
git clone https://github.com/Abolfazlrwm/live-attack-map.git
cd live-attack-map
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m honeypot.server --port 2222 &
python -m dashboard.app &
python tools/seed.py --count 60
```

Then open **http://localhost:8080** — the map fills with animated attacks from cities all over the world within seconds.

### Run the tests

```bash
pip install pytest ruff && ruff check . && pytest -v
```

Expected result: everything green — `40 passed` at the time of writing.

## ⚙️ Configuration

Set these as environment variables:

| Variable       | Default              | Description               |
|----------------|----------------------|----------------------------|
| `HOST`         | `0.0.0.0`            | Dashboard bind address     |
| `PORT`         | `8080`               | Dashboard port             |
| `LOG_PATH`     | `logs/attacks.jsonl` | Shared attack log file     |
| `MAX_RECENT`   | `500`                | In-memory event buffer size|
| `TARGET_LAT`   | `35.6892`            | Map target marker latitude |
| `TARGET_LON`   | `51.3890`            | Map target marker longitude|
| `TARGET_LABEL` | `Honeypot`           | Target marker label        |
| `CORS_ALLOWED_ORIGINS` | same origin  | Comma-separated Socket.IO origins |
| `SECRET_KEY`   | random per process   | Flask session secret — **set a stable random value in production** |
| `SEED_DEMO`    | `false`              | Seed demo attacks on startup + keep a synthetic stream running |
| `SEED_COUNT`   | `60`                 | Number of demo attacks      |
| `SEED_SPREAD`  | `30`                 | Scatter seeded timestamps over the last N minutes |
| `SEED_DRIP_SECONDS` | `5`             | Average seconds between demo stream events |
| `LOG_LEVEL`    | `INFO`               | Python logging level        |

Example:

```bash
TARGET_LAT=48.8566 TARGET_LON=2.3522 TARGET_LABEL=Paris python -m dashboard.app
```

## 🌐 HTTP API and data format

| Endpoint | Description |
|----------|-------------|
| `GET /` | Dashboard UI |
| `GET /healthz` | Liveness probe — status, version, uptime, buffered events |
| `GET /api/config` | Map target marker (`lat`, `lon`, `label`) and `MAX_RECENT` |
| `GET /api/attacks?limit=N` | Last N buffered events, capped at `MAX_RECENT` |
| `GET /api/timeline?minutes=M` | Attacks bucketed per minute, `M` between 1 and 1440 |

Socket.IO: every new attempt is broadcast on the `attack` event, and the
recent history is replayed to each client on connect (the client de-duplicates
replays, so a reconnect never inflates the counters).

Every attempt is one JSON line in the shared log:

```json
{
  "timestamp": "2026-11-20T17:42:10.512000+00:00",
  "src_ip": "203.0.113.7",
  "src_port": 51234,
  "username": "admin",
  "password": "123456",
  "success": false
}
```

The dashboard enriches each record in memory with `country`, `country_code`,
`city`, `lat`, `lon`, `asn` and `org` — the log file itself stays untouched.

## 📈 Optional monitoring stack

```bash
docker compose -f docker-compose.monitoring.yml up -d
```

Grafana runs on **http://localhost:3000** (default `admin` / `change-me` — set
your own password before exposing it). Promtail ships the JSONL attack log into
Loki, and Prometheus scrapes node metrics via node-exporter. The main
`docker compose up` stack is unaffected; the two can run side by side.

## 📁 Project Structure

```text
live-attack-map/
├── .github/
│   ├── workflows/ci.yml        # CI: lint + tests on Python 3.10-3.12
│   └── workflows/release.yml   # tag a vX.Y.Z release → build + GitHub Release
├── honeypot/                   # Fake SSH server (paramiko)
│   └── server.py
├── dashboard/                  # Flask + SocketIO backend
│   ├── app.py                  # Web server + WebSocket streaming
│   ├── geo.py                  # IP geolocation (ipwho.is over HTTPS, cached)
│   ├── tailer.py               # Partial-line and rotation-safe JSONL follower
│   └── templates/index.html    # Leaflet map + stats panel
├── tools/
│   └── seed.py                 # Demo attack generator
├── api/
│   └── index.py                # Serverless entry for the Vercel demo (dashboard only)
├── tests/                      # pytest suite
├── monitoring/                 # Config for the optional Loki/Grafana/Prometheus stack
├── Dockerfile
├── docker-compose.yml
├── docker-compose.monitoring.yml
├── render.yaml                 # One-click Render blueprint (demo mode)
├── vercel.json                 # Vercel routing for the serverless demo
├── Makefile
└── pyproject.toml
```

## 🛠️ Tech Stack

- **Python 3.10+** — Flask, Flask-SocketIO, Paramiko, Requests
- **Leaflet.js** — interactive dark world map
- **Chart.js** — attacks-per-minute timeline
- **WebSocket (Socket.IO)** — real-time event streaming
- **Docker & docker-compose** — containerized deployment
- **GitHub Actions** — CI on every push/PR, tagged releases built automatically

## Responsible Use and Data Handling

This is a defensive security and threat-intelligence tool. Run it only on infrastructure you own or are explicitly authorized to monitor. The honeypot never grants shell access or executes attacker commands; it records authentication attempts and rejects them.

**Treat `logs/attacks.jsonl` as sensitive data.** The current implementation stores submitted usernames and passwords in plaintext, alongside source IP addresses and timestamps. Restrict filesystem and dashboard access, protect backups, define a retention period, and never publish or share raw logs. Redact credentials and personal data before using records in reports or screenshots. This project does not currently provide credential redaction or an automated retention policy.

For geolocation, globally routable source IP addresses are sent to ipwho.is over HTTPS; private, loopback, link-local, multicast, and reserved addresses are not sent to that provider. Geolocation is approximate and should not be treated as attribution. Attack data may identify innocent parties behind shared or reassigned addresses.

## 🗺️ Roadmap

- [x] Attack timeline chart (shipped)
- [ ] Telegram / email alerting on new attacks
- [ ] CSV / JSON export of attack data
- [ ] Additional fake services (HTTP, FTP, Telnet)
- [ ] Attack origin heatmap (time-of-day analysis)

## 🤝 Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, and please run `ruff check .` and `pytest -v` before opening a PR.

## 📄 License

MIT © 2026 [Abolfazlrwm](https://github.com/Abolfazlrwm)
