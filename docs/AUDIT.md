# Engineering audit — v2.1.0 → v2.2.0

Audit of `main` at `bb5d2f2` (v2.1.0 plus the unreleased redesign), December 2026.
Each defect was reproduced on the unmodified code before it was fixed; the fix
commit carries a regression test. Severity: **H** high, **M** medium, **L** low.

## Correctness and data integrity

| # | Sev | Finding (evidence on 2.1.0) | Resolution |
|---|---|---|---|
| 1 | H | Start-up replay published history **newest-first**: buffer `['u2','u1','u0']`, `/api/attacks?limit=1` returned the oldest record, feed showed oldest rows on top, a full buffer evicted the newest history | Chronological replay via `LogTailer.prime()` |
| 2 | M | History load and tailer start used different end-of-file positions: records written during start-up were dropped | Shared byte offset; delivered exactly once |
| 3 | H | Demo seeding appended 60 synthetic rows to `LOG_PATH` — the **real honeypot log** in Compose — on every restart (61 lines after one restart, 60 fake); Promtail shipped them to Loki as real attacks | Demo history published in memory only |
| 4 | H | `SEED_DEMO` seeded **nothing** under gunicorn (Docker/Render): seeding lived in `main()` only | Seeding in `start_background_services()` |
| 5 | M | Timeline and totals limited to `MAX_RECENT`: 900 attacks in 30 min reported as 500; "Total events" froze at 500 | Server-side bounded aggregates (`stats.py`) |
| 6 | M | Failed geolocation cached for 86 400 s (docstring: "briefly"); outages produced one failing request per new address | 5-min negative cache, exponential back-off |
| 7 | M | Non-UTF-8 passwords logged as Python repr `b'\xffpass'` | `\xNN` escapes, byte-exact |
| 8 | M | `MAX_RECENT=lots` crashed the import with a bare `ValueError`; `TARGET_LAT=91`, `PORT=0` accepted | Validated `Settings` with named errors |
| 9 | M | Tail/demo workers died on any non-`OSError` exception while the UI kept showing LINK LIVE | Workers log and continue |
| 10 | M | Unvalidated log records: non-numeric `lat` reached Leaflet as `NaN`; unbounded fields broadcast to every viewer | `records.normalize_record()` |
| 11 | H | Wheel shipped **no template and no `tools/`**: installed dashboards answered `/` with `TemplateNotFound` and crashed in demo mode (also affects the v2.1.0 release asset) | Package data + generator moved into the package |
| 12 | L | A log that existed at start-up, was deleted and re-created skipped its first records | Missing file resets the tailer to read from start |
| 13 | L | `ipaddress.is_global` is true for some multicast addresses, which could be sent to the provider | Explicit multicast exclusion |
| 14 | L | Feed in local time beside a UTC clock and UTC chart axis | Feed in UTC |

## Security

| # | Sev | Finding | Resolution |
|---|---|---|---|
| 15 | H | Leaflet, Socket.IO client and Chart.js loaded from three CDNs **without SRI**; fonts from Google Fonts; no CSP or security headers | Vendored, hash-checked assets; strict CSP + headers |
| 16 | H | Real deployments published every captured credential and attacker IP to anyone with the URL; no access control or redaction existed (README acknowledged it) | Optional Basic auth with lockout; `CREDENTIAL_DISPLAY`, `MASK_SOURCE_IPS` |
| 17 | M | Demo `simulate` limit was per socket: N sockets → N× rate | Global token bucket |
| 18 | M | Client-controlled address (via `X-Forwarded-For`) logged unsanitised (CodeQL `py/log-injection`) | Control characters stripped |
| 19 | L | Honeypot set `SO_REUSEADDR` on Windows, where it permits port hijacking | `socket.create_server` semantics |
| 20 | L | A single scanner could occupy every connection slot | `--max-per-ip` (default 10) |
| — | info | CodeQL `py/clear-text-storage-sensitive-data` on the attack log | By design (attacker-submitted credentials); dismissed with justification, exposure controlled by #16 |

`pip-audit` reported no known vulnerabilities in the dependency set before or after.

## Performance

| # | Finding | Measurement / resolution |
|---|---|---|
| 21 | Start-up read the whole log line by line | 189 MB / 1 M lines: **1776 ms → 5.2 ms** (backwards tail read, identical output) |
| 22 | Connect replay animated every history event (≤ 500 beams + 500 `setInterval` timers) and rebuilt three top lists per event | One `history` batch, one render, 6 animations |
| 23 | One timer per animation; background tabs accumulated animations | Single `requestAnimationFrame` loop; nothing starts while hidden; 24 concurrent flights max |
| 24 | Geolocation cache eviction scanned all 10 000 entries per insert once full | `OrderedDict` LRU, O(1) |

## Reliability, operations and quality

| # | Finding | Resolution |
|---|---|---|
| 25 | Compose ran the dashboard on the Werkzeug dev server (`allow_unsafe_werkzeug`) | Image default (gunicorn) |
| 26 | Unpinned dependencies; Docker builds not reproducible | `requirements-lock.txt` (with 3.10 markers) |
| 27 | Whole `/app` writable by the container user | Only `logs/` and `data/` writable |
| 28 | CI: lint + unit tests on 3.10–3.12 only; formatting drifted in 4 files | Format check, 3.10–3.14, coverage ≥ 90 %, JS, browser, audit, wheel, Docker, CodeQL |
| 29 | Secondary text 2.7–3.0:1 contrast (WCAG AA needs 4.5:1) | 4.7–5.2:1 |
| 30 | Offline map drew Russia/Fiji/Antarctica as full-width bands (antimeridian) — found while building the fallback | `flattenRing()` |
| 31 | `requestAnimationFrame` timestamps can precede `performance.now()`: negative progress threw in Leaflet — found by the browser tests | Clamped progress |

## Deployment note

The Render demo (`live-attack-map-demo.onrender.com`) reported version 1.0.1 at audit
time: it is not redeployed from `main` automatically and needs a manual deploy.

---

# Engineering audit — v2.2.0 → v2.3.0

Audit of `main` at `09a18fc` (v2.2.0 plus the monitoring and Vercel fixes), December
2026. As before, each defect was reproduced on the unmodified code (script and numbers
below) before the fix, and each fix commit adds a regression test.

| # | Sev | Finding (evidence on 2.2.0) | Resolution |
|---|---|---|---|
| 32 | H | **Records lost at every log rotation.** The tailer opens the log per poll; a record appended after the last poll and renamed away with the file was never read. Repro: append `{n:1}`, rename to `.1`, create the new file with `{n:2}` → delivered `[2]` | Tailer finishes the rotated file (`<name>.1`, matched by device + inode) before following the new one |
| 33 | M | **"Countries" counted placeholders.** `Unknown`, `Private / reserved` and `Simulated` were counted: three placeholder events → "3 countries"; a LAN-only install showed 1 | Distinct real countries only; placeholders stay in the top list |
| 34 | M | **Sensor log flooded by scanners.** paramiko logs each aborted handshake as ERROR with a ~20-line traceback: 2 banner-grab probes → 45 error lines | paramiko silenced below `--log-level DEBUG`; one DEBUG line per aborted session |
| 35 | M | **HOLD lost events.** Events (and reconnect history) received while held were dropped from feed and map for good | Parked (bounded) and shown on RESUME |
| 36 | M | **CSV injection guard incomplete.** Leading line feed and full-width `＝ ＋ － ＠` (OWASP list) were exported unescaped | Full OWASP prefix list |
| 37 | M | **Unpinned CI actions; token persisted.** All actions referenced by moving tags; `actions/checkout` left the job token in `.git/config` | SHA pins with version comments (Dependabot-maintained), `persist-credentials: false`, Scorecard |
| 38 | L | Client socket leaked when the SSH transport could not be set up | Always closed in `_serve_client` |
| 39 | L | CI script `id -u \| grep -qx 1000` races under `pipefail` (shellcheck SC2337), plus an unused loop variable | Direct comparison; actionlint + shellcheck in CI |
| 40 | L | Compose honeypot: no health check, attack log unbounded | Banner health probe; rotation 100 MB × 5 |
| 41 | L | Mixed CRLF/LF in `CHANGELOG.md` and `app.css`, `LICENSE` without final newline; docs and badge said Python 3.10–3.14 while CI tested 3.15 | `.gitattributes` (LF; vendored files byte-exact), pre-commit hooks, docs corrected |

## Capability gaps closed

| Gap | Why it mattered | Added |
|---|---|---|
| Attack tooling invisible | Banners are trivially spoofed; one botnet looks like thousands of unrelated addresses | HASSH fingerprint per connection (KEXINIT captured before paramiko discards it), ranked with the banner seen |
| Key-based bots invisible | Only `password` was offered, so bots that carry keys moved on unrecorded | `publickey,password` offered like OpenSSH; each offered key recorded by SHA256 fingerprint, always rejected |
| Map empty between beams | The map showed only the last four seconds | Origin hotspots sized by volume, rebuilt from history |
| Releases unverifiable, no image | Users had to build locally and could not verify artifacts | Multi-arch GHCR image with SBOM; Sigstore-signed provenance for wheel, sdist and image; opt-in PyPI trusted publishing |

## Verification

- `pytest`: 199 passed, 1 skipped (IPv6 unavailable on the Windows audit host), 9
  browser tests run separately; coverage gate unchanged (≥ 90 %).
- `node --test`: 23 passed. Playwright (Edge): 9 passed, including HOLD, hotspots and
  the new panels under the strict CSP.
- Fingerprints are validated end to end: a real paramiko client's transmitted KEXINIT is
  captured client-side and its HASSH compared with the server's record; key fingerprints
  are compared with paramiko's own `PKey.fingerprint`.
- `ruff`, `actionlint` 1.7.12 with shellcheck, pre-commit (all hooks), `docker compose
  config` for both Compose files.

## Post-release findings (2.3.1)

The first OpenSSF Scorecard run on `main` (added in 2.3.0) reported:

| # | Sev | Finding | Resolution |
|---|---|---|---|
| 42 | M | Declared lower bounds admitted vulnerable releases: `pip-audit` on `flask==3.0`, `paramiko==3.4`, `requests==2.31` → 10 findings (5 advisories) | Bounds raised to patched releases; CI audits the bounds; consistency tests |
| 43 | L | Docker base image followed a moving tag | Pinned by multi-arch digest |
| 44 | L | CodeQL `py/mixed-returns` in the Compose test helper | Explicit raise |
| 45 | M | **Found by the new Hypothesis suite:** on Python 3.10 a NUL byte in an SSH username or password made `csv.writer` raise, so every `/api/export?format=csv` failed with 500 while the record was buffered (reproduced on CPython 3.10.21) | NUL exported as `\x00`; regression test |

Remaining Scorecard items are process or policy decisions rather than code defects:
pip commands in CI are version- but not hash-pinned, there is no CII Best Practices
badge, changes are merged without a second reviewer (single maintainer), and no fuzzing
service is integrated (property-based tests cover the parsers instead).

## Production finding (2.4.0)

| # | Sev | Finding | Resolution |
|---|---|---|---|
| 46 | H | **The live Vercel demo reconnected continuously.** Browser test against production 2.3.1: Socket.IO long-polls that reached another serverless instance failed with "unknown sid" (HTTP 400): 18 failed requests and 9 reconnects in 30 s, first `LINK LIVE` after 17 s; instances also served different random demo data | `STREAM_MODE=poll` (default of the Vercel entry): REST polling, `POST /api/simulate`, deterministic clock-driven demo schedule with instance-independent ids |

## Supply-chain follow-up (2.4.1)

| # | Sev | Finding | Resolution |
|---|---|---|---|
| 47 | M | 17 installs (CI, release, Dockerfile) pinned versions but not hashes; actionlint was fetched with `bash <(curl …)` | Universal hash-pinned locks, `--require-hashes` everywhere, actionlint from a hash-pinned wheel |
| 48 | M | The first universal dev lock pinned `filelock==4.1.0` for Python 3.10 only (44 OSV advisories; fixed releases need 3.11). pip-audit, which evaluates markers for the running interpreter, could not see it | pip-audit (its only consumer) excluded on 3.10; `tools/audit_locks.py` audits every pin of every marker branch in CI |
| 49 | L | CI parsed a local JSON response with `curl … \| python3 -c`, reported by Scorecard as download-then-run | `jq` |

## Assurance additions (2.4.2)

| Area | Before | After |
|---|---|---|
| Fuzzing | Hypothesis properties only | Atheris coverage-guided fuzzing of HASSH parsing, record normalisation and CSV export in CI (90 s per change); 1.76 M inputs locally without a finding |
| Release signatures | Provenance only in GitHub's attestation store | Signed SLSA provenance attached to each release (`.intoto.jsonl`); provenance for 2.3.0-2.4.1 added from the attestation store |
