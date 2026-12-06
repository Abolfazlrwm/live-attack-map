# Security Policy

Live Attack Map is a defensive security tool: a honeypot that faces hostile traffic
and a dashboard that displays it. We take reports about both seriously.

## Supported versions

| Version | Supported |
|---|---|
| 2.2.x | ✅ |
| < 2.2 | ❌ — please upgrade |

## Reporting a vulnerability

Please report privately through
[GitHub Security Advisories](https://github.com/Abolfazlrwm/live-attack-map/security/advisories/new)
rather than a public issue. Include the affected version, configuration, reproduction
steps and impact. We aim to acknowledge reports within 7 days and to agree on a
disclosure date once a fix is available.

In scope, for example:

- any way for SSH traffic to obtain a shell, execute commands, open channels or make the
  honeypot send outbound traffic;
- script injection or CSP bypass in the dashboard (attacker-controlled usernames,
  passwords and client banners are displayed);
- bypassing dashboard authentication, the login lockout or credential/address redaction;
- denial of service against the honeypot or dashboard beyond its documented limits.

Out of scope: the honeypot recording credentials (its purpose), and findings that need
an attacker who already controls the host or the attack log file.

## Hardening summary

- The honeypot only completes the SSH handshake and records password attempts; channel
  requests are refused, attempts per connection and connections per source are capped.
- The dashboard serves every asset itself under a strict Content-Security-Policy and
  inserts attacker-controlled text with `textContent` only.
- Optional HTTP Basic authentication protects the page, API, export, metrics and
  Socket.IO; `CREDENTIAL_DISPLAY` and `MASK_SOURCE_IPS` redact before data leaves the
  server; `GEO_PROVIDER=maxmind|none` keeps attacker addresses on the host.
- Dependencies are locked, audited with pip-audit in CI and updated by Dependabot;
  CodeQL analyses every change.

Deployment guidance: [docs/OPERATIONS.md](docs/OPERATIONS.md).
