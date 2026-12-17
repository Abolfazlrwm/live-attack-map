# Security Policy

Live Attack Map is a defensive security tool: a honeypot that faces hostile traffic
and a dashboard that displays it. We take reports about both seriously.

## Supported versions

| Version | Supported |
|---|---|
| 2.4.x | ✅ |
| 2.3.x | security fixes only |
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

- The honeypot only completes the SSH handshake and records password and public-key
  attempts (every one is rejected); channel requests are refused, attempts per connection
  and connections per source are capped.
- The dashboard serves every asset itself under a strict Content-Security-Policy and
  inserts attacker-controlled text with `textContent` only.
- Optional HTTP Basic authentication protects the page, API, export, metrics and
  Socket.IO; `CREDENTIAL_DISPLAY` and `MASK_SOURCE_IPS` redact before data leaves the
  server; `GEO_PROVIDER=maxmind|none` keeps attacker addresses on the host.
- Dependencies are locked, audited with pip-audit in CI and updated by Dependabot;
  CodeQL analyses every change; GitHub Actions are pinned to commit SHAs and an OpenSSF
  Scorecard workflow tracks supply-chain posture.

## Verifying a release

From 2.3.0, release artifacts carry signed [build provenance](https://slsa.dev/).
Checking only the repository does not require a particular workflow or release tag.
To check v2.4.2, run the following in Bash with an authenticated GitHub CLI, in a new
empty directory. The expected source commit below is pinned rather than inferred from
the downloaded file. For another release, substitute its tag and a commit you trust.

```bash
repo=Abolfazlrwm/live-attack-map
tag=v2.4.2
commit=135997ebda71a61098189b4513c74d92b310aa3e
bundle="live-attack-map-$tag.intoto.jsonl"
policy=(--repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml"
        --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners)
gh release download "$tag" --repo "$repo" --pattern '*.whl' --pattern '*.tar.gz' --pattern "$bundle"
gh attestation verify "live_attack_map-${tag#v}-py3-none-any.whl" --bundle "$bundle" "${policy[@]}"
gh attestation verify "live_attack_map-${tag#v}.tar.gz" --bundle "$bundle" "${policy[@]}"
gh attestation verify "oci://ghcr.io/abolfazlrwm/live-attack-map:${tag#v}" "${policy[@]}"
```

All three commands must succeed. This verifies the artifacts' digests against a signed
statement with the expected repository, signer, source ref and commit. It does not
certify the code as vulnerability-free or prove a bit-for-bit rebuild. If the verifier
cannot initialize its trust root, verification is **inconclusive**, not a pass.
The [read-only verification workflow](.github/workflows/verify-release.yml) performs
these checks on published artifacts without installing them; its manual run resolves the
requested tag against GitHub at verification time.

## Testing untrusted input

Every parser that sees attacker-controlled data (the client KEXINIT, log records, CSV
cells) has Hypothesis property tests and an Atheris fuzz target
(`fuzz/fuzz_untrusted_input.py`) that CI runs on every change.

Deployment guidance: [docs/OPERATIONS.md](docs/OPERATIONS.md).
