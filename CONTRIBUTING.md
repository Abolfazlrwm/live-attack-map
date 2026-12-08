# Contributing

Thanks for your interest! Bug reports, fixes and features that fit the project are all
welcome. For anything larger than a small fix, please open an issue first.

## Development setup

```bash
git clone https://github.com/Abolfazlrwm/live-attack-map.git && cd live-attack-map
python -m venv .venv && source .venv/bin/activate     # Windows: .\.venv\Scripts\Activate.ps1
make install-dev                               # hash-pinned runtime + tools, then the package
pip install pre-commit && pre-commit install   # ruff and hygiene checks on every commit
```

Node.js 22+ runs the client unit tests; Playwright (already in the dev lock) runs the
browser tests after `python -m playwright install chromium`.

## Before you open a pull request

```bash
make lint        # ruff check + ruff format --check
make coverage    # pytest, must stay >= 90% (CI enforces it)
make test-js     # node --test tests/js/*.test.mjs
make test-e2e    # Playwright: strict-CSP run, auth, offline mode, export
```

CI runs the same checks on Python 3.10–3.15, plus actionlint, pip-audit, a wheel install
check, Docker smoke tests of both services, a Compose monitoring integration test and
CodeQL.

## Guidelines

- **Tests first for bugs.** Reproduce the problem in a test that fails on `main`, then fix it.
- **Parsers get properties.** Code that reads untrusted input also gets a Hypothesis
  property in `tests/test_properties.py` (it must never raise and its output must stay
  bounded) and a target in `fuzz/fuzz_untrusted_input.py`, which CI fuzzes with Atheris.
- **Untrusted input everywhere.** Usernames, passwords, client banners and anything read
  from the attack log are attacker-controlled. Insert text in the browser with
  `textContent` only (a test rejects `innerHTML` and similar sinks), and never log
  client-controlled values unsanitised.
- **No inline script or style.** The page runs under `script-src 'self'; style-src 'self'`.
  Put code in `dashboard/static/js` and styles in `dashboard/static/css`; keep pure logic
  in `core.js` so it can be unit-tested.
- **Third-party browser code** comes only through `tools/vendor_assets.py` (pinned
  version, verified integrity, recorded in `MANIFEST.json`), never from a CDN.
- **Configuration** goes through `dashboard/config.py` with validation and a clear error
  message, and is documented in the README table.
- **Safety boundary.** The honeypot must never open a shell, forward a channel, run a
  command or make outbound requests on an attacker's behalf, and must never accept a
  password or key.
- **Workflows.** Pin new actions to a full commit SHA with the version in a comment, give
  each job only the permissions it needs, and keep `actionlint` clean.
- **Dependencies.** Add runtime dependencies to `requirements.txt` (range) and tools to
  `requirements-dev.in`, then run `make lock` (uv) to regenerate the hash-pinned
  `requirements-lock.txt` and `requirements-dev-lock.txt`. Every install in CI, the
  Docker image and the release uses `--require-hashes`. Explain why the dependency is
  needed.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/): `fix(geo): ...`,
  `feat(honeypot): ...`, `docs: ...`, `test: ...`, `build: ...`, `security: ...`.
- Keep each commit focused and explain *why* in the body.
- Update `CHANGELOG.md` under **Unreleased** for user-visible changes.
- Include a screenshot when the UI changes.

For an independent security or release review, start with the [evidence worksheet](docs/OPENSSF.md).
Record what you verified in the PR, including the commit and any limitations. Independent
approval must come from another reviewer; an automated check or self-merge is not a substitute.

## Releases (maintainers)

1. Move the **Unreleased** entries into a new `## [X.Y.Z] - YYYY-MM-DD` section.
2. Bump `__version__` in `dashboard/__init__.py`.
3. Tag `vX.Y.Z` on `main` and push the tag. The release workflow checks that the tag
   matches the version, runs the tests, builds and smoke-tests the wheel, attests its
   provenance, publishes the GitHub release with the changelog section as notes, and
   pushes the multi-arch image to GHCR.
   The Vercel demo needs no step: merging to `main` deploys it automatically.
4. Optional PyPI publishing: add a trusted publisher on PyPI for this repository
   (workflow `release.yml`, environment `pypi`) and set the repository variable
   `PYPI_PUBLISH=true`. No token is stored.
