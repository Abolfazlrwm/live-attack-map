"""HTTP hardening: Content-Security-Policy and related response headers.

The page renders attacker-controlled strings (usernames, passwords, SSH client
banners). They are inserted with ``textContent`` only, and this policy is the
second line of defence: scripts, styles and fonts may come from this origin
only, inline script and style are disallowed, and images are limited to this
origin, ``data:`` URIs and the basemap tile server. Every browser asset is
vendored (see ``tools/vendor_assets.py``), so no third-party CDN is trusted.

The module also provides the two abuse controls the dashboard needs: a token
bucket (global cap on simulated demo launches) and an optional HTTP Basic
authentication gate with per-client lockout after repeated failures.
"""

from __future__ import annotations

import hmac
import re
import threading
import time
from collections import deque
from collections.abc import Callable
from enum import Enum

#: Basemap tile origin used by ``static/js/app.js``.
TILE_ORIGINS = ("https://server.arcgisonline.com",)

#: One CSP source expression: keyword, scheme, or (wildcard) host[:port][/path].
_SOURCE = re.compile(
    r"""^(?:
        '(?:self|none)'
      | \*
      | [a-z][a-z0-9+.\-]*:
      | (?:[a-z][a-z0-9+.\-]*://)?(?:\*\.)?[a-z0-9\-]+(?:\.[a-z0-9\-]+)*(?::(?:\d{1,5}|\*))?(?:/[^\s;,']*)?
    )$""",
    re.IGNORECASE | re.VERBOSE,
)


def parse_frame_ancestors(value: str | None) -> str | None:
    """Validate a ``FRAME_ANCESTORS`` value: space-separated CSP source expressions.

    Returns the normalised value, or ``None`` for an empty value (no
    restriction, the historical default). Anything that could break out of
    the directive (``;``, ``,``, quotes, control characters) is rejected.
    """
    if value is None:
        return None
    tokens = value.split()
    if not tokens:
        return None
    for token in tokens:
        if not _SOURCE.match(token):
            raise ValueError(f"invalid frame-ancestors source {token!r}")
    return " ".join(tokens)


def content_security_policy(
    *, frame_ancestors: str | None = None, tile_origins: tuple[str, ...] = TILE_ORIGINS
) -> str:
    """The dashboard's CSP header value.

    ``tile_origins`` is empty when ``BASEMAP=offline``: the page then makes no
    third-party request of any kind.
    """
    directives = [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        " ".join(["img-src 'self' data:", *tile_origins]),
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ]
    if frame_ancestors:
        directives.append(f"frame-ancestors {frame_ancestors}")
    return "; ".join(directives)


def security_headers(csp: str) -> dict[str, str]:
    """Headers added to every dashboard HTTP response."""
    return {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "Cross-Origin-Opener-Policy": "same-origin",
    }


class TokenBucket:
    """Thread-safe token bucket: ``rate`` tokens per second, bursts of ``capacity``."""

    def __init__(
        self, rate: float, capacity: float, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if rate <= 0 or capacity < 1:
            raise ValueError("rate must be > 0 and capacity >= 1")
        self.rate = rate
        self.capacity = capacity
        self._clock = clock
        self._lock = threading.Lock()
        self._tokens = float(capacity)
        self._updated = clock()

    def consume(self, amount: float = 1.0) -> bool:
        """Take ``amount`` tokens if available; never blocks."""
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._updated)
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
            self._updated = now
            if self._tokens >= amount:
                self._tokens -= amount
                return True
            return False


class AuthVerdict(Enum):
    ALLOWED = "allowed"
    MISSING = "missing"  # no credentials sent yet: challenge, do not count
    DENIED = "denied"  # wrong credentials: challenge and count the failure
    LOCKED = "locked"  # too many recent failures from this client


class BasicAuthGate:
    """Optional HTTP Basic authentication for the dashboard, API and Socket.IO.

    Disabled when no credentials are configured (the historical behaviour).
    Credentials are compared in constant time, both fields always evaluated.
    A client that fails ``max_failures`` times within ``window_seconds`` is
    locked out until its oldest failure leaves the window. Requests without
    credentials are challenged but never counted, so the browser's initial
    unauthenticated request cannot lock anyone out.
    """

    REALM = "Live Attack Map"
    MAX_TRACKED_CLIENTS = 10_000

    def __init__(
        self,
        username: str | None,
        password: str | None,
        *,
        max_failures: int = 10,
        window_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._username = (username or "").encode("utf-8")
        self._password = (password or "").encode("utf-8")
        self.enabled = bool(username and password)
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    @property
    def challenge(self) -> str:
        return f'Basic realm="{self.REALM}", charset="UTF-8"'

    def _recent_failures(self, client: str, now: float) -> deque[float]:
        failures = self._failures.get(client)
        if failures is None:
            return deque()
        while failures and now - failures[0] > self.window_seconds:
            failures.popleft()
        if not failures:
            del self._failures[client]
        return failures

    def retry_after(self, client: str) -> int:
        """Seconds until a locked-out client may try again."""
        with self._lock:
            now = self._clock()
            failures = self._recent_failures(client, now)
            if len(failures) < self.max_failures:
                return 0
            return max(1, int(self.window_seconds - (now - failures[0])) + 1)

    def check(self, username: str | None, password: str | None, client: str) -> AuthVerdict:
        if not self.enabled:
            return AuthVerdict.ALLOWED
        with self._lock:
            now = self._clock()
            if len(self._recent_failures(client, now)) >= self.max_failures:
                return AuthVerdict.LOCKED
        if username is None or password is None:
            return AuthVerdict.MISSING
        user_ok = hmac.compare_digest(username.encode("utf-8"), self._username)
        password_ok = hmac.compare_digest(password.encode("utf-8"), self._password)
        if user_ok and password_ok:
            return AuthVerdict.ALLOWED
        with self._lock:
            now = self._clock()
            if len(self._failures) >= self.MAX_TRACKED_CLIENTS:
                for key in list(self._failures):
                    self._recent_failures(key, now)
            self._failures.setdefault(client, deque()).append(now)
        return AuthVerdict.DENIED
