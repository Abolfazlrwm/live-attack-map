"""HTTP hardening: Content-Security-Policy and related response headers.

The page renders attacker-controlled strings (usernames, passwords, SSH client
banners). They are inserted with ``textContent`` only, and this policy is the
second line of defence: scripts, styles and fonts may come from this origin
only, inline script and style are disallowed, and images are limited to this
origin, ``data:`` URIs and the basemap tile server. Every browser asset is
vendored (see ``tools/vendor_assets.py``), so no third-party CDN is trusted.
"""

from __future__ import annotations

import re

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


def content_security_policy(*, frame_ancestors: str | None = None) -> str:
    """The dashboard's CSP header value."""
    directives = [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data: " + " ".join(TILE_ORIGINS),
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
