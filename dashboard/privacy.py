"""Redaction of sensitive fields before records leave the server.

Honeypot logs hold submitted passwords in plaintext, and some of them are real
credentials leaked elsewhere and replayed by bots. Source addresses are
personal data in many jurisdictions. A public dashboard can therefore choose
how much it reveals:

* ``CREDENTIAL_DISPLAY=full`` (default): passwords as captured;
* ``masked``: first and last character only (``P******d``);
* ``hidden``: passwords are never sent to browsers or API clients;
* ``MASK_SOURCE_IPS=1``: source addresses are reduced to their /24 (IPv4) or
  /48 (IPv6) network.

Redaction happens once, server-side, when an event is published: the live
stream, history replay, REST API and exports all carry the redacted view.
Aggregates are computed from the raw values (so counts stay exact), and only
their displayed keys are masked. The log file on disk is never modified.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass

CREDENTIAL_MODES = ("full", "masked", "hidden")
MASK_CHAR = "*"


def mask_secret(value: str) -> str:
    """Keep the first character (and the last for six or more); mask the rest."""
    length = len(value)
    if length == 0:
        return ""
    if length <= 2:
        return MASK_CHAR * length
    if length <= 5:
        return value[0] + MASK_CHAR * (length - 1)
    return value[0] + MASK_CHAR * (length - 2) + value[-1]


def mask_ip(value: str) -> str:
    """Reduce an address to its /24 (IPv4) or /48 (IPv6) network."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return value
    prefix = 24 if address.version == 4 else 48
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


@dataclass(frozen=True)
class PrivacyPolicy:
    credentials: str = "full"
    mask_ips: bool = False

    def __post_init__(self) -> None:
        if self.credentials not in CREDENTIAL_MODES:
            raise ValueError(f"credentials must be one of {CREDENTIAL_MODES}")

    @property
    def redacts(self) -> bool:
        return self.credentials != "full" or self.mask_ips

    def apply(self, record: dict) -> dict:
        """Return the record as it may be shown publicly (a copy when changed)."""
        if not self.redacts:
            return record
        public = dict(record)
        if "password" in public:
            if self.credentials == "hidden":
                del public["password"]
            elif self.credentials == "masked":
                public["password"] = mask_secret(str(public["password"]))
        if self.mask_ips and public.get("src_ip"):
            public["src_ip"] = mask_ip(str(public["src_ip"]))
        return public

    def password_label(self) -> Callable[[str], str] | None:
        """How aggregated password keys are displayed (``None`` = omit them)."""
        if self.credentials == "hidden":
            return None
        if self.credentials == "masked":
            return mask_secret
        return str
