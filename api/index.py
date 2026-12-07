"""Serverless entry point for Vercel (dashboard demo only).

The SSH honeypot needs a raw TCP listener and a persistent log file, which
serverless platforms cannot provide. This entry therefore serves the dashboard
in demo mode instead. Nothing is written to disk.

Vercel runs several instances at once and routes each request to any of them,
so a Socket.IO session (which lives in one process) breaks as soon as a poll
reaches another instance. The entry therefore defaults to ``STREAM_MODE=poll``:
browsers poll the REST API, and with ``SEED_DEMO`` set every instance publishes
the same clock-driven demo schedule, so any instance gives the same answer.

Deploy:

    vercel link
    vercel env add SEED_DEMO production   # enter "true"
    vercel deploy --prod
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

# Serverless filesystems are read-only outside ``/tmp`` and ``LOG_PATH`` is
# read once at import time, so the only writable location is set first.
os.environ.setdefault("LOG_PATH", "/tmp/attacks.jsonl")  # noqa: S108 - per-instance sandbox
# Stateless streaming: no request may depend on reaching the same instance.
os.environ.setdefault("STREAM_MODE", "poll")

# The Flask app serves every REST route (and, unused here, the Socket.IO middleware).
from dashboard.app import app  # noqa: E402, F401  (WSGI entry point, imported after env setup)
