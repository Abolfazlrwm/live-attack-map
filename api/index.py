"""Serverless entry point for Vercel (dashboard demo only).

The SSH honeypot needs a raw TCP listener and a persistent log file, which
serverless platforms cannot provide. This entry therefore serves the dashboard
in demo mode instead: with ``SEED_DEMO`` set, every cold instance publishes a
fresh batch of synthetic attacks from memory on its first request and streams
them over Socket.IO long-polling (Vercel has no WebSocket support). Nothing is
written to disk.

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

# SocketIO(app) installed a Socket.IO middleware on ``app.wsgi_app``, so this
# Flask app serves the ``/socket.io`` handshake and every REST route itself.
from dashboard.app import app  # noqa: E402, F401  (WSGI entry point, imported after env setup)
