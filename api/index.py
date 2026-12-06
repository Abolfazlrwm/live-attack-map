"""Serverless entry point for Vercel (dashboard demo only).

The SSH honeypot needs a raw TCP listener and a persistent log file, which
serverless platforms cannot provide. This entry therefore serves the dashboard
in demo mode instead: every cold instance seeds a fresh set of demo attacks
into the writable ``/tmp`` directory and streams them over Socket.IO
long-polling (Vercel has no WebSocket support).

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
# read once at import time, so the writable path must be set first.
os.environ.setdefault("LOG_PATH", "/tmp/attacks.jsonl")  # noqa: S108 - per-instance sandbox


def _seed_demo_log() -> None:
    """Seed one fresh demo log per cold instance, exactly like ``main()`` does."""
    if os.getenv("SEED_DEMO", "").lower() not in {"1", "true", "yes"}:
        return
    log_path = Path(os.environ["LOG_PATH"])
    if log_path.exists():
        return
    from tools.seed import seed_attacks

    count = int(os.getenv("SEED_COUNT", "60"))
    spread = int(os.getenv("SEED_SPREAD", "30"))
    seed_attacks(count=count, log_path=log_path, spread_minutes=spread)
    print(f"[vercel-entry] seeded {count} demo attacks -> {log_path}", flush=True)


_seed_demo_log()

# SocketIO(app) installed a Socket.IO middleware on ``app.wsgi_app``, so this
# Flask app serves the ``/socket.io`` handshake and every REST route itself.
from dashboard.app import app  # noqa: E402, F401  (WSGI entry point, imported after env setup)
