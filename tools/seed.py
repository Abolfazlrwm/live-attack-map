"""Write demo attack events to a JSONL file (wrapper around :mod:`dashboard.demo`).

Kept so existing commands and imports keep working; the generator itself lives
in the installable ``dashboard`` package.

Usage:
    python tools/seed.py --count 50 --spread 30
"""

from __future__ import annotations

import sys
from pathlib import Path

if not __package__:
    # Executed as ``python tools/seed.py``: make the repository root importable.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dashboard.demo import (
    CITIES,
    DEFAULT_LOG,
    PASSWORDS,
    USERNAMES,
    generate_history,
    main,
    make_attack,
    random_ip,
    seed_attacks,
)

__all__ = [
    "CITIES",
    "DEFAULT_LOG",
    "PASSWORDS",
    "USERNAMES",
    "generate_history",
    "main",
    "make_attack",
    "random_ip",
    "seed_attacks",
]

if __name__ == "__main__":
    main()
