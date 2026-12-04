"""Tests for the optional Vercel serverless entry (api/index.py)."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _entry_module():
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    return importlib.import_module("api.index")


def test_serverless_entry_seeds_demo_and_exposes_wsgi(tmp_path, monkeypatch):
    log_path = tmp_path / "attacks.jsonl"
    monkeypatch.setenv("LOG_PATH", str(log_path))
    monkeypatch.setenv("SEED_DEMO", "1")
    monkeypatch.delenv("SEED_COUNT", raising=False)

    entry = _entry_module()

    assert callable(entry.app)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 60
    record = json.loads(lines[0])
    assert record["demo"] is True


def test_serverless_entry_without_seed_writes_nothing(tmp_path, monkeypatch):
    log_path = tmp_path / "attacks.jsonl"
    monkeypatch.setenv("LOG_PATH", str(log_path))
    monkeypatch.setenv("SEED_DEMO", "")

    entry = _entry_module()
    entry = importlib.reload(entry)  # re-run the module with the new env

    assert callable(entry.app)
    assert not log_path.exists()
