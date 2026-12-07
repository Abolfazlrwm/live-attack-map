"""Tests for the optional Vercel serverless entry (api/index.py)."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _entry_module():
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    module = importlib.import_module("api.index")
    return importlib.reload(module)  # re-run the module body with the test's env


def test_serverless_entry_exposes_wsgi_without_touching_disk(tmp_path, monkeypatch):
    # Demo history is published from memory on the first request; the entry
    # must never fabricate records in a log file.
    log_path = tmp_path / "attacks.jsonl"
    monkeypatch.setenv("LOG_PATH", str(log_path))
    monkeypatch.setenv("SEED_DEMO", "1")

    entry = _entry_module()

    assert callable(entry.app)
    assert not log_path.exists()


def test_serverless_entry_without_seed_writes_nothing(tmp_path, monkeypatch):
    log_path = tmp_path / "attacks.jsonl"
    monkeypatch.setenv("LOG_PATH", str(log_path))
    monkeypatch.setenv("SEED_DEMO", "")

    entry = _entry_module()

    assert callable(entry.app)
    assert not log_path.exists()


def test_serverless_entry_defaults_log_path_to_tmp(monkeypatch):
    monkeypatch.delenv("LOG_PATH", raising=False)
    _entry_module()
    assert Path(sys.modules["api.index"].os.environ["LOG_PATH"]).as_posix() == "/tmp/attacks.jsonl"


def test_serverless_entry_defaults_to_the_stateless_poll_stream(monkeypatch):
    # Regression: on Vercel, Socket.IO polls reaching another instance failed
    # with "unknown sid" (HTTP 400) and the dashboard kept reconnecting.
    monkeypatch.delenv("STREAM_MODE", raising=False)
    _entry_module()
    assert sys.modules["api.index"].os.environ["STREAM_MODE"] == "poll"
