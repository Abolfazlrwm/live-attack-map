"""Deployment configuration guards (what leaves the machine on `vercel deploy`)."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _rules() -> list[str]:
    text = (REPO_ROOT / ".vercelignore").read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def test_vercel_uploads_only_an_allow_list():
    # The CLI does not read .gitignore: without this file a deploy from a working
    # checkout uploads data/ (the honeypot's SSH host key), logs/ and .env.
    rules = _rules()
    assert rules[0] == "/*", "everything must be excluded first"
    included = {rule[1:] for rule in rules if rule.startswith("!")}
    assert included == {"/api", "/dashboard", "/requirements.txt", "/vercel.json"}
    for sensitive in ("/data", "/logs", "/.env", "/.venv", "/tests"):
        assert sensitive not in included


def test_the_allow_list_covers_everything_the_function_imports():
    config = json.loads((REPO_ROOT / "vercel.json").read_text(encoding="utf-8"))
    entry = config["builds"][0]["src"]
    assert entry == "api/index.py"
    source = (REPO_ROOT / entry).read_text(encoding="utf-8")
    assert "from dashboard.app import app" in source
    # Templates and static assets ship inside the allow-listed dashboard package.
    assert (REPO_ROOT / "dashboard" / "templates" / "index.html").is_file()
    assert (REPO_ROOT / "dashboard" / "static" / "vendor" / "MANIFEST.json").is_file()
