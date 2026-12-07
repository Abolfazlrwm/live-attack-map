"""Environment parsing and validation (dashboard.config)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from dashboard.config import ConfigError, Settings, demo_mode_enabled

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_defaults_match_the_documented_values():
    settings = Settings.from_env({})
    assert settings.port == 8080
    assert settings.log_path == Path("logs/attacks.jsonl")
    assert settings.max_recent == 500
    assert (settings.target_lat, settings.target_lon) == (35.6892, 51.3890)
    assert settings.target_label == "Honeypot"
    assert settings.cors_allowed_origins == ()
    assert settings.secret_key is None
    assert settings.log_level == "INFO"


def test_values_are_parsed_and_trimmed():
    settings = Settings.from_env(
        {
            "PORT": " 9000 ",
            "TARGET_LAT": "48.8566",
            "TARGET_LON": "-2.35",
            "CORS_ALLOWED_ORIGINS": "https://a.example, ,https://b.example",
            "LOG_LEVEL": "debug",
            "SEED_DRIP_SECONDS": "2.5",
        }
    )
    assert settings.port == 9000
    assert (settings.target_lat, settings.target_lon) == (48.8566, -2.35)
    assert settings.cors_allowed_origins == ("https://a.example", "https://b.example")
    assert settings.log_level == "DEBUG"
    assert settings.seed_drip_seconds == 2.5


def test_blank_values_fall_back_to_defaults():
    settings = Settings.from_env({"PORT": "", "MAX_RECENT": "   ", "SECRET_KEY": " "})
    assert settings.port == 8080
    assert settings.max_recent == 500
    assert settings.secret_key is None


def test_documented_clamping_is_preserved():
    assert Settings.from_env({"MAX_RECENT": "10"}).max_recent == 50
    assert Settings.from_env({"MAX_RECENT": "999999"}).max_recent == 5000
    assert Settings.from_env({"SEED_DRIP_SECONDS": "0.01"}).seed_drip_seconds == 0.5


@pytest.mark.parametrize(
    ("name", "value", "fragment"),
    [
        ("MAX_RECENT", "lots", "MAX_RECENT must be an integer"),
        ("PORT", "0", "PORT must be >= 1"),
        ("PORT", "70000", "PORT must be <= 65535"),
        ("TARGET_LAT", "91", "TARGET_LAT must be <= 90"),
        ("TARGET_LON", "east", "TARGET_LON must be a number"),
        ("TARGET_LON", "nan", "TARGET_LON must be a finite number"),
        ("SEED_COUNT", "-1", "SEED_COUNT must be >= 0"),
        ("LOG_LEVEL", "LOUD", "LOG_LEVEL must be one of"),
    ],
)
def test_invalid_values_name_the_variable(name, value, fragment):
    with pytest.raises(ConfigError, match=fragment):
        Settings.from_env({name: value})


def test_demo_mode_flag_parsing():
    assert demo_mode_enabled({"SEED_DEMO": "1"})
    assert demo_mode_enabled({"SEED_DEMO": " Yes "})
    assert demo_mode_enabled({"SEED_DEMO": "on"})
    assert not demo_mode_enabled({"SEED_DEMO": "0"})
    assert not demo_mode_enabled({"SEED_DEMO": "maybe"})  # typos never inject demo data
    assert not demo_mode_enabled({})


def test_dashboard_refuses_to_start_with_a_bad_value():
    # Regression: MAX_RECENT=lots used to die with a bare int() ValueError.
    env = {**os.environ, "MAX_RECENT": "lots"}
    result = subprocess.run(
        [sys.executable, "-c", "import dashboard.app"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode != 0
    assert "ConfigError: MAX_RECENT must be an integer, got 'lots'" in result.stderr


def test_stream_mode_is_validated():
    assert Settings.from_env({}).stream_mode == "socketio"
    assert Settings.from_env({"STREAM_MODE": "POLL"}).stream_mode == "poll"
    with pytest.raises(ConfigError, match="STREAM_MODE"):
        Settings.from_env({"STREAM_MODE": "carrier-pigeon"})
