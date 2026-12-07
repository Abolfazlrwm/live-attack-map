"""Dependency declarations stay consistent and above known-vulnerable releases."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENT = re.compile(r"^\s*\"?([A-Za-z0-9_.-]+)>=([0-9][0-9.]*)\"?,?\s*$")


def _floors(text: str) -> dict[str, str]:
    floors = {}
    for line in text.splitlines():
        match = REQUIREMENT.match(line.split("#")[0].rstrip())
        if match:
            floors[match.group(1).lower()] = match.group(2)
    return floors


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _pyproject_dependencies() -> dict[str, str]:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    block = re.search(r"^dependencies = \[(.*?)^\]", text, re.S | re.M).group(1)
    return _floors(block)


def test_pyproject_and_requirements_declare_the_same_lower_bounds():
    requirements = _floors((ROOT / "requirements.txt").read_text(encoding="utf-8"))
    for name, floor in _pyproject_dependencies().items():
        assert requirements.get(name) == floor, name


def test_lower_bounds_exclude_known_vulnerable_releases():
    # Regression: flask>=3.0, paramiko>=3.4 and requests>=2.31 admitted releases
    # with published advisories (CVE-2026-27205, CVE-2026-44405, CVE-2024-35195,
    # CVE-2024-47081, CVE-2026-25645). CI also runs pip-audit on these bounds.
    patched = {"flask": "3.1.3", "paramiko": "5.0", "requests": "2.33.0"}
    floors = _floors((ROOT / "requirements.txt").read_text(encoding="utf-8"))
    for name, minimum in patched.items():
        assert _version(floors[name]) >= _version(minimum), name


def test_locked_versions_satisfy_the_lower_bounds():
    locked = {}
    for line in (ROOT / "requirements-lock.txt").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Za-z0-9_.-]+)==([0-9.]+)", line)
        if match:
            locked.setdefault(match.group(1).lower(), match.group(2))
    for name, floor in _floors((ROOT / "requirements.txt").read_text(encoding="utf-8")).items():
        assert _version(locked[name]) >= _version(floor), name
