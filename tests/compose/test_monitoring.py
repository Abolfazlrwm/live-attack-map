"""Compose contracts; opt-in runtime smoke in a disposable, isolated project.

For the runtime test, first build `live-attack-map:ci` and set LAM_MONITORING_INTEGRATION=1.
Never point this test at a running deployment or its logs, secrets or volumes.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
BASE = "docker-compose.yml"
MONITOR = "docker-compose.monitoring.yml"


@unittest.skipUnless(shutil.which("docker"), "Docker Compose CLI required")
class ComposeTests(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / ".pytest_cache"
        scratch.mkdir(exist_ok=True)
        self.work = Path(self.enter_tempdir(scratch))
        shutil.copy(ROOT / BASE, self.work / BASE)
        shutil.copy(ROOT / MONITOR, self.work / MONITOR)
        shutil.copytree(ROOT / "monitoring", self.work / "monitoring")
        self.project = "lam-smoke-" + secrets.token_hex(6)
        self.files = [BASE, MONITOR]
        self.env = dict(os.environ)
        for key in (
            "GRAFANA_PASSWORD_FILE",
            "SEED_DEMO",
            "HONEYPOT_BIND_IP",
            "MASK_SOURCE_IPS",
            "CREDENTIAL_DISPLAY",
            "DASHBOARD_USERNAME",
            "DASHBOARD_PASSWORD",
            "COMPOSE_ENV_FILES",
        ):
            self.env.pop(key, None)
        self.env["COMPOSE_DISABLE_ENV_FILE"] = "1"

    def enter_tempdir(self, parent):
        directory = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(directory.cleanup)
        return directory.name

    def compose(self, *args, check=True):
        command = ["docker", "compose", "-p", self.project]
        for file in self.files:
            command += ["-f", file]
        return subprocess.run(
            command + list(args),
            cwd=self.work,
            env=self.env,
            check=check,
            capture_output=True,
            text=True,
            timeout=240,
        )

    def configured_secret(self):
        value = secrets.token_urlsafe(32)
        path = self.work / "admin-secret"
        path.write_text(value, encoding="utf-8")
        # Inside a private disposable directory; readable by Grafana's container UID.
        path.chmod(0o444)
        self.env["GRAFANA_PASSWORD_FILE"] = str(path)
        return value

    def test_deployment_contract(self):
        missing = self.compose("config", "--quiet", check=False)
        assert missing.returncode != 0
        assert "GRAFANA_PASSWORD_FILE" in missing.stderr
        password = self.configured_secret()
        resolved = self.compose("config", "--format", "json").stdout
        assert password not in resolved
        assert "docker.sock" not in resolved
        services = json.loads(resolved)["services"]
        for service in ("loki", "node-exporter", "alloy"):
            assert not services[service].get("ports")
        for service in ("honeypot", "dashboard", "grafana", "prometheus"):
            assert [p["host_ip"] for p in services[service]["ports"]] == ["127.0.0.1"]
        env = services["dashboard"]["environment"]
        assert env["CREDENTIAL_DISPLAY"] == "hidden"
        assert env["MASK_SOURCE_IPS"] == "1"
        assert services["dashboard"]["volumes"][0]["read_only"]

    @unittest.skipUnless(os.getenv("LAM_MONITORING_INTEGRATION") == "1", "opt-in container smoke")
    def test_private_pipeline_and_grafana_dashboard(self):
        password = self.configured_secret()
        self.files.append("test.yml")
        (self.work / "test.yml").write_text(
            """services:
  honeypot:
    image: live-attack-map:ci
    ports: !override []
  dashboard:
    image: live-attack-map:ci
    ports: !override []
  prometheus:
    ports: !override []
  grafana:
    ports: !override ["127.0.0.1::3000"]
""",
            encoding="utf-8",
        )
        logs = self.work / "logs"
        logs.mkdir()
        log = logs / "attacks.jsonl"
        # Deliberately no log file yet: on a fresh install it only appears after the
        # collector has started. A static Alloy target missing at start-up is skipped
        # for good, so this reproduces that failure if file discovery regresses.
        self.addCleanup(self.compose, "down", "--volumes", "--timeout", "5")
        self.compose(
            "up",
            "--no-build",
            "--no-deps",
            "-d",
            "dashboard",
            "alloy",
            "grafana",
            "loki",
            "prometheus",
            "node-exporter",
        )
        address = self.compose("port", "grafana", "3000").stdout.strip()
        assert address.startswith("127.0.0.1:")
        token = base64.b64encode(f"admin:{password}".encode()).decode()

        def get(path):
            req = Request(f"http://{address}{path}", headers={"Authorization": f"Basic {token}"})
            with urlopen(req, timeout=5) as response:  # noqa: S310 - test loopback port
                return json.load(response)

        def eventually(operation, description):
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline:
                try:
                    value = operation()
                    if value:
                        return value
                except (URLError, TimeoutError, ConnectionError):
                    pass  # the service may still be starting
                time.sleep(2)
            raise self.failureException(f"timed out waiting for {description}")

        dashboard = eventually(
            lambda: get("/api/dashboards/uid/lam-sensor-health"), "provisioned panels"
        )
        assert len(dashboard["dashboard"]["panels"]) == 5
        prom_uid = get("/api/datasources/name/Prometheus")["uid"]
        prom = f"/api/datasources/proxy/uid/{prom_uid}/api/v1/query?"
        expr = 'up{job="live-attack-map"}'
        eventually(
            lambda: any(
                row["value"][1] == "1"
                for row in get(prom + urlencode({"query": expr}))["data"]["result"]
            ),
            "real dashboard scrape",
        )
        loki = get("/api/datasources/name/Loki")["uid"]
        query = urlencode({"query": '{job="honeypot"}', "limit": 200})
        path = f"/api/datasources/proxy/uid/{loki}/loki/api/v1/query_range?{query}"
        canary = "private-fixture-" + secrets.token_hex(8)

        def observe():
            with log.open("a", encoding="utf-8") as output:
                output.write(json.dumps({"password": canary, "other_field": canary}) + "\n")
                output.write(f"not json: {canary}\n")
            result = get(path)["data"]["result"]
            assert canary not in json.dumps(result)
            lines = [line for stream in result for _, line in stream["values"]]
            if len(lines) >= 2:
                assert set(lines) == {"Honeypot log entry observed"}
                return True
            return False

        eventually(observe, "sanitized Loki markers from actual file appends")


if __name__ == "__main__":
    unittest.main()
