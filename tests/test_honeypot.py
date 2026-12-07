from __future__ import annotations

import hashlib
import json
import logging
import socket
import threading
import time
from pathlib import Path

import paramiko
import pytest

from honeypot.server import (
    BANNER,
    KEXINIT_LISTS,
    AttackLog,
    ConnectionLimiter,
    FakeSSHServer,
    build_parser,
    configure_logging,
    create_listener,
    ensure_host_key,
    hassh,
    key_fingerprint,
    log_attack,
    normalize_ip,
    serve,
)


def test_log_attack_writes_json_line(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    record = {"src_ip": "1.2.3.4", "username": "root", "password": "toor"}
    log_attack(log_path, record)
    lines = log_path.read_text().strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["username"] == "root"


def test_concurrent_connection_limit():
    limiter = ConnectionLimiter(2)
    assert limiter.acquire()
    assert limiter.acquire()
    assert not limiter.acquire()
    limiter.release()
    assert limiter.acquire()
    limiter.release()
    limiter.release()


def test_per_ip_limit_keeps_slots_for_other_sources():
    limiter = ConnectionLimiter(10, per_ip=2)
    assert limiter.acquire("198.51.100.1")
    assert limiter.acquire("198.51.100.1")
    assert not limiter.acquire("198.51.100.1")  # one scanner cannot hog the server
    assert limiter.acquire("203.0.113.9")
    limiter.release("198.51.100.1")
    assert limiter.active("198.51.100.1") == 1
    assert limiter.acquire("198.51.100.1")
    for ip in ("198.51.100.1", "198.51.100.1", "203.0.113.9"):
        limiter.release(ip)
    assert limiter.active("198.51.100.1") == 0
    # A refused per-IP acquire must not leak a global slot.
    for _ in range(10):
        assert limiter.acquire(f"192.0.2.{_}")


def test_attempt_count_is_capped(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    server = FakeSSHServer(log_path, "8.8.8.8", 2222, max_attempts=3)
    for _ in range(5):
        assert server.check_auth_password("root", "toor") == paramiko.AUTH_FAILED
    assert len(log_path.read_text().strip().splitlines()) == 3
    assert server.attempts == 3


def test_truncates_oversized_credentials(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    server = FakeSSHServer(log_path, "8.8.8.8", 2222)
    server.check_auth_password("u" * 1000, "p" * 5000)
    record = json.loads(log_path.read_text().strip())
    assert len(record["username"]) == 256
    assert len(record["password"]) == 1024


def test_channel_requests_are_denied():
    server = FakeSSHServer(Path("unused.jsonl"), "8.8.8.8", 2222)
    assert server.check_channel_request("session", 0) != 0
    # Offered like a stock OpenSSH server, so bots also reveal their keys.
    assert server.get_allowed_auths("root") == "publickey,password"


def test_non_utf8_password_bytes_are_logged_verbatim(tmp_path):
    # Regression: paramiko passes undecodable passwords as bytes and the log
    # used to contain the Python repr "b'\\xffpass'".
    log_path = tmp_path / "attacks.jsonl"
    server = FakeSSHServer(log_path, "8.8.8.8", 2222)
    server.check_auth_password("root", b"\xffpass\xe9")
    record = json.loads(log_path.read_text(encoding="utf-8"))
    assert record["password"] == "\\xffpass\\xe9"


def test_valid_utf8_passwords_are_unchanged(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    server = FakeSSHServer(log_path, "8.8.8.8", 2222)
    server.check_auth_password("админ", "pässwörd")
    record = json.loads(log_path.read_text(encoding="utf-8"))
    assert (record["username"], record["password"]) == ("админ", "pässwörd")


def test_normalize_ip_unwraps_ipv4_mapped_addresses():
    assert normalize_ip("::ffff:203.0.113.7") == "203.0.113.7"
    assert normalize_ip("2001:db8::1") == "2001:db8::1"
    assert normalize_ip("203.0.113.7") == "203.0.113.7"
    assert normalize_ip("not-an-ip") == "not-an-ip"


def test_log_rotation_keeps_a_bounded_number_of_backups(tmp_path):
    path = tmp_path / "attacks.jsonl"
    log = AttackLog(path, max_bytes=200, backups=2)
    for index in range(40):
        log.write({"n": index, "pad": "x" * 20})
    assert path.stat().st_size <= 200
    assert (tmp_path / "attacks.jsonl.1").exists()
    assert (tmp_path / "attacks.jsonl.2").exists()
    assert not (tmp_path / "attacks.jsonl.3").exists()  # retention enforced
    newest = [json.loads(line)["n"] for line in path.read_text().splitlines()]
    previous = [
        json.loads(line)["n"] for line in (tmp_path / "attacks.jsonl.1").read_text().splitlines()
    ]
    assert newest[-1] == 39
    assert previous[-1] + 1 == newest[0]  # no record lost between files


def test_rotation_is_off_by_default(tmp_path):
    path = tmp_path / "attacks.jsonl"
    log = AttackLog(path)
    for index in range(100):
        log.write({"n": index})
    assert len(path.read_text().splitlines()) == 100
    assert not (tmp_path / "attacks.jsonl.1").exists()


def test_rotation_requires_a_backup():
    with pytest.raises(ValueError, match="backup"):
        AttackLog(Path("x.jsonl"), max_bytes=10, backups=0)


def test_log_exists_from_start_up_without_losing_content(tmp_path):
    # Collectors (Alloy) and the dashboard tailer must see the file before the
    # first attack; re-creating it must never truncate collected records.
    path = tmp_path / "nested" / "attacks.jsonl"
    log = AttackLog(path)
    log.ensure_exists()
    assert path.read_bytes() == b""
    log.write({"n": 1})
    log.ensure_exists()
    assert [json.loads(line)["n"] for line in path.read_text().splitlines()] == [1]


def test_ipv6_listener_when_available():
    if not socket.has_ipv6:
        pytest.skip("no IPv6 support")
    try:
        listener = create_listener("::1", 0)
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    else:
        with listener:
            assert listener.family == socket.AF_INET6


@pytest.fixture(scope="module")
def host_key(tmp_path_factory):
    return ensure_host_key(tmp_path_factory.mktemp("keys") / "ssh_host_rsa_key")


@pytest.fixture
def honeypot(tmp_path, host_key):
    attack_log = AttackLog(tmp_path / "attacks.jsonl")
    listener = create_listener("127.0.0.1", 0)
    stop = threading.Event()
    thread = threading.Thread(
        target=serve,
        kwargs={
            "listener": listener,
            "host_key": host_key,
            "attack_log": attack_log,
            "limiter": ConnectionLimiter(5, per_ip=5),
            "timeout": 5.0,
            "stop": stop,
        },
        daemon=True,
    )
    thread.start()
    yield listener.getsockname()[1], attack_log.path
    stop.set()
    thread.join(timeout=5)
    listener.close()
    assert not thread.is_alive(), "serve() must stop when asked"


def _wait_for_lines(path: Path, count: int, timeout: float = 10.0) -> list[dict]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            lines = path.read_text(encoding="utf-8").splitlines()
            if len(lines) >= count:
                return [json.loads(line) for line in lines]
        time.sleep(0.05)
    raise AssertionError(f"expected {count} log lines in {path}")


def test_real_ssh_client_attempts_are_recorded(honeypot):
    port, log_path = honeypot
    transport = paramiko.Transport(("127.0.0.1", port))
    try:
        transport.start_client(timeout=10)
        assert transport.remote_version == BANNER
        with pytest.raises(paramiko.AuthenticationException):
            transport.auth_password("root", "toor")
        # SSH servers (paramiko and OpenSSH alike) refuse a username change
        # within one connection, so the second attempt keeps the username.
        with pytest.raises(paramiko.AuthenticationException):
            transport.auth_password("root", b"\xffpass")  # not valid UTF-8
    finally:
        transport.close()

    first, second = _wait_for_lines(log_path, 2)
    assert (first["username"], first["password"]) == ("root", "toor")
    assert (second["username"], second["password"]) == ("root", "\\xffpass")
    assert first["src_ip"] == "127.0.0.1"
    assert first["success"] is False
    assert first["auth_method"] == "password"
    assert first["client_version"].startswith("SSH-2.0-paramiko")


@pytest.fixture
def quiet_logging():
    """Apply the honeypot's logging policy and restore the global state afterwards."""
    root, paramiko_logger = logging.getLogger(), logging.getLogger("paramiko")
    saved = (root.level, paramiko_logger.level)
    configure_logging("INFO")
    yield
    root.setLevel(saved[0])
    paramiko_logger.setLevel(saved[1])


def _hang_up_after_banner(port: int, count: int) -> None:
    """What port scanners and banner grabbers do: read the banner, disconnect."""
    for _ in range(count):
        with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
            assert conn.recv(64).startswith(b"SSH-2.0-")


def test_scanner_hang_ups_do_not_flood_the_error_log(honeypot, quiet_logging, caplog):
    # Regression: paramiko logged every aborted handshake as an ERROR with a
    # ~20-line traceback, so a sensor's real errors drowned in scanner noise.
    port, _log_path = honeypot
    with caplog.at_level(logging.DEBUG, logger="honeypot"):
        _hang_up_after_banner(port, 3)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not caplog.records:
            time.sleep(0.05)
        time.sleep(0.3)
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []
    aborted = [r for r in caplog.records if "ended early" in r.getMessage()]
    assert aborted, "aborted sessions stay visible at DEBUG, one line each"
    assert all(record.exc_info is None for record in aborted)


def test_log_level_option_is_validated():
    assert build_parser().parse_args(["--log-level", "debug"]).log_level == "DEBUG"
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--log-level", "chatty"])


def _kexinit(**lists: list[str]) -> bytes:
    """Build an SSH_MSG_KEXINIT payload with the given name-lists."""
    message = paramiko.Message()
    message.add_byte(bytes([20]))
    message.add_bytes(b"\x00" * 16)
    for name in KEXINIT_LISTS:
        message.add_list(lists.get(name, []))
    message.add_boolean(False)
    message.add_int(0)
    return message.asbytes()


def test_hassh_follows_the_published_definition():
    payload = _kexinit(
        kex=["curve25519-sha256", "diffie-hellman-group14-sha256"],
        host_key=["ssh-ed25519"],  # not part of HASSH
        encryption_c2s=["aes128-ctr"],
        encryption_s2c=["aes256-ctr"],  # server-to-client lists are excluded
        mac_c2s=["hmac-sha2-256"],
        compression_c2s=["none", "zlib@openssh.com"],
    )
    expected = hashlib.md5(
        b"curve25519-sha256,diffie-hellman-group14-sha256;aes128-ctr;hmac-sha2-256;"
        b"none,zlib@openssh.com",
        usedforsecurity=False,
    ).hexdigest()
    assert hassh(payload) == expected


def test_hassh_rejects_other_messages_and_garbage():
    assert hassh(b"\x15" + _kexinit()[1:]) is None  # not a KEXINIT
    assert hassh(b"") is None
    assert hassh(b"\x14" + b"\x00" * 16 + b"\x00\x00\x00\x02\xff\xfe") is None  # not UTF-8


class _RecordingClientTransport(paramiko.Transport):
    """Client transport that keeps the KEXINIT it actually put on the wire."""

    sent_kexinit: bytes | None = None

    def _send_kex_init(self):
        super()._send_kex_init()
        if self.sent_kexinit is None:
            self.sent_kexinit = self.local_kex_init


def test_real_client_is_fingerprinted_and_its_keys_are_recorded(honeypot):
    port, log_path = honeypot
    key = paramiko.ECDSAKey.generate()
    transport = _RecordingClientTransport(("127.0.0.1", port))
    try:
        transport.start_client(timeout=10)
        for _ in range(2):  # the same key twice is one recorded attempt
            with pytest.raises(paramiko.AuthenticationException):
                transport.auth_publickey("root", key)
        with pytest.raises(paramiko.AuthenticationException):
            transport.auth_password("root", "hunter2")
    finally:
        transport.close()

    key_attempt, password_attempt = _wait_for_lines(log_path, 2)
    expected_hassh = hassh(transport.sent_kexinit)
    assert expected_hassh is not None
    assert key_attempt["hassh"] == password_attempt["hassh"] == expected_hassh
    assert key_attempt["auth_method"] == "publickey"
    assert key_attempt["key_type"] == "ecdsa-sha2-nistp256"
    assert key_attempt["key_fingerprint"] == key_fingerprint(key) == key.fingerprint
    assert "password" not in key_attempt
    assert (password_attempt["auth_method"], password_attempt["password"]) == (
        "password",
        "hunter2",
    )


def test_offered_keys_count_toward_the_attempt_cap(tmp_path):
    log_path = tmp_path / "attacks.jsonl"
    server = FakeSSHServer(log_path, "8.8.8.8", 2222, max_attempts=2)
    keys = [paramiko.ECDSAKey.generate() for _ in range(3)]
    for key in keys:
        assert server.check_auth_publickey("root", key) == paramiko.AUTH_FAILED
    assert server.check_auth_password("root", "toor") == paramiko.AUTH_FAILED
    records = [json.loads(line) for line in log_path.read_text().splitlines()]
    assert [record["auth_method"] for record in records] == ["publickey", "publickey"]
