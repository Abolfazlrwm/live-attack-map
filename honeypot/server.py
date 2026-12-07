"""Fake SSH honeypot.

Speaks a real SSH handshake (via paramiko) and records every authentication
attempt as a JSON line in the shared log file.

Besides the credentials, each record carries two indicators that identify
attack tooling rather than one connection:

* ``hassh`` — the HASSH fingerprint of the client: MD5 over the key-exchange,
  encryption, MAC and compression algorithms its ``SSH_MSG_KEXINIT`` offers.
  Unlike the self-reported banner (``client_version``) it is hard to spoof
  and stays the same for every bot built on the same SSH library.
* ``key_fingerprint`` — for public-key attempts, the OpenSSH-style SHA256
  fingerprint of the offered key. Botnets reuse their keys across victims.

Safety boundary: this server never opens a shell, forwards a channel, executes
a command, reads a host file, or makes an outbound request on behalf of an
attacker. It only performs the SSH handshake and records credential attempts;
every password and every key is rejected.

Usage:
    python -m honeypot.server --host 0.0.0.0 --port 2222
    python -m honeypot.server --host :: --port 2222        # IPv6 + IPv4 (dual stack)
    python -m honeypot.server --max-log-mb 100 --log-backups 5   # rotate the log
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import ipaddress
import json
import logging
import signal
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import paramiko

logger = logging.getLogger("honeypot")

HOST_KEY_PATH = Path("data/ssh_host_rsa_key")
LOG_PATH = Path("logs/attacks.jsonl")
BANNER = "SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.3"
MAX_USERNAME_LENGTH = 256
MAX_PASSWORD_LENGTH = 1024
MAX_CLIENT_VERSION_LENGTH = 256
ACCEPT_POLL_SECONDS = 1.0
LOG_LEVELS = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG")
MSG_KEXINIT = 20
#: Name-lists in SSH_MSG_KEXINIT (RFC 4253, section 7.1), in wire order.
KEXINIT_LISTS = (
    "kex",
    "host_key",
    "encryption_c2s",
    "encryption_s2c",
    "mac_c2s",
    "mac_s2c",
    "compression_c2s",
    "compression_s2c",
    "language_c2s",
    "language_s2c",
)


def configure_logging(level: str = "INFO") -> None:
    """Log the honeypot's own messages at ``level`` and keep paramiko quiet.

    paramiko reports every client that hangs up during the handshake (port
    scanners, banner grabbers, broken bots) as an ERROR with a traceback of
    about twenty lines. On an internet-facing sensor that is most connections,
    so real errors drowned in noise. Those sessions are still reported, as one
    DEBUG line each from :func:`handle_client`; paramiko's own output is
    shown only at ``DEBUG``.
    """
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger().setLevel(level)
    paramiko_level = logging.DEBUG if level == "DEBUG" else logging.CRITICAL
    logging.getLogger("paramiko").setLevel(paramiko_level)


def credential_text(value: object, max_length: int) -> str:
    """Render a submitted credential as loggable text.

    paramiko hands over passwords that are not valid UTF-8 as raw ``bytes``;
    ``str()`` would log the Python repr (``"b'\\xff...'"``). Undecodable bytes
    are kept as unambiguous ``\\xNN`` escapes instead, so the exact value an
    attacker sent stays recoverable from the log.
    """
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="backslashreplace")
    else:
        text = str(value)
    return text[:max_length]


def normalize_ip(value: str) -> str:
    """Report IPv4 clients of a dual-stack socket as plain IPv4.

    On an IPv6 listener IPv4 peers appear as ``::ffff:a.b.c.d``, which the
    dashboard would classify as reserved instead of geolocating.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return value
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


def hassh(kexinit: bytes) -> str | None:
    """HASSH fingerprint of a client's ``SSH_MSG_KEXINIT`` payload, or None.

    ``kexinit`` starts with the message number (20), followed by the 16-byte
    cookie and ten name-lists. HASSH (Salesforce, 2018) is the MD5 of
    ``kex;encryption_c2s;mac_c2s;compression_c2s``: the client's algorithm
    preferences, which identify the SSH library or bot behind a connection.
    MD5 is the published definition of the fingerprint, not a security control.
    """
    message = paramiko.Message(kexinit)
    try:
        if message.get_byte() != bytes([MSG_KEXINIT]):
            return None
        message.get_bytes(16)  # cookie
        lists = dict(zip(KEXINIT_LISTS, (message.get_list() for _ in KEXINIT_LISTS), strict=True))
    except (ValueError, IndexError):  # truncated or non-UTF-8 name-lists
        return None
    algorithms = ";".join(
        ",".join(lists[name]) for name in ("kex", "encryption_c2s", "mac_c2s", "compression_c2s")
    )
    return hashlib.md5(algorithms.encode("utf-8"), usedforsecurity=False).hexdigest()


def key_fingerprint(key: paramiko.PKey) -> str:
    """OpenSSH-style fingerprint of a public key: ``SHA256:<base64, no padding>``."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class SensorTransport(paramiko.Transport):
    """A paramiko Transport that keeps the client's first KEXINIT for fingerprinting.

    paramiko discards the peer's KEXINIT once the keys are switched, before
    authentication starts, and offers no public hook for it. The override
    copies the payload and then hands over to paramiko unchanged; the
    fingerprint is taken even when negotiation later fails. A test with a
    real SSH client guards this against paramiko changing its internals.
    """

    client_kexinit: bytes | None = None

    def _parse_kex_init(self, m: paramiko.Message) -> None:
        if self.server_mode and self.client_kexinit is None:
            self.client_kexinit = bytes([MSG_KEXINIT]) + m.asbytes()
        super()._parse_kex_init(m)


def ensure_host_key(path: Path = HOST_KEY_PATH) -> paramiko.RSAKey:
    """Generate (or load) a persistent SSH host key."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    return key


class AttackLog:
    """Append-only JSONL writer with optional size-based rotation.

    Rotation is opt-in (``max_bytes=0`` keeps the historical append-forever
    behaviour) because it deletes the oldest backup once ``backups`` files
    exist. Files shift like logrotate (``attacks.jsonl`` -> ``.1`` -> ``.2``),
    which the dashboard's tailer detects as a new file and follows. Writes from
    every connection thread are serialised by one process-wide lock.
    """

    _lock = threading.Lock()

    def __init__(self, path: Path, *, max_bytes: int = 0, backups: int = 5) -> None:
        if max_bytes < 0:
            raise ValueError("max_bytes must be >= 0")
        if max_bytes and backups < 1:
            raise ValueError("rotation needs at least one backup file")
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.backups = backups

    def _backup(self, index: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{index}")

    def ensure_exists(self) -> None:
        """Create the (empty) log at start-up without touching existing content.

        Collectors such as Alloy, and the dashboard's tailer, then see the file
        from the first moment instead of only after the first attack, so the
        very first record is followed like every later one.
        """
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("ab"):
                pass

    def _rotate(self) -> None:
        try:
            oldest = self._backup(self.backups)
            oldest.unlink(missing_ok=True)
            for index in range(self.backups - 1, 0, -1):
                source = self._backup(index)
                if source.exists():
                    source.replace(self._backup(index + 1))
            self.path.replace(self._backup(1))
        except OSError as error:
            # e.g. Windows refuses to rename a file another process holds open.
            # Keep appending to the current file and retry on the next write.
            logger.warning("Attack log rotation failed (%s); will retry", error)

    def write(self, record: dict) -> None:
        line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8", "backslashreplace")
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.max_bytes:
                try:
                    size = self.path.stat().st_size
                except FileNotFoundError:
                    size = 0
                if size and size + len(line) > self.max_bytes:
                    self._rotate()
            with self.path.open("ab") as handle:
                handle.write(line)


def log_attack(log_path: Path, record: dict) -> None:
    """Append one attack event as a JSON line (no rotation)."""
    AttackLog(log_path).write(record)


class ConnectionLimiter:
    """Non-blocking concurrency caps: overall and, optionally, per source IP.

    Without a per-IP cap a single scanner can hold every slot and starve all
    other sources; ``per_ip=0`` disables that cap.
    """

    def __init__(self, maximum: int, *, per_ip: int = 0) -> None:
        if maximum < 1:
            raise ValueError("maximum must be at least 1")
        if per_ip < 0:
            raise ValueError("per_ip must be >= 0")
        self.maximum = maximum
        self.per_ip = per_ip
        self._semaphore = threading.BoundedSemaphore(maximum)
        self._lock = threading.Lock()
        self._active: dict[str, int] = {}

    def acquire(self, ip: str | None = None) -> bool:
        if not self._semaphore.acquire(blocking=False):
            return False
        if ip is not None and self.per_ip:
            with self._lock:
                if self._active.get(ip, 0) >= self.per_ip:
                    self._semaphore.release()
                    return False
                self._active[ip] = self._active.get(ip, 0) + 1
        return True

    def release(self, ip: str | None = None) -> None:
        if ip is not None and self.per_ip:
            with self._lock:
                remaining = self._active.get(ip, 0) - 1
                if remaining > 0:
                    self._active[ip] = remaining
                else:
                    self._active.pop(ip, None)
        self._semaphore.release()

    def active(self, ip: str) -> int:
        with self._lock:
            return self._active.get(ip, 0)


class FakeSSHServer(paramiko.ServerInterface):
    """Rejects every auth attempt while recording it as an attack event.

    Both password and public-key authentication are offered, as on a stock
    OpenSSH server, so bots that try keys first reveal which keys they carry.
    Each distinct key is recorded once per connection, and keys count toward
    ``max_attempts`` like passwords.
    """

    def __init__(
        self,
        log_path: Path,
        src_ip: str,
        src_port: int,
        *,
        max_attempts: int = 6,
        transport: paramiko.Transport | None = None,
        attack_log: AttackLog | None = None,
    ):
        self.log_path = log_path
        self.src_ip = src_ip
        self.src_port = src_port
        self.max_attempts = max_attempts
        self.attempts = 0
        self.transport = transport
        self.attack_log = attack_log or AttackLog(log_path)
        self._offered_keys: set[str] = set()
        self._hassh: str | None = None

    def client_version(self) -> str:
        """The client's SSH identification string (``SSH-2.0-...``), if known."""
        version = getattr(self.transport, "remote_version", "") or ""
        return credential_text(version, MAX_CLIENT_VERSION_LENGTH)

    def client_hassh(self) -> str | None:
        """The client's HASSH fingerprint, computed once per connection."""
        if self._hassh is None:
            kexinit = getattr(self.transport, "client_kexinit", None)
            if kexinit:
                self._hassh = hassh(kexinit)
        return self._hassh

    def _record(self, username: object, method: str, **fields: object) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "username": credential_text(username, MAX_USERNAME_LENGTH),
            "auth_method": method,
            **fields,
            "success": False,
        }
        client_version = self.client_version()
        if client_version:
            record["client_version"] = client_version
        fingerprint = self.client_hassh()
        if fingerprint:
            record["hassh"] = fingerprint
        self.attack_log.write(record)

    def check_auth_password(self, username: str, password: str):
        if self.attempts >= self.max_attempts:
            return paramiko.AUTH_FAILED
        self.attempts += 1
        self._record(username, "password", password=credential_text(password, MAX_PASSWORD_LENGTH))
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey):
        fingerprint = key_fingerprint(key)
        if self.attempts >= self.max_attempts or fingerprint in self._offered_keys:
            return paramiko.AUTH_FAILED
        self.attempts += 1
        self._offered_keys.add(fingerprint)
        self._record(username, "publickey", key_type=key.get_name(), key_fingerprint=fingerprint)
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username: str):
        return "publickey,password"


def handle_client(
    conn: socket.socket,
    addr: tuple,
    log_path: Path,
    host_key: paramiko.RSAKey,
    *,
    timeout: float = 20.0,
    attack_log: AttackLog | None = None,
) -> None:
    transport = SensorTransport(conn)
    transport.local_version = BANNER
    transport.add_server_key(host_key)
    transport.banner_timeout = timeout
    transport.auth_timeout = timeout
    transport.channel_timeout = timeout
    server = FakeSSHServer(
        log_path,
        normalize_ip(addr[0]),
        addr[1],
        transport=transport,
        attack_log=attack_log,
    )
    try:
        transport.start_server(server=server)
        deadline = time.monotonic() + timeout
        while transport.is_active() and time.monotonic() < deadline:
            time.sleep(0.25)
    except (EOFError, OSError, paramiko.SSHException) as error:
        # Scanners routinely drop the connection mid-handshake or speak broken
        # SSH; that is normal honeypot traffic, not a server fault.
        logger.debug("SSH session with %s ended early: %s", server.src_ip, error)
    finally:
        transport.close()


def create_listener(host: str, port: int, *, backlog: int = 128) -> socket.socket:
    """Bind a TCP listener; ``::`` listens on IPv6 and IPv4 where supported.

    ``socket.create_server`` sets ``SO_REUSEADDR`` on POSIX only: on Windows
    that option would let another process bind the same port and hijack it.
    """
    try:
        family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    except ValueError:
        family = socket.AF_INET  # a host name such as "localhost"
    dualstack = family == socket.AF_INET6 and host == "::" and socket.has_dualstack_ipv6()
    return socket.create_server(
        (host, port), family=family, backlog=backlog, dualstack_ipv6=dualstack
    )


def serve(
    listener: socket.socket,
    *,
    host_key: paramiko.RSAKey,
    attack_log: AttackLog,
    limiter: ConnectionLimiter,
    timeout: float,
    stop: threading.Event,
) -> None:
    """Accept connections until ``stop`` is set; one thread per client."""
    listener.settimeout(ACCEPT_POLL_SECONDS)
    while not stop.is_set():
        try:
            conn, addr = listener.accept()
        except TimeoutError:
            continue
        except OSError:
            if stop.is_set():
                break
            logger.exception("accept() failed")
            continue
        ip = normalize_ip(addr[0])
        if not limiter.acquire(ip):
            conn.close()
            continue
        threading.Thread(
            target=_serve_client,
            args=(conn, addr, attack_log, host_key, limiter, ip, timeout),
            daemon=True,
            name=f"ssh-{ip}",
        ).start()


def _serve_client(
    conn: socket.socket,
    addr: tuple,
    attack_log: AttackLog,
    host_key: paramiko.RSAKey,
    limiter: ConnectionLimiter,
    ip: str,
    timeout: float,
) -> None:
    try:
        handle_client(conn, addr, attack_log.path, host_key, timeout=timeout, attack_log=attack_log)
    except Exception:
        logger.exception("Unhandled error while serving %s", ip)
    finally:
        # Normally closed with the transport; this also covers a transport
        # that could not be set up, which would otherwise leak the socket.
        conn.close()
        limiter.release(ip)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fake SSH honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="bind address; '::' = IPv6+IPv4")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--log", type=Path, default=LOG_PATH)
    parser.add_argument("--host-key", type=Path, default=HOST_KEY_PATH)
    parser.add_argument("--max-connections", type=int, default=50)
    parser.add_argument(
        "--max-per-ip",
        type=int,
        default=10,
        help="concurrent connections per source IP (0 = unlimited)",
    )
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument(
        "--max-log-mb",
        type=float,
        default=0,
        help="rotate the attack log at this size in MB (0 = never rotate)",
    )
    parser.add_argument(
        "--log-backups",
        type=int,
        default=5,
        help="rotated files to keep; the oldest is deleted beyond this",
    )
    parser.add_argument(
        "--log-level",
        type=str.upper,
        choices=LOG_LEVELS,
        default="INFO",
        help="diagnostic output (DEBUG also shows each aborted handshake)",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    if args.max_log_mb < 0:
        raise SystemExit("--max-log-mb must be >= 0")

    host_key = ensure_host_key(args.host_key)
    attack_log = AttackLog(
        args.log, max_bytes=int(args.max_log_mb * 1024 * 1024), backups=args.log_backups
    )
    attack_log.ensure_exists()
    limiter = ConnectionLimiter(args.max_connections, per_ip=args.max_per_ip)
    stop = threading.Event()
    # Docker and systemd stop services with SIGTERM: exit cleanly, like Ctrl+C.
    with contextlib.suppress(ValueError):  # not in the main thread
        signal.signal(signal.SIGTERM, lambda *_: stop.set())

    with create_listener(args.host, args.port) as listener:
        logger.info("Honeypot listening on %s:%s (SSH)", args.host, args.port)
        logger.info("Attack log -> %s", args.log)
        logger.info(
            "Max concurrent connections: %d (per IP: %s)",
            args.max_connections,
            args.max_per_ip or "unlimited",
        )
        with contextlib.suppress(KeyboardInterrupt):
            serve(
                listener,
                host_key=host_key,
                attack_log=attack_log,
                limiter=limiter,
                timeout=args.timeout,
                stop=stop,
            )
    logger.info("Honeypot stopped")


if __name__ == "__main__":
    main()
