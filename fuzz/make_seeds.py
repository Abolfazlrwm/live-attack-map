"""Write the seed corpus for fuzz_untrusted_input.py (one valid input per target).

The first byte selects the target (0 = KEXINIT/HASSH, 1 = log record, 2 = CSV
cell); libFuzzer mutates these seeds into the inputs it explores.

    python fuzz/make_seeds.py
"""

from __future__ import annotations

import json
from pathlib import Path

import paramiko

CORPUS = Path(__file__).resolve().parent / "corpus"


def kexinit() -> bytes:
    message = paramiko.Message()
    message.add_byte(bytes([20]))
    message.add_bytes(b"\x00" * 16)
    for names in (
        ["curve25519-sha256", "diffie-hellman-group14-sha256"],
        ["ssh-ed25519", "rsa-sha2-512"],
        ["chacha20-poly1305@openssh.com", "aes128-ctr"],
        ["aes128-ctr"],
        ["hmac-sha2-256"],
        ["hmac-sha2-256"],
        ["none", "zlib@openssh.com"],
        ["none"],
        [],
        [],
    ):
        message.add_list(names)
    message.add_boolean(False)
    message.add_int(0)
    return message.asbytes()


def main() -> None:
    record = {
        "timestamp": "2026-12-08T06:00:00Z",
        "src_ip": "203.0.113.7",
        "src_port": 51234,
        "username": "root",
        "auth_method": "password",
        "password": "toor",
        "lat": 52.5,
        "lon": 13.4,
        "hassh": "0" * 32,
        "key_fingerprint": "SHA256:" + "A" * 43,
        "sensor": "edge-1",
    }
    seeds = {
        "kexinit": b"\x00" + kexinit(),
        "record": b"\x01\x00" + json.dumps(record).encode(),
        "formula": b"\x02\x00" + b'=HYPERLINK("http://example.invalid")',
    }
    CORPUS.mkdir(exist_ok=True)
    for name, data in seeds.items():
        (CORPUS / f"seed-{name}").write_bytes(data)
    print(f"wrote {len(seeds)} seeds to {CORPUS}")


if __name__ == "__main__":
    main()
