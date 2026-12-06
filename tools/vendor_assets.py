"""Vendor the dashboard's third-party browser assets from the npm registry.

The dashboard serves Leaflet, the Socket.IO client, Chart.js and its web fonts
from ``dashboard/static/vendor`` instead of three public CDNs, so it works on
isolated networks, leaks no visitor IPs to CDNs or Google Fonts, and can run
under a strict ``script-src 'self'`` Content-Security-Policy.

Each tarball is verified against the registry's published ``dist.integrity``
(SHA-512) before any file is extracted, and only the exact member names listed
below are read (never extracted by path), so a hostile archive cannot write
outside the vendor directory. ``MANIFEST.json`` records versions, sources and
SHA-256 digests; the test-suite checks the vendored files against it.

Usage (standard library only):

    python tools/vendor_assets.py           # download, verify, write files
    python tools/vendor_assets.py --list    # show matching tarball members
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from pathlib import Path

REGISTRY = "https://registry.npmjs.org"
VENDOR_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "vendor"

FONT_SUBSETS = ("latin", "latin-ext")

ASSETS: list[dict] = [
    {
        "package": "leaflet",
        "version": "1.9.4",
        "files": {
            "package/dist/leaflet.js": "leaflet/leaflet.js",
            "package/dist/leaflet.css": "leaflet/leaflet.css",
            "package/LICENSE": "leaflet/LICENSE",
        },
    },
    {
        "package": "socket.io-client",
        "version": "4.8.4",
        "files": {
            "package/dist/socket.io.min.js": "socket.io/socket.io.min.js",
            "package/LICENSE": "socket.io/LICENSE",
        },
    },
    {
        "package": "chart.js",
        "version": "4.6.3",
        "files": {
            "package/dist/chart.umd.min.js": "chart.js/chart.umd.min.js",
            "package/LICENSE.md": "chart.js/LICENSE.md",
        },
    },
    {
        # Natural Earth 1:110m country polygons (public domain) as TopoJSON:
        # the built-in offline basemap when tiles are blocked or unreachable.
        "package": "world-atlas",
        "version": "2.0.2",
        "files": {
            "package/countries-110m.json": "world-atlas/countries-110m.json",
            "package/LICENSE": "world-atlas/LICENSE",
        },
    },
    {
        "package": "topojson-client",
        "version": "3.1.0",
        "files": {
            "package/dist/topojson-client.min.js": "topojson-client/topojson-client.min.js",
            "package/LICENSE": "topojson-client/LICENSE",
        },
    },
    {
        "package": "@fontsource-variable/inter",
        "version": "5.3.1",
        "files": {
            **{
                f"package/files/inter-{subset}-wght-normal.woff2": (
                    f"fonts/inter-{subset}-wght-normal.woff2"
                )
                for subset in FONT_SUBSETS
            },
            "package/LICENSE": "fonts/LICENSE-inter.txt",
        },
    },
    {
        "package": "@fontsource-variable/space-grotesk",
        "version": "5.3.1",
        "files": {
            **{
                f"package/files/space-grotesk-{subset}-wght-normal.woff2": (
                    f"fonts/space-grotesk-{subset}-wght-normal.woff2"
                )
                for subset in FONT_SUBSETS
            },
            "package/LICENSE": "fonts/LICENSE-space-grotesk.txt",
        },
    },
    {
        "package": "@fontsource/ibm-plex-mono",
        "version": "5.3.2",
        "files": {
            **{
                f"package/files/ibm-plex-mono-{subset}-{weight}-normal.woff2": (
                    f"fonts/ibm-plex-mono-{subset}-{weight}-normal.woff2"
                )
                for subset in FONT_SUBSETS
                for weight in (400, 500, 600)
            },
            "package/LICENSE": "fonts/LICENSE-ibm-plex-mono.txt",
        },
    },
]


def _get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    # The scheme is pinned to https above, so file:/custom schemes cannot reach urlopen.
    request = urllib.request.Request(url, headers={"User-Agent": "live-attack-map-vendor"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
        return response.read()


def fetch_tarball(package: str, version: str) -> tuple[bytes, dict]:
    """Download a package tarball and verify it against the registry integrity."""
    metadata = json.loads(_get(f"{REGISTRY}/{package}/{version}"))
    dist = metadata["dist"]
    blob = _get(dist["tarball"])
    algorithm, expected = dist["integrity"].split("-", 1)
    actual = base64.b64encode(hashlib.new(algorithm, blob).digest()).decode()
    if actual != expected:
        raise RuntimeError(f"{package}@{version}: {algorithm} integrity mismatch")
    return blob, metadata


def vendor(list_only: bool = False) -> int:
    manifest: dict[str, dict] = {}
    for asset in ASSETS:
        package, version = asset["package"], asset["version"]
        blob, metadata = fetch_tarball(package, version)
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            if list_only:
                print(f"{package}@{version}")
                for name in archive.getnames():
                    if name in asset["files"]:
                        print("   ", name)
                continue
            files = {}
            for member_name, target in asset["files"].items():
                member = archive.getmember(member_name)
                if not member.isfile():
                    raise RuntimeError(f"{package}: {member_name} is not a regular file")
                data = archive.extractfile(member).read()
                destination = VENDOR_DIR / target
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                files[target] = hashlib.sha256(data).hexdigest()
        manifest[package] = {
            "version": version,
            "license": metadata.get("license", ""),
            "source": metadata["dist"]["tarball"],
            "integrity": metadata["dist"]["integrity"],
            "files": files,
        }
        print(f"vendored {package}@{version} ({len(files)} files)")
    if not list_only:
        manifest_path = VENDOR_DIR / "MANIFEST.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {manifest_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="list matching members only")
    args = parser.parse_args(argv)
    return vendor(list_only=args.list)


if __name__ == "__main__":
    sys.exit(main())
