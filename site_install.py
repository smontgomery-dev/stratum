"""What a remote site downloads from the hub, and the one-line commands that fetch it.

The hub serves three files under /stratum/site/: install.sh (Linux and
Raspberry Pi), install.ps1 (Windows) and bundle.tar.gz (the connector source
and its Docker files). Each install script carries the bundle's SHA-256, and
the one-line command carries the script's SHA-256 and the hub's public key, so
curl only talks to this hub (the pairing code is never sent anywhere else) and
the download is checked end to end before anything runs. The API and the hub build the same bytes from
the same files, so the console can show the hash without asking the hub.
"""

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

import connector_pki

ROOT = Path(__file__).resolve().parent
PREFIX = "/stratum/site/"
# Everything Dockerfile.connector copies, plus the pairing tool and build files.
BUNDLE = (
    "connector.py",
    "connector_link.py",
    "connector_runtime.py",
    "connector_enroll.py",
    "drivers.py",
    "config_reader.py",
    "wireless.py",
    "routing.py",
    "guard_device.py",
    "site_guard.py",
    "wizard_commands.py",
    "requirements-connector.txt",
    "Dockerfile.connector",
    "compose.connector.yaml",
)
SCRIPTS = {"install.sh": "install-site.sh", "install.ps1": "install-site.ps1"}
KINDS = {
    "install.sh": "text/x-shellscript; charset=utf-8",
    "install.ps1": "text/plain; charset=utf-8",
    "bundle.tar.gz": "application/gzip",
}
DOCKERIGNORE = b"**\n!*.py\n!requirements-connector.txt\n"
_cache: dict[tuple, bytes] = {}


def served(path):
    name = path.removeprefix(PREFIX) if path.startswith(PREFIX) else ""
    return name if name in KINDS else None


def _stamp():
    return tuple(
        (name, (ROOT / name).stat().st_mtime_ns)
        for name in (*BUNDLE, *SCRIPTS.values())
    )


def bundle() -> bytes:
    """A reproducible archive: fixed order, times and owners, so its hash is stable."""
    stamp = _stamp()
    if stamp in _cache:
        return _cache[stamp]
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        items = [(name, (ROOT / name).read_bytes()) for name in BUNDLE]
        items.append((".dockerignore", DOCKERIGNORE))
        for name, data in sorted(items):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0, compresslevel=9) as zipped:
        zipped.write(raw.getvalue())
    _cache.clear()
    _cache[stamp] = packed.getvalue()
    return _cache[stamp]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def script(name) -> bytes:
    text = (ROOT / SCRIPTS[name]).read_bytes().replace(b"\r\n", b"\n")
    text = text.replace(b"@HUB_PIN@", (connector_pki.hub_pin() or "").encode())
    return text.replace(b"@BUNDLE_SHA256@", sha256(bundle()).encode())


def file(name):
    body = bundle() if name == "bundle.tar.gz" else script(name)
    return body, KINDS[name]


def enabled():
    """The hub runs its own CA and knows the address sites use."""
    marker = connector_pki.root() / "enrollment"
    return (
        marker.is_file()
        and bool(connector_pki.host())
        and bool(connector_pki.pin())
        and bool(connector_pki.hub_pin())
    )


def commands(code):
    """Copy-paste commands for a fresh pairing code, or None if the hub cannot enroll."""
    if not enabled():
        return None
    host, pin, key = connector_pki.host(), connector_pki.pin(), connector_pki.hub_pin()
    token = f"{code}.{pin}"
    url = f"https://{host}{PREFIX}"
    linux = (
        f"curl -fsSk --pinnedpubkey '{key}' -o stratum-site.sh"
        f" -H 'X-Stratum-Pair: {code}' {url}install.sh"
        f" && echo '{sha256(script('install.sh'))}  stratum-site.sh' | sha256sum -c -"
        f" && sudo sh stratum-site.sh {host} {token}"
    )
    path = r"$env:TEMP\stratum-site.ps1"
    windows = (
        f"curl.exe -fsSk --pinnedpubkey '{key}' -o {path}"
        f" -H 'X-Stratum-Pair: {code}' {url}install.ps1; "
        f"if ((Get-FileHash {path}).Hash -eq '{sha256(script('install.ps1'))}') "
        f"{{ powershell -ExecutionPolicy Bypass -File {path} {host} {token} }} "
        "else { 'The download did not match. Nothing was run.' }"
    )
    # The Windows app's guided setup takes the address and token as one paste.
    return {
        "host": host,
        "pin": pin,
        "linux": linux,
        "windows": windows,
        "app": f"{host} {token}",
    }
