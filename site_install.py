"""What a remote site downloads from the hub, and the one-line commands that fetch it.

The hub serves three files under /stratum/site/: install.sh (Linux and
Raspberry Pi), install.ps1 (Windows) and bundle.tar.gz (the connector source
and its Docker files). Each install script carries the bundle's SHA-256, and
the one-line command carries the script's SHA-256 and the hub's public key, so
curl only talks to this hub (the pairing code is never sent anywhere else) and
the download is checked end to end before anything runs.

A hub behind a public certificate (Cloudflare Tunnel) also offers the short way:
download install.sh with no code, run it, and paste the setup code when it asks.
install.sh holds only public values (the hub's name and key fingerprints), so it
is the one file served without a code. The bundle always needs one. The API and the hub build the same bytes from
the same files, so the console can show the hash without asking the hub.
"""

import gzip
import hashlib
import io
import os
import tarfile
from pathlib import Path

import connector_pki
import connector_release

ROOT = Path(__file__).resolve().parent
PREFIX = "/stratum/site/"
# Everything Dockerfile.connector copies, plus the pairing tool and build files.
BUNDLE = (
    "connector.py",
    "connector_link.py",
    "connector_keys.py",
    "connector_runtime.py",
    "connector_enroll.py",
    "outer_update.py",
    "outer_version.py",
    "outer_linux.py",
    "drivers.py",
    "config_reader.py",
    "wireless.py",
    "routing.py",
    "guard_device.py",
    "site_guard.py",
    "sealed.py",
    "lan_watch.py",
    "site_box.py",
    "log_spool.py",
    "box_health.py",
    "dns_watch.py",
    "site_scan_probe.py",
    # Not part of the image: root on a managed box runs it (box-setup.sh).
    "box_guard.py",
    "box_screen.py",
    "box-setup.sh",
    "wizard_commands.py",
    "events.py",
    "site_receiver.py",
    "flow_collector.py",
    "device_capture.py",
    "packet_probe.py",
    "decoy.py",
    "dns_block.py",
    "synthetic_probe.py",
    "ping_probe.py",
    "radius_collector.py",
    "snmp_trap.py",
    "dhcp_role.py",
    "site_probe.py",
    "wan_speed.py",
    "requirements-connector.txt",
    "requirements-connector.lock",
    "Dockerfile.connector",
    "compose.connector.yaml",
    "site-firewall.sh",
    "site-update.sh",
    "site-update.ps1",
    "site-service.sh",
)
SCRIPTS = {
    "install.sh": "install-site.sh",
    # The same script with the kind of install chosen: a system service, or Docker.
    "linux.sh": "install-site.sh",
    "docker.sh": "install-site.sh",
    "install.ps1": "install-site.ps1",
}
MODES = {"linux.sh": b"linux", "docker.sh": b"docker"}
# The Windows app, the same file for every site. Offered by the API in tunnel mode.
WINDOWS = "Stratum-Site-Connector-x64.msi"
KINDS = {
    "install.sh": "text/x-shellscript; charset=utf-8",
    "linux.sh": "text/x-shellscript; charset=utf-8",
    "docker.sh": "text/x-shellscript; charset=utf-8",
    "install.ps1": "text/plain; charset=utf-8",
    "bundle.tar.gz": "application/gzip",
}
# Served to anyone: public values only. Everything else needs a code or a paired site.
OPEN = frozenset({"install.sh", "linux.sh", "docker.sh"})
DOCKERIGNORE = b"**\n!*.py\n!requirements-connector.lock\n"
_cache: dict[tuple, bytes] = {}


def served(path):
    name = path.removeprefix(PREFIX) if path.startswith(PREFIX) else ""
    return name if name in KINDS else None


def _stamp():
    return tuple(
        (name, (ROOT / name).stat().st_mtime_ns)
        for name in (*BUNDLE, *set(SCRIPTS.values()))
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


def tunnel() -> bool:
    """Sites reach the hub through Cloudflare Tunnel (or another TLS proxy)."""
    return os.getenv("CONNECTOR_TUNNEL", "0").strip().lower() in ("1", "true", "yes")


def script(name) -> bytes:
    text = (ROOT / SCRIPTS[name]).read_bytes().replace(b"\r\n", b"\n")
    # Through a tunnel the site sees the proxy's public certificate, not the hub's.
    text = text.replace(b"@TRANSPORT@", b"tunnel" if tunnel() else b"tls")
    pin = "" if tunnel() else (connector_pki.hub_pin() or "")
    text = text.replace(b"@HUB_PIN@", pin.encode())
    # What "sudo sh install.sh" pairs with when it asks for the setup code itself.
    text = text.replace(b"@HUB@", (connector_pki.host() or "").encode())
    text = text.replace(b"@CA_PIN@", (connector_pki.pin() or "").encode())
    text = text.replace(b"@MODE@", MODES.get(name, b""))
    # Whose updates this computer takes besides the publisher's (outer_update.py).
    key = connector_release.public_key() if connector_release.enabled() else None
    text = text.replace(b"@RELEASE_KEY@", (key or "").encode())
    return text.replace(b"@BUNDLE_SHA256@", sha256(bundle()).encode())


def file(name):
    body = bundle() if name == "bundle.tar.gz" else script(name)
    return body, KINDS[name]


def enabled():
    """The hub runs its own CA and knows the address sites use."""
    marker = connector_pki.root() / "enrollment"
    return (
        (marker.is_file() or tunnel())
        and bool(connector_pki.host())
        and bool(connector_pki.pin())
        and bool(connector_pki.hub_pin())
    )


def linux_command(host, code, token, mode=""):
    """One paste for a bare Ubuntu, Debian or Raspberry Pi OS: it needs neither curl
    nor sudo to be there, works as root or with sudo, and leaves nothing behind.

    Everything sits in one pair of single quotes, so no shell expands it early. The
    space before the last quote lets the Windows app read a pasted command too."""
    trust = "-fsS" if tunnel() else f'-fsSk --pinnedpubkey "{connector_pki.hub_pin()}"'
    flag = f" --{mode}" if mode else ""
    return (
        'sh -c \'set -e; s=; [ "$(id -u)" = 0 ] || s=sudo; '
        "command -v curl >/dev/null || { $s apt-get update -qq; "
        "$s apt-get install -y -qq curl ca-certificates; }; "
        'd=$(mktemp -d); trap "rm -rf $d" EXIT; f=$d/stratum-site.sh; '
        f'curl {trust} -o $f -H "X-Stratum-Pair: {code}" https://{host}{PREFIX}install.sh'
        ' || { echo "No installer from Stratum. This command works once, for one hour."; exit 1; }; '
        f'echo "{sha256(script("install.sh"))}  $f" | sha256sum -c - >/dev/null; '
        f"$s sh $f{flag} {host} {token} '"
    )


def line(name):
    """The whole Linux install in one line, the same for every site. It asks for the
    code. Only behind a public certificate: otherwise wget cannot check the hub."""
    if not enabled() or not tunnel():
        return None
    return f"wget -qO- https://{connector_pki.host()}{PREFIX}{name} | sudo sh"


def commands(code):
    """Copy-paste commands for a fresh pairing code, or None if the hub cannot enroll."""
    if not enabled():
        return None
    host, pin, key = connector_pki.host(), connector_pki.pin(), connector_pki.hub_pin()
    token = f"{code}.{pin}"
    url = f"https://{host}{PREFIX}"
    # Direct: curl trusts only the hub's own key. Tunnel: the public certificate
    # the proxy presents. Either way the script's SHA-256 below decides.
    trust = "-fsS" if tunnel() else f"-fsSk --pinnedpubkey '{key}'"
    linux = linux_command(host, code, token)
    path = r"$env:TEMP\stratum-site.ps1"
    windows = (
        f"curl.exe {trust} -o {path}"
        f" -H 'X-Stratum-Pair: {code}' {url}install.ps1; "
        f"if ((Get-FileHash {path}).Hash -eq '{sha256(script('install.ps1'))}') "
        f"{{ powershell -ExecutionPolicy Bypass -File {path} {host} {token} }} "
        "else { 'The download did not match. Nothing was run.' }"
    )
    result = {
        "host": host,
        "pin": pin,
        "linux": linux,
        # The same with the Linux service chosen instead of Docker.
        "service": linux_command(host, code, token, "linux"),
        "windows": windows,
        "transport": "tunnel" if tunnel() else "tls",
    }
    # The Windows app's guided setup takes the address and token as one paste.
    if tunnel():
        # The code is asked for on the site computer: it is not in the command,
        # the shell history or the process list. One line each: a system service
        # on Linux itself, or a Docker container. wget is on Ubuntu, Debian and Raspberry Pi OS as installed.
        result["simple"] = line("linux.sh")
        result["docker"] = line("docker.sh")
        result["msi"] = f"{url}{WINDOWS}"
        # https:// tells the app to pair and run through the tunnel, where the
        # hub proves its key inside the channel instead of by TLS.
        result["app"] = f"https://{host} {token}"
        result["apps"] = [{"host": host, "code": result["app"]}]
    else:
        result["app"] = f"{host} {token}"
        # The same code works at every name in the hub certificate, for example
        # the public name off site and the LAN address next to the server.
        result["apps"] = [
            {
                "host": name,
                "code": f"{name} {token}",
                "linux": linux_command(name, code, token),
                "service": linux_command(name, code, token, "linux"),
            }
            for name in [host, *connector_pki.aliases()]
        ]
    return result
