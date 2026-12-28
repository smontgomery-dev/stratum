"""Build the transferable site bundle from an explicit list. Never collect credentials."""

from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
FILES = (
    "connector.py",
    "connector_enroll.py",
    "guard_device.py",
    "site_guard.py",
    "wizard_commands.py",
    "connector_runtime.py",
    "outer_update.py",
    "outer_version.py",
    "connector_link.py",
    "connector_keys.py",
    "events.py",
    "site_receiver.py",
    "flow_collector.py",
    "device_capture.py",
    "packet_probe.py",
    "synthetic_probe.py",
    "ping_probe.py",
    "radius_collector.py",
    "sealed.py",
    "lan_watch.py",
    "site_box.py",
    "log_spool.py",
    "box_health.py",
    "dns_watch.py",
    "site_scan_probe.py",
    "decoy.py",
    "dns_block.py",
    "snmp_trap.py",
    "dhcp_role.py",
    "site_probe.py",
    "wan_speed.py",
    "drivers.py",
    "config_reader.py",
    "routing.py",
    "wireless.py",
    "requirements-connector.txt",
    "requirements-connector.lock",
    "Dockerfile.connector",
    "compose.connector.yaml",
    "site-firewall.sh",
    "docs/connectors.md",
    "docs/changeguard.md",
    "docs/connector.png",
    "docs/windows-connector.md",
    "docs/windows-connector.png",
    "docs/windows-tray.png",
    "docs/windows-tray-states.png",
)


def bundle() -> bytes:
    """Build the same allow-listed ZIP for the console and the command line."""
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        # Stable metadata keeps the displayed checksum valid across API workers.
        def add(name, data):
            info = ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, compress_type=ZIP_DEFLATED)

        for name in FILES:
            add(name, (ROOT / name).read_bytes())
        add(".dockerignore", "**\n!*.py\n!requirements-connector.lock\n")
        add(
            "README.md",
            """# Stratum site connector

Use this package on the remote site host with a matching central installation.
See [installation and pairing](docs/connectors.md) for certificate placement,
the site network allowlist and the central hub settings. No keys are included.
For separately authorized remote deployments see docs/changeguard.md.

After provisioning the site files and setting CONNECTOR_HOST and MANAGEMENT_CIDRS in .env, run

    docker compose -f compose.connector.yaml up -d --build

Confirm the connection in Sites and delete the temporary pairing-code file.
""",
        )
    return output.getvalue()


def build(destination):
    destination.parent.mkdir(exist_ok=True)
    destination.write_bytes(bundle())


if __name__ == "__main__":
    build(ROOT / "dist" / "stratum-site-connector.zip")
