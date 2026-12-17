"""Build the transferable site bundle from an explicit list. Never collect credentials."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent
FILES = (
    "connector.py",
    "connector_enroll.py",
    "guard_device.py",
    "site_guard.py",
    "wizard_commands.py",
    "connector_runtime.py",
    "connector_link.py",
    "events.py",
    "site_receiver.py",
    "snmp_trap.py",
    "drivers.py",
    "config_reader.py",
    "routing.py",
    "wireless.py",
    "requirements-connector.txt",
    "Dockerfile.connector",
    "compose.connector.yaml",
    ".dockerignore",
    "docs/connectors.md",
    "docs/changeguard.md",
    "docs/connector.png",
    "docs/windows-connector.md",
    "docs/windows-connector.png",
    "docs/windows-tray.png",
    "docs/windows-tray-states.png",
)


def build(destination):
    destination.parent.mkdir(exist_ok=True)
    with ZipFile(destination, "w", compression=ZIP_DEFLATED) as archive:
        for name in FILES:
            archive.write(ROOT / name, name)
        archive.writestr(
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


if __name__ == "__main__":
    build(ROOT / "dist" / "stratum-site-connector.zip")
