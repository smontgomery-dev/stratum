"""The box kit: what a mini PC needs to install itself as a Stratum box.

A zip for a USB stick with the volume name CIDATA, next to the stick with Ubuntu
Server. It holds public values only: this server's address, the fingerprint of its
certificate authority, the connector's program and the setup script. The same kit
works for every box and every client. Which site a box belongs to is decided by the
claim code on its screen (connectors.claim). See docs/connector-box.md.
"""

import io
import zipfile

from fastapi import HTTPException

import connector_pki
import site_install

NAME = "stratum-box-kit.zip"
README = """Stratum box kit
===============

You need a mini PC with UEFI, Secure Boot and a TPM 2.0 security chip, all turned on,
and two USB sticks. Installing erases the largest disk of the mini PC.

1. Write Ubuntu Server 24.04 or 26.04 to the first stick (ubuntu.com/download/server).
2. Format the second stick as FAT32 with the name CIDATA. Unzip this kit onto it, so
   that user-data, meta-data and the folder stratum are at the top.
3. Put both sticks and a network cable with internet access into the mini PC and start
   it from the Ubuntu stick. Answer "yes" when it asks "Continue with autoinstall?".
4. Take the sticks out when it restarts. After about ten minutes the screen shows a
   claim code. Enter it in Stratum: Stratum Sensors, Set up a mini PC.

You can do this in your office and enter the code later, for up to 90 days before the
box is unpacked. Nothing on these sticks is secret.

A computer that already runs Ubuntu Server: unzip the kit there and run
    sudo sh stratum/box-setup.sh adopt
This does not encrypt its disk.
"""


def script() -> bytes:
    text = (site_install.ROOT / "box-setup.sh").read_bytes().replace(b"\r\n", b"\n")
    text = text.replace(b"@HUB@", (connector_pki.host() or "").encode())
    return text.replace(b"@CA_PIN@", (connector_pki.pin() or "").encode())


def build() -> bytes:
    if not site_install.enabled():
        raise HTTPException(
            409,
            "Finish the setup of the Stratum Sensor hub first (Sites, Stratum Sensors).",
        )

    def text(name):
        return (site_install.ROOT / name).read_bytes().replace(b"\r\n", b"\n")

    files = {
        "README.txt": README.replace("\n", "\r\n").encode(),
        "user-data": text("box-user-data.yaml"),
        "meta-data": b"instance-id: stratum-box\n",
        "stratum/box-setup.sh": script(),
        "stratum/box_guard.py": text("box_guard.py"),
        "stratum/install.sh": site_install.script("install.sh"),
        "stratum/bundle.tar.gz": site_install.bundle(),
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return out.getvalue()
