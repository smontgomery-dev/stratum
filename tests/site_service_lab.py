"""The Linux service's updater with real systemd, uv and Python: good, bad and broken
versions, a power cut, a wrong signature and an outage. As root, only on a throwaway
computer without a connector. Needs the packages cryptography and curl.

    python3 tests/site_service_lab.py

The connector is a stand-in that says it reached Stratum by touching hub-contact.
"""

import base64
import hashlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import outer_update

DIR, HOLDS = Path("/opt/stratum-site"), Path("/var/lib/stratum-site")
STATE = Path("/var/lib/stratum-site-updater")
UNIT = Path("/etc/systemd/system/stratum-site.service")
OLD, GOOD, SILENT, BROKEN = "2026.1.1.1", "2026.1.2.1", "2026.1.3.1", "2026.1.4.1"
UNPACKED, CRASHES = "2026.1.5.1", "2026.1.6.1"
CONNECTOR = """
import pathlib, sys, time
if __name__ == "__main__":
    while True:
        if {crashes}:
            sys.exit(3)
        if not {silent} and not pathlib.Path("/var/lib/stratum-site/outage").exists():
            pathlib.Path("/var/lib/stratum-site/hub-contact").touch()
        time.sleep(1)
"""


def call(*command, **options):
    return subprocess.run(command, capture_output=True, text=True, check=False, **options)  # fmt: skip


class Lab:
    def __init__(self):
        self.owner = ec.generate_private_key(ec.SECP256R1())
        self.server = Ed25519PrivateKey.generate()
        self.issued = 1000

    def package(self, version):
        """The real package with the lab's key, a version and a stand-in connector."""
        public = base64.b64encode(
            self.owner.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode()
        out = io.BytesIO()
        with (
            tarfile.open(ROOT / "stratum-outer-linux.tar.gz") as given,
            tarfile.open(fileobj=out, mode="w:gz") as made,
        ):
            for item in given.getmembers():
                data = given.extractfile(item).read()
                if item.name == "outer_update.py":
                    data, count = re.subn(
                        rb"(?s)^PUBLISHERS: tuple\[str, \.\.\.\] = \([^)]*\)",
                        f'PUBLISHERS: tuple[str, ...] = ("{public}",)'.encode(),
                        data, count=1, flags=re.MULTILINE,
                    )  # fmt: skip
                    assert count == 1
                elif item.name == "outer_linux.py":
                    data = re.sub(rb'"20\d\d\.[0-9.]+"', f'"{version}"'.encode(), data)
                    data = data.replace(b'MINIMUM = "' + version.encode(), b'MINIMUM = "' + OLD.encode())  # fmt: skip
                elif item.name == "connector_runtime.py":
                    data = CONNECTOR.format(
                        silent=version == SILENT, crashes=version == CRASHES
                    ).encode()
                    if version == BROKEN:
                        data = b"import nothing_like_this\n"
                elif item.name == "requirements-connector.lock" and version == UNPACKED:
                    data = data.replace(b"sha256:", b"sha256:0000")
                elif item.name == "site-service.sh":
                    # Each version writes a unit of its own.
                    data = data.replace(
                        b'Description=Stratum site connector"',
                        f'Description=Stratum site connector {version}"'.encode(),
                    )
                item.size = len(data)
                made.addfile(item, io.BytesIO(data))
        return out.getvalue()

    def install(self):
        """What install.sh does around the pairing."""
        call("useradd", "--system", "--user-group", "--no-create-home", "stratum-site")
        for folder in (DIR, HOLDS, STATE):
            folder.mkdir(parents=True)
        STATE.chmod(0o700)
        with tarfile.open(fileobj=io.BytesIO(self.package(OLD))) as files:
            files.extractall(DIR, filter="data")
        (DIR / ".env").write_text(
            "CONNECTOR_HOST=hub.invalid\nMANAGEMENT_CIDRS=192.0.2.0/25\nSITE_MODE=linux\n"
        )
        call("chown", "stratum-site", str(HOLDS))
        (STATE / "server.pub").write_bytes(
            base64.b64encode(
                self.server.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
            )
        )
        script = str(DIR / "site-service.sh")
        built = call("sh", script, "build")
        assert built.returncode == 0, built.stdout + built.stderr
        made = built.stdout.strip().split("runtime=")[1]
        for step in (("swap", made), ("unit",)):
            done = call("sh", script, *step)
            assert done.returncode == 0, done.stdout + done.stderr
        checked = call("systemd-analyze", "verify", str(UNIT))
        assert "stratum-site.service:" not in checked.stderr, checked.stderr
        call("systemctl", "daemon-reload")
        assert call("systemctl", "enable", "--now", "stratum-site").returncode == 0
        time.sleep(3)

    def offer(self, version, owner=None, **extra):
        data = self.package(version)
        self.issued += 1
        sha = hashlib.sha256(data).hexdigest()
        manifest = {
            "format": 1,
            "kind": "native",
            "version": version,
            "files": {"linux.tar.gz": {"sha256": sha, "size": len(data)}},
        }
        body = {"manifest": manifest, "issued": self.issued}
        signed = (owner or self.owner).sign(
            outer_update.canonical(manifest), ec.ECDSA(hashes.SHA256())
        )
        server = self.server.sign(outer_update.canonical(body))
        folder = HOLDS / "outer"
        folder.mkdir(exist_ok=True)
        (folder / sha).write_bytes(data)
        outer_update.write_json(
            folder / "offer.json",
            {
                **body,
                "signature": base64.b64encode(signed).decode(),
                "server": base64.b64encode(server).decode(),
                **extra,
            },
        )

    def start(self):
        return subprocess.Popen(
            ["sh", str(DIR / "site-service.sh"), "run"],
            env={**os.environ, "STRATUM_UPDATER_EVERY": "2", "STRATUM_UPDATER_CONFIRM": "16"},
            start_new_session=True,
        )  # fmt: skip

    def run(self):
        assert self.start().wait(600) == 0

    def again(self):
        """Forget the waiting time after a passing failure."""
        text = (STATE / "state").read_text()
        (STATE / "state").write_text(re.sub(r"(?m)^after=.*$", "after=0", text))

    def status(self):
        return json.loads((DIR / "updater" / "status.json").read_text())

    def expect(self, what, version, state, rejected, words=""):
        said = self.status()
        print(f"{what}: {said}", flush=True)
        assert f'VERSION = "{version}"' in (DIR / "outer_linux.py").read_text()
        assert (said["state"], said["rejected"]) == (state, rejected)
        assert words in (said["problem"] or "")
        # The unit, the Python and the process belong to that version.
        shown = call("systemctl", "show", "stratum-site", "-p", "ActiveState",
                     "-p", "Description", "-p", "MainPID").stdout  # fmt: skip
        assert "ActiveState=active" in shown, shown
        assert f"Description=Stratum site connector {version}\n" in shown, shown
        pid = re.search(r"MainPID=(\d+)", shown)[1]
        used = os.readlink(DIR / "venv").removesuffix("/venv")
        assert os.readlink(f"/proc/{pid}/exe").startswith(used), "another Python runs"
        assert Path(f"/proc/{pid}").stat().st_uid != 0
        builds = [p for p in (DIR / "runtime").iterdir() if p.is_dir()]
        assert [str(p) for p in builds] == [used], builds


def main():
    if DIR.exists() or UNIT.exists():
        raise SystemExit("This computer has a site connector. Not touching it.")
    lab = Lab()
    lab.install()
    lab.run()
    lab.expect("nothing offered", OLD, "idle", [])

    lab.offer(GOOD, owner=ec.generate_private_key(ec.SECP256R1()))
    lab.run()
    lab.expect("wrong signature", OLD, "refused", [], "publisher key")

    lab.offer(UNPACKED)
    lab.run()
    lab.expect("packages do not match", OLD, "refused", [], "Python packages")
    lab.again()

    lab.offer(BROKEN)
    lab.run()
    lab.expect("does not start", OLD, "refused", [BROKEN], "does not start")

    lab.offer(CRASHES)
    lab.run()
    lab.expect("stops at once", OLD, "refused", [BROKEN, CRASHES], "10 minutes")

    lab.offer(SILENT)
    lab.run()
    gone = [BROKEN, CRASHES, SILENT]
    lab.expect("never connects", OLD, "refused", gone, "10 minutes")
    lab.offer(SILENT)
    lab.run()
    lab.expect("a rejected version stays away", OLD, "refused", gone)

    # The hub goes away just as the new version is installed.
    lab.offer(GOOD)
    job = lab.start()
    while lab.status()["state"] != "installing":
        time.sleep(0.1)
    (HOLDS / "outage").touch()
    assert job.wait(400) == 0
    lab.expect("outage", OLD, "refused", gone, "tried again")
    (HOLDS / "outage").unlink()
    time.sleep(3)

    # The power goes in the middle of the swap, and again while it is watched.
    lab.again()
    lab.offer(GOOD)
    for moment in ("installing", "watching"):
        job = lab.start()
        while lab.status()["state"] != moment:
            time.sleep(0.05)
        os.killpg(job.pid, signal.SIGKILL)
        job.wait()
        call("systemctl", "restart", "stratum-site")
    lab.run()
    lab.expect("power cut", GOOD, "idle", gone)

    # The server was put back: its older version is offered and may return.
    lab.offer(OLD)
    lab.run()
    lab.expect("server rollback", OLD, "idle", gone)

    # The timer by itself, as on a real computer, from here to the end.
    call("sh", str(DIR / "site-service.sh"), "install")
    if "--timer" in sys.argv:
        lab.offer(GOOD)
        for _ in range(60):
            time.sleep(5)
            if f'"{GOOD}"' in (DIR / "outer_linux.py").read_text() and lab.status()["state"] == "idle":  # fmt: skip
                break
        lab.expect("by the timer", GOOD, "idle", gone)
    call("sh", str(DIR / "site-service.sh"), "remove")
    assert not STATE.exists() and not list(UNIT.parent.glob("stratum-site-update*"))
    print("Every step passed")


if __name__ == "__main__":
    main()
