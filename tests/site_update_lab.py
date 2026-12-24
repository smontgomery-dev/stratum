"""The Docker updaters with real Docker: good, bad and broken versions, a power cut,
a wrong signature and an outage. Only for a throwaway computer without a connector.

    python tests/site_update_lab.py                 site-update.sh (as root)
    python tests/site_update_lab.py pwsh            site-update.ps1 with PowerShell 7

The connector is a stand-in that says it reached Stratum by touching hub-contact.
"""

import base64
import hashlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import outer_update
import site_install

IMAGE, VOLUME = "stratum-site-connector", "stratum-site_updates"
OLD, GOOD, SILENT, BROKEN = "2026.1.1.1", "2026.1.2.1", "2026.1.3.1", "2026.1.4.1"
CONNECTOR = """
import time, pathlib
import outer_version
if __name__ == "__main__":
    while True:
        if not {silent} and not pathlib.Path("/state/outage").exists():
            pathlib.Path("/state/hub-contact").touch()
        time.sleep(1)
"""


def docker(*arguments, **options):
    return subprocess.run(
        ["docker", *arguments], capture_output=True, text=True, check=False, **options
    )


class Lab:
    def __init__(self, folder, shell):
        self.shell = shell
        self.dir, self.state = folder / "site", folder / "updater"
        self.owner, self.server = (
            ec.generate_private_key(ec.SECP256R1()),
            Ed25519PrivateKey.generate(),
        )
        self.issued = 1000

    def bundle(self, version):
        """The real bundle with the lab's key, a version and a stand-in connector."""
        public = base64.b64encode(
            self.owner.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode()
        out = io.BytesIO()
        with (
            tarfile.open(fileobj=io.BytesIO(site_install.bundle())) as given,
            tarfile.open(fileobj=out, mode="w:gz") as made,
        ):
            for item in given.getmembers():
                data = given.extractfile(item).read()
                if item.name == "outer_update.py":
                    data = re.sub(
                        rb"(?s)^PUBLISHERS: tuple\[str, \.\.\.\] = \([^)]*\)",
                        b'PUBLISHERS = ("' + public.encode() + b'",)',
                        data,
                        flags=re.MULTILINE,
                    )
                elif item.name == "outer_version.py":
                    data = f'DOCKER = "{version}"\nMINIMUM = "2026.1.1.1"\n'.encode()
                elif item.name == "connector_runtime.py":
                    data = CONNECTOR.format(silent=version == SILENT).encode()
                    if version == BROKEN:
                        data = b"raise SystemExit(1)\n"
                item.size = len(data)
                made.addfile(item, io.BytesIO(data))
        return out.getvalue()

    def install(self):
        for path in (self.dir, self.state, self.dir / "connector-secrets" / "site"):
            path.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(self.bundle(OLD))) as given:
            given.extractall(self.dir, filter="data")
        for path in self.dir.iterdir():
            path.touch()  # as tar -m in install.sh, or Docker reuses an earlier build's
        (self.dir / ".env").write_text(
            "CONNECTOR_HOST=hub.invalid\nMANAGEMENT_CIDRS=192.0.2.0/25\n"
        )
        (self.state / "server.pub").write_text(
            base64.b64encode(self.server.public_key().public_bytes_raw()).decode()
        )
        done = subprocess.run(
            [
                "docker", "build", "-q", "-t", IMAGE,
                "-f", str(self.dir / "Dockerfile.connector"), str(self.dir),
            ],
            check=False, capture_output=True, text=True,
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
        self.compose("up", "-d")
        time.sleep(4)

    def compose(self, *arguments):
        done = docker(
            "compose", "-f", "compose.connector.yaml", *arguments, cwd=self.dir
        )
        assert done.returncode == 0, done.stderr

    def offer(self, version, owner=None, **extra):
        data = self.bundle(version)
        self.issued += 1
        sha = hashlib.sha256(data).hexdigest()
        manifest = {
            "format": 1,
            "kind": "docker",
            "version": version,
            "files": {"outer.tar.gz": {"sha256": sha, "size": len(data)}},
        }
        body = {"manifest": manifest, "issued": self.issued}
        whole = {
            **body,
            "signature": base64.b64encode(
                (owner or self.owner).sign(
                    outer_update.canonical(manifest), ec.ECDSA(hashes.SHA256())
                )
            ).decode(),
            "server": base64.b64encode(
                self.server.sign(outer_update.canonical(body))
            ).decode(),
            **extra,
        }
        self.inside("rm -rf /state/outer; mkdir /state/outer")
        self.inside(f"cat > /state/outer/{sha}", data)
        self.inside("cat > /state/outer/offer.json", json.dumps(whole).encode())

    def inside(self, command, data=b""):
        subprocess.run(
            ["docker", "run", "--rm", "-i", "-v", f"{VOLUME}:/state", IMAGE,
             "sh", "-c", command],
            input=data, check=True,
        )  # fmt: skip

    def start(self):
        script = self.dir / ("site-update." + ("ps1" if self.shell == "pwsh" else "sh"))
        command = [self.shell, *(["-File"] if self.shell == "pwsh" else []), script]
        return subprocess.Popen(
            [*map(str, command), "run"],
            env={
                **os.environ,
                "STRATUM_SITE_DIR": str(self.dir),
                "STRATUM_UPDATER_STATE": str(self.state),
                "STRATUM_UPDATER_EVERY": "2",
                "STRATUM_UPDATER_CONFIRM": "16",
            },
            start_new_session=True,
        )

    def run(self):
        assert self.start().wait(400) == 0

    def again(self):
        """Forget the waiting time after a passing failure."""
        for name in ("state", "state.json"):
            path = self.state / name
            if path.is_file():
                text = path.read_text()
                text = re.sub(r"^after=.*$", "after=0", text, flags=re.MULTILINE)
                path.write_text(re.sub(r'"after":\d+', '"after":0', text))

    def status(self):
        return json.loads((self.dir / "updater" / "status.json").read_text())

    def running(self):
        found = docker(
            "compose", "-f", "compose.connector.yaml", "exec", "-T", "connector",
            "python", "-c", "import outer_version; print(outer_version.DOCKER)",
            cwd=self.dir,
        ).stdout.strip()  # fmt: skip
        files = (self.dir / "outer_version.py").read_text()
        assert f'"{found}"' in files, "the image and the files differ"
        return found

    def expect(self, what, version, state, rejected, words=""):
        said = self.status()
        print(f"{what}: running {self.running()}, {said}", flush=True)
        assert self.running() == version
        assert (said["state"], said["rejected"]) == (state, rejected)
        assert words in (said["problem"] or "")


def main():
    shell = sys.argv[1] if len(sys.argv) > 1 else "sh"
    if docker("volume", "inspect", VOLUME).returncode == 0:
        raise SystemExit("This computer has a site connector. Not touching it.")
    folder = Path(tempfile.mkdtemp(prefix="stratum-lab-"))
    lab = Lab(folder, shell)
    try:
        lab.install()
        lab.run()
        lab.expect("nothing offered", OLD, "idle", [])

        lab.offer(GOOD, owner=ec.generate_private_key(ec.SECP256R1()))
        lab.run()
        lab.expect("wrong signature", OLD, "refused", [], "publisher key")

        lab.offer(BROKEN)
        lab.run()
        lab.expect("does not start", OLD, "refused", [BROKEN], "does not start")

        lab.offer(SILENT)
        lab.run()
        lab.expect("never connects", OLD, "refused", [BROKEN, SILENT], "10 minutes")
        lab.offer(SILENT)
        lab.run()
        assert lab.running() == OLD, "a rejected version came back by itself"

        # The hub goes away just as the new version is installed.
        lab.offer(GOOD)
        job = lab.start()
        while lab.status()["state"] != "installing":
            time.sleep(0.2)
        lab.inside("touch /state/outage")
        assert job.wait(400) == 0
        lab.expect("outage", OLD, "refused", [BROKEN, SILENT], "tried again")
        lab.inside("rm /state/outage")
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
            lab.compose("restart")
        lab.run()
        lab.expect("power cut", GOOD, "idle", [BROKEN, SILENT])

        # The server was put back: its older version is offered and may return.
        lab.offer(OLD)
        lab.run()
        lab.expect("server rollback", OLD, "idle", [BROKEN, SILENT])
        env = (lab.dir / ".env").read_text()
        assert env == "CONNECTOR_HOST=hub.invalid\nMANAGEMENT_CIDRS=192.0.2.0/25\n"
        print("Every step passed with", shell)
    finally:
        lab.compose("down", "-v")
        docker("rmi", IMAGE, IMAGE + ":next", IMAGE + ":previous")
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    main()
