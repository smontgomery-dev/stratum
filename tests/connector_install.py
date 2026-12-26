"""Run the installed file sets as separate local processes. No live device access."""

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from zipfile import ZipFile

import httpx

ROOT = Path(__file__).resolve().parents[1]


def stage(folder, dockerfile):
    folder.mkdir()
    for line in (ROOT / dockerfile).read_text().splitlines():
        if not line.startswith("COPY "):
            continue
        for pattern in line.split()[1:-1]:
            for source in ROOT.glob(pattern):
                dest = folder / source.name
                if source.is_dir():
                    shutil.copytree(source, dest)
                else:
                    shutil.copyfile(source, dest)


def stop(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=8)


def wait_for(check):
    for _ in range(100):
        try:
            if check():
                return
        except (httpx.ConnectError, httpx.ConnectTimeout):
            pass
        time.sleep(0.25)
    raise RuntimeError("Timed out waiting for the loopback install")


def main(installed_service=None, after=None):
    """after(api, central) runs once the site process is connected, and ends the test."""
    sys.path.insert(0, str(ROOT))
    from connector_lab import generate
    from package_connector import build

    with tempfile.TemporaryDirectory() as scratch, ExitStack() as stack:
        root = Path(scratch)
        central, edge = root / "central", root / "edge"
        stage(central, "Dockerfile")
        windows = os.getenv("STRATUM_TEST_WINDOWS")
        if windows:
            # Work only with a fresh administrative extraction, never an installed profile.
            assert not (Path(windows) / "Site").exists()
            shutil.copytree(windows, edge)
        else:
            package = root / "site.zip"
            build(package)
            with ZipFile(package) as files:
                assert not any(
                    name.endswith((".pem", ".env", ".db", "pairing-code"))
                    for name in files.namelist()
                )
                files.extractall(edge)
            for line in (edge / "Dockerfile.connector").read_text().splitlines():
                if line.startswith("COPY "):
                    assert all((edge / name).is_file() for name in line.split()[1:-1])
        assert not (edge / "db.py").exists()
        host = "127.0.0.1"
        generate(root / "connector-secrets", host)
        (root / "connector-secrets" / "hub").rename(central / "hub")
        (root / "connector-secrets" / "site").rename(edge / "site")
        with socket.socket() as sock:
            sock.bind((host, 0))
            port = sock.getsockname()[1]
        paths = os.pathsep.join(
            str(Path(p).resolve())
            for p in os.getenv("PYTHONPATH", "").split(os.pathsep)
            if p
        )
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE")
        }
        env.update(
            PYTHONPATH=paths,
            MANAGEMENT_CIDRS="192.0.2.0/24",
            PYTHONDONTWRITEBYTECODE="1",
        )
        backend = dict(
            env,
            LOCAL_HTTP="1",
            STATE="state",
            CONNECTOR_TLS="hub",
            HUB_BIND=host,
            HUB_PORT="443",
        )
        branch = dict(
            env,
            CONNECTOR_HOST=host,
            CONNECTOR_TLS="site",
            MANAGEMENT_CIDRS="192.0.2.0/25",
        )

        def start(folder, settings, *args):
            process = subprocess.Popen(
                [sys.executable, *args], env=settings, cwd=folder
            )
            stack.callback(stop, process)
            return process

        password = secrets.token_urlsafe(24)
        bootstrap = """import db,sys
db.init()
with db.engine.begin() as c:
    db.run(c,"INSERT INTO users(name,digest,role) VALUES('lab',:d,'admin')",d=db.digest(sys.stdin.read()))
"""
        subprocess.run(
            [sys.executable, "-c", bootstrap],
            input=password.encode(),
            cwd=central,
            env=backend,
            check=True,
        )
        start(
            central,
            backend,
            "-m",
            "uvicorn",
            "api:app",
            "--ws",
            "wsproto",
            "--host",
            host,
            "--port",
            str(port),
            "--no-access-log",
        )
        worker = start(central, backend, "poll.py")
        hub = start(central, backend, "connector_hub.py")
        api = stack.enter_context(
            httpx.Client(
                base_url=f"http://{host}:{port}",
                headers={"X-Stratum": "1"},
                trust_env=False,
            )
        )
        wait_for(lambda: api.get("/health").is_success)
        api.post(
            "/login", json={"username": "lab", "password": password}
        ).raise_for_status()
        api.post(
            "/organizations/current", json={"name": "Lab", "networks": "192.0.2.0/24"}
        ).raise_for_status()
        api.post(
            "/sites", json={"name": "Branch", "networks": "192.0.2.0/25"}
        ).raise_for_status()
        pair = (
            api.post("/connectors", json={"name": "lab-1", "site": "Branch"})
            .raise_for_status()
            .json()
        )
        code = edge / "site" / "pairing-code"
        code.write_text(pair["code"], encoding="ascii")
        if installed_service:
            agent = installed_service(edge / "site", host)
            stack.callback(agent.stop)
            code = agent.settings / "pairing-code"
        elif windows:
            profile = {"host": host, "networks": "192.0.2.0/25", "routing": False}
            (edge / "site" / "connection.json").write_text(json.dumps(profile))
            agent = subprocess.Popen(
                [str(edge / "StratumConnector.exe"), "--foreground"],
                cwd=edge,
                env={k: v for k, v in env.items() if k != "PYTHONPATH"},
            )
            stack.callback(stop, agent)
        else:
            if after:
                branch.update(
                    CONNECTOR_STATE=str(root / "site-state"),
                    CONNECTOR_INTAKE_PORTS="udp=25514,tls=26514,snmp=25162",
                )
                (root / "site-state").mkdir()
            agent = start(
                edge, branch, "connector_runtime.py" if after else "connector.py"
            )

        def online():
            assert all(proc.poll() is None for proc in (agent, worker, hub))
            return (
                api.get("/connectors?site=Branch")
                .raise_for_status()
                .json()["connectors"][0]["state"]
                == "connected"
            )

        wait_for(online)
        if after:
            return after(api, central)
        if windows or installed_service:
            wait_for(lambda: not code.exists())
            wait_for(lambda: (code.parent / "status").read_text() == "connected")
            # A frozen connector ships without module sources. Require a signed
            # release to survive its trial before interrupting the hub.
            from connector_release import version

            updates = code.parent / "updates"

            def confirmed(api):
                """The connector runs the release for its launcher, past its trial."""
                try:
                    current = json.loads((updates / "current.json").read_text())
                except (OSError, ValueError):  # not there yet, or being replaced
                    return False
                return (
                    current["version"] == version(api)
                    and not (updates / "trial.json").exists()
                )

            # The launcher of an earlier install may take only the API 1 release.
            launcher = agent.launcher_api if installed_service else 2
            wait_for(lambda: confirmed(launcher))
            assert (updates / "release.pub").is_file()
            print("Windows connector confirmed the signed hub release.")
            if installed_service:
                agent.intake()
        else:
            code.unlink()
        stop(hub)
        wait_for(
            lambda: (
                api.get("/connectors?site=Branch")
                .raise_for_status()
                .json()["connectors"][0]["state"]
                == "offline"
            )
        )
        hub = start(central, backend, "connector_hub.py")
        wait_for(online)
        if installed_service and agent.upgrade():
            # The MSI upgrade stops the service. It must return on its own.
            wait_for(lambda: (code.parent / "status").read_text() == "connected")
            wait_for(online)
            # The new launcher moves on from the release the earlier one took.
            wait_for(lambda: confirmed(2))
            agent.check_user()
            agent.intake()
            print("Upgraded Windows connector reconnected without Save & connect.")
        # The site holds its own listener certificate, and none of the server's data.
        assert {p.name for p in (edge / "state").glob("*")} <= {"syslog-tls"}
        api.post("/connectors/" + pair["id"] + "/revoke", json={}).raise_for_status()
        if windows or installed_service:
            wait_for(lambda: (code.parent / "status").read_text() == "rejected")
        print(
            "Separate API, worker, hub and outbound site process passed enrollment, hub restart and revocation on loopback TCP 443."
        )


if __name__ == "__main__":
    main()
