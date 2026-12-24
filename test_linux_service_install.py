"""The Linux service install for real: linux.sh against a hub on loopback.

Off unless STRATUM_TEST_REAL_INSTALL=1, because it needs root, TCP 443 on loopback
and the internet (uv, Python and the pinned packages), and it makes a system user.
It starts no systemd service (STRATUM_SITE_NO_SYSTEMD): the connector is started
by hand, as the service's user and with the service's settings.

    sudo STRATUM_TEST_REAL_INSTALL=1 python -m pytest test_linux_service_install.py
"""

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from test_connectors import PAIR, prepare

HOST = "127.0.0.1"
USER = "stratum-site-test"

pytestmark = pytest.mark.skipif(
    os.getenv("STRATUM_TEST_REAL_INSTALL") != "1"
    or sys.platform != "linux"
    or os.geteuid() != 0,
    reason="set STRATUM_TEST_REAL_INSTALL=1 and run as root on Linux",
)


def test_linux_service_install_pairs_and_connects(client, monkeypatch):
    import connector_hub
    import connector_pki
    import site_install

    monkeypatch.setenv("CONNECTOR_TUNNEL", "0")
    pairing = prepare(client)
    folder = connector_pki.hub_folder(HOST)
    (connector_pki.root() / "enrollment").write_text(HOST + "\n")
    code = f"{HOST} {pairing['code']}.{connector_pki.pin()}"
    # Not pytest's own folder: the service's user must be able to read this one.
    top = Path(tempfile.mkdtemp(prefix="stratum-site-", dir="/var/tmp"))
    top.chmod(0o755)
    site, log = top / "site", top / "install.log"
    helper = top / "bin" / "stratum-site"
    script = top / "linux.sh"
    script.write_bytes(site_install.script("linux.sh"))
    env = {
        **os.environ,
        "NO_PROXY": os.environ.get("NO_PROXY", "") + "," + HOST,
        "no_proxy": os.environ.get("no_proxy", "") + "," + HOST,
        "STRATUM_SITE_DIR": str(site),
        "STRATUM_SITE_STATE": str(top / "state"),
        "STRATUM_SITE_UNITS": str(top / "units"),
        "STRATUM_SITE_HELPER": str(helper),
        "STRATUM_SITE_LOG": str(log),
        "STRATUM_SITE_USER": USER,
        "STRATUM_UPDATER_STATE": str(top / "updater"),
        "STRATUM_SITE_NO_SYSTEMD": "1",
        # Ports nothing else here holds, and no root-only ones.
        "STRATUM_SYSLOG_PORT": "5514",
        "STRATUM_TRAP_PORT": "5162",
    }

    def run(*command, **more):
        return subprocess.run(
            command,
            env={**env, **more},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )

    def state():
        listed = client.get("/connectors?site=" + PAIR["site"]).json()["connectors"]
        return listed[0]["state"] if listed else ""

    async def exercise():
        async with connector_hub.listener(HOST, 443, folder, True):
            first = await asyncio.to_thread(
                run, "sh", str(script), STRATUM_SETUP_CODE=code
            )
            said = first.stdout + first.stderr
            assert first.returncode == 0, said + log.read_text()[-4000:]
            for step in range(1, 7):
                assert f"[{step}/6] " in first.stdout
            assert "as a system service" in first.stdout
            assert (site / "venv/bin/python").exists()
            assert (site / "connector-secrets/site/cert.pem").exists()
            settings = (site / ".env").read_text()
            assert "SITE_MODE=linux" in settings
            unit = (top / "units/stratum-site.service").read_text()
            assert f"User={USER}" in unit and "NoNewPrivileges=true" in unit
            assert (
                f"ExecStart={site}/venv/bin/python {site}/connector_runtime.py" in unit
            )
            if shutil.which("systemd-analyze"):
                # systemd reads the service file without a complaint about it.
                checked = await asyncio.to_thread(
                    run,
                    "systemd-analyze",
                    "verify",
                    str(top / "units/stratum-site.service"),
                )
                assert "stratum-site.service:" not in checked.stdout + checked.stderr
            # The code is in neither the log nor what was printed.
            assert pairing["code"] not in log.read_text() + said
            # The service's settings, as the service's user: it connects.
            service = dict(
                line.split("=", 1)
                for line in (site / "service.env").read_text().splitlines()
                if "=" in line and line[0] != "#"
            )
            assert service["CONNECTOR_KIND"] == "native"
            assert service["CONNECTOR_INTAKE_PORTS"] == "udp=5514,tls=6514,snmp=5162"
            connector = await asyncio.create_subprocess_exec(
                shutil.which("runuser", path="/usr/sbin:/sbin:/usr/bin:/bin"),
                "-u", USER, "--",
                str(site / "venv/bin/python"), str(site / "connector_runtime.py"),
                cwd=site,
                env={"PATH": "/usr/bin:/bin", **service},
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )  # fmt: skip
            try:
                async with asyncio.timeout(60):
                    while await asyncio.to_thread(state) != "connected":
                        assert connector.returncode is None
                        await asyncio.sleep(0.5)
            finally:
                connector.terminate()
                output, _ = await connector.communicate()
            assert b"connector.connected" in output, output.decode()[-3000:]
            # stratum-site: what it is, and what to do about it not running.
            status = await asyncio.to_thread(run, "sh", str(helper), "status")
            assert "Linux service" in status.stdout and "NOT running" in status.stdout
            assert "Paired       yes" in status.stdout
            # An update: no code, the files come over the paired certificate.
            again = await asyncio.to_thread(run, "sh", str(site / "install.sh"))
            assert again.returncode == 0, again.stdout + again.stderr
            assert "Updating the Stratum site connector" in again.stdout
            assert "Already paired" in again.stdout
            # The other kind is refused on a computer that has this one.
            other = await asyncio.to_thread(
                run, "sh", str(site / "install.sh"), "--docker"
            )
            assert other.returncode == 1 and "stratum-site uninstall" in other.stderr

    try:
        asyncio.run(exercise())
        gone = run("sh", str(helper), "uninstall", "--yes")
        assert gone.returncode == 0, gone.stdout + gone.stderr
        assert not site.exists() and not helper.exists()
        assert not (top / "units/stratum-site.service").exists()
    finally:
        subprocess.run(["userdel", USER], capture_output=True, check=False)
        shutil.rmtree(top, ignore_errors=True)
