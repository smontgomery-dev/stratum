"""The dashboard and site connectors on their own ports (serve.py)."""

import asyncio
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from test_connectors import PAIR, prepare
from test_tunnel import HOST, edge_certificate

HERE = Path(__file__).resolve().parent
BASH = shutil.which("bash")


def scope(path, port, host="app.example.net", kind="http"):
    return {
        "type": kind,
        "path": path,
        "server": ("172.18.0.3", port),
        "headers": [(b"host", host.encode())],
    }


@pytest.mark.parametrize(
    "path,connector_only",
    [
        ("/", False),
        ("/login", False),
        ("/inventory", False),
        ("/api/v1/sites", False),
        ("/stratum/console-relay/abc", False),
        ("/stratum/", False),
        ("/stratum/connector/v1", True),
        ("/stratum/site/install.sh", True),
    ],
)
def test_each_port_serves_its_own_routes(monkeypatch, path, connector_only):
    import serve

    guard = serve.PortGuard(None)
    monkeypatch.setenv("CONNECTOR_DEDICATED", "1")
    monkeypatch.setenv("CONNECTOR_HOST", "connect.example.net")
    monkeypatch.setenv("CONNECTOR_ALIASES", "old.example.net")
    assert guard.allowed(scope(path, 8001)) is connector_only
    assert guard.allowed(scope(path, 8000)) is not connector_only
    # The hostname sites used before still reaches the connector channel, but it
    # never opens the dashboard on the connector port.
    assert guard.allowed(scope(path, 8000, "old.example.net:443"))
    assert guard.allowed(scope(path, 8001, "old.example.net")) is connector_only
    # The connector hostname itself belongs on 8001.
    assert guard.allowed(scope(path, 8000, "connect.example.net")) is not connector_only
    # Health answers on both. One hostname for everything stays the default.
    assert guard.allowed(scope("/health", 8000)) and guard.allowed(
        scope("/health", 8001)
    )
    monkeypatch.setenv("CONNECTOR_DEDICATED", "0")
    assert guard.allowed(scope(path, 8000))
    assert guard.allowed(scope(path, 8001)) is connector_only


def test_site_pairs_and_connects_on_the_connector_port(client, monkeypatch, tmp_path):
    """A real server on two ports with https in front, as Cloudflare presents it."""
    import uvicorn
    from websockets.asyncio.client import connect
    from websockets.exceptions import InvalidStatus

    import api
    import connector
    import connector_enroll
    import connector_pki
    import serve

    edge_ca = edge_certificate(tmp_path)
    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_DEDICATED", "1")
    monkeypatch.setenv("CONNECTOR_HOST", HOST)
    monkeypatch.setenv("CONNECTOR_TRANSPORT", "tunnel")
    monkeypatch.setenv("CONNECTOR_PUBLIC_CA", str(edge_ca))
    api.prepare_tunnel()
    pairing = prepare(client)
    pin = connector_pki.pin()
    site = tmp_path / "site"
    trust = ssl.create_default_context(cafile=edge_ca)
    socks = [serve.listen(HOST, 0), serve.listen(HOST, 0)]
    dashboard, sites = (s.getsockname()[1] for s in socks)
    server = uvicorn.Server(
        uvicorn.Config(
            serve.PortGuard(api.app, sites),
            ws="wsproto",
            lifespan="off",
            log_level="warning",
            ssl_certfile=str(tmp_path / "edge.pem"),
            ssl_keyfile=str(tmp_path / "edge.key"),
        )
    )
    states = []

    def get(port, path):
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=trust), urllib.request.ProxyHandler({})
        )
        try:
            with opener.open(f"https://{HOST}:{port}{path}", timeout=10) as reply:
                return reply.status, reply.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    async def exercise():
        task = asyncio.create_task(server.serve(sockets=socks))
        try:
            while not server.started:
                await asyncio.sleep(0.02)
            status, page = await asyncio.to_thread(get, dashboard, "/")
            assert status == 200 and b'id="login"' in page
            for path in ("/", "/inventory", "/app.js", "/docs"):
                assert (await asyncio.to_thread(get, sites, path))[0] == 404
            for port in (dashboard, sites):
                assert (await asyncio.to_thread(get, port, "/health"))[0] == 200
            # 403: the site files are there and want a pairing code. 404: not here.
            path = "/stratum/site/bundle.tar.gz"
            assert (await asyncio.to_thread(get, sites, path))[0] == 403
            assert (await asyncio.to_thread(get, dashboard, path))[0] == 404
            with pytest.raises(InvalidStatus):
                async with connect(
                    f"wss://{HOST}:{dashboard}/stratum/connector/v1",
                    ssl=trust,
                    proxy=None,
                ):
                    pass
            await asyncio.to_thread(
                connector_enroll.enroll, HOST, f"{pairing['code']}.{pin}", site, sites
            )
            agent = asyncio.create_task(
                connector.run(HOST, site, port=sites, notify=states.append)
            )
            try:
                async with asyncio.timeout(20):
                    while "connected" not in states:
                        await asyncio.sleep(0.05)
            finally:
                agent.cancel()
                await asyncio.gather(agent, return_exceptions=True)
        finally:
            server.should_exit = True
            await task

    asyncio.run(exercise())
    listed = client.get("/connectors?site=" + PAIR["site"]).json()["connectors"]
    assert listed[0]["certificate_expires"]


def test_clients_install_over_https_without_a_port(client, monkeypatch):
    """8001 is only the tunnel's origin. A site never sees it, or plain http."""
    import api

    monkeypatch.setenv("CONNECTOR_TUNNEL", "1")
    monkeypatch.setenv("CONNECTOR_DEDICATED", "1")
    monkeypatch.setenv("CONNECTOR_HOST", "connect.example.net")
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://app.example.net")
    monkeypatch.setenv("STRATUM_REQUIRE_MFA", "off")
    api.prepare_tunnel()
    install = prepare(client)["install"]
    assert install["app"].startswith("https://connect.example.net ")
    for text in (install["linux"], install["windows"], install["app"]):
        assert "connect.example.net" in text and "app.example.net" not in text
        assert not re.search(r"connect\.example\.net:\d|http://|:8001\b", text)
    for name in ("linux", "windows"):
        assert "https://connect.example.net/stratum/site/" in install[name]


def test_hub_certificate_names_both_hostnames(client, monkeypatch):
    """Sites paired under the earlier name still recognize the server."""
    from cryptography import x509

    import connector_pki

    monkeypatch.setenv("CONNECTOR_HOST", "old.example.net")
    connector_pki.hub_folder()
    pin = connector_pki.pin()
    monkeypatch.setenv("CONNECTOR_HOST", "connect.example.net")
    monkeypatch.setenv("CONNECTOR_ALIASES", "old.example.net")
    cert = x509.load_pem_x509_certificate(
        (connector_pki.hub_folder() / "cert.pem").read_bytes()
    )
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert set(names.get_values_for_type(x509.DNSName)) >= {
        "connect.example.net",
        "old.example.net",
    }
    assert connector_pki.pin() == pin


def test_ports_can_be_bound_and_are_published():
    import serve

    with serve.listen(HOST, 0) as sock:
        assert sock.family == socket.AF_INET and sock.getsockname()[1]
    compose = (HERE / "compose.yaml").read_text(encoding="utf-8")
    assert "${STRATUM_PORT:-8000}:8000" in compose
    assert "${STRATUM_CONNECTOR_PORT:-8001}:8001" in compose


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_set_tunnel_with_a_connector_hostname(tmp_path):
    shutil.copy(HERE / "stratumctl", tmp_path / "stratumctl")
    env = tmp_path / ".env"
    env.write_bytes(
        b"STRATUM_PUBLIC_URL=https://old.example.net\nCONNECTOR_HOST=old.example.net\n"
        b"CONNECTOR_TUNNEL=1\nCONNECTOR_BIND=127.0.0.1\nSTRATUM_LISTEN=0.0.0.0\n"
    )

    def ctl(*args):
        done = subprocess.run(
            [BASH, "stratumctl", *args],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        values = dict(
            line.split("=", 1) for line in env.read_text().splitlines() if "=" in line
        )
        return done, values

    own = ("--own-cloudflared", "--no-start")
    done, values = ctl(
        "set-tunnel",
        "app.example.net",
        "--connector",
        "https://Connect.example.net/",
        *own,
    )
    assert done.returncode == 0, done.stderr
    assert values["STRATUM_PUBLIC_URL"] == "https://app.example.net"
    assert values["CONNECTOR_HOST"] == "connect.example.net"
    assert values["CONNECTOR_ALIASES"] == "old.example.net"
    assert values["CONNECTOR_DEDICATED"] == values["CONNECTOR_TUNNEL"] == "1"
    assert "app.example.net  ->  http://THIS-SERVER:8000" in done.stdout
    assert "connect.example.net  ->  http://THIS-SERVER:8001" in done.stdout
    assert "https://connect.example.net on 443" in done.stdout
    # Running it again, or without --connector, keeps the split and the old name.
    done, again = ctl("set-tunnel", "app.example.net", *own)
    assert done.returncode == 0 and again == values
    # The same name for both goes back to one hostname.
    done, one = ctl(
        "set-tunnel", "app.example.net", "--connector", "app.example.net", *own
    )
    assert done.returncode == 0 and one["CONNECTOR_DEDICATED"] == "0"
    assert one["CONNECTOR_HOST"] == "app.example.net"
    for bad in (("--connector",), ("--connector", "nodots"), ("--connector", "a b.c")):
        done, after = ctl("set-tunnel", "app.example.net", *bad)
        assert done.returncode != 0 and after == one
