"""One Windows computer as site connector, DHCP/DNS agent or both.

The Windows service modules run here with stand-ins for pywin32, so no service,
folder permission or firewall rule of this computer is touched."""

import asyncio
import base64
import json
import sys
import threading
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import dhcp_role
from test_client_identity import FakeServer, Site, relay
from test_connectors import SITE

HERE = Path(__file__).resolve().parent
MODULES = ("site_service", "site_status", "site_menu", "site_setup", "site_firewall")


class Framework:
    def __init__(self, args):
        self.args = args

    def ReportServiceStatus(self, *args, **kwargs):
        pass


@pytest.fixture
def host(monkeypatch, tmp_path):
    """site_service with its folders in tmp_path, and the permissions it set."""
    monkeypatch.syspath_prepend(str(HERE / "windows"))
    for name in (
        "servicemanager",
        "win32security",
        "win32service",
        "winreg",
        "pywintypes",
        "tkinter",
    ):
        monkeypatch.setitem(sys.modules, name, MagicMock())
    sys.modules["win32service"].SERVICE_STOPPED = 1
    sys.modules["win32service"].SERVICE_RUNNING = 4
    sys.modules["pywintypes"].error = type("error", (Exception,), {})
    util = types.ModuleType("win32serviceutil")
    util.ServiceFramework = Framework
    monkeypatch.setitem(sys.modules, "win32serviceutil", util)
    for name in MODULES:
        monkeypatch.delitem(sys.modules, name, raising=False)
    import site_service

    # Not in tmp_path itself: the hub fixtures make a "site" there, which is the
    # same folder on Windows.
    (tmp_path / "connector").mkdir()
    monkeypatch.setattr(site_service, "SETTINGS", tmp_path / "connector" / "Site")
    monkeypatch.setattr(
        site_service, "AGENT_SETTINGS", tmp_path / "connector" / "Agent"
    )
    monkeypatch.setattr(
        site_service.SiteService, "root", tmp_path / "connector" / "Site"
    )
    monkeypatch.setattr(
        site_service.AgentService, "root", tmp_path / "connector" / "Agent"
    )
    acl = {}
    monkeypatch.setattr(
        site_service,
        "secure",
        lambda path, sid, extra="": acl.update({path: (sid, extra)}),
    )
    yield types.SimpleNamespace(
        service=site_service,
        site=tmp_path / "connector" / "Site",
        agent=tmp_path / "connector" / "Agent",
        acl=acl,
    )
    for name in MODULES:
        sys.modules.pop(name, None)


def connector(host):
    host.site.mkdir()
    for name in ("ca.pem", "cert.pem", "key.pem"):
        (host.site / name).write_text(name)
    (host.site / "connection.json").write_text(
        json.dumps({"host": "stratum.example.net", "networks": "192.0.2.0/25"})
    )
    (host.site / "status").write_text("connected")
    return {p.name: p.read_bytes() for p in host.site.iterdir()}


def quick(init):
    """Link without the wait for an address nothing answers at."""

    def make(self, address, pin=None, port=None, timeout=0.3):
        init(self, address, pin, port, 0.3)

    return make


def pairing(seen=None):
    def pair(code, state, beside_connector):
        if seen is not None:
            seen.append(beside_connector)
        config = {
            "addresses": ["192.0.2.30"],
            "fingerprint": "ab" * 32,
            "id": "a1",
            "secret": "s",
            "name": "dc01",
            "site": SITE,
        }
        dhcp_role.save_config(state, config)
        return config

    return pair


def test_adding_the_agent_leaves_the_connector_alone(host):
    before = connector(host)
    seen = []
    (host.agent).mkdir()
    (host.agent / "dhcp-agent-state.json").write_text("{}")  # of an earlier pairing
    host.service.save_agent(host.agent, "code", pairing(seen), host.site)
    assert {p.name: p.read_bytes() for p in host.site.iterdir()} == before
    assert dhcp_role.load_config(host.agent)["name"] == "dc01"
    assert not (host.agent / "dhcp-agent-state.json").exists()
    assert seen == [True]  # it also tries the connector on loopback
    # Only SYSTEM and administrators, and the status word for whoever is signed in.
    # Never the connector's service account: the agent runs as LocalSystem.
    assert host.acl[host.agent] == ("SY", "")
    assert host.acl[host.agent / "status"] == ("SY", "FW")
    assert (
        host.service.SiteService([]).ready() and host.service.AgentService([]).ready()
    )


def test_saving_the_connector_leaves_the_agent_alone(host, monkeypatch, tmp_path):
    import connector  # noqa: F401 - takes the real tls before the stand-in below
    import connector_link

    host.service.save_agent(host.agent, "code", pairing(), host.site)
    before = {p.name: p.read_bytes() for p in host.agent.iterdir()}
    monkeypatch.setattr(connector_link, "tls", lambda *a, **k: None)
    source = tmp_path / "source"
    source.mkdir()
    for name in host.service.REQUIRED:
        (source / name).write_text(name)
    monkeypatch.setattr(host.service, "updates_folder", lambda root, sid: None)
    host.service.save(
        host.site, "S-1", "stratum.example.net", "192.0.2.0/25", source, "", True
    )
    assert host.service.connector_paired(host.site)
    assert {p.name: p.read_bytes() for p in host.agent.iterdir()} == before


def test_each_service_stops_at_once_without_its_role(host):
    assert not host.service.SiteService([]).ready()
    assert not host.service.AgentService([]).ready()
    host.service.save_agent(host.agent, "code", pairing(), host.site)
    assert not host.service.SiteService([]).ready()
    assert host.service.AgentService([]).ready()


@pytest.mark.parametrize("beside", [False, True])
def test_an_agent_from_an_earlier_version_moves_to_its_own_folder(host, beside):
    if beside:
        connector(host)
    else:
        host.site.mkdir()
        (host.site / "status").write_text("agent")
    pairing()(None, host.site, False)
    (host.site / "dhcp-agent-state.json").write_text('{"full": 1}')
    (host.site / "dhcp-agent-status.json").write_text("{}")
    assert host.service.AgentService([]).ready()
    assert dhcp_role.load_config(host.agent)["secret"] == "s"
    assert (host.agent / "dhcp-agent-state.json").read_text() == '{"full": 1}'
    assert not list(host.site.glob("dhcp-agent*"))
    # The old folder's status was the agent's unless a connector is paired there.
    assert (host.site / "status").exists() is beside
    assert host.service.SiteService([]).ready() is beside
    assert not host.service.adopt_agent(host.agent, host.site)


def test_a_half_finished_move_is_tried_again(host, monkeypatch):
    host.site.mkdir()
    pairing()(None, host.site, False)
    replace = host.service.os.replace
    monkeypatch.setattr(host.service.os, "replace", MagicMock(side_effect=OSError))
    assert not host.service.AgentService([]).ready()
    assert (host.site / "dhcp-agent.json").is_file()
    monkeypatch.setattr(host.service.os, "replace", replace)
    assert host.service.AgentService([]).ready()


@pytest.mark.parametrize(
    "hint,connector,agent,view",
    [
        (False, False, False, "setup"),
        (False, True, False, "menu"),
        (False, True, True, "menu"),
        (False, False, True, "agent"),
        (True, True, False, "agent"),  # the agent installer on a connector
        (True, False, False, "agent"),
    ],
)
def test_what_the_settings_program_opens(host, hint, connector, agent, view):
    assert host.service.first_view(hint, connector, agent) == view


def test_the_tray_shows_every_role(host, monkeypatch):
    import site_status

    monkeypatch.setattr(site_status, "service_state", lambda service=None: 4)

    def names():
        return [(name, code) for name, code, *_ in site_status.roles()]

    read = site_status.read
    monkeypatch.setattr(
        site_status,
        "read",
        lambda service="x", root=host.site: read(service, root),
    )
    assert names() == [("Site connector", "running")]
    host.service.save_agent(host.agent, "code", pairing(), host.site)
    assert names() == [("DHCP/DNS agent", "agent-starting")]
    connector(host)
    assert names() == [
        ("Site connector", "connected"),
        ("DHCP/DNS agent", "agent-starting"),
    ]
    assert site_status.worst(site_status.roles()) == "waiting"
    (host.agent / "status").write_text("agent")
    assert site_status.worst(site_status.roles()) == "connected"
    # Uninstalling the connector from Stratum does not offer to remove the app.
    (host.site / "status").write_text("uninstalled")
    assert "agent on this computer keeps running" in site_status.roles()[0][3]


def test_only_the_agent_service_restarts_for_the_agent(host, monkeypatch):
    import site_menu

    calls = []
    monkeypatch.setattr(site_menu, "stop", lambda s="site": calls.append(("stop", s)))
    monkeypatch.setattr(site_menu, "start", lambda s="site": calls.append(("start", s)))
    monkeypatch.setattr(site_menu, "save_agent", lambda root, code: {"name": "dc01"})
    agent = host.service.AGENT_SERVICE
    site_menu.apply_agent("code", host.agent)
    assert calls == [("stop", agent), ("start", agent)]
    before = connector(host)
    host.agent.mkdir()
    site_menu.remove_agent(host.agent)
    assert calls[2:] == [("stop", agent)] and not host.agent.exists()
    assert {p.name: p.read_bytes() for p in host.site.iterdir()} == before


def test_agent_reports_to_the_connector_on_its_own_computer(
    client, host, monkeypatch, tmp_path
):
    """Paired and reporting over loopback, with this computer's own address outside
    the site's management networks and the LAN address in the code out of reach."""
    import connector_release

    connector_release.signing_key()  # the hub has signed a release
    site = Site(client, monkeypatch, tmp_path)
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    setup = dhcp_role.read_setup_code(added["setup"])
    assert len(base64.b64decode(setup["k"])) == 32
    code = dhcp_role.setup_code(
        added["code"], ["127.0.0.9"], setup["f"], SITE, setup["k"]
    )
    connector(host)
    status = []

    async def scenario():
        listener = dhcp_role.Listener(site.context, accept=lambda address: False)
        await listener.start("127.0.0.1", 0)
        monkeypatch.setattr(dhcp_role, "PORT", listener.port)
        done = asyncio.Event()
        loop = asyncio.create_task(relay(site, listener, done))
        try:
            await asyncio.to_thread(
                host.service.save_agent, host.agent, code, None, host.site
            )
            saved = dhcp_role.load_config(host.agent)
            assert saved["addresses"] == ["127.0.0.9", "127.0.0.1"]
            collector = dhcp_role.Collector(
                host.agent, run=FakeServer(), classes=lambda *_: {}
            )
            status.append(await asyncio.to_thread(dhcp_role.run_once, saved, collector))
            await asyncio.sleep(0.2)
        finally:
            done.set()
            await loop
            listener.close()
        # Stratum said where the site's connector is: the agent follows it, with
        # the address that works first and loopback kept.
        assert saved["addresses"] == ["127.0.0.1", "192.0.2.30"]
        assert dhcp_role.load_config(host.agent)["addresses"] == saved["addresses"]
        # Out of reach: the message names the LAN address, not loopback.
        monkeypatch.setattr(dhcp_role.Link, "__init__", quick(dhcp_role.Link.__init__))
        status.append(await asyncio.to_thread(dhcp_role.run_once, saved, collector))

    asyncio.run(scenario())
    assert status[0]["ok"] and status[0]["address"] == "127.0.0.1"
    assert not status[1]["ok"] and "192.0.2.30" in status[1]["problem"]
    assert status[1]["state"] == "unreachable"
    assert client.get("/dhcp-servers").json()["servers"][0]["state"] == "reporting"
    # Updates are checked against the key in the setup code from the first one on.
    pinned = (host.agent / "release.pub").read_text()
    assert pinned == setup["k"] == connector_release.public_key()


def test_other_addresses_still_have_to_be_in_the_site_networks():
    async def scenario():
        listener = dhcp_role.Listener(None, accept=lambda address: False)
        writer = MagicMock()
        writer.get_extra_info = {
            "peername": ("192.0.2.9", 5),
            "sockname": ("192.0.2.30", 6516),
        }.get
        await listener.handle(MagicMock(), writer)
        assert listener.counts["refused"] == 1 and writer.close.called

    asyncio.run(scenario())


def test_agent_loop_stays_in_its_own_folder(host, monkeypatch):
    connector(host)
    host.service.save_agent(host.agent, "code", pairing(), host.site)
    before = {p.name for p in host.site.iterdir()}
    stop = threading.Event()

    def run_once(config, collector, release, install):
        stop.set()
        return {"ok": True, "at": 0}

    monkeypatch.setattr(dhcp_role, "run_once", run_once)
    monkeypatch.setattr(host.service, "state", MagicMock())
    monkeypatch.setitem(sys.modules, "dhcp_role", dhcp_role)
    import connector_runtime

    monkeypatch.setattr(
        connector_runtime.Runtime, "activate", lambda self, version: None
    )
    host.service.agent_work(host.agent, stop, every=0.01)
    assert {p.name for p in host.site.iterdir()} == before
    assert (host.agent / "updates" / "releases").is_dir()
    assert json.loads((host.agent / "dhcp-agent-status.json").read_text())["ok"]
