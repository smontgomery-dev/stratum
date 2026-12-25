"""DHCP/DNS identities and the client drill-down (2026-12-19): fingerprints, DHCP
packet parsing, the DHCP/DNS role of the connector (dhcp_role.py: setup codes,
collector, agent link to the on-site connector) and the hub side, and what
admins and viewers can read. Addresses are
documentation ranges only."""

import asyncio
import base64
import hashlib
import ssl

import pytest

import client_identity as ci
import dhcp_role
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, PAIR, SITE, prepare

WINDOWS_11 = [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]


@pytest.mark.parametrize(
    "args,os,category",
    [
        (
            {"vendor_class": "MSFT 5.0", "prl": WINDOWS_11},
            "Windows 10 or 11",
            "computer",
        ),
        ({"vendor_class": "android-dhcp-13"}, "Android 13", "phone"),
        ({"prl": "1,121,3,6,15,108,114,119,252"}, "iOS or iPadOS", "phone"),
        ({"prl": "1,121,3,6,15,108,114,119,252,95,44,46"}, "macOS", "computer"),
        (
            {"vendor_class": "Cisco Systems, Inc. IP Phone CP-8845"},
            "Cisco IP phone",
            "phone-voip",
        ),
        ({"hostname": "SEP0123456789AB"}, "Cisco IP phone", "phone-voip"),
        ({"hostname": "BRW0123456789AB"}, "Brother printer", "printer"),
        ({"vendor_class": "udhcp 1.36.1"}, "Embedded Linux (BusyBox)", "iot"),
        ({"mac": "da:a1:19:00:00:01"}, "Phone, tablet or laptop", "phone"),
    ],
)
def test_fingerprints(args, os, category):
    found = ci.fingerprint(**args)
    assert (found["os"], found["category"]) == (os, category)
    assert 0 < found["confidence"] <= 95 and found["evidence"]


def test_fingerprint_agreement_and_conflict():
    alone = ci.fingerprint(vendor_class="MSFT 5.0")
    both = ci.fingerprint(
        vendor_class="MSFT 5.0", prl=WINDOWS_11, hostname="DESKTOP-AB12CD3"
    )
    assert both["confidence"] > alone["confidence"] and both["os"] == "Windows 10 or 11"
    # A host name that says iPhone with a Windows request list lowers confidence.
    mixed = ci.fingerprint(prl=WINDOWS_11, hostname="iPhone")
    assert mixed["confidence"] < ci.fingerprint(prl=WINDOWS_11)["confidence"]
    assert ci.fingerprint() == {
        "os": None,
        "category": None,
        "confidence": 0,
        "evidence": [],
    }
    # A universal MAC with nothing else is unknown, not guessed.
    assert ci.fingerprint(mac="00:11:22:33:44:55")["os"] is None


def test_values():
    assert ci.mac_text("AA-BB-CC-DD-EE-01") == "aa:bb:cc:dd:ee:01"
    assert ci.mac_text("aabbccddee01") == "aa:bb:cc:dd:ee:01"
    for bad in (
        "",
        "ff:ff:ff:ff:ff:ff",
        "00:00:00:00:00:00",
        "aa:bb",
        "zz:bb:cc:dd:ee:ff",
    ):
        assert ci.mac_text(bad) is None
    assert ci.randomized("da:a1:19:00:00:01") and not ci.randomized("00:11:22:33:44:55")
    assert ci.ip_text("192.0.2.5") == "192.0.2.5"
    assert ci.ip_text("127.0.0.1") is None and ci.ip_text("2001:db8::1") is None
    assert (
        ci.host_text("Laptop-7.") == "laptop-7"
        or ci.host_text("Laptop-7.") == "Laptop-7"
    )
    assert ci.host_text("<script>") is None and ci.host_text("a..b") is None


def test_packets():
    data = ci.make_packet(
        "aa:bb:cc:dd:ee:10",
        kind=3,
        hostname="desk-10",
        prl=WINDOWS_11,
        vendor="MSFT 5.0",
        requested="192.0.2.50",
        server="192.0.2.5",
    )
    assert ci.packet(data) == {
        "mac": "aa:bb:cc:dd:ee:10",
        "ip": "192.0.2.50",
        "hostname": "desk-10",
        "vendor_class": "MSFT 5.0",
        "user_class": None,
        "prl": ",".join(map(str, WINDOWS_11)),
        "message": "request",
        "server": "192.0.2.5",
    }
    # Server replies (OFFER/ACK), truncated or malformed packets are ignored.
    assert ci.packet(ci.make_packet("aa:bb:cc:dd:ee:10", kind=2)) is None
    assert ci.packet(data[:200]) is None
    assert ci.packet(data[:-3] + bytes([12, 40, 65])) is None
    assert ci.packet(b"\x02" + data[1:]) is None


def site(client):
    login(client)
    assert client.post(
        "/organizations/current", json={"name": "Main", "networks": "192.0.2.0/24"}
    ).is_success
    assert client.post(
        "/sites", json={"name": SITE, "networks": "192.0.2.0/25"}
    ).is_success


LEASES = [
    {
        "ip": "192.0.2.50",
        "mac": "aabbccddee10",
        "hostname": "DESKTOP-AB12CD3",
        "state": "Active",
        "expires": 4102444800,
        "scope": "192.0.2.0",
        "vendor_class": "MSFT 5.0",
    },
    {
        "ip": "192.0.2.51",
        "mac": "aabbccddee11",
        "hostname": "Pixel-7",
        "state": "Active",
        "vendor_class": "android-dhcp-14",
    },
    {"ip": "192.0.2.52", "mac": "not-a-mac", "hostname": "skipped"},
]
NAMES = [
    {"name": "desktop-ab12cd3.corp.example.", "ip": "192.0.2.50"},
    {"name": "bad name", "ip": "192.0.2.50"},
]


class Site:
    """The hub, one paired site connector with an agent-link listener, and the
    exchange loop between them (what connector.py does every few seconds)."""

    def __init__(self, client, monkeypatch, tmp_path):
        import connector_hub as hub
        import connector_pki
        import connectors
        import site_receiver
        from test_tunnel import site_folder

        monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
        connector_pki.hub_folder()
        prepare(client)
        self.client, self.hub = client, hub
        code = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()[
            "code"
        ]
        _, fingerprint = site_folder(tmp_path, connector_pki)
        self.session = connectors.authenticate(fingerprint, code)
        cert, key = tmp_path / "agent-cert.pem", tmp_path / "agent-key.pem"
        site_receiver.make_certificate(cert, key)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.pem = cert.read_text()
        # The connector tells the hub its LAN address and its receiver certificate.
        self.exchange({"intake": {"certificate": self.pem}})

    def exchange(self, extra=None, listener=None):
        # Like connector.py, every exchange reports the connector's LAN address.
        message = dict(EMPTY, lan="192.0.2.30", **(extra or {}))
        sent = listener.outgoing() if listener else None
        if sent is not None:
            message["dhcp"] = sent
        jobs = site_exchange(self.session, message)
        if listener:
            listener.delivered(sent)
            listener.apply(jobs.get("dhcp"))
        return jobs


async def relay(site, listener, done):
    while not done.is_set():
        site.exchange(listener=listener)
        await asyncio.sleep(0.05)


class FakeServer:
    """PowerShell answers for a Windows DHCP and DNS server."""

    def __init__(self, leases=LEASES, names=NAMES):
        self.leases, self.names = leases, names

    def __call__(self, script):
        if "DhcpServer" in script:
            return {
                "dhcp": True,
                "scopes": ["192.0.2.0"],
                "leases": self.leases,
                "audit": None,
            }
        return {"dns": True, "names": self.names}


def test_agent_pairs_and_reports_through_the_site_connector(
    client, monkeypatch, tmp_path
):
    site = Site(client, monkeypatch, tmp_path)
    # Adding an agent gives a one-time setup code naming the connector and its pin.
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    setup = dhcp_role.read_setup_code(added["setup"])
    assert setup["a"] == ["192.0.2.30"] and setup["c"] == added["code"]
    assert setup["f"] == dhcp_role.fingerprint(ssl.PEM_cert_to_DER_cert(site.pem))
    assert client.get("/dhcp-servers").json()["servers"][0]["state"] == "waiting"

    async def scenario():
        listener = dhcp_role.Listener(site.context)
        await listener.start("127.0.0.1", 0)
        monkeypatch.setattr(dhcp_role, "PORT", listener.port)
        done = asyncio.Event()
        loop = asyncio.create_task(relay(site, listener, done))
        state = tmp_path / "agent"
        try:
            # A wrong code is refused in plain words.
            bad = dhcp_role.setup_code("0000-0000", ["127.0.0.1"], setup["f"], SITE)
            with pytest.raises(
                dhcp_role.AgentError, match="did not accept this setup code"
            ):
                await asyncio.to_thread(dhcp_role.pair, bad, "DC01", None)
            # A pinned fingerprint that does not match is refused before anything is sent.
            wrong = dhcp_role.setup_code(added["code"], ["127.0.0.1"], "0" * 64, SITE)
            with pytest.raises(
                dhcp_role.AgentError, match="not the one Stratum expects"
            ):
                await asyncio.to_thread(dhcp_role.pair, wrong, "DC01", None)
            good = dhcp_role.setup_code(added["code"], ["127.0.0.1"], setup["f"], SITE)
            config = await asyncio.to_thread(dhcp_role.pair, good, "DC01", state)
            assert config["id"] == added["id"] and config["name"] == "dc01"
            # The code works once.
            with pytest.raises(dhcp_role.AgentError):
                await asyncio.to_thread(dhcp_role.pair, good, "DC01", None)
            saved = dhcp_role.load_config(state)
            assert saved["secret"] == config["secret"]
            collector = dhcp_role.Collector(
                state, run=FakeServer(), classes=lambda *_: {}
            )
            status = await asyncio.to_thread(dhcp_role.run_once, saved, collector)
            assert status["ok"] and status["leases"] == 2 and status["names"] == 2
            for _ in range(40):
                if not listener.reports:
                    break
                await asyncio.sleep(0.05)
            # A second run sends only what changed.
            again = await asyncio.to_thread(dhcp_role.run_once, saved, collector)
            assert again["ok"] and again["leases"] == 0
            # An agent with a wrong secret is refused.
            forged = dict(saved, secret="nope")
            refused = await asyncio.to_thread(dhcp_role.run_once, forged, collector)
            assert (
                not refused["ok"] and "does not know this agent" in refused["problem"]
            )
            await asyncio.sleep(0.2)
        finally:
            done.set()
            await loop
            listener.close()

    asyncio.run(scenario())

    listing = client.get("/dhcp-servers").json()["servers"][0]
    assert listing["state"] == "reporting" and listing["connector"] == "branch-2"
    assert (
        listing["hostname"] == "DC01"
        and listing["leases"] == 2
        and listing["names"] == 1
    )
    known = {
        i["mac"]: i for i in client.get("/clients/identities").json()["identities"]
    }
    desk = known["aa:bb:cc:dd:ee:10"]
    assert desk["ip"] == "192.0.2.50" and desk["dns"] == "desktop-ab12cd3.corp.example"
    assert desk["os"] == "Windows" and desk["active"]
    assert known["aa:bb:cc:dd:ee:11"]["os"] == "Android 14"

    # A new setup code stops the old secret at once.
    uid = listing["id"]
    assert client.post(f"/dhcp-servers/{uid}/code").json()["setup"]
    jobs = site.exchange({"dhcp": {"digest": None}})
    assert jobs["dhcp"]["agents"]["list"] == []
    # Viewers cannot manage agents; removing one removes what it reported.
    login(client, "viewer")
    assert client.get("/dhcp-servers").status_code == 403
    assert client.post(f"/dhcp-servers/{uid}/remove").status_code == 403
    login(client)
    assert client.post(f"/dhcp-servers/{uid}/remove").is_success
    assert client.get("/clients/identities").json() == {
        "identities": [],
        "servers": 0,
        "aliases": [],
    }


def test_hub_only_takes_reports_for_its_own_agents(client, monkeypatch, tmp_path):
    site = Site(client, monkeypatch, tmp_path)
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    pair = {
        "nonce": "n1",
        "code": added["code"].lower(),
        "host": "DC01",
        "address": "192.0.2.5",
        "agent": "2.0.0",
    }
    answer = site.exchange({"dhcp": {"pair": [pair]}})["dhcp"]
    paired = answer["paired"][0]
    assert paired["id"] == added["id"] and paired["secret"]
    assert answer["agents"]["list"] == [
        {
            "id": added["id"],
            "hash": hashlib.sha256(paired["secret"].encode()).hexdigest(),
        }
    ]
    digest = answer["agents"]["digest"]
    # The list travels only when it changed.
    assert "dhcp" not in site.exchange({"dhcp": {"digest": digest}})
    reports = [
        {
            "id": added["id"],
            "address": "192.0.2.5",
            "agent": "2.0.0",
            "scopes": ["192.0.2.0"],
            "leases": LEASES[:1],
            "problem": None,
        },
        {"id": "someone-else", "leases": [{"ip": "192.0.2.99", "mac": "aabbccddee99"}]},
        {"id": added["id"], "leases": "not a list"},
    ]
    site.exchange({"dhcp": {"digest": digest, "reports": reports}})
    known = client.get("/clients/identities").json()["identities"]
    assert [i["mac"] for i in known] == ["aa:bb:cc:dd:ee:10"]
    # A relayed DHCP request adds option 55: Windows 10 or 11.
    raw = base64.b64encode(
        ci.make_packet(
            "aa:bb:cc:dd:ee:10", kind=3, prl=WINDOWS_11, requested="192.0.2.50"
        )
    ).decode()
    site.exchange(
        {
            "syslog": [
                {
                    "source": "192.0.2.1",
                    "raw": f"<134>1 - - stratum-dhcp-packet - - - {raw}",
                    "transport": "udp",
                }
            ]
        }
    )
    detail = client.post(
        "/clients/detail", json={"site": SITE, "mac": "aa:bb:cc:dd:ee:10"}
    ).json()
    assert (
        detail["identity"]["os"] == "Windows 10 or 11"
        and detail["identity"]["server"] == "dc01"
    )
    assert detail["identity"]["prl"] == ",".join(map(str, WINDOWS_11))
    # Viewers: shortened MACs, lookups by IP only.
    login(client, "viewer")
    assert (
        client.post(
            "/clients/detail", json={"site": SITE, "mac": "aa:bb:cc:dd:ee:10"}
        ).status_code
        == 422
    )
    view = client.post(
        "/clients/detail", json={"site": SITE, "ip": "192.0.2.50"}
    ).json()
    assert view["identity"]["mac"].startswith("••")


def test_drill_down_traffic(client, monkeypatch, tmp_path):
    site = Site(client, monkeypatch, tmp_path)
    added = client.post("/dhcp-servers", json={"site": SITE, "name": "dc01"}).json()
    pair = {
        "nonce": "n1",
        "code": added["code"],
        "host": "DC01",
        "address": "192.0.2.5",
    }
    site.exchange({"dhcp": {"pair": [pair]}})
    site.exchange({"dhcp": {"reports": [{"id": added["id"], "leases": LEASES[:1]}]}})
    import db

    with db.engine.begin() as c:
        for dst, port, action, hits, size in (
            ("198.51.100.7", 443, "allow", 5, 9000),
            ("198.51.100.9", 25, "block", 2, 0),
        ):
            db.run(
                c,
                """INSERT INTO firewall_flows(tenant,site,firewall,bucket,src,dst,dport,proto,action,hits,bytes)
                VALUES('default',:s,'fw',:b,'192.0.2.50',:d,:p,'tcp',:a,:h,:y)""",
                s=SITE,
                b=db.now() - db.now() % 600,
                d=dst,
                p=port,
                a=action,
                h=hits,
                y=size,
            )
        db.run(
            c,
            """INSERT INTO firewall_dns(tenant,site,firewall,bucket,client,name,qtype,blocked,hits)
            VALUES('default',:s,'fw',:b,'192.0.2.50','updates.example.com','A',0,4)""",
            s=SITE,
            b=db.now() - db.now() % 600,
        )
    detail = client.post(
        "/clients/detail", json={"site": SITE, "ip": "192.0.2.50"}
    ).json()
    assert {t["action"]: t["hits"] for t in detail["traffic"]["totals"]} == {
        "allow": 5,
        "block": 2,
    }
    assert detail["traffic"]["destinations"][0]["address"] == "198.51.100.7"
    assert detail["lookups"][0]["name"] == "updates.example.com"
    assert detail["identity"]["hostname"] == "DESKTOP-AB12CD3"


def test_setup_codes_and_collector(tmp_path):
    code = dhcp_role.setup_code("AB12-CD34", ["192.0.2.30"], "ab" * 32, SITE)
    assert dhcp_role.read_setup_code(code)["a"] == ["192.0.2.30"]
    for bad in (
        "",
        "sdhcp_old-token",
        "stratum-dhcp:!!!",
        dhcp_role.setup_code("x", [], None, SITE),
    ):
        with pytest.raises(ValueError):
            dhcp_role.read_setup_code(bad)
    clock = [1_000_000.0]
    server = FakeServer()
    collector = dhcp_role.Collector(
        tmp_path,
        run=server,
        clock=lambda: clock[0],
        classes=lambda *_: {
            "aabbccddee11": {"vendor_class": "android-dhcp-14", "user_class": None}
        },
    )
    first = collector.reports()
    assert (
        first[0]["scopes"] == ["192.0.2.0"]
        and sum(len(r.get("leases") or []) for r in first) == 2
    )
    assert sum(len(r.get("names") or []) for r in first) == 2
    collector.commit()
    # Nothing changed: only the heading report, no leases and no names.
    clock[0] += 120
    assert [len(r["leases"]) for r in collector.reports()] == [0]
    collector.commit()
    # One lease changes: only it is sent. Progress survives a restart.
    server.leases = [dict(LEASES[0], ip="192.0.2.60"), LEASES[1]]
    clock[0] += 120
    restarted = dhcp_role.Collector(
        tmp_path, run=server, clock=lambda: clock[0], classes=lambda *_: {}
    )
    sent = [l for r in restarted.reports() for l in r.get("leases") or []]
    assert [l["ip"] for l in sent] == ["192.0.2.60", "192.0.2.51"]  # class changed too
    # Not committed (not delivered): sent again next time.
    clock[0] += 120
    assert len([l for r in restarted.reports() for l in r.get("leases") or []]) == 2
    # After an hour, everything again.
    restarted.commit()
    clock[0] += 3600
    assert len([l for r in restarted.reports() for l in r.get("leases") or []]) == 2

    # PowerShell failing is reported, not raised.
    def broken(script):
        raise RuntimeError("PowerShell could not read DHCP or DNS: access denied")

    clock[0] += 3600
    head = dhcp_role.Collector(
        tmp_path / "x", run=broken, clock=lambda: clock[0]
    ).reports()[0]
    assert "access denied" in head["problem"]


def test_audit_log_classes(tmp_path):
    import time as clock

    day = clock.strftime("%a", clock.localtime())
    header = "ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, TransactionID, QResult,Probationtime, CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),RelayAgentInformation,DnsRegError."
    lines = [
        header,
        "10,12/19/26,10:00:00,Assign,192.0.2.50,desk.corp.example,AABBCCDDEE10,,1,0,,,,0x4D53465420352E30,MSFT 5.0,,,,0",
        "11,12/19/26,10:05:00,Renew,192.0.2.51,pixel,AABBCCDDEE11,,2,0,,,,,android-dhcp-14,,,,0",
        "24,12/19/26,10:06:00,Database cleanup begin,,,,,0,6,,,,,,,,,0",
    ]
    (tmp_path / f"DhcpSrvLog-{day}.log").write_text("\n".join(lines))
    found = dhcp_role.audit_classes(str(tmp_path))
    assert found == {
        "aabbccddee10": {"vendor_class": "MSFT 5.0", "user_class": None},
        "aabbccddee11": {"vendor_class": "android-dhcp-14", "user_class": None},
    }


def test_connector_offers_its_signed_release_to_agents(tmp_path):
    """The bundle an agent gets is the hub's own signed offer, rebuilt from disk."""
    import base64
    import json
    import zlib
    from types import SimpleNamespace

    import connector

    folder = tmp_path / "releases" / "abc123"
    folder.mkdir(parents=True)
    (folder / "dhcp_role.py").write_bytes(b"VERSION = '9'\n")
    (folder / "manifest.json").write_text(
        json.dumps({"version": "abc123", "files": {"dhcp_role.py": "hash"}})
    )
    (folder / "signature").write_text("c2ln\n")
    runtime = SimpleNamespace(
        version="abc123", mode="current", state=tmp_path, key=lambda: b"k" * 32
    )
    connector.AGENT_RELEASE.clear()
    code, bundle = connector.agent_release(runtime)
    assert code == "abc123" and bundle["signature"] == "c2ln"
    assert base64.b64decode(bundle["key"]) == b"k" * 32
    packed = base64.b64decode(bundle["files"]["dhcp_role.py"])
    assert zlib.decompress(packed) == b"VERSION = '9'\n"
    # Nothing is offered from the installed base or while a release is on trial.
    runtime.mode = "trial"
    assert connector.agent_release(runtime) is None
    runtime.mode, runtime.version = "installed", None
    assert connector.agent_release(runtime) is None
    assert "dhcp_role" in __import__("connector_runtime").EXTRA


def test_client_nicknames(client):
    """Site administrators name a client by MAC; everyone with client access sees the
    nickname, viewers with a shortened MAC, and an empty name clears it."""
    prepare(client)
    mac = "3C-22-FB-12-34-56"
    saved = client.post(
        "/clients/nickname",
        json={"site": SITE, "mac": mac, "name": "  Front   desk printer "},
    )
    assert saved.json() == {
        "site": SITE,
        "mac": "3c:22:fb:12:34:56",
        "name": "Front desk printer",
    }
    known = client.get("/clients/identities").json()
    assert known["aliases"] == [
        {"site": SITE, "mac": "3c:22:fb:12:34:56", "name": "Front desk printer"}
    ]
    detail = client.post("/clients/detail", json={"site": SITE, "mac": mac}).json()
    assert detail["nickname"] == "Front desk printer"
    audit = client.get("/audit").json()
    rows = (
        audit
        if isinstance(audit, list)
        else audit.get("entries", audit.get("rows", []))
    )
    assert any(
        "Front desk printer" in str(r) and "3c:22:fb:12:34:56" not in str(r)
        for r in rows
    )
    # Renaming replaces it; bad input is refused.
    client.post("/clients/nickname", json={"site": SITE, "mac": mac, "name": "Lobby"})
    assert client.get("/clients/identities").json()["aliases"][0]["name"] == "Lobby"
    assert (
        client.post(
            "/clients/nickname", json={"site": SITE, "mac": "nope", "name": "x"}
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/clients/nickname", json={"site": "nowhere", "mac": mac, "name": "x"}
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/clients/nickname", json={"site": SITE, "mac": mac, "name": "x" * 65}
        ).status_code
        == 422
    )
    # Viewers read the nickname with a shortened MAC, and cannot change it.
    client.post("/logout")
    login(client, "viewer")
    seen = client.get("/clients/identities").json()["aliases"]
    assert seen == [{"site": SITE, "mac": "••:••:••:12:34:56", "name": "Lobby"}]
    assert (
        client.post(
            "/clients/nickname", json={"site": SITE, "mac": mac, "name": "x"}
        ).status_code
        == 403
    )
    client.post("/logout")
    login(client)
    client.post("/clients/nickname", json={"site": SITE, "mac": mac, "name": ""})
    assert client.get("/clients/identities").json()["aliases"] == []
    assert (
        client.post("/clients/detail", json={"site": SITE, "mac": mac}).json()[
            "nickname"
        ]
        is None
    )


def test_the_agent_names_the_roles_of_its_server(tmp_path):
    clock, answers = [1_000_000.0], {"dhcp": True, "dns": True}

    def run(script):
        kind = "dhcp" if "DhcpServer" in script else "dns"
        if isinstance(answers[kind], Exception):
            raise answers[kind]
        return {"role": answers[kind], kind: answers[kind]}

    import dhcp_role

    agent = dhcp_role.Collector(
        tmp_path, run=run, clock=lambda: clock[0], classes=lambda *_: {}
    )

    def roles():
        found = agent.reports()[0]["roles"]
        agent.commit()
        clock[0] += 120
        return found

    assert roles() == {"dhcp": True, "dns": True}
    answers["dhcp"] = RuntimeError("access denied")
    assert roles() == {"dns": True}  # DNS is read once an hour and remembered
    answers.update(dhcp=False, dns=False)
    clock[0] += dhcp_role.NAMES_EVERY
    assert roles() == {"dhcp": False, "dns": False}
