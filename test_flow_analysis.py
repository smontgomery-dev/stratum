"""Flow analysis on the hub: settings, batches from a connector, the figures the page
shows, names, access and retention. Packets are built by hand."""

import json

import pytest

import flow_analysis
import flow_collector
from conftest import site_exchange
from flow_collector import Collector
from test_app import login
from test_connectors import EMPTY, SITE
from test_flow_collector import BASIC, basic, frame, sample, sflow, template, v9
from test_receiver_ports import paired

SWITCH = "192.0.2.2"
A, B, WEB, DNS = "192.0.2.50", "192.0.2.51", "198.51.100.80", "198.51.100.53"


def turn_on(client, **more):
    body = {"site": SITE, "enabled": True, **more}
    return client.post("/flows/settings", json=body)


def exchange(identity, flows=None, **more):

    message = EMPTY | {"config": None} | more
    return site_exchange(identity, message | ({"flows": flows} if flows else {}))


def rows(*items):
    """(client, server, proto, port, up, in, out, bytes) as a batch carries them."""
    return [
        [c, s, proto, port, "", up, inp, out, 0, size, 2, 1]
        for c, s, proto, port, up, inp, out, size in items
    ]


def batch(uid="b1", address=SWITCH, listed=(), at=None, **more):
    at = at or flow_analysis.now()
    return {
        "id": uid,
        "address": address,
        "agent": None,
        "kind": "sflow",
        "bucket": at - at % 300,
        "seen": at,
        "sampling": 1000,
        "packets": 5,
        "records": 9,
        "lost": 1,
        "names": {},
        "rows": list(listed),
        **more,
    }


TRAFFIC = rows(
    (A, WEB, 6, 443, 1, 5, 6, 1000),
    (A, WEB, 6, 443, 0, 6, 5, 9000),
    (B, WEB, 6, 443, 0, 6, 7, 3000),
    (B, DNS, 17, 53, 1, 7, 6, 100),
    ("", "", 6, 0, 1, 5, 6, 400),
)


@pytest.fixture
def site(client):
    _, identity = paired(client)
    assert turn_on(client).is_success
    return client, identity


def summary(client, **params):
    uid = client.get("/flows").json()["exporters"][0]["id"]
    got = client.get("/flows/summary", params={"exporter": uid, **params})
    assert got.is_success, got.text
    return got.json()


def test_off_until_an_administrator_turns_it_on(client):
    _, identity = paired(client)
    assert "flows" not in exchange(identity)["config"]
    # Off: a batch that comes anyway is not stored.
    exchange(identity, {"batches": [batch(listed=TRAFFIC)]})
    assert client.get("/flows").json()["exporters"] == []
    assert turn_on(client, netflow_port=9995).is_success
    assert exchange(identity)["config"]["flows"] == {"netflow": 9995, "sflow": 6343}
    [listed] = client.get("/flows?site=" + SITE).json()["sites"]
    assert listed["enabled"] and listed["netflow_port"] == 9995
    assert client.post("/flows/settings", json={"site": SITE, "enabled": False}).is_success  # fmt: skip
    assert "flows" not in exchange(identity)["config"]


@pytest.mark.parametrize(
    "ports",
    [
        {"netflow_port": 6514},
        {"netflow_port": 514},
        {"netflow_port": 6343},
        {"sflow_port": 0},
        {"sflow_port": 70000},
        {"extra": 1},
    ],
)
def test_refused_settings(client, ports):
    paired(client)
    assert turn_on(client, **ports).status_code == 422
    assert client.post("/flows/settings", json={"site": "x", "enabled": True}).status_code == 404  # fmt: skip


def test_figures_of_a_device_and_an_interface(site):
    client, identity = site
    exchange(identity, {"batches": [batch(listed=TRAFFIC)]})
    all_ = summary(client)
    assert all_["total"]["bytes"] == 13500 and all_["total"]["smaller"] == 400
    assert [(t["address"], t["sent"], t["received"]) for t in all_["talkers"]] == [
        (WEB, 12000, 1000),
        (A, 1000, 9000),
        (B, 100, 3000),
        (DNS, 0, 100),
    ]
    assert [(a["name"], a["bytes"], a["key"]) for a in all_["applications"]] == [
        ("HTTPS", 13000, "6/443"),
        ("Other TCP", 400, "6/0"),
        ("DNS", 100, "17/53"),
    ]
    assert [(i["index"], i["rx"], i["tx"]) for i in all_["interfaces"]] == [
        (6, 12000, 1500),
        (5, 1400, 9000),
        (7, 100, 3000),
    ]
    first = all_["conversations"][0]
    assert (first["client"], first["server"], first["sent"], first["received"]) == (A, WEB, 1000, 9000)  # fmt: skip
    # One interface: only what went through it, in and out as the port saw it.
    port = summary(client, interface=7)
    assert (port["total"]["rx"], port["total"]["tx"]) == (100, 3000)
    assert [t["address"] for t in port["talkers"]] == [B, WEB, DNS]
    assert port["interfaces"] == all_["interfaces"]
    # Filters narrow every list.
    host = summary(client, host=B)
    assert host["total"]["bytes"] == 3100
    assert {a["name"] for a in host["applications"]} == {"HTTPS", "DNS"}
    dns = summary(client, app="17/53")
    assert [c["client"] for c in dns["conversations"]] == [B]


def test_an_echo_counts_for_its_interface_only(site):
    client, identity = site
    came = [A, WEB, 6, 443, "", 1, 5, 0, 0, 700, 1, 1]
    left = [A, WEB, 6, 443, "", 1, 0, 6, 1, 700, 1, 1]
    exchange(identity, {"batches": [batch(listed=[came, left])]})
    got = summary(client)
    assert got["total"]["bytes"] == 700
    assert {i["index"]: (i["rx"], i["tx"]) for i in got["interfaces"]} == {5: (700, 0), 6: (0, 700)}  # fmt: skip
    assert summary(client, interface=6)["total"]["tx"] == 700


def test_a_repeated_batch_counts_once_and_later_ones_add_up(site):
    client, identity = site
    one = {"batches": [batch(listed=TRAFFIC)]}
    exchange(identity, one)
    exchange(identity, one)
    assert summary(client)["total"]["bytes"] == 13500
    exchange(identity, {"batches": [batch("b2", listed=TRAFFIC)]})
    assert summary(client)["total"]["bytes"] == 27000
    assert summary(client, hours=168)["total"]["bytes"] == 27000
    [x] = client.get("/flows").json()["exporters"]
    assert (x["packets"], x["lost"], x["sampling"], x["bytes"]) == (10, 2, 1000, 27000)


def test_one_connector_per_device(site):
    client, identity = site
    remote = {"tenant": "default", "site": SITE, "id": "other"}
    exchange(identity, {"batches": [batch(listed=TRAFFIC)]})
    with flow_analysis.db.engine.begin() as c:
        assert not flow_analysis.store(c, remote, batch("b2", listed=TRAFFIC))
        flow_analysis.run(c, "UPDATE flow_exporters SET last_seen=last_seen-601")
        assert flow_analysis.store(c, remote, batch("b2", listed=TRAFFIC))
    assert summary(client)["total"]["bytes"] == 27000


def test_what_a_connector_may_send(site):
    client, identity = site
    good = TRAFFIC[0]
    bad = [
        [1, *good[1:]],
        good[:-1],
        [A, "", *good[2:]],
        [*good[:3], 70000, *good[4:]],
        [*good[:6], -1, *good[7:]],
        "row",
        None,
    ]
    exchange(identity, {"batches": [batch(listed=[good, *bad])]})
    assert summary(client)["total"]["bytes"] == 1000
    for i, odd in enumerate(
        (
            batch(f"x{i}", address="203.0.113.9", listed=TRAFFIC),  # another network
            batch(f"y{i}", listed=TRAFFIC, kind="else"),
            batch(f"z{i}", listed=TRAFFIC, at=1000),
            batch(f"w{i}", listed=[good] * 1201),
            batch(None, listed=TRAFFIC),
            batch(f"v{i}", listed=TRAFFIC, bucket="now"),
            "batch",
        )
        for i in (0,)
    ):
        exchange(identity, {"batches": [odd]})
        assert summary(client)["total"]["bytes"] == 1000, i
    exchange(identity, {"batches": "all", "status": []})
    exchange(identity, ["flows"])


def test_a_connector_with_a_wrong_clock(site):
    """Its times are moved by the difference, so nothing looks silent or future."""
    client, identity = site
    for i, off in enumerate((-5400, 5400)):
        t = flow_analysis.now()
        one = batch(f"c{i}", f"192.0.2.{i + 2}", TRAFFIC, t + off)
        exchange(identity, {"batches": [one], "clock": t + off})
    listed = client.get("/flows").json()["exporters"]
    assert [x["stale"] for x in listed] == [False, False]
    for x in listed:
        got = client.get("/flows/summary", params={"exporter": x["id"]}).json()
        assert got["total"]["bytes"] == 13500


def test_an_hour_keeps_its_largest_conversations(site, monkeypatch):
    client, identity = site
    monkeypatch.setattr(flow_analysis, "KEEP", 2)
    at = flow_analysis.now() - 7200
    listed = rows(*((f"192.0.2.{n}", WEB, 6, 443, 1, 5, 6, 100 * n) for n in range(1, 11)))  # fmt: skip
    exchange(identity, {"batches": [batch("b1", listed=listed, at=at)]})
    exchange(identity, {"batches": [batch("b2", listed=TRAFFIC)]})
    with flow_analysis.db.engine.connect() as c:
        kept = flow_analysis.run(
            c,
            "SELECT client,bytes FROM flow_usage WHERE step=3600 AND bucket<:b ORDER BY bytes DESC",
            b=at - at % 3600 + 1,
        ).all()
    assert [tuple(r) for r in kept] == [("", 3600), ("192.0.2.10", 1000), ("192.0.2.9", 900)]  # fmt: skip
    week = summary(client, hours=168)
    assert week["total"]["bytes"] == 5500 + 13500
    assert week["width"] % 3600 == 0


def test_old_rows_go(site):
    client, identity = site
    exchange(identity, {"batches": [batch(listed=TRAFFIC)]})
    with flow_analysis.db.engine.begin() as c:
        flow_analysis.run(c, "UPDATE flow_usage SET bucket=bucket-:d", d=3 * 86400)
        flow_analysis.prune(c)
        steps = flow_analysis.run(c, "SELECT DISTINCT step FROM flow_usage").scalars()
        assert list(steps) == [3600]
        flow_analysis.run(c, "UPDATE flow_usage SET bucket=bucket-:d", d=100 * 86400)
        flow_analysis.run(c, "UPDATE flow_exporters SET last_seen=5")
        flow_analysis.prune(c)
        assert not flow_analysis.run(c, "SELECT COUNT(*) FROM flow_usage").scalar()
    assert client.get("/flows").json()["exporters"] == []


def device(client, platform, ports, address=SWITCH):
    import db

    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret,latest,due)
            VALUES('sw','default','local',:s,'core-1',:a,:p,'x',:l,0)""",
            s=SITE,
            a=address,
            p=platform,
            l=json.dumps({"status": "online", "ports": ports}),
        )


def test_names_from_the_device_and_from_stratum(site):
    client, identity = site
    eth5 = 0x1A000000 + (4 << 12)
    device(
        client,
        "nxos",
        [{"port": "Ethernet1/5", "description": "Uplink", "state": "connected"}],
    )
    listed = rows(
        (A, WEB, 6, 443, 1, eth5, 0x16000000, 10), (B, WEB, 6, 443, 1, 9, 77, 5)
    )
    names = {"9": ["Vlan9", "Users"]}
    exchange(identity, {"batches": [batch(listed=listed, names=names)]})
    import db

    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO client_identities(tenant,site,mac,ip,hostname,source,first_seen,last_seen)
            VALUES('default',:s,'aa:bb:cc:dd:ee:ff',:a,'laptop-7','packet',1,1)""",
            s=SITE,
            a=A,
        )
    got = summary(client)
    assert got["exporter"]["name"] == "core-1" and got["exporter"]["device"] == "sw"
    assert {i["index"]: (i["name"], i["alias"]) for i in got["interfaces"]} == {
        eth5: ("Ethernet1/5", "Uplink"),
        0x16000000: (f"Interface {0x16000000}", ""),
        9: ("Vlan9", "Users"),
        77: ("Interface 77", ""),
    }
    assert got["names"] == {A: "laptop-7"}


@pytest.mark.parametrize(
    ("platform", "index", "name"),
    [
        ("nxos", 436207616, "Ethernet1/1"),
        ("nxos", 436732416 + 4096 * 0, "Ethernet2/1"),
        ("nxos", 369098851, "port-channel100"),
        ("nxos", 83886080, "mgmt0"),
        ("eos", 7, "Ethernet7"),
        ("eos", 49001, "Ethernet49/1"),
        ("eos", 1000010, "Port-Channel10"),
        ("iosxe", 7, None),
    ],
)
def test_interface_numbering(platform, index, name):
    assert flow_analysis.derived(platform, index) == name


def test_snmp_ports_carry_their_number(site):
    client, identity = site
    device(client, "aoss", [{"port": "7", "if_index": 7, "description": None}])
    exchange(identity, {"batches": [batch(listed=TRAFFIC)]})
    by = {i["index"]: i for i in summary(client)["interfaces"]}
    assert by[7]["name"] == "7" and by[7]["known"] and not by[5]["known"]


def test_monitor_only_sees_totals_without_clients(site):
    client, identity = site
    exchange(identity, {"batches": [batch(listed=TRAFFIC)]})
    uid = client.get("/flows").json()["exporters"][0]["id"]
    body = {
        "username": "noc",
        "password": "only-for-testing",
        "access": "none",
        "sites": [{"site": SITE, "privilege": "monitor"}],
    }
    assert client.post("/members", json=body).is_success
    login(client, "noc")
    got = summary(client)
    assert got["total"]["bytes"] == 13500 and got["applications"]
    assert got["talkers"] == got["conversations"] == [] and got["clients_hidden"]
    assert A not in json.dumps(got)
    assert client.get("/flows/summary", params={"exporter": uid, "host": A}).status_code == 403  # fmt: skip
    assert turn_on(client).status_code == 403
    assert client.post(f"/flows/exporters/{uid}/remove").status_code == 403


def test_remove_forgets_the_device(site):
    client, identity = site
    exchange(identity, {"batches": [batch(listed=TRAFFIC, names={"5": ["e5", ""]})]})
    uid = client.get("/flows").json()["exporters"][0]["id"]
    assert client.post(f"/flows/exporters/{uid}/remove").is_success
    with flow_analysis.db.engine.connect() as c:
        for table in ("flow_usage", "flow_interfaces", "flow_exporters"):
            assert not flow_analysis.run(c, f"SELECT COUNT(*) FROM {table}").scalar()
    assert client.get("/flows/summary", params={"exporter": uid}).status_code == 404


def status(**more):
    return {
        "wanted": {"netflow": 2055, "sflow": 6343},
        "ports": {"netflow": 2055, "sflow": 6343},
        "failed": {},
        "docker": False,
        "windows_firewall": {},
        "refused": {},
        "waiting": [],
        **more,
    }


@pytest.mark.parametrize(
    ("said", "state", "text"),
    [
        (status(), "ready", "Listening for NetFlow on UDP 2055 and sFlow on UDP 6343."),
        (
            status(failed={"sflow": "UDP 6343 is in use by x"}),
            "failed",
            "UDP 6343 is in use by x.",
        ),
        (
            status(docker=True, ports={"netflow": None, "sflow": 6343}),
            "host",
            "install.sh",
        ),
        (
            status(windows_firewall={"netflow": False, "sflow": True}),
            "blocked",
            "localport=2055 ",
        ),
    ],
)
def test_the_connector_says_what_is_wrong(site, said, state, text):
    client, identity = site
    [k] = client.get("/flows?site=" + SITE).json()["sites"][0]["connectors"]
    assert k["state"] == "pending"
    exchange(identity, {"batches": [], "status": said})
    [k] = client.get("/flows?site=" + SITE).json()["sites"][0]["connectors"]
    assert k["state"] == state and text in k["text"]


def test_packets_to_page(site, monkeypatch):
    """Packets into the collector, its messages into the hub, figures out."""
    client, identity = site
    made = Collector(accept=lambda a: a.startswith("192.0.2."))
    made.wanted = flow_collector.settings(exchange(identity)["config"]["flows"])
    now = flow_analysis.now()
    made.receive(
        v9((0, template(300, BASIC)), (300, basic(A, WEB, 6, 50000, 443, 5, 6, 700, 3))),
        SWITCH,
        now - 70,
    )  # fmt: skip
    made.receive(sflow([sample(frame(B, WEB), 1, 2)]), "192.0.2.3", now - 70)
    sent = json.loads(json.dumps(made.message(now)))
    exchange(identity, sent)
    made.delivered(sent)
    assert not made.queue
    found = {x["address"]: x for x in client.get("/flows").json()["exporters"]}
    assert {a: (x["kind"], x["bytes"]) for a, x in found.items()} == {
        SWITCH: ("NetFlow v9", 700),
        "192.0.2.3": ("sFlow", 1_000_000),
    }


def test_the_two_service_lists_agree():
    assert set(flow_analysis.SERVICES) == flow_collector.SERVICES
