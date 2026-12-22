"""Flow records at the site connector: decoding, both directions, limits, listeners.

Every packet here is built by hand. Nothing reaches a real device."""

import asyncio
import ipaddress
import socket
import struct

import pytest

import flow_collector
from flow_collector import VARIABLE, Collector

NOW = 1_800_000_010.0
SWITCH = "10.0.0.2"
CLIENT, SERVER = "10.0.0.50", "10.0.9.80"


def ip4(text):
    return socket.inet_aton(text)


def v5(rows, sequence=0, sampling=0):
    body = b"".join(
        ip4(src) + ip4(dst) + bytes(4) + struct.pack(">HHIIIIHH", inp, out, packets, size, 0, 0, sport, dport)
        + bytes([0, 0, proto, 0]) + bytes(8)
        for src, dst, proto, sport, dport, inp, out, size, packets in rows
    )  # fmt: skip
    return struct.pack(">HHIIIIBBH", 5, len(rows), 0, 0, 0, sequence, 0, 0, sampling) + body  # fmt: skip


def sets(*items):
    out = b""
    for kind, body in items:
        body += bytes(-len(body) % 4)
        out += struct.pack(">HH", kind, len(body) + 4) + body
    return out


def template(uid, fields):
    return struct.pack(">HH", uid, len(fields)) + b"".join(
        struct.pack(">HH", *f) for f in fields
    )


def v9(*items, sequence=0, domain=0):
    return struct.pack(">HHIIII", 9, 1, 0, 0, sequence, domain) + sets(*items)


def ipfix(*items, sequence=0, domain=0):
    body = sets(*items)
    return struct.pack(">HHIII", 10, 16 + len(body), 0, sequence, domain) + body


BASIC = [(8, 4), (12, 4), (4, 1), (7, 2), (11, 2), (10, 4), (14, 4), (1, 4), (2, 4)]


def basic(src, dst, proto, sport, dport, inp, out, size, packets):
    return (
        ip4(src)
        + ip4(dst)
        + bytes([proto])
        + struct.pack(">HHIIII", sport, dport, inp, out, size, packets)
    )


def frame(src, dst, proto=6, sport=50000, dport=443, vlan=None, length=1000):
    tag = b"" if vlan is None else struct.pack(">HH", 0x8100, vlan)
    if ":" in src:
        kind = 0x86DD
        packet = struct.pack(">IHBB", 6 << 28, length, proto, 64)
        packet += socket.inet_pton(socket.AF_INET6, src)
        packet += socket.inet_pton(socket.AF_INET6, dst)
    else:
        kind = 0x0800
        packet = struct.pack(">BBHHHBBH", 0x45, 0, length, 0, 0, 64, proto, 0)
        packet += ip4(src) + ip4(dst)
    return (
        bytes(12)
        + tag
        + struct.pack(">H", kind)
        + packet
        + struct.pack(">HH", sport, dport)
        + bytes(16)
    )


def sflow(samples, sequence=1, agent=SWITCH):
    return (
        struct.pack(">II", 5, 1)
        + ip4(agent)
        + struct.pack(">IIII", 0, sequence, 0, len(samples))
        + b"".join(samples)
    )


def sample(head, inp, out, rate=1000, length=1000, source=None, expanded=False):
    kept = head + bytes(-len(head) % 4)
    record = struct.pack(">IIIIII", 1, 16 + len(kept), 1, length, 4, len(head)) + kept
    source = inp if source is None else source
    if expanded:
        body = struct.pack(">11I", 1, 0, source, rate, 0, 0, 0, inp, 0, out, 1) + record
        return struct.pack(">II", 3, len(body)) + body
    body = struct.pack(">8I", 1, source, rate, 0, 0, inp, out, 1) + record
    return struct.pack(">II", 1, len(body)) + body


@pytest.fixture
def collector():
    made = Collector(accept=lambda a: a.startswith("10.0.0."))
    made.wanted = dict(flow_collector.PORTS)
    return made


def batch(collector, moment=NOW + 600):
    sent = collector.message(moment)
    collector.delivered(sent)
    return sent["batches"][0] if sent["batches"] else None


# A row: client, server, proto, port, app, up, in, out, echo, bytes, packets, flows
def test_netflow5_sampling_and_loss(collector):
    collector.receive(v5([(CLIENT, SERVER, 6, 50000, 443, 1, 2, 1000, 10)]), SWITCH, NOW)  # fmt: skip
    # Sequence 1 was expected: three records never arrived. 1 in 100 sampled.
    collector.receive(
        v5([(SERVER, CLIENT, 6, 443, 50000, 2, 1, 50, 1)], 4, 0x4000 | 100), SWITCH, NOW
    )
    got = batch(collector)
    assert (got["kind"], got["lost"], got["records"]) == ("netflow5", 3, 2)
    assert got["bucket"] == 1_800_000_000
    assert got["rows"] == [
        [CLIENT, SERVER, 6, 443, "", 0, 2, 1, 0, 5000, 100, 1],
        [CLIENT, SERVER, 6, 443, "", 1, 1, 2, 0, 1000, 10, 1],
    ]


def test_netflow9_template_order_options_and_names(collector):
    row = basic(CLIENT, SERVER, 17, 50000, 53, 7, 8, 200, 2)
    collector.receive(v9((300, row)), SWITCH, NOW)  # before its template
    assert collector.status()["waiting"] == [SWITCH]
    options = (
        struct.pack(">HHH", 400, 4, 8)
        + struct.pack(">HH", 2, 4)
        + struct.pack(">HHHH", 82, 16, 34, 4)
    )
    collector.receive(
        v9(
            (0, template(300, BASIC)),
            (1, options),
            (400, struct.pack(">I", 7) + b"Gi1/0/7".ljust(16, b"\0") + struct.pack(">I", 10)),
            (300, row),
            sequence=1,
        ),
        SWITCH,
        NOW,
    )  # fmt: skip
    got = batch(collector)
    assert got["names"] == {"7": ["Gi1/0/7", ""]}
    assert got["sampling"] == 10
    assert got["rows"] == [[CLIENT, SERVER, 17, 53, "", 1, 7, 8, 0, 2000, 20, 1]]
    assert collector.status()["waiting"] == []


def test_fortigate_both_directions_and_application(collector):
    """FortiOS counts the way back in OUT_BYTES and names the application."""
    fields = [*BASIC, (23, 4), (24, 4), (95, 4)]
    options = struct.pack(">HHHHHHHHH", 256, 4, 8, 1, 4, 95, 4, 96, 16)
    app = struct.pack(">I", 0x14003E80)
    collector.receive(
        v9(
            (1, options),
            (256, bytes(4) + app + b"Microsoft.Teams".ljust(16, b"\0")),
            (0, template(258, fields)),
            (258, basic(CLIENT, "52.112.0.1", 6, 50000, 443, 3, 1, 100, 1) + struct.pack(">II", 9000, 9) + app),
        ),
        SWITCH,
        NOW,
    )  # fmt: skip
    assert batch(collector)["rows"] == [
        [CLIENT, "52.112.0.1", 6, 443, "Microsoft.Teams", 0, 1, 3, 0, 9000, 9, 1],
        [CLIENT, "52.112.0.1", 6, 443, "Microsoft.Teams", 1, 3, 1, 0, 100, 1, 1],
    ]


def test_ipfix_variable_length_enterprise_and_ipv6(collector):
    fields = struct.pack(">HH", 500, 7) + struct.pack(
        ">HHHHHHHHHHIHHHHI", 27, 16, 28, 16, 4, 1, 96, VARIABLE, 0x8000 | 99, 2, 9,
        1, 8, 0x8000 | 1, 8, flow_collector.REVERSE,
    )  # fmt: skip
    a, b = (socket.inet_pton(socket.AF_INET6, f"2001:db8::{n}") for n in (1, 2))
    record = a + b + b"\x3a" + b"\x04ping" + b"xx" + struct.pack(">QQ", 64, 128)
    collector.receive(ipfix((2, fields), (500, record + record)), SWITCH, NOW)
    got = batch(collector)
    assert got["kind"] == "ipfix"
    assert got["records"] == 2
    assert sorted(r[9] for r in got["rows"]) == [128, 256]
    assert {tuple(r[:5]) for r in got["rows"]} == {
        ("2001:db8::1", "2001:db8::2", 58, 0, "ping")
    }
    assert {r[5] for r in got["rows"]} == {0, 1}


def test_ipfix_counts_loss_by_record(collector):
    row = basic(CLIENT, SERVER, 6, 50000, 443, 1, 2, 10, 1)
    collector.receive(ipfix((2, template(300, BASIC)), (300, row + row)), SWITCH, NOW)
    collector.receive(ipfix((300, row), sequence=2), SWITCH, NOW)
    collector.receive(ipfix((300, row), sequence=8), SWITCH, NOW)
    assert batch(collector)["lost"] == 5


def test_sflow_headers_and_rate(collector):
    collector.receive(
        sflow(
            [
                sample(frame(CLIENT, SERVER, vlan=20), 5, 6),
                sample(frame("2001:db8::1", "2001:db8::2", 17, 50000, 53), 5, 0x80000003, expanded=False),
                sample(frame(SERVER, CLIENT, 6, 443, 50000), 6, 5, rate=10, expanded=True),
            ]
        ),
        SWITCH,
        NOW,
    )  # fmt: skip
    got = batch(collector)
    assert (got["kind"], got["agent"], got["sampling"]) == ("sflow", SWITCH, 10)
    assert got["rows"] == [
        [CLIENT, SERVER, 6, 443, "", 1, 5, 6, 0, 1_000_000, 1000, 1],
        ["2001:db8::1", "2001:db8::2", 17, 53, "", 1, 5, 0, 0, 1_000_000, 1000, 1],
        [CLIENT, SERVER, 6, 443, "", 0, 6, 5, 0, 10_000, 10, 1],
    ]


def test_a_packet_seen_on_both_ports_counts_once(collector):
    """Ingress on 5 and egress on 6 describe the same packet."""
    head = frame(CLIENT, SERVER)
    collector.receive(sflow([sample(head, 5, 6), sample(head, 5, 6, source=6)]), SWITCH, NOW)  # fmt: skip
    assert [r[9] for r in batch(collector)["rows"]] == [1_000_000]
    # A port that never reports ingress is only known from the egress sample.
    collector.receive(sflow([sample(head, 9, 6, source=6)], 2), "10.0.0.3", NOW)
    assert [r[6:10] for r in batch(collector)["rows"]] == [[9, 6, 0, 1_000_000]]


def test_egress_record_without_its_input_port_is_an_echo(collector):
    fields = [*BASIC, (61, 1)]
    head = (0, template(300, fields))
    came = basic(CLIENT, SERVER, 6, 50000, 443, 5, 0, 700, 1) + b"\0"
    left = basic(CLIENT, SERVER, 6, 50000, 443, 0, 6, 700, 1) + b"\1"
    alone = basic("10.0.0.51", SERVER, 6, 50000, 443, 0, 6, 300, 1) + b"\1"
    collector.receive(v9(head, (300, came + left + alone)), SWITCH, NOW)
    rows = {(r[0], r[6], r[7]): r[8] for r in batch(collector)["rows"]}
    assert rows == {(CLIENT, 5, 0): 0, (CLIENT, 0, 6): 1, ("10.0.0.51", 0, 6): 0}


@pytest.mark.parametrize(
    ("src", "dst", "sport", "dport", "expected"),
    [
        (CLIENT, SERVER, 50000, 443, (CLIENT, SERVER, 443, True)),
        (SERVER, CLIENT, 443, 50000, (CLIENT, SERVER, 443, False)),
        # A known service on the higher port still is the server.
        (CLIENT, SERVER, 1025, 8443, (CLIENT, SERVER, 8443, True)),
        (CLIENT, "8.8.8.8", 123, 123, (CLIENT, "8.8.8.8", 123, True)),
        ("8.8.8.8", CLIENT, 123, 123, (CLIENT, "8.8.8.8", 123, False)),
    ],
)
def test_who_serves(src, dst, sport, dport, expected):
    assert flow_collector.service(src, dst, 17, sport, dport) == expected


def test_long_tail_is_summed_not_lost(collector, monkeypatch):
    monkeypatch.setattr(flow_collector, "TOP", 3)
    rows = [
        (f"10.0.1.{n}", SERVER, 6, 50000, 443 if n % 2 else 40000 + n, 1, 2, 100 * n, 1)
        for n in range(1, 21)
    ]
    collector.receive(v5(rows), SWITCH, NOW)
    got = batch(collector)["rows"]
    assert sum(r[9] for r in got) == sum(r[7] for r in rows)
    assert [r[0] for r in got[:3]] == ["10.0.1.20", "10.0.1.19", "10.0.1.18"]
    assert [(r[0], r[3]) for r in got[3:]] == [("", 443), ("", 0)]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\0",
        b"\0\x05",
        v5([(CLIENT, SERVER, 6, 1, 2, 1, 2, 3, 4)])[:-1],
        b"\0\x09" + bytes(18) + b"\0\0\0\x02",
        v9((0, struct.pack(">HH", 300, 5000))),
        ipfix((2, template(300, BASIC)))[:-4],
        sflow([struct.pack(">II", 1, 4000)]),
        struct.pack(">II", 5, 7) + bytes(40),
        b"GET / HTTP/1.1\r\n\r\n",
    ],
)
def test_malformed_packets_are_counted_and_leave_nothing(collector, data):
    collector.receive(data, SWITCH, NOW)
    assert collector.refused["malformed"] == 1
    assert not collector.exporters


def test_random_bytes_never_raise(collector):
    import random

    dice = random.Random(7)
    good = [
        v9((0, template(300, BASIC)), (300, bytes(58))),
        ipfix((2, template(300, BASIC)), (300, bytes(58))),
        sflow([sample(frame(CLIENT, SERVER, vlan=3), 1, 2)]),
        v5([(CLIENT, SERVER, 6, 1, 2, 1, 2, 3, 4)]),
    ]
    for _ in range(6000):
        data = bytearray(dice.choice(good))
        for _ in range(dice.randint(1, 6)):
            data[dice.randrange(2, len(data))] = dice.randrange(256)
        collector.tokens = 100
        collector.receive(bytes(data[: dice.randint(1, len(data))]), SWITCH, NOW)
    collector.message(NOW + 600)


def test_senders_and_limits(collector, monkeypatch):
    good = v5([(CLIENT, SERVER, 6, 50000, 443, 1, 2, 10, 1)])
    collector.receive(good, "192.0.2.1", NOW)
    assert collector.refused["outside management ranges"] == 1
    monkeypatch.setattr(flow_collector, "EXPORTERS", 1)
    collector.receive(good, SWITCH, NOW)
    collector.receive(good, "10.0.0.3", NOW)
    assert collector.refused["too many devices"] == 1
    monkeypatch.setattr(flow_collector, "RATE", 0)
    collector.tokens = 0
    collector.receive(good, SWITCH, NOW)
    assert collector.refused["rate limited"] == 1
    collector.configure(None)
    assert not collector.exporters
    assert collector.message(NOW) is None
    collector.receive(good, SWITCH, NOW)
    assert not collector.exporters


def test_batches_wait_for_the_hub_one_per_device(collector):
    good = v5([(CLIENT, SERVER, 6, 50000, 443, 1, 2, 10, 1)])
    for moment in (NOW, NOW + 300, NOW + 600):
        collector.receive(good, SWITCH, moment)
        collector.receive(good, "10.0.0.3", moment)
    first = collector.message(NOW + 900)
    assert sorted(b["address"] for b in first["batches"]) == [SWITCH, "10.0.0.3"]
    # Not delivered: the same batches go again, with the same ids.
    again = collector.message(NOW + 901)
    assert [b["id"] for b in again["batches"]] == [b["id"] for b in first["batches"]]
    collector.delivered(again)
    second = collector.message(NOW + 902)
    assert {b["bucket"] for b in second["batches"]} == {first["batches"][0]["bucket"] + 300}  # fmt: skip


def test_a_new_device_reports_within_a_minute(collector):
    good = v5([(CLIENT, SERVER, 6, 50000, 443, 1, 2, 10, 1)])
    collector.receive(good, SWITCH, NOW)
    collector.delivered(collector.message(NOW + 5))
    assert collector.message(NOW + 6) is None
    assert batch(collector, NOW + 61)["rows"]


@pytest.mark.parametrize(
    "value",
    [
        [],
        {"netflow": 0},
        {"netflow": "2055"},
        {"netflow": 6514},
        {"netflow": 6343},
        {"sflow": 70000},
    ],
)
def test_bad_settings(value):
    with pytest.raises(ValueError, match="flows"):
        flow_collector.settings(value)
    assert flow_collector.settings(None) is None
    assert flow_collector.settings({"sflow": 7000}) == {"netflow": 2055, "sflow": 7000}


def free():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def until(check):
    for _ in range(100):
        if check():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("timed out")


def test_listens_only_when_asked_and_reports_a_taken_port(monkeypatch):
    monkeypatch.delenv("CONNECTOR_KIND", raising=False)
    monkeypatch.delenv("CONNECTOR_FLOW_PUBLISHED", raising=False)

    async def main():
        c = Collector(accept=lambda a: ipaddress.ip_address(a).is_loopback)
        c.host = "127.0.0.1"
        assert not c.open
        one, two = free(), free()
        holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        holder.bind(("127.0.0.1", two))
        c.configure({"netflow": one, "sflow": two})
        await until(lambda: "netflow" in c.open and "sflow" in c.failed)
        assert f"UDP {two} is in use by" in c.status()["failed"]["sflow"]
        assert c.status()["ports"] == {"netflow": one}
        out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        out.sendto(v5([(CLIENT, SERVER, 6, 50000, 443, 1, 2, 10, 1)]), ("127.0.0.1", one))  # fmt: skip
        await until(lambda: c.exporters)
        holder.close()
        c.configure({"netflow": one, "sflow": two})
        await until(lambda: "sflow" in c.open)
        c.configure(None)
        await until(lambda: not c.open)
        c.close()
        out.close()

    asyncio.run(main())


def test_docker_reports_the_host_ports(monkeypatch, collector):
    monkeypatch.setenv("CONNECTOR_KIND", "docker")
    # An install from before flow analysis: nothing is published.
    assert flow_collector.published() == {"netflow": None, "sflow": None}
    monkeypatch.setenv("CONNECTOR_FLOW_PUBLISHED", "netflow=0.0.0.0:9995,sflow=127.0.0.1:")  # fmt: skip
    assert flow_collector.published() == {"netflow": 9995, "sflow": None}
    collector.wanted = {"netflow": 1111, "sflow": 2222}
    assert collector.target() == flow_collector.PORTS


def test_connector_applies_and_keeps_the_setting(monkeypatch, tmp_path):
    import json

    import connector

    made = Collector()
    monkeypatch.setattr(connector, "FLOWS", made)
    monkeypatch.setitem(connector.STATE, "path", tmp_path)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "10.0.0.0/24")
    monkeypatch.setattr(connector, "CONFIG", dict(connector.CONFIG))
    config = {"digest": "a" * 64, "networks": "10.0.0.0/24", "firewalls": []}
    assert connector.apply_config({**config, "flows": {"netflow": 9995}})
    assert made.wanted == {"netflow": 9995, "sflow": 6343}
    made.wanted = None
    connector.load_config()
    assert made.wanted == {"netflow": 9995, "sflow": 6343}
    assert connector.CONFIG["digest"] == "a" * 64
    # A bad setting turns it off and leaves the rest applied.
    assert connector.apply_config({**config, "flows": {"netflow": -1}})
    assert made.wanted is None
    # Saved by a version that did not know flows: the hub is asked again.
    path = tmp_path / connector.CONFIG_FILE
    saved = json.loads(path.read_text())
    del saved["flows"]
    path.write_text(json.dumps(saved))
    connector.load_config()
    assert connector.CONFIG["digest"] is None
