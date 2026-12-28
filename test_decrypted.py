"""Security > Decrypted traffic: reading HTTP/1 and HTTP/2 out of a mirrored copy, what is
never kept, the reader behind a real socket and the capture helper, and the hub's side.
Packets are built by hand. No real firewall is involved."""

import contextlib
import json
import random
import socket
import struct
import subprocess
import sys
import threading
import time

import pytest

import db
import decrypted
import packet_probe as probe
from test_app import login
from test_connectors import EMPTY, SITE
from test_packet_captures import sql
from test_receiver_ports import paired

CLIENT, SERVER = "10.20.0.5", "203.0.113.9"
linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux packet sockets")
CARDS = {
    "ready": True,
    "reason": None,
    "interfaces": [
        {"name": "ens160", "address": "192.0.2.5", "up": True, "physical": True},
        {"name": "ens224", "address": None, "up": True, "physical": True},
    ],
}


def packet(up, seq, flags, data=b"", port=50000, tag=None):
    source, target = (CLIENT, SERVER) if up else (SERVER, CLIENT)
    ports = (port, 443) if up else (443, port)
    tcp = struct.pack("!HHIIBBHHH", *ports, seq & 0xFFFFFFFF, 0, 0x50, flags, 0, 0, 0)
    size = 40 + len(data)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, size, 1, 0, 64, 6, 0)
    ip += socket.inet_aton(source) + socket.inet_aton(target)
    vlan = b"" if tag is None else struct.pack("!HH", 0x8100, tag)
    return b"\xff" * 6 + bytes(6) + vlan + b"\x08\0" + ip + tcp + data


def talk(*parts, start=0xFFFFFF00, size=400, port=50000, tag=None):
    """The packets of one connection. parts: (from the client, bytes). The sequence
    numbers wrap around on purpose."""
    at = {True: start, False: start + 9}
    frames = [packet(True, at[True], 2, b"", port, tag)]
    frames.append(packet(False, at[False], 0x12, b"", port, tag))
    at = {k: v + 1 for k, v in at.items()}
    for up, data in parts:
        for i in range(0, len(data), size):
            frames.append(packet(up, at[up], 0x18, data[i : i + size], port, tag))
            at[up] += len(data[i : i + size])
    frames.append(packet(True, at[True], 0x11, b"", port, tag))
    frames.append(packet(False, at[False], 0x11, b"", port, tag))
    return frames


def read(frames):
    watch = probe.Observer()
    for i, frame in enumerate(frames):
        watch.frame(frame, 1000 + i / 1000)
    watch.sweep(9e9)
    return watch, watch.harvest(2000) or {"rows": [], "found": []}


GET = b"GET /a?x=1 HTTP/1.1\r\nHost: Www.Example.com:443\r\nCookie: s=HUSH\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1000\r\n\r\n"
PAGE = OK + b"HUSH" * 250


# ------------------------------------------------------------------ HTTP/1


def test_counts_sites_not_contents():
    wrong = (
        b"HTTP/1.1 404 No\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHTTP/\r\n0\r\n\r\n"
    )
    parts = [(True, GET), (False, PAGE), (True, GET), (False, wrong)]
    watch, batch = read(talk(*parts))
    sent, got = 2 * len(GET), len(PAGE) + len(wrong)
    assert batch["rows"] == [[CLIENT, "www.example.com", 443, "web", 2, sent, got, 1]]
    assert not batch["found"] and watch.stats["gaps"] == 0
    assert "HUSH" not in json.dumps(batch) and "/a" not in json.dumps(batch)
    assert not watch.connections and watch.harvest(3000) is None


def test_order_repeats_and_vlan_do_not_matter():
    frames = talk(*[(True, GET), (False, PAGE)] * 20, size=90, tag=30)
    body = frames[2:-2]
    rng = random.Random(3)
    mixed = []
    for i in range(0, len(body), 4):
        part = body[i : i + 4] + rng.sample(body[i : i + 4], 1)
        rng.shuffle(part)
        mixed += part
    _, straight = read(frames)
    watch, shuffled = read(frames[:2] + mixed + frames[-2:])
    assert shuffled["rows"] == straight["rows"] and straight["rows"][0][4] == 20
    assert watch.stats["gaps"] == 0


def test_a_lost_packet_costs_little():
    frames = talk(*[(True, GET), (False, PAGE)] * 20)
    del frames[30]
    watch, batch = read(frames)
    assert watch.stats["gaps"] == 1 and batch["rows"][0][4] >= 19


def test_starts_in_the_middle():
    """The reader starts while connections are open: no handshake, half a page first."""
    frames = talk((False, PAGE), *[(True, GET), (False, PAGE)] * 2)[4:]
    _, batch = read(frames)
    (row,) = [r for r in batch["rows"] if r[3] == "web"]
    assert row[:2] == [CLIENT, "www.example.com"] and row[4] == 2


@pytest.mark.parametrize(
    ("ask", "answer", "found"),
    [
        (b"GET /x?user=me&password=HUSH", b"", ("password_url", "password")),
        (b"GET /x?password=", b"", None),
        (b"GET /tools/Setup.EXE", b"", ("program", "exe")),
        (b"GET /tools/Setup.EXE", b"Content-Type: text/html\r\n", None),
        (b"GET /go/example.com", b"", None),
        (b"GET /dl", b'Content-Disposition: attachment; filename="HUSH.msi"\r\n', ("program", "msi")),
        (b"GET /dl", b"Content-Type: application/x-msdownload\r\n", ("program", "exe")),
        (b"GET /dns-query?dns=HUSH", b"", ("dns", "")),
    ],
)  # fmt: skip
def test_findings_name_the_problem_not_the_value(ask, answer, found):
    asked = ask + b" HTTP/1.1\r\nHost: a.example.com\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n" + answer + b"\r\nabcd"
    _, batch = read(talk((True, asked), (False, reply)))
    named = [(f[0], f[3]) for f in batch["found"]]
    assert named == ([found] if found else [])
    assert "HUSH" not in json.dumps(batch)


def test_findings_from_headers_and_first_bytes():
    asked = b"GET / HTTP/1.1\r\nHost: 198.51.100.7\r\nAuthorization: Basic SFVTSA==\r\nUser-Agent: Mozilla/5.0 (Windows NT) WindowsPowerShell/5.1\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 600\r\n\r\nMZ" + bytes(598)
    _, batch = read(talk((True, asked), (False, reply), size=70))
    # 198.51.100.0/24 is for documentation and not "global": no address finding.
    assert [(f[0], f[3]) for f in batch["found"]] == [
        ("basic", ""),
        ("program", "exe"),
        ("script", "PowerShell"),
    ]
    assert "SFVTSA" not in json.dumps(batch)


def test_proxy_websocket_and_other_protocols():
    connect = (
        b"CONNECT mail.example.com:443 HTTP/1.1\r\nHost: mail.example.com:443\r\n\r\n"
    )
    inner = GET.replace(b"Www.Example.com:443", b"mail.example.com")
    done = b"HTTP/1.1 200 Connection established\r\n\r\n"
    _, batch = read(talk((True, connect), (False, done), (True, inner), (False, PAGE)))
    assert [r[1] for r in batch["rows"]] == ["mail.example.com"]
    assert batch["rows"][0][4] == 2
    up = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
    _, batch = read(
        talk((True, GET), (False, up), (False, b"GET / HTTP/1.1\r\n\r\n" * 9))
    )
    assert batch["rows"][0][4] == 1
    _, batch = read(
        talk((False, b"* OK IMAP ready\r\n"), (True, b"a1 LOGIN me HUSH\r\n"))
    )
    assert batch["rows"] == [[CLIENT, SERVER, 443, "other", 0, 18, 17, 0]]
    watch, batch = read(talk((True, b"\x16\x03\x01" + bytes(300)), (False, b"\x16\x03\x03" + bytes(900))))  # fmt: skip
    assert watch.stats["encrypted"] == 1 and not batch["rows"]


# ------------------------------------------------------------------ HTTP/2


def test_header_compression_follows_the_rfc():
    """RFC 7541, C.4: requests with Huffman coding and the table they leave."""
    table = probe.Table()
    first = table.decode(bytes.fromhex("828684418cf1e3c2e5f23a6ba0ab90f4ff"))
    assert first[":authority"] == "www.example.com" and first[":method"] == "GET"
    assert table.size == 57
    second = table.decode(bytes.fromhex("828684be5886a8eb10649cbf"))
    assert second[":authority"] == "www.example.com" and table.size == 110
    table.decode(bytes.fromhex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"))
    assert table.size == 164
    assert probe.huffman(bytes.fromhex("25a849e95bb8e8b4bf")) == b"custom-value"
    table.decode(b"\x20")  # table size 0
    assert not table.entries and table.size == 0
    for bad in (b"\x80", b"\xc0", b"\x3f\xff\xff\xff\x7f", b"\x40\x05ab"):
        with pytest.raises((ValueError, IndexError)):
            probe.Table().decode(bad)


def test_secrets_do_not_stay_in_the_table():
    table = probe.Table()
    for name, value in (("cookie", "HUSH"), (":path", "/p?token=HUSH&secret=HUSH"), ("authorization", "Bearer HUSH"), ("x-key", "HUSH")):  # fmt: skip
        got = table.decode(b"\x40" + text(name) + text(value))
        assert "HUSH" not in repr(got)
    assert len(table.entries) == 4 and "HUSH" not in repr(table.entries)


def text(value):
    return bytes([len(value)]) + value.encode()


def h2(kind, flags, stream, body=b""):
    return struct.pack("!I", len(body))[1:] + bytes([kind, flags]) + struct.pack("!I", stream) + body  # fmt: skip


def asking(stream, host, path, more=b""):
    block = b"\x82\x87\x41" + text(host) + b"\x44" + text(path) + more
    # Half of the headers in a CONTINUATION, padded, with a priority.
    cut = len(block) // 2
    padded = bytes([3]) + bytes(5) + block[:cut] + bytes(3)
    return h2(1, 0x01 | 0x08 | 0x20, stream, padded) + h2(9, 0x04, stream, block[cut:])


def test_http2_streams():
    client = probe.PREFACE + h2(4, 0, 0)
    server = h2(4, 0, 0, bytes(6)) + h2(4, 1, 0)
    asks = asking(1, "a.example.com", "/HUSH?api_key=HUSH")
    asks += asking(3, "b.example.com", "/get/tool.msi")
    replies = h2(1, 4, 3, b"\x88") + h2(1, 4, 1, b"\x8d")  # 200 and 404
    replies += h2(0, 0, 3, b"\xd0\xcf" + bytes(698)) + h2(0, 1, 1, b"HUSH" * 10)
    replies += h2(0, 1, 3, bytes(300))
    parts = [(True, client), (False, server), (True, asks), (False, replies)]
    for size in (7, 1400):
        watch, batch = read(talk(*parts, size=size))
        assert watch.stats["requests"] == 2 and watch.stats["gaps"] == 0
        assert batch["rows"] == [
            [CLIENT, "b.example.com", 443, "web", 1, 0, 1000, 0],
            [CLIENT, "a.example.com", 443, "web", 1, 0, 40, 1],
        ]
        assert [f[:4] for f in batch["found"]] == [
            ["password_url", CLIENT, "a.example.com", "api_key"],
            ["program", CLIENT, "b.example.com", "msi"],
        ]
        assert "HUSH" not in json.dumps(batch)


def test_damage_never_stops_it():
    frames = talk((True, probe.PREFACE + h2(4, 0, 0) + asking(1, "a.example.com", "/")), (False, h2(4, 0, 0) + h2(1, 4, 1, b"\x88")))  # fmt: skip
    frames += talk((True, GET), (False, PAGE), port=50001)
    rng, watch = random.Random(7), probe.Observer()
    for i in range(6000):
        frame = bytearray(rng.choice(frames))
        for _ in range(rng.randrange(4)):
            frame[rng.randrange(len(frame))] = rng.randrange(256)
        watch.frame(bytes(frame[: rng.choice([len(frame), rng.randrange(len(frame))])]), i / 50)  # fmt: skip
    watch.harvest(1)


def test_what_is_held_is_bounded(monkeypatch):
    monkeypatch.setattr(probe, "CONNECTIONS", 20)
    monkeypatch.setattr(probe, "ROWS", 10)
    monkeypatch.setattr(probe, "HELD_ROWS", 60)
    watch = probe.Observer()
    for i in range(100):
        asked = GET.replace(b"Www", b"h%d" % i)
        for frame in talk((True, asked), port=40000 + i)[:-2]:
            watch.frame(frame, 1000.0)
    assert len(watch.connections) == 20
    batch = watch.harvest(1000)
    assert len(batch["rows"]) <= 11
    assert batch["rows"][-1][:4] == ["", "", 0, "web"]
    assert sum(r[4] for r in batch["rows"]) == 100


# ------------------------------------------------------------------ the reader


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(probe, "STATUS", 0.2)
    monkeypatch.setattr(probe, "WINDOW", 0.4)
    monkeypatch.setattr(probe.Mirror, "RETRY", 0.1)


def inject(frames):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
        s.bind(("lo", 0))
        for frame in frames:
            s.send(frame)


def until(told, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if found := told():
            return found
        time.sleep(0.05)
    raise AssertionError("nothing came")


@pytest.fixture
def raw():
    try:
        probe._open().close()
    except probe.Problem:
        pytest.skip("needs CAP_NET_RAW")


@linux
def test_reads_a_card_through_the_helper(raw, quick, monkeypatch, tmp_path):
    path = str(tmp_path / "capture.sock")
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", path)
    ready = threading.Event()
    threading.Thread(target=probe.helper, args=(path, ready), daemon=True).start()
    assert ready.wait(5)
    reader = probe.Mirror()
    monkeypatch.setattr(reader, "_child", lambda *a: pytest.fail("not the helper"))
    reader.configure("lo")
    until(lambda: reader.state.get("code") == "reading")
    # A capture still works next to it.
    assert probe.sources()["ready"]
    inject(talk((True, GET), (False, PAGE)))

    def ours():
        return [r for b in list(reader.queue) for r in b["rows"] if r[0] == CLIENT]

    (row,) = until(ours)
    # Once, although a loopback card shows every packet twice.
    assert row[1] == "www.example.com" and row[4:6] == [1, len(GET)]
    reader.configure(None)
    assert reader.message() is None and not reader.queue


@linux
def test_reads_a_card_in_a_process_of_its_own(raw, monkeypatch, tmp_path):
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", str(tmp_path / "none"))
    started = []
    popen = subprocess.Popen
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(popen(*a, **k)) or started[-1])  # fmt: skip
    reader = probe.Mirror()
    reader.configure("lo")
    until(lambda: reader.state.get("code") == "reading")
    message = reader.message()
    assert message["status"]["interface"] == "lo"
    reader.delivered(message)
    assert reader.message() is None
    reader.configure(None)
    until(lambda: started[0].poll() is not None, 15)


@linux
def test_says_why_a_card_cannot_be_read(quick, monkeypatch, tmp_path):
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", str(tmp_path / "none"))
    reader = probe.Mirror()
    reader.configure("nosuchcard0")
    until(lambda: reader.state.get("code") in ("interface", "permission"))
    reader.configure(None)


@linux
def test_an_older_helper_is_named(quick, monkeypatch, tmp_path):
    path = str(tmp_path / "old.sock")
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", path)
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen()

    def old():
        with contextlib.suppress(OSError):
            while True:
                s, _ = server.accept()
                s.recv(4096)
                head = b'{"code": "failed"}'
                s.sendall(struct.pack("!II", len(head), 0) + head)
                s.close()

    threading.Thread(target=old, daemon=True).start()
    reader = probe.Mirror()
    reader.configure("lo")
    until(lambda: reader.state.get("code") == "old")
    reader.configure(None)
    server.close()


def test_settings_from_the_hub():
    assert probe.Mirror.settings(None) is None
    assert probe.Mirror.settings({"interface": "ens224"}) == "ens224"
    for bad in ({}, "ens224", {"interface": "a b"}, {"interface": 5}):
        with pytest.raises(ValueError, match="decrypted"):
            probe.Mirror.settings(bad)


def test_the_connector_applies_and_keeps_the_setting(monkeypatch, tmp_path):
    import connector

    seen = []
    monkeypatch.setattr(connector.DECRYPTED, "configure", lambda name, rules=None, calls=False: seen.append((name, calls)))  # fmt: skip
    monkeypatch.setitem(connector.STATE, "path", str(tmp_path))
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    for name, value in connector.CONFIG.items():
        monkeypatch.setitem(connector.CONFIG, name, value)
    config = {"digest": "a" * 64, "networks": "192.0.2.0/24"}
    assert connector.apply_config({**config, "decrypted": {"interface": "ens224"}})
    connector.load_config()
    assert connector.apply_config({**config, "decrypted": {"interface": "/etc"}})
    calls = {"interface": "ens224", "calls": True}
    assert connector.apply_config({**config, "decrypted": calls})
    assert seen == [("ens224", False)] * 2 + [(None, False), ("ens224", True)]


# ------------------------------------------------------------------ the hub


def exchange(identity, copied=None, **more):
    import connector_hub as hub

    message = EMPTY | {"config": None, "lan": "192.0.2.5"} | more
    return hub.exchange(identity, message | ({"decrypted": copied} if copied else {}))


def turn_on(client, uid, **more):
    body = {"site": SITE, "enabled": True, "connector": uid, "interface": "ens224", "agreed": True}  # fmt: skip
    return client.post("/decrypted/settings", json=body | more)


def intake(enabled=True, site=SITE):
    """Turn the plugin on for a site, the way the Plugins page does."""
    import intake as plugin

    with db.engine.begin() as c:
        before = plugin.sites(c, "default")
        db.run(
            c,
            """INSERT INTO plugin_sites(tenant,plugin,site,enabled,changed,actor)
            VALUES('default','intake',:s,:e,1,'sam') ON CONFLICT(tenant,plugin,site)
            DO UPDATE SET enabled=excluded.enabled""",
            s=site,
            e=int(enabled),
        )
        after = plugin.sites(c, "default")
        user = {"tenant": "default", "name": "sam", "scope": ""}
        plugin.plugin_changed(c, user, "default", "intake", before, after)


@pytest.fixture
def site(client):
    uid, identity = paired(client, kind="native")
    intake()
    exchange(identity, capture_sources=CARDS)
    return client, uid, identity


def report(identity, uid="b1", rows=(), found=(), at=None, **status):
    at = at or decrypted.now()
    counts = {"frames": 10, "connections": 2, "requests": 2, "encrypted": 0, **status}
    return exchange(
        identity,
        {
            "batch": {"id": uid, "at": at, "rows": list(rows), "found": list(found)},
            "clock": decrypted.now(),
            "status": {"code": "reading", "interface": "ens224", **counts},
        },
    )


ROWS = [
    [CLIENT, "www.example.com", 443, "web", 10, 500, 90_000, 1],
    ["10.20.0.6", "files.example.net", 443, "web", 3, 150 * 1024 * 1024, 900, 0],
    ["", "", 0, "web", 5, 10, 10, 0],
]


def listed(client):
    return client.get("/decrypted?site=" + SITE).json()["sites"][0]


def summary(console, **more):
    r = console.get("/decrypted/summary", params={"site": SITE, **more})
    assert r.status_code == 200, r.text
    return r.json()


def test_off_until_someone_confirms(site):
    client, uid, identity = site
    assert "decrypted" not in exchange(identity)["config"]
    assert listed(client)["state"] == "off"
    assert turn_on(client, uid, agreed=False).status_code == 422
    assert turn_on(client, uid, interface="eth9").status_code == 422
    assert turn_on(client, "other").status_code == 422
    assert "own connection" in turn_on(client, uid, interface="ens160").json()["detail"]
    report(identity, rows=ROWS)  # not asked for: not stored
    assert not sql("SELECT 1 FROM decrypted_usage")
    assert turn_on(client, uid).is_success
    assert exchange(identity)["config"]["decrypted"] == {"interface": "ens224"}
    assert listed(client)["state"] == "starting"
    assert turn_on(client, uid, enabled=False).is_success
    assert "decrypted" not in exchange(identity)["config"]
    actions = {a["action"] for a in client.get("/audit").json()}
    assert {"turn on decrypted traffic", "turn off decrypted traffic"} <= actions


def test_figures(site, monkeypatch):
    client, uid, identity = site
    turn_on(client, uid)
    found = [
        ["password_url", CLIENT, "www.example.com", "password", 4, decrypted.now()]
    ]
    report(identity, rows=ROWS, found=found)
    report(identity, rows=ROWS, found=found)  # the answer was lost: sent again
    entry = listed(client)
    assert entry["state"] == "reading" and entry["counts"]["requests"] == 2
    d = summary(client)
    assert d["total"]["requests"] == 18 and d["total"]["errors"] == 1
    assert [h["host"] for h in d["hosts"]] == ["files.example.net", "www.example.com"]
    assert [(f["kind"], f["detail"]) for f in d["findings"]] == [
        ("password_url", "password"),
        ("upload", ""),
    ]
    assert d["findings"][0]["hits"] == 4 and d["findings"][0]["severity"] == "high"
    report(identity, "b2", rows=ROWS[:1], found=found)
    one = summary(client, client=CLIENT)
    assert one["total"]["requests"] == 20 and one["findings"][0]["hits"] == 8
    assert summary(client, host="files.example.net")["clients"][0]["client"] == "10.20.0.6"  # fmt: skip

    class Listed:
        size = 1

        def domain(self, name):
            return [("urlhaus", "x")] if name == "www.example.com" else []

        def ip(self, value):
            return []

    monkeypatch.setattr(decrypted.threat_feeds, "enabled", lambda: True)
    monkeypatch.setattr(decrypted.threat_feeds, "load", lambda c: Listed())
    monkeypatch.setattr(decrypted.threat_feeds, "describe", lambda hits: [{"name": "URLhaus"}])  # fmt: skip
    threat = next(f for f in summary(client)["findings"] if f["kind"] == "threat")
    assert (threat["client"], threat["detail"]) == (CLIENT, "URLhaus")
    assert client.post("/decrypted/clear", json={"site": SITE}).is_success
    assert not summary(client)["findings"] and not summary(client)["hosts"]


def test_nothing_but_names_and_numbers_is_stored(site):
    client, uid, identity = site
    turn_on(client, uid)
    n = decrypted.now()
    rows = [
        [CLIENT, "a.example.com/HUSH", 443, "web", 1, 1, 1, 0],
        ["HUSH", "a.example.com", 443, "web", 1, 1, 1, 0],
        [CLIENT, "a.example.com", 443, "HUSH", 1, 1, 1, 0],
        [CLIENT, "a.example.com", 443, "web", "HUSH", -5, True, 2],
    ]
    found = [
        ["password_url", CLIENT, "a.example.com", "HUSH HUSH=1", 1, n],
        ["HUSH", CLIENT, "a.example.com", "", 1, n],
        ["basic", CLIENT, "a.example.com", "", 1, 0],
    ]
    report(identity, rows=rows, found=found)
    (row,) = sql("SELECT * FROM decrypted_usage")
    assert (row["requests"], row["sent"], row["received"], row["errors"]) == (
        0,
        0,
        0,
        2,
    )
    (kept,) = sql("SELECT * FROM decrypted_findings")
    assert kept["kind"] == "basic" and kept["last_seen"] >= n - decrypted.OLDEST
    for bad in ("x", {"batch": {"id": "z"}}, {"batch": 5, "status": []}, {"status": {"code": "A!", "interface": "ens224"}}):  # fmt: skip
        exchange(identity, bad)
    report(identity, "old", rows=ROWS, at=n - 9 * 3600)
    assert len(sql("SELECT * FROM decrypted_usage")) == 1


@pytest.mark.parametrize(
    ("status", "state"),
    [
        ({"connections": 0, "requests": 0, "frames": 0}, "waiting"),
        ({"connections": 0, "requests": 0}, "waiting"),
        ({"requests": 0, "encrypted": 2}, "encrypted"),
        ({"code": "old"}, "command"),
        ({"code": "permission"}, "command"),
        ({"code": "interface"}, "failed"),
        ({"code": "something_new"}, "failed"),
    ],
)
def test_says_what_is_missing(site, status, state):
    client, uid, identity = site
    turn_on(client, uid)
    report(identity, **status)
    entry = listed(client)
    assert entry["state"] == state and entry["text"]
    assert bool(entry["command"]) == (state == "command")


def test_goes_quiet_and_old_rows_go(site):
    client, uid, identity = site
    turn_on(client, uid)
    n = decrypted.now()
    report(identity, rows=ROWS, found=[["basic", CLIENT, "a.example.com", "", 1, n]])
    sql("UPDATE decrypted_sites SET heard=heard-:s", s=decrypted.SILENT + 1)
    report(identity, "b2")  # the same number of connections: nothing new
    assert listed(client)["state"] == "silent"
    old = 86400 * (decrypted.history.days("decrypted") + 1)
    sql("UPDATE decrypted_usage SET bucket=bucket-:s", s=int(old))
    sql("UPDATE decrypted_findings SET last_seen=last_seen-:s", s=int(old))
    with decrypted.db.engine.begin() as c:
        decrypted.prune(c)
    assert not sql("SELECT 1 FROM decrypted_usage")
    assert not sql("SELECT 1 FROM decrypted_findings")


def test_only_administrators(site):
    client, uid, _ = site
    turn_on(client, uid)
    login(client, "viewer")
    assert client.get("/decrypted").status_code == 403
    assert client.get("/decrypted/summary?site=" + SITE).status_code == 403
    assert turn_on(client, uid).status_code == 403
    assert client.post("/decrypted/clear", json={"site": SITE}).status_code == 403
