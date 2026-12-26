"""Security > Intrusion detection: choosing and downloading the rules, handing them to a
connector, the helper's side of the engine with a stand-in for Suricata, the stored
matches, own rules, what is ignored, alerts and quarantine recommendations. The rules,
packets and clients are made up. No real firewall is involved."""

import asyncio
import gzip
import hashlib
import io
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time

import httpx
import pytest

import alerts
import auto_quarantine as aq
import db
import decrypted
import intrusion
import intrusion_words
import packet_probe as probe
from test_app import login
from test_connectors import SITE
from test_decrypted import (  # noqa: F401
    CLIENT,
    GET,
    OK,
    PAGE,
    exchange,
    inject,
    linux,
    quick,
    raw,
    report,
    site,
    talk,
    turn_on,
    until,
)
from test_packet_captures import sql

BAD = 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE Example \\"Loader\\" Checkin"; http.uri; content:"/gate"; classtype:trojan-activity; sid:2000001; rev:3; metadata:confidence High, signature_severity Major;)'
MILD = 'alert http any any -> any any (msg:"ET WEB Example Scanner"; content:"scan"; classtype:web-application-attack; sid:2000002; rev:1;)'
MINE = 'alert http any any -> any any (msg:"Upload to a sharing site"; http.host; content:"files.example.net"; sid:7; rev:2;)'


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, text in files.items():
            info = tarfile.TarInfo("rules/" + name)
            info.size = len(text.encode())
            tar.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def served(data, status=200):
    asked = []

    def answer(request):
        asked.append(request)
        return httpx.Response(status, content=data)

    return httpx.MockTransport(answer), asked


@pytest.fixture
def few(monkeypatch):
    monkeypatch.setattr(intrusion, "FEWEST", 1)
    monkeypatch.setattr(intrusion.threat_feeds, "enabled", lambda: True)
    monkeypatch.setattr(intrusion, "_known", {"sha": None, "rules": {}, "index": None})


def on(console, **more):
    return console.post("/intrusion/settings", json={"site": SITE, "enabled": True, **more})  # fmt: skip


@pytest.fixture
def running(site, few):  # noqa: F811
    """A site with its engine on, and two shared rules."""
    client, uid, identity = site
    assert turn_on(client, uid).status_code == 200
    assert on(client).json() == {"ok": True}
    transport, _ = served(archive({"emerging-malware.rules": f"{BAD}\n{MILD}\n"}))
    assert intrusion.refresh(transport)
    return client, uid, identity


def matched(identity, uid, *matches, engine=None, **more):
    at = decrypted.now()
    ready = {"code": "running", "loaded": 2, "failed": 0, "missed": 0, "problems": [], "up": 60, "seen": 5000, "lost": 0}  # fmt: skip
    return exchange(
        identity,
        {
            "batch": {"id": uid, "at": at, "rows": [], "found": [], "matches": list(matches)},
            "clock": at,
            "status": {"code": "reading", "interface": "ens224", "frames": 10, "connections": 2, "requests": 2, "encrypted": 0, "engine": engine or ready},
        },
        **more,
    )  # fmt: skip


def hit(sid=2000001, client=CLIENT, host="bad.example.com", port=443, hits=1, last=None):  # fmt: skip
    return [sid, client, host, port, hits, last or decrypted.now()]


def shown(console, **more):
    r = console.get("/intrusion/matches", params={"site": SITE, **more})
    assert r.status_code == 200, r.text
    return r.json()


def rules(console, view="all", **more):
    """Every rule of every finding, worst first, with the client."""
    found = shown(console, view=view, **more)["findings"]
    out = [r | {"client": f["client"], "topic": f["topic"]} for f in found for r in f["rules"]]  # fmt: skip
    return sorted(out, key=lambda r: intrusion.SEVERITIES.index(r["severity"]))


def listed(console):
    return console.get("/intrusion?site=" + SITE).json()


# ------------------------------------------------------------------ the shared rules


def test_chooses_the_rules_that_can_match(few):
    files = {
        "emerging-malware.rules": f"# a remark\n#{MILD}\n{BAD}\n"
        'alert tls any any -> any any (msg:"a greeting"; sid:3;)\n'
        'alert http any any -> any any (msg:"runs code"; lua:x.lua; sid:4;)\n'
        'drop http any any -> any any (msg:"drop"; sid:5;)\n',
        "emerging-info.rules": 'alert http any any -> any any (msg:"remark"; sid:6;)\n',
        "readme.txt": MILD,
    }
    text, count = intrusion.chosen(archive(files))
    assert count == 2 and BAD in text and "a greeting" in text
    for damaged in (b"no archive", archive(files)[:200], archive({})):
        with pytest.raises(ValueError):
            intrusion.chosen(damaged)


def test_severity_needs_a_serious_kind_and_a_sure_rule():
    assert intrusion_words.severity(BAD) == "high"
    assert (
        intrusion_words.severity(BAD.replace("confidence High", "confidence Low"))
        == "low"
    )
    assert intrusion_words.severity(BAD.replace("Major", "Minor")) == "medium"
    assert intrusion_words.severity(MILD) == "medium"
    assert intrusion_words.severity("alert http any any -> any any (sid:1;)") == "low"


def test_downloads_at_the_first_start_and_once_a_day(site, few):  # noqa: F811
    client, uid, identity = site
    files = archive({"emerging-malware.rules": BAD})
    transport, asked = served(files)
    turn_on(client, uid)
    on(client)
    assert listed(client)["sites"][0]["state"] == "starting"
    assert "intrusion" not in exchange(identity)["config"]["decrypted"]
    # A failed download is said, and tried again after five minutes.
    assert not intrusion.refresh(served(b"", 503)[0])
    assert "HTTP 503" in listed(client)["sites"][0]["text"]
    assert not intrusion.refresh(transport) and not asked
    sql("UPDATE intrusion_rules SET claimed=claimed-301")
    assert intrusion.refresh(transport) and len(asked) == 1
    assert str(asked[0].url) == intrusion.SOURCE
    assert not intrusion.refresh(transport) and len(asked) == 1
    about = exchange(identity)["config"]["decrypted"]["intrusion"]
    packed = intrusion.file(about["sha256"])
    assert hashlib.sha256(packed).hexdigest() == about["sha256"]
    assert len(packed) == about["size"] and about["custom"] == ""
    assert gzip.decompress(packed).decode() == BAD + "\n"
    assert intrusion.file("0" * 64) is None
    # The same rules a day later are not a change.
    sql("UPDATE intrusion_rules SET claimed=claimed-90000,checked=checked-90000")
    assert not intrusion.refresh(transport) and len(asked) == 2
    assert listed(client)["rules"]["error"] is None


# ------------------------------------------------------------------ the connector


def mirror(tmp_path):
    reader = probe.Mirror()
    reader.folder = str(tmp_path / "rules")
    return reader


def test_settings_from_the_hub():
    good = {"sha256": "a" * 64, "size": 5, "custom": ""}
    assert probe.Mirror.detection({"interface": "a", "intrusion": good}) == good
    assert probe.Mirror.detection({"interface": "a"}) is None
    assert probe.Mirror.detection(None) is None
    for wrong in (
        "on",
        {**good, "sha256": "../../etc"},
        {**good, "size": probe.RULES + 1},
        {**good, "size": True},
        {**good, "custom": None},
        {**good, "custom": "x" * (probe.CUSTOM + 1)},
    ):
        with pytest.raises(ValueError):
            probe.Mirror.detection({"interface": "a", "intrusion": wrong})


def test_the_connector_downloads_the_rules_from_the_hub(running, monkeypatch, tmp_path):
    from contextlib import asynccontextmanager

    import connector
    import connector_hub as hub
    import connectors

    _, _, identity = running
    rules = exchange(identity)["config"]["decrypted"]["intrusion"]
    monkeypatch.setattr(hub, "FILE_BLOCK", 100)
    known = [False]
    monkeypatch.setattr(connectors, "known", lambda f: known[0])

    @asynccontextmanager
    async def outbound(*_):
        queue = asyncio.Queue()

        class Wire:
            send = staticmethod(queue.put)

        class Link:
            async def send(self, hello):
                try:
                    await hub.rules_stream(Wire(), b"cert", hello)
                except PermissionError:
                    raise OSError("closed") from None

            recv = staticmethod(queue.get)

        yield Link()

    reader = mirror(tmp_path)
    monkeypatch.setattr(reader, "_run", lambda *a: None)
    monkeypatch.setattr(connector, "outbound", outbound)
    monkeypatch.setattr(connector, "DECRYPTED", reader)
    fetch = lambda: asyncio.run(connector.rules_fetch("h", 1, None, None, rules))
    reader.configure("ens224", rules)
    assert reader.missing() == rules
    fetch()  # a certificate the hub does not know
    assert reader.missing() == rules
    known[0] = True
    fetch()
    assert reader.missing() is None
    assert os.listdir(reader.folder) == [rules["sha256"] + ".gz"]
    # Damaged on the disk: downloaded again.
    (tmp_path / "rules" / (rules["sha256"] + ".gz")).write_bytes(b"x")
    assert reader.missing() == rules
    with pytest.raises(ValueError):
        reader.store(rules, b"other rules")


# Reads the rules and packets like Suricata does, and matches when a word is in a packet.
STAND_IN = r"""
import json, os, re, socket, struct, sys
os.chdir(sys.argv[1])
while True:
    if open("go").read().strip() != "go":
        continue
    log = open("log", "w")
    custom = open("custom.rules").read().splitlines()
    for i, line in enumerate(custom, 1):
        if "nonsense" in line:
            log.write('Error: detect-parse: unknown rule keyword \'nonsense\'.\n')
            log.write(f'Error: detect: error parsing signature "{line}" from file /run/stratum-ids/custom.rules at line {i}\n')
    log.write("Info: detect: 2 rule files processed. 5 rules successfully loaded, 1 rules failed, 0\n")
    log.flush()
    out = socket.socket(socket.AF_UNIX)
    out.connect("matches")
    with open("traffic", "rb") as packets:
        assert packets.read(24)[:4] == b"\xd4\xc3\xb2\xa1"
        while head := packets.read(16):
            data = packets.read(struct.unpack("<I", head[8:12])[0])
            if b"check.invalid" in data and not os.path.exists("deaf"):
                out.sendall(json.dumps({"event_type": "alert", "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2",
                    "alert": {"signature_id": 999999}}).encode() + b"\n")
            if b"/a?x=1" in data:
                out.sendall(json.dumps({"event_type": "alert", "src_ip": "203.0.113.9", "dest_ip": "10.20.0.5",
                    "flow": {"src_ip": "10.20.0.5", "dest_ip": "203.0.113.9", "src_port": 50000, "dest_port": 443},
                    "alert": {"signature_id": 2000001, "signature": "x"},
                    "http": {"hostname": "Www.Example.com:443", "url": "/a?x=HUSH"}}).encode() + b"\n")
    out.close()
    log.close()
    try:
        with open("log", "w") as log:  # waits for a reader, like the shell in the container
            log.write("engine ended 0\n")
    except BrokenPipeError:
        pass
"""


@pytest.fixture
def engine(monkeypatch, tmp_path):
    folder = tmp_path / "ids"
    folder.mkdir()
    for name in ("go", "traffic", "log"):
        os.mkfifo(folder / name)
    monkeypatch.setenv("CONNECTOR_IDS", str(folder))
    monkeypatch.setattr(probe.Engine, "RETRY", 0.3)
    monkeypatch.setattr(probe.Engine, "ABSENT", 1)
    script = tmp_path / "engine.py"
    script.write_text(STAND_IN)
    runs = []

    def start():
        runs.append(subprocess.Popen([sys.executable, script, folder]))
        return runs[-1]

    yield start
    for run in runs:
        run.kill()
        run.wait()


@linux
@pytest.mark.parametrize("roomy", [True, False])
def test_matches_come_back_through_the_helper(raw, quick, engine, monkeypatch, tmp_path, roomy):  # noqa: F811  # fmt: skip
    monkeypatch.setattr(probe, "roomy", lambda: roomy)
    path = str(tmp_path / "capture.sock")
    monkeypatch.setenv("CONNECTOR_CAPTURE_SOCKET", path)
    ready = threading.Event()
    threading.Thread(target=probe.helper, args=(path, ready), daemon=True).start()
    assert ready.wait(5)
    packed = gzip.compress(BAD.encode())
    rules = {
        "sha256": hashlib.sha256(packed).hexdigest(),
        "size": len(packed),
        "custom": "alert ok (sid:1000001;)\nalert nonsense (sid:1000002; rev:1;)\n",
    }
    reader = mirror(tmp_path)
    reader.configure("lo", rules)
    # Without the file it reads the copy, without an engine.
    until(lambda: reader.state.get("code") == "reading")
    assert "engine" not in reader.state
    reader.store(rules, packed)

    def state():
        return (reader.state.get("engine") or {}).get("code")

    # Not installed.
    until(lambda: state() == "absent", 20)
    process = engine()
    until(lambda: state() == "running", 20)
    about = reader.state["engine"]
    assert (about["loaded"], about["failed"]) == (2, 1)
    assert about["rules"] == rules["sha256"]
    assert about["problems"] == [[1000002, "unknown rule keyword 'nonsense'."]]
    inject(talk((True, GET), (False, PAGE)))

    def ours():
        return [m for b in list(reader.queue) for m in b.get("matches", ())]

    (match, *_) = until(ours)
    assert match[:4] == [2000001, CLIENT, "www.example.com", 443]
    assert "HUSH" not in json.dumps(list(reader.queue))
    assert reader._good() == rules["sha256"]
    # The self-check never shows as a match.
    assert probe.CHECK not in {m[0] for m in ours()}
    # It stops, and a new one takes over. Without any traffic this is noticed too.
    process.kill()
    process.wait()
    until(lambda: state() in ("failed", "absent", "starting"), 20)
    engine()
    until(lambda: state() == "running", 20)
    # Rules it cannot start with: back to the last good ones.
    newer, write = gzip.compress(MILD.encode()), probe.Engine._write

    def refuse(self):
        if self.rules == newer:
            raise ValueError("rules")
        write(self)

    monkeypatch.setattr(probe.Engine, "_write", refuse)
    update = {**rules, "sha256": hashlib.sha256(newer).hexdigest(), "size": len(newer)}
    reader.configure("lo", update)
    assert reader.missing() == update
    reader.store(update, newer)
    until(lambda: reader.refused == update["sha256"], 20)
    until(lambda: state() == "running", 30)
    assert reader.state["engine"]["rules"] == rules["sha256"]
    assert reader.missing() is None  # kept, so it is not downloaded every minute
    reader.configure(None)


@linux
def test_an_engine_that_detects_nothing_is_started_again(engine, monkeypatch, tmp_path):
    """It runs and takes packets, and does not find the self-check."""
    monkeypatch.setattr(probe, "CHECK_EVERY", 0.2)
    monkeypatch.setattr(probe, "CHECK_LATE", 1.5)
    folder = tmp_path / "ids"
    engine()
    e = probe.Engine(gzip.compress(BAD.encode()), "")

    def became(code, why=""):
        def look():
            e.check(time.time())
            about = e.status()
            return about["code"] == code and about["why"] == why

        until(look, 20)

    became("running")
    assert e.status()["checked"] <= 1 and not e.harvest()
    (folder / "deaf").touch()
    became("failed", "silent")
    (folder / "deaf").unlink()
    became("running")
    assert e.status()["tries"] == 0
    e.close()


def test_the_share_that_was_not_compared():
    class Fake:
        missed = 0

        def status(self):
            return {"missed": self.missed}

    from collections import deque

    watch, fake, recent = probe.Observer(), Fake(), deque()
    assert probe._status(watch, 5, fake, recent)["engine"] == {"missed": 0, "seen": 0, "lost": 0}  # fmt: skip
    fake.missed = 3
    about = probe._status(watch, 15, fake, recent, 90)["engine"]
    assert (about["seen"], about["lost"]) == (100, 13)
    recent[0] = (recent[0][0] - probe.SPAN - 1, *recent[0][1:])
    assert probe._status(watch, 15, fake, recent, 90)["engine"]["lost"] == 0
    # What a reader in another process missed is not what the engine missed.
    watch.stats["dropped"] = 7
    about = probe._status(watch, 15, fake, recent, 90)
    assert about["dropped"] == 7 and about["engine"]["seen"] == 0


def test_the_engine_gets_settings_for_its_memory():
    import yaml

    sizes = [yaml.safe_load(probe.settings_for(n)) for n in (1024, 2048, 4096, 8192)]
    assert sizes[0] == sizes[1]
    for memory, settings in zip((2048, 4096, 8192), sizes[1:]):
        http = settings["app-layer"]["protocols"]["http"]
        stream = settings["stream"]
        held = [settings["flow"]["memcap"], stream["memcap"], stream["reassembly"]["memcap"], http["memcap"]]  # fmt: skip
        units = {"mb": 1, "gb": 1024}
        # Together with the rules (about 700 MB while it loads) it stays below the limit.
        assert sum(int(v[:-2]) * units[v[-2:]] for v in held) + 700 < memory
        # Without these lines Suricata looks at the first 4 KB of a page only.
        limits = http["libhtp"]["default-config"]
        assert limits["response-body-limit"] in ("1mb", "10mb")
        assert limits["request-body-limit"] == limits["response-body-limit"]
        assert settings["default-rule-path"] == probe.ENGINE
        assert settings["outputs"][0]["eve-log"]["filename"] == probe.ENGINE + "/matches"  # fmt: skip


def test_the_size_comes_from_the_installer(monkeypatch, tmp_path):
    monkeypatch.setenv("CONNECTOR_IDS_MEMORY", str(tmp_path / "engine-memory"))
    assert probe.Mirror._engine_memory() == 2048
    for text, size in (("4096\n", 4096), ("8192", 8192), ("12", 2048), ("x", 2048), ("", 2048)):  # fmt: skip
        (tmp_path / "engine-memory").write_text(text)
        assert probe.Mirror._engine_memory() == size
    assert [probe._memory(v) for v in (None, True, "4096", 4096)] == [2048, 2048, 2048, 4096]  # fmt: skip
    # The system ended it for its memory: it goes on with the settings for less.
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    e = probe.Engine(b"", "", folder=str(tmp_path), memory=8192)
    e._set("failed", "ended")
    assert e.status()["memory"] == 8192
    e._set("failed", "memory")
    assert e.status()["memory"] == 2048


def test_packets_the_engine_had_no_memory_for_count_as_not_compared():
    stats = lambda **more: (probe._statistics(json.dumps({"event_type": "stats", "stats": more})) or [None])[0]  # fmt: skip
    assert stats(tcp={"ssn_memcap_drop": 5, "segment_memcap_drop": 7}, http={"memcap": 1}, flow={}) == 13  # fmt: skip
    assert stats() == 0 and stats(tcp=3) is None
    assert probe._statistics(b'{"event_type":"alert"}') is None
    assert probe._statistics(b"nonsense") is None


def test_what_the_engine_looked_at_leaves_out_its_self_checks():
    stats = {
        "decoder": {"tcp": 1031, "udp": 20, "bytes": 9000},
        "flow": {"tcp": 14, "udp": 5},
        "app_layer": {"flow": {"http": 4, "tls": 7, "quic": 1, "dns_udp": 5}},
    }
    line = json.dumps({"event_type": "stats", "stats": stats})
    _, taken = probe._statistics(line, 2)
    assert taken == {"packets": 1020, "amount": 9000, "flows": 15, "web": 1, "tls": 8, "names": 5}  # fmt: skip
    idle = {"decoder": {"tcp": 31}, "flow": {"tcp": 4}, "app_layer": {"flow": {"http": 3}}}  # fmt: skip
    _, taken = probe._statistics(json.dumps({"event_type": "stats", "stats": idle}), 2)
    assert set(taken.values()) == {0}


@linux
def test_reads_only_what_a_mirror_sent(raw, monkeypatch):  # noqa: F811
    lo = socket.if_nametoindex("lo")
    ours = lambda proto, port=443: bytes(12) + b"\x08\0\x45" + bytes(8) + bytes([proto]) + bytes(10) + struct.pack("!HH", 7, port) + b"mirror" + bytes(20)  # fmt: skip
    other = b"\2" + ours(6)[1:]
    plain = [ours(6), ours(17, 53), b"\xff" * 6 + ours(17, 67)[6:]]
    packed = [ours(47), ours(17, 4789), ours(17, 6081), other]

    def got(spare):
        monkeypatch.setattr(probe, "_wide", lambda: ((lo,), spare))
        s, _ = probe._listen_wide()
        with s:
            source = probe._source(s)
            inject([*plain, *packed])
            end, out = time.monotonic() + 1, []
            while time.monotonic() < end:
                out += [bytes(f) for f, _ in source.read(0.1) if b"mirror" in f]
            source.close()
        return out

    # On the card that this computer itself uses, and on one that has no address.
    assert got(()) == packed
    assert got((lo,)) == [*plain, *packed]


@linux
@pytest.mark.parametrize("roomy", [True, False])
def test_both_readers_bring_every_packet_once(raw, monkeypatch, roomy):  # noqa: F811
    monkeypatch.setattr(probe, "roomy", lambda: roomy)
    sent = [bytes(12) + b"\x88\xb5" + i.to_bytes(4) + bytes(i * 37 % 1400) for i in range(600)]  # fmt: skip
    got, start = [], time.time()
    with probe._listen("lo") as s:
        source = probe._source(s)
        assert isinstance(source, probe.Ring if roomy else probe.Calls)
        for i in range(0, 600, 50):
            inject(sent[i : i + 50])
            got += [x for x in source.read(0.2) if x[0][12:14] == b"\x88\xb5"]
        end = time.monotonic() + 5
        while len(got) < 600 and time.monotonic() < end:
            got += [x for x in source.read(0.1) if x[0][12:14] == b"\x88\xb5"]
        source.close()
    assert [frame.rstrip(b"\0") for frame, _ in got] == [f.rstrip(b"\0") for f in sent]
    assert all(start - 1 < moment < time.time() + 1 for _, moment in got)


@linux
def test_a_reader_apart_that_ends_is_noticed(raw, monkeypatch):  # noqa: F811
    apart = probe.Apart("lo")
    until(lambda: apart.stats.get("frames") is not None)
    apart.sweep(0)
    apart.process.kill()
    until(lambda: apart.code)
    with pytest.raises(probe.Problem) as told:
        apart.sweep(0)
    assert told.value.code == "failed"
    apart.close()


def test_only_names_and_numbers_leave_a_match():
    event = {
        "event_type": "alert",
        "flow": {"src_ip": CLIENT, "dest_ip": "203.0.113.9", "src_port": 50000, "dest_port": 443},
        "alert": {"signature_id": 5, "signature": "HUSH"},
        "http": {"hostname": "a.example.com", "url": "/HUSH"},
    }  # fmt: skip
    ask = lambda **more: probe._match(json.dumps({**event, **more}))
    assert ask() == (5, CLIENT, "a.example.com", 443)
    assert ask(http=None) == (5, CLIENT, "203.0.113.9", 443)
    turned = {"src_ip": "203.0.113.9", "dest_ip": CLIENT, "src_port": 443, "dest_port": 50000}  # fmt: skip
    assert ask(flow=turned) == (5, CLIENT, "a.example.com", 443)
    # Encrypted or a DNS question: the name comes from the greeting or the question.
    assert ask(http=None, tls={"sni": "b.example.com"}) == (5, CLIENT, "b.example.com", 443)  # fmt: skip
    assert ask(http=None, dns={"queries": [{"rrname": "c.example.com"}]})[2] == "c.example.com"  # fmt: skip
    assert ask(alert={"signature_id": probe.TRIAL_DNS})[0] == probe.TRIAL
    assert ask(event_type="http") is None
    assert ask(alert={"signature_id": "5"}) is None
    assert ask(flow={"src_ip": "HUSH", "dest_ip": "x"}) is None
    assert probe._match(b"\xff{") is None and probe._match(b"[]") is None


def test_many_matches_take_several_reports(monkeypatch, tmp_path):
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    monkeypatch.setattr(probe, "HELD", 2500)
    e = probe.Engine(b"", "", folder=str(tmp_path))
    for i in range(3000):
        e._count((i + 1, CLIENT, "a.example.com", 443))
    assert e.crowded() and e.status()["more"] == 500
    assert [len(e.harvest()) for _ in range(4)] == [1000, 1000, 500, 0]
    assert not e.crowded()


def test_a_slow_engine_costs_packets_not_memory(monkeypatch, tmp_path):
    monkeypatch.setattr(probe, "WAITING", 100_000)
    monkeypatch.setattr(probe, "roomy", lambda: False)
    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    slow = probe.Engine(b"", "", folder=str(tmp_path))
    slow.frame(b"x" * 100, 1.0)
    assert not slow.waiting  # not running yet
    end, slow.pipe = os.pipe()
    os.set_blocking(slow.pipe, False)
    for _ in range(300):
        slow.frame(bytes(1400), 1.5)
    assert len(slow.waiting) <= 102_000 and slow.status()["missed"] > 50
    os.close(end)
    slow.pump()
    assert slow.pipe is None and slow.broken.is_set() and not slow.waiting


# ------------------------------------------------------------------ the server


def test_matches_are_added_up_and_named(running):
    client, _, identity = running
    matched(identity, "b1", hit(hits=2), hit(2000002, host="scan.example.com"))
    matched(identity, "b2", hit(hits=3))
    matched(identity, "b2", hit(hits=3))  # sent again: counted once
    data = shown(client)
    first, second = rules(client)
    assert first["name"] == 'ET MALWARE Example "Loader" Checkin'
    assert (first["severity"], first["hits"], first["topic"]) == ("high", 5, "malware")
    assert (first["client"], first["host"]) == (CLIENT, "bad.example.com")
    assert second["severity"] == "medium"
    assert data["counts"] == {"high": 1, "medium": 1, "low": 0}
    (about,) = listed(client)["sites"]
    assert about["state"] == "running" and "2 rules" in about["text"]
    # Nonsense and rules that are gone are left out; an unknown number keeps its number.
    matched(identity, "b3", hit(1000009), hit("x"), hit(-1), hit(client="<b>"), hit(host="a b"), hit(port=70000), [1], hit(9))  # fmt: skip
    assert [r["name"] for r in rules(client)][2:] == ["Rule 9"]
    matched(identity, "b3b", hit(probe.TRIAL, host="example.com"))
    assert "detection works" in str(rules(client))
    sql("DELETE FROM intrusion_matches WHERE sid=:s", s=probe.TRIAL)
    # Off: nothing is added, and the connector gets no rules.
    client.post("/intrusion/settings", json={"site": SITE, "enabled": False})
    assert "intrusion" not in exchange(identity)["config"]["decrypted"]
    matched(identity, "b4", hit(2000002, host="late.example.com"))
    assert len(rules(client)) == 3
    client.post("/decrypted/clear", json={"site": SITE})
    assert rules(client) == []


def test_old_and_too_many_matches_go(running, monkeypatch):
    client, _, identity = running
    monkeypatch.setattr(intrusion, "MATCHES", 3)
    t = decrypted.now()
    matched(identity, "b1", *(hit(host=f"h{i}.example.com", last=t - i) for i in range(6)))  # fmt: skip
    with db.engine.begin() as c:
        intrusion.prune(c)
    assert [r["host"] for r in rules(client)] == [f"h{i}.example.com" for i in range(3)]  # fmt: skip
    # Many mild ones never push out a serious one.
    matched(identity, "b2", *(hit(2000002, host=f"m{i}.example.com") for i in range(9)))
    with db.engine.begin() as c:
        intrusion.prune(c)
    assert {r["severity"] for r in rules(client)} == {"high"}
    assert len(rules(client)) == 3
    sql("UPDATE intrusion_matches SET last_seen=last_seen-:n", n=400 * 86400)
    with db.engine.begin() as c:
        intrusion.prune(c)
    assert not sql("SELECT * FROM intrusion_matches")


@pytest.mark.parametrize(
    ("engine", "state"),
    [
        ({"code": "absent"}, "command"),
        ({"code": "starting"}, "starting"),
        ({"code": "failed"}, "failed"),
        ({"code": "<b>"}, "starting"),
    ],
)
def test_says_what_is_missing(running, engine, state):
    client, _, identity = running
    matched(identity, "b1", engine=engine)
    (about,) = listed(client)["sites"]
    assert about["state"] == state
    assert ("STRATUM_IDS=1" in about["copy"]["command"]) == (state == "command")
    if engine["code"] == "<b>":  # says nothing for a while: an older helper
        sql("UPDATE intrusion_sites SET changed=changed-600")
        sql("UPDATE decrypted_sites SET changed=changed-600")
        assert listed(client)["sites"][0]["state"] == "command"


def test_own_rules(running):
    client, _, identity = running
    send = lambda text, **more: client.post("/intrusion/rules", json={"text": text, **more})  # fmt: skip
    sid = send(MINE, severity="high").json()["sid"]
    assert sid == 1_000_001
    custom = exchange(identity)["config"]["decrypted"]["intrusion"]["custom"]
    assert custom == 'alert http any any -> any any (msg:"Upload to a sharing site"; http.host; content:"files.example.net"; sid:1000001; rev:1;)\n'  # fmt: skip
    matched(identity, "b1", hit(sid), engine={"code": "running", "loaded": 2, "failed": 1, "missed": 0, "problems": [[sid, "unknown <keyword>\x07"], ["x", 1]]})  # fmt: skip
    (row,) = rules(client)
    assert (row["name"], row["severity"], row["topic"]) == ("Upload to a sharing site", "high", f"own:{sid}")  # fmt: skip
    (mine,) = listed(client)["own"]
    assert mine["refused"] == {"site": SITE, "why": "unknown <keyword>"}
    assert send(MINE, sid=sid, enabled=False).json() == {"sid": sid}
    assert exchange(identity)["config"]["decrypted"]["intrusion"]["custom"] == ""
    assert send(MINE, sid=99).status_code == 404
    for wrong in (
        MINE.replace("alert", "drop", 1),
        MINE + "\n" + MINE,
        MINE.replace('msg:"Upload to a sharing site";', ""),
        MINE.replace("sid:7;", "lua:x.lua;"),
        MINE.replace("sid:7;", "filestore;"),
        MINE.replace("sharing", "sh\u00e4ring"),
        "alert http any any -> any any",
    ):
        assert send(wrong).status_code == 422, wrong
    assert client.post(f"/intrusion/rules/{sid}/delete", json={}).status_code == 200
    assert not listed(client)["own"] and not rules(client)
    assert client.post(f"/intrusion/rules/{sid}/delete", json={}).status_code == 404


def test_ignored_rules_are_quiet_everywhere(running):
    client, _, identity = running
    other = "10.20.0.6"
    matched(identity, "b1", hit(), hit(client=other))
    ask = lambda **more: client.post("/intrusion/ignored", json={"sids": [2000001], **more})  # fmt: skip

    def loud():
        with db.engine.connect() as c:
            return [r["client"] for r in intrusion.serious(c, "default")]

    assert sorted(loud()) == [CLIENT, other]
    assert ask(site=SITE, client=CLIENT, note="scanner").status_code == 200
    assert loud() == [other] and shown(client)["ignored"] == 1
    assert ask().status_code == 200
    assert not loud() and not rules(client)
    entries = listed(client)["ignored"]
    assert {(i["site"], i["client"]) for i in entries} == {(SITE, CLIENT), ("", "")}
    everywhere = next(i["id"] for i in entries if not i["client"])
    assert client.post(f"/intrusion/ignored/{everywhere}/delete", json={}).status_code == 200  # fmt: skip
    assert loud() == [other]
    assert ask(client="<b>").status_code == 422
    assert ask(sids=[5]).status_code == 404


def test_a_serious_match_raises_one_alert(running):
    _, _, identity = running
    matched(identity, "b1", hit(), hit(host="two.example.com"), hit(2000002))

    def found():
        with db.engine.connect() as c:
            return [(k, down) for k, _, down, _ in intrusion.alerts(c, "default", SITE) if k != "engine"]  # fmt: skip

    assert found() == [(f"malware/{CLIENT}", True)]
    sql("UPDATE intrusion_matches SET last_seen=last_seen-90000")
    assert found() == [(f"malware/{CLIENT}", False)]
    assert "intrusion" in alerts.Rule.model_json_schema()["properties"]["kind"]["enum"]


def test_recommends_quarantine_and_never_acts_alone(running, monkeypatch):
    _, _, identity = running
    matched(identity, "b1", hit(hits=4), hit(2000002))
    monkeypatch.setattr(aq, "_owner", lambda c, t, s, ip, at: ("aa:bb:cc:00:00:01", None))  # fmt: skip
    with db.engine.connect() as c:
        (row,) = aq._intrusions(c, "default", db.now())
    assert row["severity"] == "high" and row["clear"] is False
    assert row["ip"] == CLIENT and row["detail"]["count"] == 1
    assert "Loader" in aq.summary("intrusion", row["detail"])
    monkeypatch.setattr(aq, "_owner", lambda *a: (None, None))
    with db.engine.connect() as c:
        assert not list(aq._intrusions(c, "default", db.now()))


def test_only_administrators(running):
    client, _, _ = running
    login(client, "viewer")
    for path in ("/intrusion", "/intrusion/matches"):
        assert client.get(path).status_code == 403
    assert on(client).status_code == 403
    for path, body in (
        ("rules", {"text": MINE}),
        ("rules/1000001/delete", {}),
        ("ignored", {"sids": [1]}),
        ("handled", {"site": SITE, "client": CLIENT, "topic": "malware"}),
        ("ignored/x/delete", {}),
    ):
        assert client.post("/intrusion/" + path, json=body).status_code == 403


# ------------------------------------------------------------------ for people who do not know rules

RULE = 'alert http any any -> any any (msg:"{}"; classtype:{}; sid:{}; metadata:confidence {}, signature_severity {};)'


def rule(name, kind, sid=1, sure="High", level="Major"):
    return RULE.format(name, kind, sid, sure, level)


@pytest.mark.parametrize(
    ("text", "about"),
    [
        (rule("ET MALWARE Loader Checkin", "trojan-activity"), ("high", 1, "malware")),
        (rule("ET MALWARE Loader", "trojan-activity", sure="Medium"), ("high", 2, "malware")),
        (rule("ET MALWARE X Ransomware Checkin", "trojan-activity"), ("high", 1, "ransom")),
        (rule("ET MALWARE CoinMiner", "coin-mining"), ("high", 1, "miner")),
        (rule("ET PHISHING Successful Bank Phish", "credential-theft"), ("high", 1, "password")),
        (rule("ET PHISHING Bank Landing", "social-engineering", level="Minor"), ("medium", 2, "phishing")),
        (rule("ET EXPLOIT_KIT Landing", "exploit-kit"), ("high", 1, "download")),
        (rule("ET WEB_SERVER WebShell Login", "trojan-activity"), ("high", 1, "breach")),
        (rule("ET WEB_SPECIFIC_APPS SQL Injection", "web-application-attack"), ("medium", 2, "attack")),
        (rule("ET USER_AGENTS Odd Program", "trojan-activity"), ("medium", 2, "malware")),
        (rule("GPL EXPLOIT cmd access", "web-application-attack"), ("medium", 3, "attack")),
        (rule("ET ACTIVEX Overflow", "attempted-user"), ("medium", 3, "download")),
        (rule("ET ADWARE_PUP Toolbar", "pup-activity"), ("low", 3, "unwanted")),
        (rule("ET DYN_DNS Request", "bad-unknown"), ("low", 3, "hidden")),
        (rule("ET HUNTING Odd Upload", "trojan-activity"), ("low", 3, "malware")),
    ],
)  # fmt: skip
def test_a_rule_gets_a_preset_and_a_meaning(text, about):
    words = intrusion_words
    assert (words.severity(text), words.grade(text), words.topic(text)) == about


def test_words_are_complete():
    for topic, words in intrusion_words.TOPICS.items():
        assert set(words) == {"head", "means", "steps", "fine"}
        for severity in intrusion.SEVERITIES:
            told = intrusion_words.tell(topic, severity, "PC {where}", ["{who}.example.com", "b", "c"], "{may}")  # fmt: skip
            assert "PC {where}" in str(told)
            for left in ("{typed}", "{rule}"):
                assert left not in str(told)
            assert topic == "test" or told["steps"]
    # Words for people: none of the rule language, no shouting, short steps.
    text = json.dumps(intrusion_words.TOPICS)
    assert not re.search(
        r"\\b(IDS|IPS|CnC|C2|payload|signature|sid|IOC|exploit)\\b", text
    )
    assert (
        max(len(s) for w in intrusion_words.TOPICS.values() for s in w["steps"]) < 180
    )
    assert intrusion_words.tell("own:1000004", "low", "PC", [], "Upload")["head"] == "PC matches your rule “Upload”"  # fmt: skip
    assert "an unknown address" in intrusion_words.tell("gone", "low", "PC", [""])["means"]  # fmt: skip


def test_attacks_from_the_internet_are_no_news():
    attack, malware, breach = ("medium", 2, "attack"), ("high", 1, "malware"), ("medium", 2, "breach")  # fmt: skip
    seen = intrusion_words.seen
    assert seen(attack, False) == attack
    assert seen(attack, True) == ("low", 3, "outside")
    assert seen(("high", 1, "attack"), True) == ("high", 1, "outside")
    # Not the stranger has a problem, but the server here.
    assert seen(malware, True) == ("high", 1, "breach")
    assert seen(breach, True) == breach


NOISE = 'alert http any any -> any any (msg:"ET ADWARE_PUP Example Toolbar"; content:"bar"; classtype:pup-activity; sid:2000003; rev:1;)'
DOUBT = BAD.replace("High", "Medium").replace("2000001", "2000004").replace("Loader", "Other")  # fmt: skip


@pytest.fixture
def four(running):
    client, uid, identity = running
    sql("UPDATE intrusion_rules SET checked=0,claimed=0")
    text = f"{BAD}\n{MILD}\n{NOISE}\n{DOUBT}"
    assert intrusion.refresh(served(archive({"emerging-malware.rules": text}))[0])
    matched(identity, "p1", hit(), hit(2000002), hit(2000003), hit(2000004, client="10.20.0.8"))  # fmt: skip
    return client, uid, identity


def test_a_preset_decides_what_shows(four):
    client, _, _ = four

    def names(**more):
        data = shown(client, **more)
        return sorted(r["sid"] - 2000000 for f in data["findings"] for r in f["rules"]), data["beyond"]  # fmt: skip

    def loud():
        with db.engine.connect() as c:
            return sorted(r["sid"] - 2000000 for r in intrusion.serious(c, "default"))

    assert about(client)["preset"] == "recommended"
    assert names() == ([1, 2, 4], 1) and loud() == [1, 4]
    assert names(view="all")[0] == [1, 2, 3, 4]
    worked = sql("SELECT worked,changed FROM intrusion_sites")
    assert on(client, preset="clear").status_code == 200
    # At once, and the engine's history stays.
    assert names() == ([1], 3) and loud() == [1]
    assert about(client)["preset"] == "clear"
    assert sql("SELECT worked,changed FROM intrusion_sites") == worked
    on(client, preset="all")
    assert names() == ([1, 2, 3, 4], 0)
    # Off and on again keeps it. Nonsense is refused.
    client.post("/intrusion/settings", json={"site": SITE, "enabled": False})
    on(client)
    assert about(client)["preset"] == "all"
    assert on(client, preset="loud").status_code == 422
    assert client.get("/intrusion/matches?view=x").status_code == 422


def test_a_finding_says_what_to_do_and_can_be_closed(four):
    client, _, identity = four
    matched(identity, "p2", hit(host="two.example.com", hits=2))
    data = shown(client)
    first = next(f for f in data["findings"] if f["client"] == CLIENT and f["topic"] == "malware")  # fmt: skip
    assert first["head"] == f"{CLIENT} probably has malware"
    assert "two.example.com" in first["means"] and "bad.example.com" in first["means"]
    assert first["steps"][0].startswith("Take it off the network")
    assert first["hits"] == 3 and len(first["rules"]) == 2
    assert first["sids"] == [2000001]
    assert data["counts"] == {"high": 2, "medium": 1, "low": 0}
    with db.engine.connect() as c:
        before = {k: down for k, _, down, _ in intrusion.alerts(c, "default", SITE)}
        words = {k: label + w[0] for k, label, _, w in intrusion.alerts(c, "default", SITE)}  # fmt: skip
    assert before[f"malware/{CLIENT}"]
    assert f"{CLIENT} probably has malware · Take it off" in words[f"malware/{CLIENT}"]
    say = lambda **more: client.post("/intrusion/handled", json={"site": SITE, "client": CLIENT, "topic": "malware", **more})  # fmt: skip
    assert say().status_code == 200
    data = shown(client)
    assert (CLIENT, "malware") not in {(f["client"], f["topic"]) for f in data["findings"]}  # fmt: skip
    assert data["handled"] == 2 and len(shown(client, view="handled")["findings"]) == 1
    # Its alert ends, once.
    with db.engine.connect() as c:
        after = {k: (down, label + w[1]) for k, label, down, w in intrusion.alerts(c, "default", SITE, before)}  # fmt: skip
        assert after[f"malware/{CLIENT}"] == (False, f"{CLIENT} probably has malware · dealt with")  # fmt: skip
        quiet = {k: v[0] for k, v in after.items()}
        assert f"malware/{CLIENT}" not in {k for k, *_ in intrusion.alerts(c, "default", SITE, quiet)}  # fmt: skip
    assert say(handled=False).status_code == 200
    assert len(shown(client)["findings"]) == 3
    say()
    # It happens again: it is back.
    matched(identity, "p3", hit(last=decrypted.now() + 5), clock=decrypted.now())
    sql("UPDATE intrusion_matches SET handled=handled-1 WHERE host='bad.example.com'")
    assert [r["host"] for f in shown(client)["findings"] if f["client"] == CLIENT and f["topic"] == "malware" for r in f["rules"]] == ["bad.example.com"]  # fmt: skip
    assert say(client="10.9.9.9").status_code == 404


def test_turning_on_can_also_send_alerts(site, few):  # noqa: F811
    client, uid, _ = site
    turn_on(client, uid)
    client.post("/alerts", json={"site": SITE, "kind": "device", "channels": ["email"]})
    assert about(client)["alerts"] == {"on": [], "ready": ["email"]}
    assert on(client, preset="recommended", alert=True).status_code == 200
    assert about(client)["alerts"]["on"] == ["email"]
    # What an administrator chose stays.
    client.post("/alerts", json={"site": SITE, "kind": "intrusion", "channels": ["push"]})  # fmt: skip
    on(client, alert=True)
    assert about(client)["alerts"]["on"] == ["push"]


# ------------------------------------------------------------------ when it does not work


def about(console):
    (row,) = listed(console)["sites"]
    return row


def alarm():
    with db.engine.connect() as c:
        ((_, _, down, words),) = [a for a in intrusion.alerts(c, "default", SITE) if a[0] == "engine"]  # fmt: skip
    return words[0] if down else None


def back(seconds):
    """As if this much time had passed since the last reports."""
    sql("UPDATE intrusion_sites SET worked=worked-:n,changed=changed-:n", n=seconds)


def test_a_time_without_detection_is_remembered(running):
    client, _, identity = running
    assert alarm() is None and shown(client)["gaps"] == []
    matched(identity, "b1")
    assert about(client)["state"] == "running" and about(client)["worked"]
    matched(identity, "b2", engine={"code": "failed", "why": "memory", "tries": 1})
    row = about(client)
    assert row["state"] == "failed" and "memory" in row["text"]
    # It starts again: still not working, for the same reason.
    matched(identity, "b3", engine={"code": "starting"})
    assert about(client)["state"] == "failed" and "memory" in about(client)["text"]
    assert alarm() is None  # a moment is no alert
    back(1000)
    (gap,) = shown(client)["gaps"]
    assert gap["ended"] is None and gap["why"] == "the engine ran out of memory"
    assert "ran out of memory" in alarm()
    matched(identity, "b4")
    (gap,) = shown(client)["gaps"]
    assert 900 < gap["ended"] - gap["began"] < 1000 and "memory" in gap["why"]
    assert alarm() is None
    # The connector was away, and its engine worked all the time: nothing was missed.
    back(1000)
    assert "not connected" in alarm()
    ready = {"code": "running", "loaded": 2, "seen": 5000, "lost": 0}
    matched(identity, "b5", engine={**ready, "up": 5000})
    assert len(shown(client)["gaps"]) == 1 and alarm() is None
    # The copy could not be read.
    at = decrypted.now()
    exchange(identity, {"status": {"code": "interface", "interface": "ens224"}, "clock": at})  # fmt: skip
    assert about(client)["state"] == "waiting"
    back(1000)
    assert "could not read the copy" in alarm()
    # Turned off on purpose is not a fault.
    client.post("/intrusion/settings", json={"site": SITE, "enabled": False})
    with db.engine.connect() as c:
        assert not list(intrusion.alerts(c, "default", SITE))


def test_never_installed_raises_the_alert(running):
    client, _, _ = running
    back(1000)
    assert "not connected" in alarm()
    assert shown(client)["gaps"][0]["ended"] is None


def test_overload_and_silence_are_not_all_clear(running):
    client, _, identity = running
    ready = {"code": "running", "loaded": 2, "up": 60}
    matched(identity, "b1", engine={**ready, "seen": 5000, "lost": 500})
    assert about(client)["state"] == "partial" and "10%" in about(client)["text"]
    assert "overloaded" in alarm()
    matched(identity, "b2", engine={**ready, "seen": 5000, "lost": 40})
    assert about(client)["state"] == "running" and alarm() is None
    sql("UPDATE decrypted_sites SET heard=heard-:n", n=90000)
    assert about(client)["state"] == "quiet"
    assert "nothing has arrived" in alarm()


def test_a_bad_update_keeps_the_rules(running):
    client, _, identity = running
    before = exchange(identity)["config"]["decrypted"]["intrusion"]["sha256"]

    def due(seconds=90000):
        sql("UPDATE intrusion_rules SET claimed=claimed-:n,checked=checked-:n", n=seconds)  # fmt: skip

    shrunk = archive({"emerging-malware.rules": BAD})
    for answer in (served(shrunk), served(b"<html>"), served(b"", 404)):
        due()
        assert not intrusion.refresh(answer[0])
        now_ = exchange(identity)["config"]["decrypted"]["intrusion"]["sha256"]
        assert now_ == before
    matched(identity, "b1")
    row = about(client)
    assert row["state"] == "running"
    assert ["HTTP 404" in n and "days old" in n for n in row["notes"]] == [True]
    # Newer rules that the engine did not start with.
    ready = {"code": "running", "loaded": 2, "up": 60, "rules": "b" * 64}
    due(0)
    sql("UPDATE intrusion_rules SET checked=:t,changed=:t-3600", t=db.now())
    matched(identity, "b2", engine=ready)
    assert "uses the ones before" in about(client)["notes"][0]


def test_a_rule_that_matches_everyone_raises_few_alerts(running):
    _, _, identity = running
    matched(identity, "b1", *(hit(client=f"10.20.0.{i}") for i in range(10, 40)))
    with db.engine.connect() as c:
        keys = [k for k, *_ in intrusion.alerts(c, "default", SITE)]
    assert len(keys) == 2 + intrusion.MANY and "2000001/more" in keys
