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
import subprocess
import sys
import tarfile
import threading

import httpx
import pytest

import alerts
import auto_quarantine as aq
import db
import decrypted
import intrusion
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
    monkeypatch.setattr(intrusion, "_known", {"sha": None, "rules": {}})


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
    ready = {"code": "running", "loaded": 2, "failed": 0, "missed": 0, "problems": []}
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


def listed(console):
    return console.get("/intrusion?site=" + SITE).json()


# ------------------------------------------------------------------ the shared rules


def test_chooses_the_rules_that_can_match(few):
    files = {
        "emerging-malware.rules": f"# a remark\n#{MILD}\n{BAD}\n"
        'alert tls any any -> any any (msg:"never in clear text"; sid:3;)\n'
        'alert http any any -> any any (msg:"runs code"; lua:x.lua; sid:4;)\n'
        'drop http any any -> any any (msg:"drop"; sid:5;)\n',
        "emerging-info.rules": 'alert http any any -> any any (msg:"remark"; sid:6;)\n',
        "readme.txt": MILD,
    }
    assert intrusion.chosen(archive(files)) == (BAD + "\n", 1)
    for damaged in (b"no archive", archive(files)[:200], archive({})):
        with pytest.raises(ValueError):
            intrusion.chosen(damaged)


def test_severity_needs_a_serious_kind_and_a_sure_rule():
    assert intrusion.severity(BAD) == "high"
    assert intrusion.severity(BAD.replace("confidence High", "confidence Low")) == "low"
    assert intrusion.severity(BAD.replace("Major", "Minor")) == "medium"
    assert intrusion.severity(MILD) == "medium"
    assert intrusion.severity("alert http any any -> any any (sid:1;)") == "low"


def test_downloads_once_a_day_while_a_site_uses_it(site, few):  # noqa: F811
    client, uid, identity = site
    files = archive({"emerging-malware.rules": BAD})
    transport, asked = served(files)
    assert not intrusion.refresh(transport) and not asked
    # The rules look at the decrypted copy, so that comes first.
    assert on(client).status_code == 409
    turn_on(client, uid)
    on(client)
    assert listed(client)["sites"][0]["state"] == "starting"
    assert "intrusion" not in exchange(identity)["config"]["decrypted"]
    # A failed download is said, and tried again after an hour.
    assert not intrusion.refresh(served(b"", 503)[0])
    assert "HTTP 503" in listed(client)["sites"][0]["text"]
    assert not intrusion.refresh(transport) and not asked
    sql("UPDATE intrusion_rules SET claimed=claimed-3601")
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
    monkeypatch.setattr(hub, "SOFTWARE_FRAME", 100)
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
    log.write("Info: detect: 2 rule files processed. 2 rules successfully loaded, 1 rules failed, 0\n")
    log.flush()
    out = socket.socket(socket.AF_UNIX)
    out.connect("matches")
    with open("traffic", "rb") as packets:
        assert packets.read(24)[:4] == b"\xd4\xc3\xb2\xa1"
        while head := packets.read(16):
            data = packets.read(struct.unpack("<I", head[8:12])[0])
            if b"/a?x=1" in data:
                out.sendall(json.dumps({"event_type": "alert", "src_ip": "203.0.113.9", "dest_ip": "10.20.0.5",
                    "flow": {"src_ip": "10.20.0.5", "dest_ip": "203.0.113.9", "src_port": 50000, "dest_port": 443},
                    "alert": {"signature_id": 2000001, "signature": "x"},
                    "http": {"hostname": "Www.Example.com:443", "url": "/a?x=HUSH"}}).encode() + b"\n")
    out.close()
"""


@pytest.fixture
def engine(monkeypatch, tmp_path):
    folder = tmp_path / "ids"
    folder.mkdir()
    for name in ("go", "traffic", "log"):
        os.mkfifo(folder / name)
    monkeypatch.setenv("CONNECTOR_IDS", str(folder))
    monkeypatch.setattr(probe.Engine, "RETRY", 0.3)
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
def test_matches_come_back_through_the_helper(raw, quick, engine, monkeypatch, tmp_path):  # noqa: F811  # fmt: skip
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
    # It stops, and a new one takes over.
    process.kill()
    process.wait()
    inject(talk((True, GET), (False, PAGE)) * 3)
    until(lambda: state() in ("failed", "absent", "starting"), 20)
    engine()
    until(lambda: state() == "running", 20)
    reader.configure(None)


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
    assert ask(event_type="http") is None
    assert ask(alert={"signature_id": "5"}) is None
    assert ask(flow={"src_ip": "HUSH", "dest_ip": "x"}) is None
    assert probe._match(b"\xff{") is None and probe._match(b"[]") is None


def test_a_slow_engine_costs_packets_not_memory(monkeypatch, tmp_path):
    monkeypatch.setattr(probe, "WAITING", 100_000)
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
    first, second = data["rows"]
    assert first["name"] == 'ET MALWARE Example "Loader" Checkin'
    assert (first["severity"], first["hits"], first["own"]) == ("high", 5, False)
    assert (first["client"], first["host"]) == (CLIENT, "bad.example.com")
    assert second["severity"] == "medium"
    assert data["counts"] == {"high": 1, "medium": 1, "low": 0}
    (about,) = listed(client)["sites"]
    assert about["state"] == "running" and "2 rules" in about["text"]
    # Nonsense and rules that are gone are left out; an unknown number keeps its number.
    matched(identity, "b3", hit(1000009), hit("x"), hit(-1), hit(client="<b>"), hit(host="a b"), hit(port=70000), [1], hit(9))  # fmt: skip
    assert [r["name"] for r in shown(client)["rows"]][2:] == ["Rule 9"]
    # Off: nothing is added, and the connector gets no rules.
    client.post("/intrusion/settings", json={"site": SITE, "enabled": False})
    assert "intrusion" not in exchange(identity)["config"]["decrypted"]
    matched(identity, "b4", hit(2000002, host="late.example.com"))
    assert len(shown(client)["rows"]) == 3
    client.post("/decrypted/clear", json={"site": SITE})
    assert shown(client)["rows"] == []


def test_old_and_too_many_matches_go(running, monkeypatch):
    client, _, identity = running
    monkeypatch.setattr(intrusion, "MATCHES", 3)
    t = decrypted.now()
    matched(identity, "b1", *(hit(host=f"h{i}.example.com", last=t - i) for i in range(6)))  # fmt: skip
    with db.engine.begin() as c:
        intrusion.prune(c)
    assert [r["host"] for r in shown(client)["rows"]] == [f"h{i}.example.com" for i in range(3)]  # fmt: skip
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
    assert ("STRATUM_IDS=1" in about["command"]) == (state == "command")
    if engine["code"] == "<b>":  # says nothing for a while: an older helper
        sql("UPDATE intrusion_sites SET changed=changed-600")
        assert listed(client)["sites"][0]["state"] == "command"


def test_own_rules(running):
    client, _, identity = running
    send = lambda text, **more: client.post("/intrusion/rules", json={"text": text, **more})  # fmt: skip
    sid = send(MINE, severity="high").json()["sid"]
    assert sid == 1_000_001
    custom = exchange(identity)["config"]["decrypted"]["intrusion"]["custom"]
    assert custom == 'alert http any any -> any any (msg:"Upload to a sharing site"; http.host; content:"files.example.net"; sid:1000001; rev:1;)\n'  # fmt: skip
    matched(identity, "b1", hit(sid), engine={"code": "running", "loaded": 2, "failed": 1, "missed": 0, "problems": [[sid, "unknown <keyword>\x07"], ["x", 1]]})  # fmt: skip
    (row,) = shown(client)["rows"]
    assert (row["name"], row["severity"], row["own"]) == ("Upload to a sharing site", "high", True)  # fmt: skip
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
    assert not listed(client)["own"] and not shown(client)["rows"]
    assert client.post(f"/intrusion/rules/{sid}/delete", json={}).status_code == 404


def test_ignored_rules_are_quiet_everywhere(running):
    client, _, identity = running
    other = "10.20.0.6"
    matched(identity, "b1", hit(), hit(client=other))
    ask = lambda **more: client.post("/intrusion/ignored", json={"sid": 2000001, **more})  # fmt: skip

    def loud():
        with db.engine.connect() as c:
            return [r["client"] for r in intrusion.serious(c, "default")]

    assert sorted(loud()) == [CLIENT, other]
    assert ask(site=SITE, client=CLIENT, note="scanner").status_code == 200
    assert loud() == [other] and shown(client)["ignored"] == 1
    assert ask().status_code == 200
    assert not loud() and not shown(client)["rows"]
    entries = listed(client)["ignored"]
    assert {(i["site"], i["client"]) for i in entries} == {(SITE, CLIENT), ("", "")}
    everywhere = next(i["id"] for i in entries if not i["client"])
    assert client.post(f"/intrusion/ignored/{everywhere}/delete", json={}).status_code == 200  # fmt: skip
    assert loud() == [other]
    assert ask(client="<b>").status_code == 422
    assert ask(sid=5).status_code == 404


def test_a_serious_match_raises_one_alert(running):
    _, _, identity = running
    matched(identity, "b1", hit(), hit(host="two.example.com"), hit(2000002))

    def found():
        with db.engine.connect() as c:
            return [(k, down) for k, _, down, _ in intrusion.alerts(c, "default", SITE)]

    assert found() == [(f"2000001/{CLIENT}", True)]
    sql("UPDATE intrusion_matches SET last_seen=last_seen-90000")
    assert found() == [(f"2000001/{CLIENT}", False)]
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
        ("ignored", {"sid": 1}),
        ("ignored/x/delete", {}),
    ):
        assert client.post("/intrusion/" + path, json=body).status_code == 403
