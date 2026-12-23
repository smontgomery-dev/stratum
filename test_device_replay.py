"""Captures of real devices: private data is gone, and the parsers still read the rest.

Every simulated device of the compatibility matrix is captured and replayed, so a
driver change that a capture could no longer reproduce fails here. Captures of real
devices in tests/compat/captures/ are replayed too.
"""

import asyncio
import base64
import gzip
import json
from pathlib import Path

import httpx
import pytest

import device_capture as dc
import device_replay
import drivers
import test_compat_matrix as matrix

CAPTURES = sorted((Path(__file__).parent / "tests/compat/captures").glob("*.json"))
WANTED = ["ports", "neighbors", "routing", "backup"]


def capture_case(case, monkeypatch, private=()):
    transport = matrix.transport_for(case, [])
    real = drivers.RoutingMonitor
    with monkeypatch.context() as m:
        m.setattr(
            drivers.asyncssh,
            "connect",
            lambda *a, **k: matrix.FakeSession(case.cli, []),
        )
        m.setattr(
            drivers,
            "RoutingMonitor",
            lambda p, v, t=None, host_key=None: real(p, v, t or transport, host_key),
        )
        job = {"wanted": WANTED, "private": list(private)}
        return asyncio.run(
            dc.run_test(
                case.platform,
                matrix.ADDRESS,
                ("mock", matrix.TEST_PASS),
                job,
                transport,
            )
        )


@pytest.fixture(autouse=True)
def allowed(monkeypatch, tmp_path):
    hosts = tmp_path / "known_hosts"
    hosts.touch()
    monkeypatch.setenv("MANAGEMENT_CIDRS", matrix.ADDRESS + "/32")
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", str(hosts))


@pytest.mark.parametrize("case", matrix.CASES, ids=lambda c: c.id)
def test_every_simulated_device_replays(case, monkeypatch):
    report = capture_case(case, monkeypatch)
    assert report["code"] == "done"
    assert drivers.RECORDER.get() is None
    text = json.dumps(report)
    assert matrix.TEST_PASS not in text and matrix.ADDRESS not in text
    assert not [e for e in report["exchanges"] if "withheld" in e.get("note", "")]
    # The running configuration is counted, never kept.
    for e in report["exchanges"]:
        if "running-config" in (e.get("path") or "") + e["command"]:
            assert not {"json", "text", "snmp"} & set(e), e["command"]
    capture = json.loads(
        json.dumps({"platform": case.platform, "wanted": WANTED, **report})
    )
    checks, result = asyncio.run(dc.replay(capture))
    assert checks == {k: v for k, v in report["checks"].items() if k != "backup"}
    assert (result.get("model"), result.get("release")) == (
        report["model"],
        report["release"],
    )


@pytest.mark.parametrize("path", CAPTURES, ids=lambda p: p.stem)
def test_real_captures(path):
    capture = device_replay.load(path)
    checks, _ = asyncio.run(dc.replay(capture))
    assert checks == device_replay.expected(capture)


def test_replay_command(tmp_path, capsys, monkeypatch):
    case = next(c for c in matrix.CASES if c.platform == "eos")
    report = capture_case(case, monkeypatch)
    capture = {"format": dc.FORMAT, "platform": "eos", "wanted": WANTED, **report}
    path = tmp_path / "c.json"
    path.write_text(json.dumps(capture))
    assert device_replay.main([str(path)]) == 0
    # As after a parser fix: the stored result differs until it is accepted.
    capture["checks"]["ports"] = {"state": "unread"}
    path.write_text(json.dumps(capture))
    assert device_replay.main([str(path)]) == 1
    assert "(was: unread)" in capsys.readouterr().out
    assert device_replay.main([str(path), "--accept"]) == 0
    assert device_replay.main([str(path)]) == 0
    path.write_text('{"format": 99}')
    assert device_replay.main([str(path)]) == 2


# ------------------------------------------------------------------ private data


def cleaner(**kwargs):
    return dc.Cleaner(("svc-stratum", "hunter2-Pass"), "10.20.30.40", **kwargs)


def test_text_loses_private_data():
    c = cleaner(keep=["C9300-48P"])
    c.learn("core-sw1")
    raw = """core-sw1 uptime is 3 weeks, 2 days
Gi1/0/1   Alice Jansen Office  connected  120  a-full a-1000 10/100/1000BaseTX
Internet  10.20.30.41  5  aabb.ccdd.ee01  ARPA  Vlan120
fe80::1ff:fe23:4567:890a and 2a02:1234:5678::1 via 203.0.113.77
username bob secret 9 $9$abcdefgh
password hunter2-Pass
Serial Number : FCW2140L0GH
Model number : C9300-48P
owner alice.jansen@contoso.nl"""
    text = c.text(raw)
    low = text.lower()
    for gone in (
        "core-sw1", "alice", "jansen", "office", "10.20.30.41", "aabb.ccdd", "2a02",
        "203.0.113.77", "bob", "$9$", "hunter2", "fcw2140", "contoso", "4567:890a",
    ):  # fmt: skip
        assert gone not in low, gone
    for stays in (
        "uptime is 3 weeks, 2 days",
        "Gi1/0/1",
        "connected",
        "120",
        "C9300-48P",
    ):
        assert stays in text, stays
    assert not c.leaks(text)
    # The same value gets the same replacement everywhere.
    assert c.text("core-sw1") == c.text("core-sw1") == text.split()[0]
    assert c.text("aa:bb:cc:dd:ee:01").replace(":", "") == c.text(
        "aabb.ccdd.ee01"
    ).replace(".", "")


def test_json_is_judged_by_field():
    c = cleaner()
    made = c.json(
        {
            "hostname": "ams-core-1",
            "serial": "FGT60FTK21000001",
            "status": "up",
            "ports": [
                {"name": "port1", "description": "Uplink Rotterdam", "speed": 1000}
            ],
            "api_token": "abc123",
            "psk": 12345678,
            "nested": {"password": {"value": "x"}},
            "aa:bb:cc:dd:ee:ff": {"ip": "10.1.2.3"},
        }
    )
    text = json.dumps(made)
    for gone in (
        "ams-core", "FGT60FTK21000001", "Rotterdam", "abc123", "12345678",
        "aa:bb:cc", "10.1.2.3",
    ):  # fmt: skip
        assert gone not in text, gone
    assert made["status"] == "up" and made["ports"][0]["speed"] == 1000
    assert made["ports"][0]["name"] == "port1"
    assert made["api_token"] == dc.REMOVED


def test_certificates_and_encoded_text():
    c = cleaner()
    pem = "a\n-----BEGIN CERTIFICATE-----\nMIIBszCC\n-----END CERTIFICATE-----\nup"
    assert "MIIB" not in c.text(pem) and c.text(pem).endswith("up")
    hidden = base64.b64encode(b"hostname ams-core-1").decode()
    made = c.json({"result_base64_encoded": hidden})["result_base64_encoded"]
    assert "ams" not in base64.b64decode(made).decode()


def test_xml_loses_private_data():
    c = cleaner()
    made = c.xml(
        '<a xmlns="urn:x"><!-- by alice --><host-name>ams-core-1</host-name>'
        "<oper-status>up</oper-status><address>10.9.8.7</address></a>"
    )
    assert "alice" not in made and "ams-core" not in made and "10.9.8.7" not in made
    assert "<oper-status>up</oper-status>" in made


def test_an_unclean_reply_is_withheld(monkeypatch):
    """The last check holds even if a cleaning step misses something."""
    monkeypatch.setattr(dc.Cleaner, "json", lambda self, node, *a, **k: node)
    monkeypatch.setattr(dc.Cleaner, "text", lambda self, text: text)
    case = next(c for c in matrix.CASES if c.platform == "eos")
    report = capture_case(case, monkeypatch)
    withheld = [e for e in report["exchanges"] if "withheld" in e.get("note", "")]
    assert withheld and not any({"json", "text"} & set(e) for e in withheld)


def record(handler, *paths):
    """What a Recorder keeps from plain requests."""

    async def go():
        recorder = dc.Recorder()
        mark = drivers.RECORDER.set(recorder)
        try:
            client = drivers.recorded(
                httpx.AsyncClient(
                    base_url="https://192.0.2.1",
                    transport=httpx.MockTransport(handler),
                )
            )
            async with client:
                for path in paths:
                    await client.get(path, headers={"Authorization": "Bearer s3cr3t"})
        finally:
            drivers.RECORDER.reset(mark)
        return dc.finish(recorder, cleaner())

    return asyncio.run(go())


def test_compressed_reply_and_headers():
    body = gzip.compress(
        json.dumps({"hostname": "ams-core-1", "status": "up"}).encode()
    )

    def answer(request):
        return httpx.Response(
            200,
            content=body,
            headers={
                "Content-Encoding": "gzip",
                "Content-Type": "application/json",
                "Set-Cookie": "session=s3cr3t",
            },
        )

    (kept,) = record(answer, "/api/status")
    assert kept["json"]["status"] == "up"
    assert "ams-core" not in json.dumps(kept) and "s3cr3t" not in json.dumps(kept)


def test_limits():
    def answer(request):
        return httpx.Response(200, json={"rows": ["up"] * 200_000})

    kept = record(answer, *["/api/status"] * 8)
    assert len(kept) == 8
    assert len(json.dumps(kept)) <= dc.TOTAL + 100_000


def test_snmp_keeps_the_table_and_hides_names():
    recorder = dc.Recorder()
    recorder.snmp("get", "1.3.6.1.2.1.1.5.0", {"1.3.6.1.2.1.1.5.0": b"ams-core-1"})
    recorder.snmp("walk", "1.3.6.1.2.1.2.2.1.8", {"1": 1, "2": 2})
    kept = dc.finish(recorder, cleaner())
    assert [e["kind"] for e in kept] == ["snmp", "snmp"]
    assert "ams-core" not in json.dumps(kept)
    assert list(kept[1]["snmp"].values()) == [1, 2]


def test_nothing_is_recorded_outside_a_test():
    client = httpx.AsyncClient()
    assert not drivers.recorded(client).event_hooks["response"]
    assert drivers.noted("show version", "x") == "x"


def test_outside_and_unknown(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "198.51.100.0/24")
    job = {"wanted": []}
    run = lambda p: asyncio.run(dc.run_test(p, "192.0.2.1", ("a", "b"), job))
    assert run("eos") == {"code": "outside"}
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    assert run("nope") == {"code": "unsupported"}
