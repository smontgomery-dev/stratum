"""What each connector receives: counting at the site, keeping it on the hub, and
who may read it. Loopback sockets only."""

import asyncio
import json
import socket

import pytest

import flow_collector
import hub_traffic
import listeners
import site_receiver
from conftest import site_exchange
from site_receiver import Activity
from test_app import login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

LISTENING = {
    "listening": {"udp": 514, "tls": 6514, "snmp": 162},
    "ports": {"udp": 514, "tls": 6514, "snmp": 162},
    "failed": {},
}
SWITCH, STRANGER = "192.0.2.10", "198.51.100.9"


def send(identity, activity=None, moment=None, **status):

    message = EMPTY | {"intake": {**LISTENING, **status}, "lan": "192.0.2.5"}
    if activity is not None:
        activity.told = None
        message["listeners"] = json.loads(json.dumps(activity.message(moment)))
    site_exchange(identity, message)


def seen(client, uid):
    listed = client.get("/connectors/listeners?site=" + SITE).json()["connectors"]
    item = next(c for c in listed if c["id"] == uid)
    return item, {x["kind"]: x for x in item["listeners"]}


# ------------------------------------------------------------------ at the site


def test_what_the_server_refuses_is_not_shown_as_received():
    """A connector has no trap password, so it counts every trap as received."""
    tally, minute = hub_traffic.Tally(), 30_000_000
    t = minute * 60
    tally.heard("snmp", SWITCH, None, t - 5)
    for at in (t, t + 1):
        tally.heard("snmp", STRANGER, "SNMP authentication failed", at)
    activity = Activity()
    for source, at in ((SWITCH, t - 5), (STRANGER, t), (STRANGER, t + 1)):
        activity.saw("snmp", source, 100, at)
    report = listeners.clean(activity.message(t + 2), t + 2)["kinds"]
    tally.fold(report, 7, t + 2)
    held = report["snmp"]
    assert (held["received"], held["refused"]) == (1, 2)
    assert (held["last"], held["last_refused"]) == (t - 5, t + 1)
    assert held["reasons"] == {"SNMP authentication failed": 2}
    assert (held["minutes"][-1], held["missed"][-1]) == (0, 2)
    by = {s["address"]: s for s in held["senders"]}
    assert (by[SWITCH]["received"], by[SWITCH]["refused"]) == (1, 0)
    assert (by[STRANGER]["received"], by[STRANGER]["refused"]) == (0, 2)
    assert by[STRANGER]["reason"] == "SNMP authentication failed"
    # The connector started again and counts from zero, so this does too.
    tally.fold(report, 8, t + 3)
    assert not tally.kinds


def test_every_packet_is_counted_by_kind_and_sender(tmp_path):
    activity = Activity()
    box = site_receiver.Intake(
        tmp_path, accept=lambda a: a.startswith("192.0.2."), activity=activity
    )
    box.syslog(b"<14>hello", SWITCH, "udp")
    box.syslog(b"<14>hello", SWITCH, "tls")
    box.syslog(b"<14>hello", STRANGER, "udp")
    box.syslog(b"\n", SWITCH, "udp")  # nothing in it
    box.trap(b"\x30\x00", SWITCH)
    box.dhcp(b"noise", SWITCH)
    kinds = activity.message()["kinds"]
    assert kinds.keys() == {"udp", "tls", "snmp", "dhcp"}
    udp = kinds["udp"]
    assert (udp["received"], udp["refused"], udp["sender_count"]) == (1, 1, 2)
    assert udp["bytes"] == 18 and sum(udp["minutes"]) == sum(udp["missed"]) == 1
    assert [s["address"] for s in udp["senders"]] == [SWITCH, STRANGER]
    assert udp["senders"][1]["reason"] == "outside management ranges"
    assert kinds["snmp"]["reasons"] == {"SNMP malformed": 1}
    assert kinds["dhcp"]["reasons"] == {"DHCP malformed": 1}
    # Counts and addresses only: nothing a device wrote.
    assert "hello" not in json.dumps(activity.message(0) or kinds)
    # The connector's own totals are what they were.
    assert box.refused["outside management ranges"] == 1 and box.counts["udp"] == 1


def test_a_lost_message_is_counted_for_its_own_kind(tmp_path, monkeypatch):
    monkeypatch.setattr(site_receiver, "BUFFER", 1)
    activity = Activity()
    box = site_receiver.Intake(tmp_path, accept=lambda a: True, activity=activity)
    box.syslog(b"<14>x", SWITCH, "tls")
    box.syslog(b"<14>x", SWITCH, "udp")
    kinds = activity.message()["kinds"]
    assert kinds["tls"]["reasons"] == {"buffer full": 1}
    assert kinds["udp"]["received"] == 1 and not kinds["udp"]["refused"]


def test_flow_records_count_for_the_port_they_came_in_on():
    activity = Activity()
    made = flow_collector.Collector(accept=lambda a: a == SWITCH, activity=activity)
    made.wanted = {"netflow": 2055, "sflow": 6343}
    flow_collector.Datagram(made, "sflow").datagram_received(b"xx", (STRANGER, 9))
    flow_collector.Datagram(made, "netflow").datagram_received(b"\0\7", (SWITCH, 9))
    kinds = activity.message()["kinds"]
    assert kinds["sflow"]["reasons"] == {"outside management ranges": 1}
    assert kinds["netflow"]["reasons"] == {"malformed": 1}


def test_made_up_senders_stay_bounded_and_spare_real_ones():
    activity = Activity()
    activity.saw("udp", SWITCH)
    for n in range(3 * Activity.SENDERS):
        activity.refuse("udp", f"198.51.{n // 256}.{n % 256}", "outside")
    held = activity.message()["kinds"]["udp"]
    assert held["sender_count"] == Activity.SENDERS
    assert held["senders"][0]["address"] == SWITCH
    assert len(held["senders"]) == 1 + Activity.SHOWN


def test_minutes_are_the_last_hour():
    activity = Activity()
    start = 1_800_000_000
    for minute in range(120):
        activity.saw("udp", SWITCH, moment=start + minute * 60)
    held = activity.message(start + 119 * 60)["kinds"]["udp"]
    assert held["minutes"] == [1] * 60 and len(activity.kinds["udp"]["minutes"]) == 60
    later = activity
    later.told = None
    assert sum(later.message(start + 149 * 60)["kinds"]["udp"]["minutes"]) == 30


def test_reports_are_paced(monkeypatch):
    tick = [100.0]
    monkeypatch.setattr(site_receiver.time, "monotonic", lambda: tick[0])
    activity = Activity()
    assert activity.message()
    assert activity.message()  # not delivered yet: again at the next exchange
    activity.delivered()
    activity.saw("udp", SWITCH)
    assert activity.message() is None
    tick[0] += Activity.CHANGED_EVERY
    assert activity.message()
    activity.delivered()
    tick[0] += Activity.CHANGED_EVERY
    assert activity.message() is None
    tick[0] += Activity.QUIET_EVERY
    assert activity.message()


def test_a_real_packet_reaches_the_count(tmp_path, monkeypatch):
    activity = Activity()

    async def go():
        box = site_receiver.Intake(tmp_path, accept=lambda a: True, activity=activity)
        await box.start({"udp"}, "127.0.0.1", {"udp": 0})
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"<14>x", ("127.0.0.1", box.listening["udp"]))
        for _ in range(100):
            if activity.kinds:
                break
            await asyncio.sleep(0.02)
        box.close()

    asyncio.run(go())
    assert activity.kinds["udp"]["received"] == 1


# ------------------------------------------------------------------ on the hub


def test_the_console_shows_what_arrives_and_what_is_refused(client):
    uid, identity = paired(client)
    activity = Activity()
    activity.saw("udp", SWITCH, 80)
    activity.refuse("snmp", SWITCH, "SNMP v1/v2c refused", 60)
    activity.port("radius-acct", 1813)
    activity.saw("radius-acct", SWITCH, 200)
    send(identity, activity)
    item, by = seen(client, uid)
    assert item["online"] and item["counted"]
    assert (by["udp"]["verdict"], by["udp"]["port"]) == ("receiving", 514)
    assert by["udp"]["hour"] == 1 and by["udp"]["senders"][0]["unknown"]
    assert by["snmp"]["verdict"] == "refused"
    assert "SNMPv3" in by["snmp"]["reasons"][0]["help"]
    assert by["tls"]["verdict"] == "silent"
    # RADIUS appears as soon as a connector reports a listener for it.
    assert by["radius-acct"]["port"] == 1813
    assert by["radius-acct"]["verdict"] == "receiving"
    assert {x["kind"] for x in item["off"]} == {"netflow", "sflow", "dhcp"}


def test_senders_are_named(client):
    import db

    uid, identity = paired(client)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO firewalls(id,tenant,site,name,address,created,actor)
            SELECT 'fw',tenant,site,'Edge firewall',:a,0,'x' FROM site_connectors WHERE id=:i""",
            a=SWITCH,
            i=uid,
        )
    activity = Activity()
    activity.saw("udp", SWITCH)
    send(identity, activity)
    sender = seen(client, uid)[1]["udp"]["senders"][0]
    assert sender["name"] == "Edge firewall" and not sender["unknown"]


def test_last_heard_survives_a_restart_of_the_connector(client):
    uid, identity = paired(client)
    first = Activity()
    first.saw("udp", SWITCH)
    send(identity, first)
    last = seen(client, uid)[1]["udp"]["last"]
    send(identity, Activity())
    udp = seen(client, uid)[1]["udp"]
    assert last and udp["last"] == last and udp["received"] == 0


def test_a_wrong_clock_at_the_site_is_corrected(client):
    import db

    uid, identity = paired(client)
    activity = Activity()
    behind = db.now() - 5000
    activity.since = behind - 100
    activity.saw("udp", SWITCH, moment=behind - 20)
    send(identity, activity, moment=behind)
    item, by = seen(client, uid)
    assert abs(by["udp"]["last"] - (db.now() - 20)) < 5
    assert by["udp"]["verdict"] == "receiving"
    assert abs(item["since"] - (db.now() - 100)) < 5


def test_a_taken_port_and_an_older_connector(client):
    uid, identity = paired(client)
    text = "UDP 514 is in use by collectoragent.exe"
    send(identity, listening={"snmp": 162}, failed={"udp": text})
    item, by = seen(client, uid)
    assert not item["counted"] and item["since"] is None
    assert by["udp"]["verdict"] == "failed" and text in by["udp"]["text"]
    assert by["snmp"]["verdict"] == "silent"


@pytest.mark.parametrize(
    "payload",
    [
        "x",
        [],
        {"kinds": []},
        {"kinds": {"udp": 5, "nope": {"received": 1}}},
        {"kinds": {"udp": {"received": -1, "last": "x", "senders": [1, {"address": "<b>"}], "reasons": [], "minutes": {}}}},
        {"kinds": {"udp": {"reasons": {"<img src=x>": 1}, "minutes": ["x"] * 500}}, "ports": {"udp": 7}},
    ],
)  # fmt: skip
def test_a_malformed_report_does_no_harm(client, payload):

    uid, identity = paired(client)
    message = EMPTY | {"intake": LISTENING, "listeners": payload}
    site_exchange(identity, message)
    answer = client.get("/connectors/listeners?site=" + SITE)
    assert answer.status_code == 200 and "<" not in answer.text
    assert seen(client, uid)[1]["udp"]["received"] == 0


def test_every_reason_a_receiver_gives_is_explained():
    import re
    from pathlib import Path

    here = Path(__file__).resolve().parent
    text = (here / "site_receiver.py").read_text("utf-8")
    given = set(re.findall(r'self\.refuse\([^)]*?, "([^"]+)"', text))
    text = (here / "flow_collector.py").read_text("utf-8")
    given |= set(re.findall(r'self\.refuse\([^)]*?, "([^"]+)"', text))
    text = (here / "snmp_trap.py").read_text("utf-8")
    snmp = {"SNMP " + r for r in re.findall(r'raise Refused\("([^"]+)"\)', text)}
    rare = {"password too short", "too large", "not USM", "bad engine ID", "not a trap", "no trap OID"}  # fmt: skip
    assert "rate limited" in given
    given.discard("SNMP ")  # the start of the ones in snmp_trap.py
    assert given | snmp <= listeners.HELP.keys() | {"SNMP " + r for r in rare}


def test_only_administrators_of_the_organization_read_it(client):
    from fastapi import HTTPException

    uid, identity = paired(client)
    activity = Activity()
    activity.saw("udp", SWITCH)
    send(identity, activity)
    user = {"name": "ann", "tenant": "default", "scope": "", "role": "admin", "platform_admin": False}  # fmt: skip
    assert [c["id"] for c in listeners.view(user, SITE)["connectors"]] == [uid]
    assert listeners.view(dict(user, tenant="other"))["connectors"] == []
    assert listeners.view(dict(user, tenant="other"), "", uid)["connectors"] == []
    assert listeners.view(dict(user, scope="elsewhere"))["connectors"] == []
    with pytest.raises(HTTPException):
        listeners.view(dict(user, scope="elsewhere"), SITE)
    login(client, "viewer")
    assert client.get("/connectors/listeners").status_code == 403
    client.post("/logout")
    assert client.get("/connectors/listeners").status_code == 401
