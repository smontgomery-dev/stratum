"""Stratum Flare notices when a firewall stops using the list (flare_guard.py)."""

import asyncio
import json

import httpx
import pytest

import db
import drivers
import flare_guard as fg
import flare_paloalto as pa
import incidents
import poll
from test_app import login
from test_connectors import SITE
from test_flare import add, bravo, firewall, plug
from test_flare_paloalto import ACCOUNT, HOST, KEY, Palo, allowed, both
from test_receiver_ports import paired

__all__ = ["ACCOUNT", "allowed", "firewall"]
MINUTE, HOUR, DAY = 60, 3600, 86400


@pytest.fixture
def relay(client):
    return paired(client)[0]


def serves(relay, at, now, address="192.0.2.1"):
    """What the relay said last: this firewall read the list at that time."""
    status = {
        "port": 6516,
        "mutual": False,
        "trouble": None,
        "held": {},
        "readers": [
            {"address": address, "lists": {"flare": at}, "count": 9, "at": at, "code": 200}
        ],
    }  # fmt: skip
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM feed_status WHERE connector=:i", i=relay)
        db.run(c, "INSERT INTO feed_status(connector,status,updated) VALUES(:i,:s,:n)", i=relay, s=json.dumps(status), n=now)  # fmt: skip


def look(now=None):
    with db.engine.begin() as c:
        fg.look(c, now)


def missing(client, site=""):
    said = client.get("/flare", params={"site": site})
    assert said.status_code == 200, said.text
    return said.json()["missing"]


def reads(relay, start, times, every=10 * MINUTE):
    for n in range(times):
        serves(relay, start + n * every, start + n * every + 20)
        look(start + n * every + 20)
    return start + (times - 1) * every


def test_a_firewall_that_stops_reading(client, relay):
    add(client)
    start = db.now() - 3 * HOUR
    last = reads(relay, start, 8)
    serves(relay, last, last + 50 * MINUTE)
    look(last + 50 * MINUTE)
    assert missing(client) == []
    found = db.now()
    serves(relay, last, found)
    look(found)
    [x] = missing(client)
    assert (
        x["title"] == "The firewall at 192.0.2.1 stopped reading Stratum Flare's list"
    )
    assert x["since"] == last and "every 10 minutes" in x["text"]
    # An incident that is over by itself. The relay is there all the time.
    with db.engine.begin() as c:
        db.run(
            c, "UPDATE site_connectors SET session_id='x',last_seen=:n", n=found + DAY
        )
    incidents.turn("default", start, t=found)
    [case] = client.get("/incidents").json()["incidents"]
    assert case["title"] == x["title"] and case["status"] == "open"
    serves(relay, found, found)
    look(found)
    assert missing(client) == []
    incidents.turn("default", start, t=found + 600)
    incidents.turn("default", start, t=found + 700 + incidents.QUIET)
    [case] = client.get("/incidents").json()["incidents"]
    assert case["status"] == "resolved"


def test_a_slow_reader_and_one_visit_are_no_alarm(client, relay):
    add(client)
    start = db.now() - 200 * HOUR
    last = reads(relay, start, 7, every=24 * HOUR)
    for hours, expected in ((30, 0), (70, 0), (73, 1)):
        serves(relay, last, last + hours * HOUR)
        look(last + hours * HOUR)
        assert len(missing(client)) == expected, hours
    # Somebody opened the list in a browser.
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM flare_guard")
    last = reads(relay, start, 3)
    for hours in (2, 80):
        serves(relay, last, last + hours * HOUR)
        look(last + hours * HOUR)
        assert missing(client) == []


def test_not_while_the_relay_is_away(client, relay):
    add(client)
    last = reads(relay, db.now() - 20 * HOUR, 8)
    look(last + 5 * HOUR)  # the relay said nothing since
    assert missing(client) == []
    # It is back, and the firewall gets its time to read again.
    serves(relay, last, last + 5 * HOUR + 60)
    look(last + 5 * HOUR + 60)
    assert missing(client) == []
    serves(relay, last, last + 7 * HOUR)
    look(last + 7 * HOUR)
    assert len(missing(client)) == 1


def forti(client, *rules, complete=True, state="ok"):
    base = {"src": ["all"], "dst": ["all"], "action": "deny", "enabled": True, "negated": []}  # fmt: skip
    body = {"rules": [{**base, **r} for r in rules], "complete": complete}
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO devices(id,name,site,tenant,address,platform,secret,collector)
            VALUES('fg','Edge FortiGate',:s,'default','192.0.2.1','fortigate','x','local')
            ON CONFLICT(id) DO NOTHING""",
            s=SITE,
        )
        db.run(c, "DELETE FROM firewall_rules WHERE device='fg'")
        db.run(
            c,
            """INSERT INTO firewall_rules(device,state,checked,stamp,digest,rules,findings)
            VALUES('fg',:t,:n,:n,'x',:r,'{}')""",
            t=state,
            n=db.now(),
            r=json.dumps(body),
        )
    look()
    return missing(client)


IN = {"src": ["stratum-flare"]}
OUT = {"dst": ["stratum-flare"]}


def test_a_rule_turned_off_or_deleted_on_a_fortigate(client, relay):
    add(client)
    assert forti(client) == []  # never set up, so nothing to miss
    assert forti(client, IN, OUT) == []
    [x] = forti(client, IN | {"enabled": False}, OUT)
    assert (
        x["title"]
        == "Edge FortiGate no longer blocks Stratum Flare's addresses inbound"
    )
    assert "turned off" in x["text"]
    # What could not be read says nothing.
    assert len(forti(client, OUT, complete=False)) == 1
    assert len(forti(client, state="denied")) == 1
    assert len(forti(client)) == 2
    assert forti(client, IN, OUT) == []
    # A rule that allows it, or everybody else, blocks nothing.
    assert (
        len(forti(client, IN | {"action": "accept"}, OUT | {"negated": ["dst"]})) == 2
    )


def test_removed_on_purpose(client, relay):
    add(client)
    forti(client, IN, OUT)
    [x, _] = forti(client)
    body = {"site": SITE, "thing": x["thing"]}
    assert client.post("/flare/intended", json=body).status_code == 200
    assert client.post("/flare/intended", json=body).status_code == 404
    assert len(forti(client)) == 1
    with db.engine.begin() as c:
        fg.forget(c, "default", "fg", SITE)
    assert forti(client) == []
    # Back again, and the plugin is turned off at the site.
    forti(client, IN, OUT)
    assert len(forti(client)) == 2
    assert client.post("/plugins", json={"plugin": "flare", "sites": {SITE: False}}).is_success  # fmt: skip
    look()
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM flare_guard").scalar() == 0


def test_another_client_sees_nothing(client, relay):
    add(client)
    forti(client, IN, OUT)
    [x, _] = forti(client)
    other = bravo(client)
    plug(other, "Bravo HQ")
    login(client, "bravo-admin")
    assert missing(client) == []
    for site in (SITE, "Bravo HQ"):
        said = client.post("/flare/intended", json={"site": site, "thing": x["thing"]})
        assert said.status_code in (404, 409)


def test_the_rules_on_a_palo_alto(monkeypatch):
    gate = Palo()

    def ask():
        return asyncio.run(pa.standing(HOST, KEY, 443, None, httpx.MockTransport(gate)))

    assert ask() == {"inbound": "gone", "outbound": "gone"}
    both(gate)
    gate.sent.clear()
    assert ask() == {"inbound": "", "outbound": ""} and not gate.sent
    row = gate.running.find("rulebase/security/rules/entry[@name='stratum-flare-in']")
    row.append(pa_element("disabled", "yes"))
    assert ask() == {"inbound": "off", "outbound": ""}
    gate.refused.add("show")
    assert ask() is None


def pa_element(tag, text):
    import xml.etree.ElementTree as ET

    e = ET.Element(tag)
    e.text = text
    return e


def test_a_poll_brings_the_rules_of_a_palo_alto(monkeypatch):
    async def users(self, *_):
        return [], {"state": "ok", "fingerprint": None}

    async def standing(*_):
        return {"inbound": "", "outbound": "off"}

    monkeypatch.setattr(drivers.PanosClients, "collect", users)
    monkeypatch.setattr(pa, "standing", standing)
    drivers._rules_read.clear()
    m = drivers.SnmpFirewall()
    m.host, m.rest, result = HOST, (KEY, 443, None), {}
    asyncio.run(m.panos_clients(None, result))
    assert result["_flare_rules"] == {"inbound": "", "outbound": "off"}
    again: dict = {}
    asyncio.run(m.panos_clients(None, again))
    assert "_flare_rules" not in again


def test_a_meraki_that_is_no_longer_renewed(client, relay):
    add(client)
    forti(client)
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO flare_meraki(device,tenant,created,actor,sum,items,written,tried)
            VALUES('fg','default',:n,'a','x',5,:n,:n)""",
            n=db.now(),
        )
    look()
    assert missing(client) == []
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_meraki SET stopped=1,error='Meraki refused the rules.'")
    look()
    [x] = missing(client)
    assert x["title"] == "Stratum Flare no longer renews the rules on Edge FortiGate"
    assert x["text"].startswith("Meraki refused the rules. ")
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM flare_meraki")
    look()
    assert missing(client) == []


def test_a_unifi_site_that_is_no_longer_renewed(client, relay):
    """Its row says whose it is, also where the console is at another site."""
    add(client)
    forti(client)
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','Console')")
        db.run(c, "UPDATE devices SET site='Console' WHERE id='fg'")
        for place in "ab":
            db.run(
                c,
                """INSERT INTO flare_unifi(device,place,label,tenant,site,created,actor,
                sum,items,written,tried) VALUES('fg',:p,:l,'default',:s,:n,'a','x',5,:n,:n)""",
                p=place,
                l=f"Site {place}",
                s=SITE,
                n=db.now(),
            )
    look()
    assert missing(client) == []
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_unifi SET stopped=1,error='UniFi said no.' WHERE place='b'")  # fmt: skip
    look()
    look()
    [x] = missing(client)
    assert x["site"] == SITE
    assert x["title"].endswith("the rules on Edge FortiGate (UniFi site Site b)")
    with db.engine.begin() as c:
        assert [e["device"] for e in fg.incident_events(c, "default", 0, db.now())] == ["fg"]  # fmt: skip
        db.run(c, "DELETE FROM flare_unifi WHERE place='b'")
    look()
    assert missing(client) == []


def test_the_rules_of_a_poll_are_kept(client, relay):
    """Under a name of their own: "_flare" is the answer of a UniFi console."""
    import remote_results

    add(client)
    forti(client)
    for said in ({"inbound": "", "outbound": ""}, {"inbound": "off", "outbound": ""}):
        sample = {"status": "online", "_flare_rules": said}
        assert remote_results.Switch.model_validate(sample).model_dump(by_alias=True, exclude_unset=True)["_flare_rules"] == said  # fmt: skip
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET lease='k',until_at=:u", u=db.now() + 60)
            d = db.run(c, "SELECT * FROM devices WHERE id='fg'").mappings().first()
        poll.record(dict(d), sample)
    [x] = missing(client)
    assert x["title"] == "Edge FortiGate no longer blocks Stratum Flare's addresses inbound"  # fmt: skip
