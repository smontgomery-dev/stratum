"""The plugin Stratum Intake: nothing reads a copy of the traffic without it, turning it
off loses nothing, and an update keeps it where a copy is in use."""

import re
from pathlib import Path

import pytest

import db
import decrypted
import intake as plugin
import intrusion
from test_call_quality import WIDE
from test_connectors import SITE
from test_decrypted import CARDS, exchange, intake, turn_on
from test_intrusion import few, listed, on  # noqa: F401
from test_packet_captures import sql
from test_receiver_ports import paired


@pytest.fixture
def plain(client, few):  # noqa: F811
    """A site without the plugin, whose connector could read a copy."""
    uid, identity = paired(client, kind="native")
    exchange(identity, capture_sources=WIDE)
    return client, uid, identity


def told(identity):
    return exchange(identity)["config"].get("decrypted")


def report(identity, uid="b1", card="*"):
    at = decrypted.now()
    engine = {"code": "running", "loaded": 2, "failed": 0, "missed": 0, "problems": [], "up": 60, "seen": 5000, "lost": 0, "packets": 900, "flows": 9, "amount": 9000}  # fmt: skip
    return exchange(
        identity,
        {
            "batch": {"id": uid, "at": at, "rows": [["10.20.0.5", "www.example.com", 443, "web", 1, 1, 1, 0]], "found": []},
            "clock": at,
            "status": {"code": "reading", "interface": card, "frames": 900, "connections": 2, "requests": 2, "encrypted": 0, "engine": engine},
        },
    )  # fmt: skip


def test_nothing_reads_a_copy_without_it(plain):
    client, uid, identity = plain
    assert on(client).is_success
    assert told(identity) is None
    assert turn_on(client, uid).status_code == 404
    assert client.post("/calls/settings", json={"site": SITE, "enabled": True}).status_code == 404  # fmt: skip
    assert client.get("/port-mirrors?site=" + SITE).status_code == 404
    assert client.get("/decrypted/summary?site=" + SITE).status_code == 404
    assert client.get("/decrypted").json()["sites"] == []
    assert client.get("/calls").json()["sites"] == []
    assert sql("SELECT * FROM decrypted_sites") == []


def test_firewall_logs_are_compared_without_it(plain):
    client, _, _identity = plain
    assert on(client).is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE intrusion_sites SET lines_at=:n,names_at=:n", n=db.now())
        db.run(c, "INSERT INTO intrusion_rules(id,sha256,count,changed,checked) VALUES(1,:s,2,:n,:n) ON CONFLICT(id) DO UPDATE SET sha256=excluded.sha256,changed=excluded.changed,checked=excluded.checked", s="a" * 64, n=db.now())  # fmt: skip
    found = listed(client)["sites"][0]
    assert found["enabled"] and found["state"] == "running", found
    assert not found["intake"] and not found["copy"]["used"]
    assert found["copy"]["state"] == "off" and not found["copy"]["command"]


def test_on_starts_and_off_keeps_everything(plain):
    client, _uid, identity = plain
    assert on(client).is_success
    intake()
    assert told(identity)["interface"] == "*"
    report(identity)
    assert listed(client)["sites"][0]["copy"]["used"]
    kept = "SELECT * FROM decrypted_usage"
    assert len(sql(kept)) == 1
    before = sql("SELECT connector,interface,enabled,sites_too FROM decrypted_sites")
    intake(False)
    assert told(identity) is None
    # A connector that has not heard of it yet: what it sends is dropped.
    report(identity, "b2")
    assert len(sql(kept)) == 1
    assert sql("SELECT worked FROM intrusion_sites")[0]["worked"] is None
    intake()
    assert told(identity)["interface"] == "*"
    assert sql("SELECT connector,interface,enabled,sites_too FROM decrypted_sites") == before  # fmt: skip


def test_off_is_no_fault_of_the_engine(plain, monkeypatch):
    client, _, identity = plain
    assert on(client).is_success
    intake()
    report(identity)
    intake(False)
    late = db.now() + 3 * intrusion.DAY
    monkeypatch.setattr(intrusion, "now", lambda: late)
    with db.engine.connect() as c:
        assert not [a for a in intrusion.alerts(c, "default", SITE) if a[2]]


def test_a_card_that_was_chosen_comes_back(client):
    uid, identity = paired(client, kind="native")
    intake()
    exchange(identity, capture_sources=CARDS)
    assert turn_on(client, uid).is_success
    intake(False)
    assert told(identity) is None
    intake()
    assert told(identity)["interface"] == "ens224"


def test_the_plugins_page_hears_about_every_connector(plain):
    client, uid, identity = plain
    assert on(client).is_success

    def state():
        with db.engine.connect() as c:
            (found,) = plugin.plugin_state(c, "default", SITE)
            assert plugin.plugin_state(c, "default", "") == [found]
        (card,) = [p for p in client.get("/plugins").json()["plugins"] if p["key"] == "intake"]  # fmt: skip
        (box,) = next(s for s in card["sites"] if s["site"] == SITE)["boxes"]
        assert (box["state"], box["text"]) == (found["state"], found["text"])
        assert found["id"] == uid and found["site"] == SITE and found["text"]
        return found["state"]

    def link(seen, session="x"):
        with db.engine.begin() as c:
            db.run(c, "UPDATE site_connectors SET session_id=:x,last_seen=:n,connected_at=:n", x=session, n=seen)  # fmt: skip

    intake()
    session = sql("SELECT session_id FROM site_connectors")[0]["session_id"]
    link(db.now())
    assert state() == "starting"
    link(db.now(), session)
    report(identity)
    link(db.now())
    assert state() == "running"
    link(db.now() - 60)
    assert state() == "offline"


@pytest.mark.parametrize(
    "used,change",
    [
        (False, None),
        (False, "UPDATE decrypted_sites SET heard=NULL"),
        (True, "UPDATE decrypted_sites SET heard=5"),
        (True, "UPDATE decrypted_sites SET sites_too=1"),
        (False, "UPDATE decrypted_sites SET sites_too=1,enabled=0"),
        (True, "INSERT INTO decrypted_usage(tenant,site,bucket,client,host,port,kind,requests,sent,received,errors) VALUES('default',:s,600,'10.0.0.1','a',443,'web',1,1,1,0)"),
        (True, "INSERT INTO intrusion_activity(tenant,site,bucket,flows) VALUES('default',:s,600,4)"),
        (False, "INSERT INTO intrusion_activity(tenant,site,bucket,lines) VALUES('default',:s,600,4)"),
        (True, "INSERT INTO call_sites(tenant,site,enabled,changed,actor) VALUES('default',:s,1,1,'sam')"),
    ],
)  # fmt: skip
def test_an_update_keeps_it_where_it_is_used(plain, used, change):
    client, _uid, identity = plain
    assert on(client).is_success
    intake()  # as before the update, when every site had it
    told(identity)
    rule = re.sub(r"--.*", "", (Path(db.__file__).parent / "170.sql").read_text())
    with db.engine.begin() as c:
        assert db.run(c, "SELECT enabled FROM decrypted_sites").scalar() == 1
        db.run(c, "DELETE FROM plugin_sites")
        if change:
            db.run(c, change, **({"s": SITE} if ":s" in change else {}))
        db.run(c, rule)
        assert plugin.on(c, "default", SITE) is used
