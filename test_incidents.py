"""Overview › Incidents (incidents.py): what is put together and why, what is not, how an
incident ends, its alerts, and who may see and change it."""

import json
import sys
import types

import pytest

import alerts
import db
import history
import incidents
import mobile
import timeline
from db import now, run
from test_app import login
from test_timeline import MINUTE, SITES, issue, net, said, tenant_of  # noqa: F401

LAPTOP, OTHER = "192.0.2.50", "192.0.2.60"
MAC = "aa:bb:cc:00:00:50"


@pytest.fixture
def desk(net):  # noqa: F811
    """The clock of the made-up events starts two hours ago, before the feature's first turn."""
    net.t = now() - 90 * MINUTE
    with db.engine.begin() as c:
        run(c, "INSERT INTO client_identities(tenant,site,mac,ip,hostname,source,first_seen,last_seen) VALUES('default','Campus',:m,:i,'laptop-7','dhcp',1,:t)", m=MAC, i=LAPTOP, t=now())  # fmt: skip
    return net


def internet(site, start, end, tenant="default"):
    with db.engine.begin() as c:
        run(c, "INSERT INTO site_outages(tenant,site,started,ended,gateway) VALUES(:t,:s,:a,:b,'silent') ON CONFLICT(tenant,site,started) DO UPDATE SET ended=:b", t=tenant, s=site, a=start, b=end)  # fmt: skip


def detection(client, first, last=None, topic="malware", severity="high", site="Campus", sid=2000001):  # fmt: skip
    with db.engine.begin() as c:
        run(c, """INSERT INTO intrusion_matches(tenant,site,sid,client,host,port,name,severity,first_seen,last_seen,hits,grade,topic)
            VALUES('default',:s,:i,:who,'bad.example',443,'ET MALWARE Beacon',:v,:a,:b,1,1,:k)
            ON CONFLICT(tenant,site,sid,client,host,port) DO UPDATE SET last_seen=:b,hits=2""",
            s=site, i=sid, who=client, v=severity, a=first, b=last or first, k=topic)  # fmt: skip


def blocked(src, at, hits, site="Campus"):
    with db.engine.begin() as c:
        run(c, "INSERT INTO firewall_flows(tenant,site,firewall,bucket,src,dst,dport,proto,action,hits,bytes) VALUES('default',:s,'fw',:b,:who,'198.51.100.1',443,'tcp','block',:h,0)", s=site, b=at - at % 600, who=src, h=hits)  # fmt: skip


def turn(at=None, full=True, tenant="default", begun=None):
    at = at or now()
    with db.engine.begin() as c:
        run(c, "INSERT INTO incident_turns(tenant,due,since) VALUES(:t,0,0) ON CONFLICT(tenant) DO NOTHING", t=tenant)  # fmt: skip
    incidents.turn(tenant, now() - 86400 if begun is None else begun, full, at)


def listed(client, **params):
    answer = client.get("/incidents", params=params)
    assert answer.status_code == 200, answer.text
    return answer.json()["incidents"]


def opened(client, uid):
    answer = client.get(f"/incidents/{uid}")
    assert answer.status_code == 200, answer.text
    return answer.json()


def act(client, uid, what="status", **data):
    return client.post(f"/incidents/{uid}/{what}", json=data)


def ties(page):
    return {e["title"]: e["why"]["how"] for e in page["entries"] if e["step"] == "began"}  # fmt: skip


def test_an_outage_and_what_followed_is_one_incident(desk):
    t = desk.t
    internet("Campus", t, t + 5 * MINUTE)
    issue("sw1", "device_down", t + MINUTE, t + 6 * MINUTE)
    issue("sw2", "device_down", t + 2 * MINUTE, t + 6 * MINUTE)
    blocked(LAPTOP, t + 10 * MINUTE, 5000)
    detection(LAPTOP, t + 8 * MINUTE)
    turn()
    found = listed(desk)
    assert len(found) == 1
    one = found[0]
    assert one["title"] == "Internet down" and one["severity"] == "high"
    assert one["events"] == 5 and one["devices"] == 2 and one["clients"] == 1
    # Everything recovered, but a detection waits for a person.
    assert one["status"] == "open" and one["ended"]
    page = opened(desk, one["id"])
    how = ties(page)
    assert how["Internet down"] == "first" and how["Device unreachable"] == "site"
    detected = next(e for e in page["entries"] if e["source"] == "intrusion")
    assert detected["why"]["how"] == "time"
    assert "Nothing else links them" in detected["why"]["text"]
    burst = next(e for e in page["entries"] if e["source"] == "blocked")
    assert burst["why"]["how"] == "client" and "laptop-7" in burst["why"]["text"]
    # In order, with the end of each outage in its own place.
    steps = [(e["step"], e["title"]) for e in page["entries"]]
    assert steps[0] == ("began", "Internet down")
    assert steps.index(("over", "Internet down")) > steps.index(("began", "Device unreachable"))  # fmt: skip
    assert [e["when"] for e in page["entries"]] == sorted(e["when"] for e in page["entries"])  # fmt: skip
    assert {d["name"] for d in page["devices"]} == {"name-sw1", "name-sw2"}
    assert page["clients"][0]["name"] == "laptop-7" and page["clients"][0]["mac"] == MAC
    assert page["waits"] and page["ties"] == {"client": 1, "device": 0, "site": 2, "time": 1}  # fmt: skip
    # Reading again changes nothing.
    turn()
    assert listed(desk) == found and opened(desk, one["id"])["entries"] == page["entries"]  # fmt: skip


def test_what_is_apart_stays_apart(desk):
    t = desk.t
    issue("sw1", "device_down", t, t + MINUTE)
    issue(
        "sw2", "device_down", t + 20 * MINUTE, t + 21 * MINUTE
    )  # too late, another device
    issue("sw3", "device_down", t, t + MINUTE)  # another site
    issue(
        "sw1", "link_down", t + 25 * MINUTE, t + 26 * MINUTE, "Gi1/0/1"
    )  # the same device
    issue("other", "device_down", t, t + MINUTE)  # another organization
    turn()
    found = {i["title"]: i for i in listed(desk)}
    assert {k: v["events"] for k, v in found.items()} == {
        "Device unreachable: name-sw1": 2,
        "Device unreachable: name-sw2": 1,
        "Device unreachable: name-sw3": 1,
    }
    page = opened(desk, found["Device unreachable: name-sw1"]["id"])
    assert ties(page)["Link down"] == "device"
    assert [n["title"] for n in page["nearby"]] == ["Device unreachable: name-sw2"]
    turn(tenant="bravo")
    with db.engine.connect() as c:
        assert run(c, "SELECT COUNT(*) FROM incidents WHERE tenant='bravo'").scalar() == 1  # fmt: skip


def test_mild_events_join_and_never_start(desk):
    t = desk.t
    issue("sw1", "cable_errors", t, None, "Gi1/0/2", "warning")
    internet("Campus", t, t + 20)  # a blip
    turn()
    assert listed(desk) == []
    issue("sw1", "device_down", t + 5 * MINUTE)
    turn()
    (one,) = listed(desk)
    # Both were there all along and join now.
    assert one["events"] == 3 and one["title"] == "Device unreachable: name-sw1"
    assert one["started"] == t and one["ended"] is None


def test_an_outage_that_recovered_closes_itself(desk):
    t = desk.t
    issue("sw1", "device_down", t)
    turn(t + 5 * MINUTE)
    (one,) = listed(desk)
    assert one["ended"] is None and one["status"] == "open"
    with db.engine.begin() as c:
        run(c, "UPDATE issues SET closed=:t", t=t + 10 * MINUTE)
    turn(t + 11 * MINUTE)
    (one,) = listed(desk)
    assert one["ended"] == t + 10 * MINUTE and one["status"] == "open"
    turn(t + 41 * MINUTE)
    (one,) = listed(desk)
    assert one["status"] == "resolved" and one["decided_by"] is None
    page = opened(desk, one["id"])
    assert page["log"][-1]["action"] == "resolved" and page["log"][-1]["actor"] is None
    # The same device again after that is a new incident.
    issue("sw1", "device_down", t + 60 * MINUTE)
    turn()
    assert len(listed(desk)) == 2


def test_what_disappears_from_its_source_is_over(desk, monkeypatch):
    t = desk.t
    issue("sw1", "device_down", t)
    turn(t + MINUTE)
    broken = dict(incidents.SOURCES)

    def fail(*_):
        raise RuntimeError("no database")
        yield

    broken["issue"] = fail
    monkeypatch.setattr(incidents, "SOURCES", broken)
    turn(t + 2 * MINUTE)
    assert listed(desk)[0]["ended"] is None  # nobody answered: nothing is known
    monkeypatch.setattr(incidents, "SOURCES", {**broken, "issue": incidents._issues})
    with db.engine.begin() as c:
        run(c, "DELETE FROM issues")
    turn(t + 3 * MINUTE)
    assert listed(desk)[0]["ended"] == t + 3 * MINUTE


def test_a_finding_that_adds_up(desk):
    t = desk.t
    detection(LAPTOP, t - 5 * 86400, t)  # known for days, seen again now
    turn(t + MINUTE)
    (one,) = listed(desk)
    assert one["started"] == t
    detection(LAPTOP, t, t + 10 * MINUTE)
    turn(t + 11 * MINUTE)
    (one,) = listed(desk)
    assert one["events"] == 1 and one["last_at"] == t + 10 * MINUTE
    # Resolved, then seen once more right away and again later.
    assert act(desk, one["id"], status="resolved", note="Reinstalled").is_success
    with db.engine.begin() as c:
        run(c, "UPDATE incidents SET decided=:t", t=t + 12 * MINUTE)
    detection(LAPTOP, t, t + 13 * MINUTE)
    turn(t + 14 * MINUTE)
    assert len(listed(desk)) == 1
    detection(LAPTOP, t, t + 30 * MINUTE)
    turn(t + 31 * MINUTE)
    found = listed(desk)
    assert [i["status"] for i in found] == ["open", "resolved"]
    assert found[0]["started"] == t + 30 * MINUTE


def test_what_is_reported_late_finds_its_incident(desk, monkeypatch):
    t = desk.t
    dns = types.ModuleType("dns_lookups")
    rows: list = []
    dns.incident_events = lambda c, tenant, since, until: [
        r for r in rows if since <= r["last"] <= until and tenant == "default"
    ]
    monkeypatch.setitem(sys.modules, "dns_lookups", dns)
    issue("sw1", "device_down", t, t + MINUTE)
    detection(LAPTOP, t + 2 * MINUTE)
    turn(t + 5 * MINUTE)
    (one,) = listed(desk)
    act(desk, one["id"], status="resolved")
    rows.append({"site": "Campus", "key": "x", "at": t - 9 * 86400, "last": t + 3 * MINUTE,
        "severity": "high", "title": "Looked up a known bad name", "text": "bad.example",
        "ip": LAPTOP, "mac": MAC, "page": "dnslookups"})  # fmt: skip
    turn()
    (one,) = listed(desk)
    assert one["events"] == 3 and one["status"] == "resolved"
    page = opened(desk, one["id"])
    late = next(e for e in page["entries"] if e["source"] == "dns_lookups")
    assert late["why"]["how"] == "client" and late["at"] == t + 3 * MINUTE
    assert late["page"] == "dnslookups"


def test_blocked_connections_that_are_usual_are_no_event(desk):
    t = desk.t
    issue("sw1", "device_down", t, t + MINUTE)
    for n in range(1, 60):
        blocked(OTHER, t - n * 600, 400)
    blocked(OTHER, t, 400)
    blocked("8.8.8.8", t, 9000)  # the internet
    turn()
    assert listed(desk)[0]["events"] == 1


def test_nothing_from_before_the_first_turn(desk):
    issue("sw1", "device_down", desk.t - 3 * 86400)
    turn()
    assert listed(desk) == []
    # The claim gives a new organization the last day and each turn to one worker.
    incidents.work()
    with db.engine.connect() as c:
        rows = run(c, "SELECT tenant,since,due FROM incident_turns ORDER BY tenant").all()  # fmt: skip
    assert [r.tenant for r in rows] == ["bravo", "default"]
    assert incidents._claim(now()) == []


def test_people_decide(desk):
    t = desk.t
    issue("sw1", "device_down", t)
    issue("sw2", "hardware", t + 2 * MINUTE, None, "Fan 1")
    turn()
    (one,) = listed(desk)
    assert desk.get("/incidents/summary").json() == {
        "open": 1, "acknowledged": 0, "high": 1, "medium": 0, "last": t + 2 * MINUTE}  # fmt: skip
    assert act(desk, one["id"], status="acknowledged").is_success
    assert act(desk, one["id"], status="acknowledged").status_code == 409
    assert act(desk, one["id"], "notes", text="Called <b>the ISP</b>").is_success
    assert act(desk, one["id"], "notes", text="   ").status_code == 422
    page = opened(desk, one["id"])
    assert [(x["actor"], x["action"], x["body"]) for x in page["log"]] == [
        ("admin", "acknowledged", ""),
        ("admin", "note", "Called <b>the ISP</b>"),
    ]
    assert desk.get("/incidents/summary").json()["acknowledged"] == 1
    # The fan has nothing to do with it.
    fan = next(e for e in page["entries"] if e["title"] == "Hardware fault")
    assert fan["why"]["how"] == "time"
    assert act(desk, one["id"], "separate", event="nope").status_code == 404
    new = act(desk, one["id"], "separate", event=fan["id"]).json()["incident"]
    turn()
    found = {i["id"]: i for i in listed(desk)}
    assert set(found) == {one["id"], new} and all(i["events"] == 1 for i in found.values())  # fmt: skip
    assert found[new]["title"] == "Hardware fault: name-sw2"
    assert opened(desk, new)["entries"][0]["why"]["how"] == "separate"
    assert act(desk, new, "separate", event=fan["id"]).status_code == 409
    act(desk, new, status="resolved")
    assert [i["id"] for i in listed(desk, status="resolved")] == [new]
    assert [i["id"] for i in listed(desk, status="unresolved")] == [one["id"]]
    act(desk, new, status="open")
    assert opened(desk, new)["log"][-1]["action"] == "reopened"
    with db.engine.connect() as c:
        done = set(run(c, "SELECT action FROM audit WHERE action LIKE 'Incident%'").scalars())  # fmt: skip
    assert done == {"Incident acknowledged", "Incident note added", "Incident event separated", "Incident resolved", "Incident reopened"}  # fmt: skip


def test_what_hangs_on_an_event_goes_with_it(desk):
    t = desk.t
    issue("sw1", "device_down", t)
    detection(LAPTOP, t + 9 * MINUTE)
    blocked(LAPTOP, t + 19 * MINUTE, 5000)
    turn()
    (one,) = listed(desk)
    entries = opened(desk, one["id"])["entries"]
    found = next(e for e in entries if e["source"] == "intrusion")
    assert found["title"].startswith("laptop-7")
    assert "9 minutes after the incident began" in found["why"]["text"]
    new = act(desk, one["id"], "separate", event=found["id"]).json()["incident"]
    page = opened(desk, new)
    assert [e["source"] for e in page["entries"]] == ["intrusion", "blocked"]
    assert page["entries"][1]["why"]["how"] == "client"
    assert opened(desk, one["id"])["events"] == 1
    assert act(desk, new, "separate", event=found["id"]).status_code == 409


def test_who_may_see_it(desk):
    issue("sw1", "device_down", desk.t, desk.t + MINUTE)
    issue("sw3", "device_down", desk.t, desk.t + MINUTE)
    issue("other", "device_down", desk.t, desk.t + MINUTE)
    turn()
    turn(tenant="bravo")
    with db.engine.connect() as c:
        theirs = run(c, "SELECT id FROM incidents WHERE tenant='bravo'").scalar()
    assert desk.get(f"/incidents/{theirs}").status_code == 404
    assert act(desk, theirs, status="resolved").status_code == 404
    branch = next(i["id"] for i in listed(desk, site="Branch"))
    user = {"name": "bo", "role": "admin", "tenant": "default", "scope": "Campus"}
    assert [i["site"] for i in incidents.listing(user)["incidents"]] == ["Campus"]
    for call in (
        lambda: incidents.detail(user, branch),
        lambda: incidents.decide(user, branch, incidents.Status(status="resolved")),
        lambda: incidents.listing(user, "Branch"),
    ):
        with pytest.raises(incidents.HTTPException):
            call()
    login(desk, "viewer")
    for path in ("/incidents", "/incidents/summary", f"/incidents/{branch}"):
        assert desk.get(path).status_code == 403
    assert act(desk, branch, "notes", text="x").status_code == 403


def test_one_alert_for_all_of_it(desk, monkeypatch):
    t = desk.t
    answer = desk.post("/alerts", json={"site": "Campus", "kind": "incident", "channels": ["email"]})  # fmt: skip
    if answer.status_code == 422:  # email is not set up in this test
        with db.engine.begin() as c:
            run(c, "INSERT INTO alert_rules VALUES('default','Campus','incident','[\"email\"]','{}',0)")  # fmt: skip

    def sent(at):
        monkeypatch.setattr(alerts, "now", lambda: at)
        monkeypatch.setattr(incidents, "now", lambda: at)
        with db.engine.begin() as c:
            run(c, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        with db.engine.connect() as c:
            return [r.message for r in run(c, "SELECT message FROM alert_events WHERE kind='incident' ORDER BY stamp,state")]  # fmt: skip

    issue("sw1", "link_down", t, None, "Gi1/0/1")
    turn(t + MINUTE)
    assert sent(t + MINUTE + 10) == []  # what belongs to it may still arrive
    issue("sw1", "err_disabled", t + MINUTE, None, "Gi1/0/2")
    turn(t + 2 * MINUTE)
    first = "Link down: name-sw1 Gi1/0/1 · and 1 related event · More in Overview › Incidents."  # fmt: skip
    assert sent(t + 4 * MINUTE) == [first]
    issue("sw1", "neighbor_down", t + 5 * MINUTE, None, "BGP 192.0.2.1")
    turn(t + 6 * MINUTE)
    got = sent(t + 7 * MINUTE)
    assert len(got) == 2 and "became serious" in got[1] and "neighbor down" in got[1]
    assert sent(t + 8 * MINUTE) == got
    # On the phone, whoever acknowledges the alert acknowledges the incident.
    (one,) = listed(desk)
    monkeypatch.setattr(mobile, "now", lambda: t + 9 * MINUTE)
    with db.engine.begin() as c:
        mobile._acknowledge(c, "default", "", tuple(mobile.TITLES), "ann", f"incident/{one['id']}")  # fmt: skip
    assert listed(desk)[0]["status"] == "acknowledged"
    with db.engine.begin() as c:
        run(c, "UPDATE issues SET closed=:t", t=t + 10 * MINUTE)
    turn(t + 11 * MINUTE)
    assert len(sent(t + 12 * MINUTE)) == 2  # not at the first quiet minute
    over = sent(t + 16 * MINUTE)
    assert len(over) == 4 and sum(m.endswith("· over") for m in over) == 2


def test_the_page_says_what_changed_and_what_was_scanned(desk, monkeypatch):
    t = desk.t
    said(monkeypatch, t - 10 * MINUTE, "sw1", "Port change applied", "sw1 Gi1/0/1", "stratum")  # fmt: skip
    for n in range(5):
        issue("sw1", "link_down", t + n, t + 100, f"Gi1/0/{n}")
    turn()
    (one,) = listed(desk)
    page = opened(desk, one["id"])
    assert page["before"]["changes"][0]["title"] == "Port change"
    assert page["scans"] == []
    # The first is on its own: it is what the incident began with.
    grouped = next(e for e in page["entries"] if e["items"])
    assert len(grouped["items"]) == 4 and grouped["why"]["how"] == "device"
    with db.engine.begin() as c:
        run(c, "CREATE TABLE site_scans(tenant TEXT,site TEXT,kind TEXT,started BIGINT,finished BIGINT)")  # fmt: skip
        run(c, "INSERT INTO site_scans VALUES('default','Campus','network',:a,:b)", a=t - 60, b=t + 60)  # fmt: skip
    assert opened(desk, one["id"])["scans"][0]["kind"] == "network"


def test_every_source_is_read(desk, monkeypatch):
    """Each reader once against the real tables, with one finding in it."""
    t = now() - 10 * MINUTE
    with db.engine.begin() as c:
        run(c, "INSERT INTO wan_links(device,name,position,main,status,since,first_seen,last_seen) VALUES('sw1','wan1',0,1,'down',:t,1,:t)", t=t)  # fmt: skip
        timeline.restarted(c, "sw1", t, t + 60, None)
        run(c, "INSERT INTO site_connectors(id,tenant,site,name,expires,last_seen) VALUES('k1','default','Campus','Edge',1,:t)", t=t)  # fmt: skip
        run(c, "INSERT INTO arp_threats(id,tenant,site,kind,subject,severity,ip,mac,detail,first_seen,last_seen) VALUES('a1','default','Campus','claim','x','high','192.0.2.1',:m,'{}',:a,:b)", m=MAC, a=t, b=t + 60)  # fmt: skip
        run(c, "INSERT INTO dhcp_sources(id,tenant,site,ref,ip,mac,evidence,first_seen,last_seen) VALUES('d1','default','Campus','x','192.0.2.77','aa:aa:aa:aa:aa:aa',:e,:t,:t)", e='{"offer":1}', t=t)  # fmt: skip
        run(c, "INSERT INTO quarantines(id,tenant,site,mac,device_name,method,slot,state,actor,created,started) VALUES('q1','default','Campus',:m,'sw1','vlan','s','active','ann',:t,:t)", m=MAC, t=t)  # fmt: skip
        run(c, "INSERT INTO synthetic_checks(id,tenant,name,kind,spec,every,created,creator) VALUES('c1','default','Mail','http','{}',60,1,'ann')")  # fmt: skip
        run(c, "INSERT INTO synthetic_state(check_id,tenant,site,at,state,since,fails,code) VALUES('c1','default','Campus',:n,'failed',:t,3,'timeout')", n=now(), t=t)  # fmt: skip
    internet("Campus", t, t + 120)
    issue("sw1", "device_down", t)
    detection(LAPTOP, t)
    blocked(LAPTOP, t, 900)
    import threat_feeds

    # The reader here is for a threat_feeds without findings of its own.
    monkeypatch.delattr(threat_feeds, "incident_events", raising=False)
    monkeypatch.setattr(threat_feeds, "scan", lambda *a, **k: {"flows": [
        {"site": "Campus", "internal": LAPTOP, "external": "203.0.113.5", "direction": "out",
         "action": "allow", "hits": 3, "last": t, "hits_list": [("feodo", "x")]}], "dns": []})  # fmt: skip
    found = incidents._read("default", t - 700, now(), True)
    assert set(found) == set(incidents.SOURCES)  # none failed
    empty = {k for k, v in found.items() if not v}
    assert empty == {h for h in incidents.HOOKS}
    turn()
    page = opened(desk, listed(desk)[0]["id"])
    assert {e["source"] for e in page["entries"]} == (set(incidents.SOURCES) - empty - {"lan"}) | {"arp", "dhcp"}  # fmt: skip
    threat = next(e for e in page["entries"] if e["source"] == "threat")
    assert threat["title"] == "Connected to a known bad address" and "203.0.113.5" in threat["text"]  # fmt: skip


def test_old_incidents_are_forgotten(desk):
    issue("sw1", "device_down", desk.t, desk.t + MINUTE)
    issue("sw3", "device_down", desk.t)
    turn()
    with db.engine.begin() as c:
        run(c, "UPDATE incidents SET last_at=last_at-:d", d=history.seconds("incidents") + 86400)  # fmt: skip
        assert incidents.prune(c, now() - history.seconds("incidents")) == 1
        assert run(c, "SELECT COUNT(*) FROM incident_events").scalar() == 1
    with db.engine.begin() as c:
        run(c, "UPDATE sites SET name='Annex' WHERE tenant='default' AND name='Branch'")
        assert set(run(c, "SELECT site FROM incident_events").scalars()) == {"Annex"}


def test_a_large_outage_stays_quick(desk):
    import time

    t = desk.t
    internet("Campus", t, t + 600)
    with db.engine.begin() as c:
        for n in range(600):
            run(c, "INSERT INTO devices(id,name,site,address,secret,platform,tenant,collector) VALUES(:i,:i,'Campus',:a,'x','iosxe','default','local')", i=f"d{n}", a=f"10.0.{n // 250}.{n % 250}")  # fmt: skip
            run(c, "INSERT INTO issues(id,device,kind,subject,severity,source,opened,seen,closed) VALUES(:i,:i,'device_down','','critical','poll',:t,:t,:e)", i=f"d{n}", t=t + 30 + n % 60, e=t + 700)  # fmt: skip
    began = time.monotonic()
    turn()
    took = time.monotonic() - began
    (one,) = listed(desk)
    assert one["events"] == 601 and took < 30
    page = opened(desk, one["id"])
    assert page["cut"] and len(json.dumps(page["entries"][:3])) < 2_000_000
    assert sum(1 for e in page["entries"]) < 10
