"""Overview › Timeline (timeline.py): one list of what happened at a site, what changed
shortly before a problem, and who may see which part of it."""

import json

import pytest

import db
import events
import history
import poll
import timeline
from db import now, run
from tenancy import log
from test_app import device, login

SITES = {"sw1": "Campus", "sw2": "Campus", "sw3": "Branch", "other": "Elsewhere"}
MINUTE, HOUR = 60, 3600


@pytest.fixture
def net(client):
    """Two switches at Campus, one at Branch, and one at another organization."""
    login(client)
    with db.engine.begin() as c:
        run(c, "INSERT INTO organizations(id,name,collector) VALUES('bravo','Bravo','b')")  # fmt: skip
        for i, (uid, site) in enumerate(SITES.items()):
            tenant = "bravo" if uid == "other" else "default"
            run(
                c,
                "INSERT INTO sites(tenant,name) VALUES(:t,:s) ON CONFLICT DO NOTHING",
                t=tenant,
                s=site,
            )
            run(
                c,
                """INSERT INTO devices(id,name,site,address,secret,platform,tenant,collector)
                VALUES(:i,:n,:s,:a,'x','iosxe',:t,:col)""",
                i=uid,
                n=f"name-{uid}",
                s=site,
                a=f"192.0.2.{i + 1}",
                t=tenant,
                col="b" if uid == "other" else "local",
            )
    client.t = now() - 2 * HOUR
    return client


def tenant_of(uid):
    return "bravo" if uid == "other" else "default"


def said(monkeypatch, at, uid, action, subject=None, actor="ann", detail=None):
    import tenancy

    monkeypatch.setattr(tenancy, "now", lambda: at)
    with db.engine.begin() as c:
        log(c, actor, action, subject or uid, tenant_of(uid), SITES[uid], detail)


def issue(uid, kind, opened, closed=None, subject="", severity="critical"):
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO issues(id,device,kind,subject,severity,source,opened,seen,closed)
            VALUES(:i,:d,:k,:s,:v,'poll',:o,:o,:end)""",
            i=f"{uid}{kind}{subject}{opened}",
            d=uid,
            k=kind,
            s=subject,
            v=severity,
            o=opened,
            end=closed,
        )


def alert(uid, kind, at, message, ref=None, state="info", channel="email", outcome="sent"):  # fmt: skip
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO alert_events(id,tenant,site,kind,stamp,message,channel,outcome,
            attempts,due,ref,state) VALUES(:i,:t,:s,:k,:n,:m,:ch,:o,1,0,:r,:x)""",
            i=f"{at}{message}{channel}",
            t=tenant_of(uid),
            s=SITES[uid],
            k=kind,
            n=at,
            m=message,
            ch=channel,
            o=outcome,
            r=ref,
            x=state,
        )


def syslog(uid, at, text, n=0):
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO syslog_messages(id,tenant,site,device,stamp,source,severity,kind,
            message,transport,via) VALUES(:i,:t,:s,:d,:n,'192.0.2.1',5,'config_change',:m,'udp','c')""",
            i=f"{uid}{at}{n}",
            t=tenant_of(uid),
            s=SITES[uid],
            d=uid,
            n=at,
            m=text,
        )


def version(uid, at, number, added=2, removed=1):
    with db.engine.begin() as c:
        vid = f"{uid}-{number}"
        run(c, "INSERT INTO config_versions(id,device,stamp,digest,encrypted) VALUES(:v,:d,:t,'x','x')", v=vid, d=uid, t=at)  # fmt: skip
        run(c, "INSERT INTO version_sites(version,tenant,site,sequence_no) VALUES(:v,:t,:s,:n)", v=vid, t=tenant_of(uid), s=SITES[uid], n=number)  # fmt: skip
        run(c, "INSERT INTO version_details(version,added,removed) VALUES(:v,:a,:r)", v=vid, a=added, r=removed)  # fmt: skip


def read(client, **params):
    answer = client.get("/timeline", params=params)
    assert answer.status_code == 200, answer.text
    return answer.json()


def titles(page):
    return [e["title"] for e in page["entries"]]


def everything(monkeypatch, uid, t):
    """One entry from every source, all at the site of one device."""
    said(monkeypatch, t, uid, "Port change applied", f"{uid} Gi1/0/1", "stratum")
    version(uid, t + 1, 1)
    version(uid, t + 2, 2)
    syslog(uid, t + 3, "%SYS-5-CONFIG_I: Configured from console by secretuser on vty0 (10.9.8.7)")  # fmt: skip
    issue(uid, "device_down", t + 10, t + 100)
    issue(uid, "link_down", t + 11, None, "Gi1/0/1")
    alert(uid, "backup", t + 12, f"name-{uid} · backups keep failing", f"backup/{uid}", "down")  # fmt: skip
    with db.engine.begin() as c:
        timeline.restarted(c, uid, t + 60, t + 90, t - 86400)
        run(c, "INSERT INTO site_outages(tenant,site,started,ended,gateway) VALUES(:t,:s,:a,:b,'silent')", t=tenant_of(uid), s=SITES[uid], a=t + 20, b=t + 50)  # fmt: skip
        run(c, "INSERT INTO firewalls(id,tenant,site,name,address,created,actor) VALUES(:i,:t,:s,:n,'192.0.2.99',1,'x')", i="fw" + uid, t=tenant_of(uid), s=SITES[uid], n="fw-" + uid)  # fmt: skip
        run(c, "INSERT INTO firewall_events(id,tenant,site,firewall,stamp,category,message,type,account) VALUES(:i,:t,:s,:f,:n,'admin','Edit policy by secretuser','config','secretuser')", i="e" + uid, t=tenant_of(uid), s=SITES[uid], f="fw" + uid, n=t + 4)  # fmt: skip


OPEN = {
    "Configuration changed on the device",
    "Configuration changed on the firewall",
    "Device restarted",
    "Device unreachable",
    "Link down",
    "Internet down",
}
ADMIN = {"Port change", "Configuration change found by a backup"}


def test_every_source_in_one_list(net, monkeypatch):
    everything(monkeypatch, "sw1", net.t)
    page = read(net, site="Campus")
    assert set(titles(page)) == OPEN | ADMIN | {"name-sw1 · backups keep failing"}
    stamps = [e["at"] for e in page["entries"]]
    assert stamps == sorted(stamps, reverse=True)
    found = {e["title"]: e for e in page["entries"]}
    # The first version of a device is not a change.
    change = found["Configuration change found by a backup"]
    assert change["version"] == "sw1-2" and change["text"] == "2 lines added, 1 line removed"  # fmt: skip
    assert found["Port change"]["port"] == "Gi1/0/1"
    assert found["Port change"]["device_name"] == "name-sw1"
    assert found["Device restarted"]["ran"] == 86400 + 60
    assert found["Device unreachable"]["end"] == net.t + 100
    assert found["Link down"]["ongoing"] and not found["Device unreachable"]["ongoing"]
    assert page["complete"] and page["next"] is None
    # The kinds are filters, and a device narrows every source.
    assert titles(read(net, site="Campus", kinds="restart")) == ["Device restarted"]
    assert not read(net, site="Campus", device="sw2")["entries"]
    only = titles(read(net, device="sw1"))
    assert "Internet down" not in only and "Port change" in only


def test_nobody_sees_another_organization_or_site(net, monkeypatch):
    everything(monkeypatch, "other", net.t)
    everything(monkeypatch, "sw3", net.t)
    text = json.dumps(read(net))
    assert "other" not in text and "Elsewhere" not in text and "name-sw3" in text
    assert net.get("/timeline", params={"device": "other"}).status_code == 404
    assert not read(net, site="Elsewhere")["entries"]
    # A site administrator, and people who only read or monitor a site.
    login(net)
    for name, privilege in (("boss", "full"), ("reader", "read"), ("watcher", "monitor")):  # fmt: skip
        body = {"username": name, "password": "only-for-testing", "access": "none",
                "sites": [{"site": "Campus", "privilege": privilege}]}  # fmt: skip
        answer = net.post("/members", json=body)
        assert answer.is_success, answer.text
    for name in ("boss", "reader", "watcher"):
        login(net, name)
        assert not read(net)["entries"]
        assert net.get("/timeline", params={"site": "Branch"}).status_code == 403
        assert net.get("/timeline", params={"device": "sw3"}).status_code == 404
    login(net)
    everything(monkeypatch, "sw1", net.t)
    login(net, "boss")
    page = read(net)
    assert ADMIN < set(titles(page)) and "Branch" not in json.dumps(page)


def test_viewers_see_no_administrator_data(net, monkeypatch):
    everything(monkeypatch, "sw1", net.t)
    said(
        monkeypatch, net.t, "sw1", "Client quarantined", "Laptop (02:42:••)", "stratum"
    )
    body = {"username": "watcher", "password": "only-for-testing", "access": "none",
            "sites": [{"site": "Campus", "privilege": "monitor"}]}  # fmt: skip
    assert net.post("/members", json=body).is_success
    for name in ("viewer", "watcher"):
        login(net, name)
        page = read(net, site="Campus")
        assert set(titles(page)) == OPEN and not page["complete"]
        text = json.dumps(page)
        # Also not among what changed before a problem.
        for hidden in ("secretuser", "10.9.8.7", "Laptop", "Port change", "sw1-2"):
            assert hidden not in text
        down = next(e for e in page["entries"] if e["title"] == "Device unreachable")
        assert {x["title"] for x in down["before"]["changes"]} <= OPEN


def test_a_request_and_its_result_are_one_change(net, monkeypatch):
    t = net.t
    for i, code in enumerate(("applied", "unchanged", "rejected", "partial")):
        port = f"sw1 Gi1/0/{i}"
        said(monkeypatch, t + i * 100, "sw1", "Port change requested", port, "ann", {"fields": ["description"]})  # fmt: skip
        said(
            monkeypatch, t + i * 100 + 40, "sw1", f"Port change {code}", port, "stratum"
        )
    said(monkeypatch, t + 900, "sw1", "Port change requested", "sw1 Gi1/0/9", "ben")
    # Reads, sign-ins and settings are not changes to the network.
    for action in ("Read config version", "request poll", "test connection", "Alert rule",
                   "Restart scheduled for 2026-12-24 03:00 EST", "console opened observe"):  # fmt: skip
        said(monkeypatch, t + 950, "sw1", action)
    entries = read(net)["entries"]
    assert [(e["title"], e["port"], e["actor"], e["at"] - t) for e in entries] == [
        ("Port change requested", "Gi1/0/9", "ben", 900),
        ("Port change only partly applied", "Gi1/0/3", "ann", 340),
        ("Port change", "Gi1/0/0", "ann", 40),
    ]
    assert entries[1]["tone"] == "bad"


def test_what_changed_before_a_problem(net, monkeypatch):
    t = net.t
    said(monkeypatch, t - 2 * HOUR, "sw1", "enroll")  # too long before
    said(
        monkeypatch, t - 50 * MINUTE, "sw1", "ChangeGuard confirmed", "vlan " + "a" * 32
    )
    said(monkeypatch, t - 40 * MINUTE, "sw1", "Port change applied", "sw1 Gi1/0/1", "stratum")  # fmt: skip
    said(monkeypatch, t - 5 * MINUTE, "sw2", "Scheduled restart sent", "name-sw2", "stratum")  # fmt: skip
    said(
        monkeypatch, t - MINUTE, "sw3", "Port change applied", "sw3 Gi1/0/1", "stratum"
    )
    said(monkeypatch, t + 1, "sw1", "Port change applied", "sw1 Gi1/0/2", "stratum")
    issue("sw1", "neighbor_down", t, subject="BGP 192.0.2.9")
    page = read(net, kinds="fault")
    (fault,) = page["entries"]
    before = fault["before"]
    # The same device first, then the nearest in time. Never another site, never later.
    assert [(x["title"], x["same_device"]) for x in before["changes"]] == [
        ("Port change", True),
        ("Scheduled restart sent", False),
        ("ChangeGuard confirmed", False),
    ]
    assert before["count"] == 3
    assert before["changes"][1]["device"] == "sw2"


def test_many_of_the_same_are_one_entry(net, monkeypatch):
    for i in range(24):
        said(monkeypatch, net.t + i * 5, "sw1", "Port change applied", f"sw1 Gi1/0/{i}", "stratum")  # fmt: skip
    for uid in ("sw1", "sw2"):
        issue(uid, "device_down", net.t + 600)
    changes, *_ = [e for e in read(net)["entries"] if e["kind"] == "change"]
    assert changes["at"] == net.t and changes["device"] == "sw1"
    assert [x["port"] for x in changes["items"]] == [f"Gi1/0/{i}" for i in range(24)]
    # Two devices stay two entries, each with its name. The change counts as one.
    down = [e for e in read(net)["entries"] if e["kind"] == "outage"]
    assert {e["device_name"] for e in down} == {"name-sw1", "name-sw2"}
    assert down[0]["before"]["count"] == 1
    assert down[0]["before"]["changes"][0]["count"] == 24


@pytest.mark.parametrize("read_, page_", [(7, 200), (400, 5), (3, 2)])
def test_pages_neither_skip_nor_repeat(net, monkeypatch, read_, page_):
    monkeypatch.setattr(timeline, "PAGE", page_)
    monkeypatch.setattr(timeline, "READ", read_)
    original = timeline.Query.__init__.__defaults__
    monkeypatch.setattr(timeline.Query.__init__, "__defaults__", (read_,))
    assert original == (400,)
    for i in range(40):
        at = net.t + (i // 2) * 30
        said(monkeypatch, at, "sw1", "edit device" if i % 3 else "enroll")
        issue("sw2", "link_down", at, at + 5, f"Gi1/0/{i}")
        said(
            monkeypatch, at, "sw1", "Port change unchanged", f"sw1 Gi1/0/{i}", "stratum"
        )
    issue("sw2", "device_down", net.t - 50 * HOUR)  # began before the period
    seen, before = [], 0
    for _ in range(300):
        page = read(net, before=before)
        for e in page["entries"]:
            seen += [(e["title"], x["at"], x["port"]) for x in e["items"] or [e]]
        if page["next"] is None:
            break
        assert not before or page["next"] < before
        before = page["next"]
    links = [x for x in seen if x[0] == "Link down"]
    assert len(links) == len(set(links)) == 40
    assert sum(x[0] == "Device unreachable" for x in seen) == 1
    assert sum(x[0] in ("Device added", "Device settings in Stratum changed") for x in seen) == 40  # fmt: skip


def test_alerts_are_listed_once(net):
    t = net.t
    # The same alert on two channels, its recovery, and one a window kept quiet.
    for channel in ("email", "push"):
        alert("sw1", "scope", t, "Scope Guests is full", "scope/1", "down", channel)
        alert(
            "sw1", "scope", t + 600, "Scope Guests has room", "scope/1", "up", channel
        )
    alert("sw1", "lan", t + 700, "Rogue DHCP server", "lan/1", "down", "", "muted")
    # An unreachable device is there as an outage, so its alerts are not repeated.
    issue("sw1", "device_down", t + 100, t + 900)
    alert("sw1", "device", t + 110, "name-sw1 · down", "device/sw1", "down")
    alert("sw1", "device", t + 910, "name-sw1 · recovered", "device/sw1", "up")
    alert("sw1", "config", t + 50, "name-sw1 · configuration changed")
    # Without an issue, a device or connector that stopped reporting is an outage.
    alert("sw2", "device", t + 200, "name-sw2 · down", "device/sw2", "down")
    alert("sw1", "connector", t + 210, "closet-pi · down", "connector/c1", "down")
    alert("sw1", "connector", t + 330, "closet-pi · recovered", "connector/c1", "up")
    found = {(e["title"], e["device_name"]): e for e in read(net)["entries"]}
    assert set(found) == {
        ("Scope Guests is full", ""),
        ("Rogue DHCP server", ""),
        ("Device unreachable", "name-sw1"),
        ("Device not reporting", "name-sw2"),
        ("Stratum Sensor offline", "closet-pi"),
    }
    assert found[("Scope Guests is full", "")]["end"] == t + 600
    assert "maintenance" in found[("Rogue DHCP server", "")]["text"]
    assert found[("Stratum Sensor offline", "closet-pi")]["kind"] == "outage"
    assert found[("Stratum Sensor offline", "closet-pi")]["end"] == t + 330
    only = read(net, kinds="alert")["entries"]
    assert {e["title"] for e in only} == {"Scope Guests is full", "Rogue DHCP server"}


def test_a_period_shows_what_was_going_on(net):
    issue("sw1", "device_down", net.t - 30 * HOUR, net.t - 25 * HOUR)
    issue("sw2", "device_down", net.t - 30 * HOUR, net.t)
    entries = read(net, hours=24)["entries"]
    assert [e["device_name"] for e in entries] == ["name-sw2"]
    # Up to a chosen moment, nothing later is shown.
    issue("sw1", "link_down", net.t, None, "Gi1/0/1")
    assert not read(net, hours=24, until=net.t - 40 * HOUR)["entries"]
    assert "Link down" not in titles(read(net, until=net.t - 1))
    for bad in ({"hours": 5}, {"kinds": "nonsense"}, {"until": 2**63}, {"before": -1}):
        assert net.get("/timeline", params=bad).status_code == 422


def test_a_restart_is_kept(client, monkeypatch):
    login(client)
    uid = client.post("/devices", json=device).json()["id"]
    t = now() - 10 * MINUTE

    def polled(at, uptime, status="online"):
        monkeypatch.setattr(poll, "now", lambda: at)
        with db.engine.begin() as c:
            run(c, "UPDATE devices SET lease='k' WHERE id=:i", i=uid)
        found = {"status": status, "ports": []}
        if uptime is not None:
            found["uptime_seconds"] = uptime
        poll.record({"id": uid, "lease": "k", "platform": "nxos"}, found)

    polled(t, 5000)
    polled(t + 120, 5120)
    assert not read(client, kinds="restart")["entries"]
    polled(t + 240, None, "error")
    polled(t + 360, 60)
    polled(t + 480, 180)
    (e,) = read(client, kinds="restart")["entries"]
    assert (e["at"], e["ran"], e["device"]) == (t + 300, 5300, uid)
    # It goes with the ended issues.
    with db.engine.begin() as c:
        run(c, "UPDATE device_restarts SET seen=:t", t=now() - history.seconds("issues") - 60)  # fmt: skip
    history.prune()
    assert not read(client, kinds="restart")["entries"]


def test_restarts_from_before_this_version(net):
    fields = {"device_id": "sw1", "booted": net.t, "uptime_seconds": 60}
    with db.engine.begin() as c:
        for i, detail in enumerate((
            {"fields": fields},
            {"fields": fields | {"device_id": "gone"}},
            {"fields": {}},
        )):  # fmt: skip
            run(
                c,
                """INSERT INTO app_events(id,stamp,service,level,event,category,message,detail)
                VALUES(:i,:s,'poll','warning','poll.restarted','poll','Device restarted',:d)""",
                i=str(i),
                s=(net.t + 60) * 1000,
                d=json.dumps(detail),
            )
    assert timeline.fill() == 1
    assert timeline.fill() == 0
    assert [e["device"] for e in read(net, kinds="restart")["entries"]] == ["sw1"]
    # The names the System log writes, so that the fill keeps finding them.
    assert "poll.restarted" in events.CATALOG


def test_every_action_of_the_timeline_still_exists():
    """The audit log is matched by its words: a renamed action would go missing."""
    from pathlib import Path

    source = "".join(
        p.read_text(encoding="utf-8")
        for p in Path().glob("*.py")
        if not p.name.startswith("test_") and p.name != "timeline.py"
    )
    for action in (*timeline.ASKED, *timeline.WORDS):
        words = "console opened " if action.startswith("console") else action
        assert f'"{words}"' in source, action
