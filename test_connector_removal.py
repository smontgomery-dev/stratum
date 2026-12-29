"""Removing a site connector leaves nothing of it behind."""

import json

import connector_removal
import db
from conftest import site_exchange
from test_app import device, login
from test_connector_reliability import report
from test_connectors import EMPTY
from test_offboard import pair, prepare_site

SITE = device["site"]


def rows(sql, **values):
    with db.engine.connect() as c:
        return [tuple(r) for r in db.run(c, sql, **values).all()]


def change(sql, **values):
    with db.engine.begin() as c:
        db.run(c, sql, **values)


def remove(client, uid, **data):
    return client.post(f"/connectors/{uid}/remove", json=data)


def offline(uid):
    change("UPDATE site_connectors SET last_seen=last_seen-7200 WHERE id=:i", i=uid)


def overview(client):
    return client.get("/connectors/overview").json()


def fill(identity):
    uid = identity["uid"]
    site_exchange(identity, {**EMPTY, "box": report(), "self": {"run": "a" * 16, "began": 5, "log": {"id": "b" * 16, "lines": [{"n": 1, "t": db.now(), "l": "info", "s": "x", "m": "y"}]}}})  # fmt: skip
    t = db.now()
    change("INSERT INTO connector_listeners(connector,report,heard,updated) VALUES(:i,'{}','{}',:t)", i=uid, t=t)  # fmt: skip
    change("INSERT INTO box_events(connector,id,stamp,received,kind,detail) VALUES(:i,'e',:t,:t,'usb','')", i=uid, t=t)  # fmt: skip
    change("DELETE FROM alert_rules")
    change("INSERT INTO alert_rules(tenant,site,kind,channels,snapshot,due) VALUES('default',:s,'connector','[\"pager\"]',:v,0)", s=SITE, v=json.dumps({uid: True, uid + "/certificate": False, "other": True}))  # fmt: skip


def left(uid):
    return {
        table
        for table in connector_removal.STATES
        if rows(f"SELECT 1 FROM {table} WHERE connector=:i", i=uid)
    }


def test_one_that_is_offline_goes_at_once_with_everything_it_left(client):
    prepare_site(client)
    identity = pair(client)
    uid = identity["uid"]
    fill(identity)
    assert left(uid) >= {"connector_self", "connector_lines", "connector_health", "connector_listeners"}  # fmt: skip
    offline(uid)
    told = client.get(f"/connectors/{uid}/removal").json()
    assert told["state"] == "offline" and told["last"] and told["devices"] == 1
    login(client, "viewer")
    assert remove(client, uid).status_code == 403
    assert client.get(f"/connectors/{uid}/removal").status_code == 403
    login(client)
    assert remove(client, uid).json() == {"removed": True}
    assert left(uid) == set()
    assert rows("SELECT acknowledged_by FROM box_events") == [("admin",)]
    # Whoever was told that it is down hears that it is over.
    assert rows("SELECT ref,state,message FROM alert_events") == [
        (f"connector/{uid}", "up", "branch-1 · removed from Stratum")
    ]
    assert json.loads(rows("SELECT snapshot FROM alert_rules")[0][0]) == {"other": True}
    shown = overview(client)
    assert shown["connectors"] == []
    [gone] = shown["removed"]
    assert (gone["name"], gone["by"], gone["stopped"]) == ("branch-1", "admin", False)
    # The site has nobody now, which is said until somebody decides.
    assert shown["waiting"] == [{"site": SITE, "devices": 1}]
    assert client.get(f"/connectors/{uid}/health").status_code == 404
    assert remove(client, uid).status_code == 404
    assert "forget connector" in client.get("/audit").text


def test_one_that_is_connected_stops_first(client):
    prepare_site(client)
    a, b = pair(client), pair(client, "branch-2")
    for identity in (a, b):
        site_exchange(identity, EMPTY)
    assert not client.get(f"/connectors/{a['uid']}/removal").json()["last"]
    # The other one still reads this site.
    assert remove(client, a["uid"], local=True).status_code == 409
    assert remove(client, a["uid"]).json() == {"removed": False}
    assert site_exchange(a, EMPTY)["uninstall"] is True
    assert site_exchange(a, {**EMPTY, "uninstall": "done"}) == {"uninstalled": True}
    [gone] = overview(client)["removed"]
    assert gone["stopped"] and gone["by"] == "admin"
    # The last one, and this server takes over.
    assert remove(client, b["uid"], local=True).is_success
    assert rows("SELECT site FROM remote_sites") == [(SITE,)]
    site_exchange(b, {**EMPTY, "uninstall": "done"})
    assert rows("SELECT site FROM remote_sites") == []
    assert overview(client)["waiting"] == []


def test_a_removal_that_nobody_confirms_ends_by_itself(client):
    prepare_site(client)
    identity = pair(client)
    uid = identity["uid"]
    site_exchange(identity, EMPTY)
    code = client.post("/connectors", json={"name": "never", "site": SITE}).json()["id"]
    assert remove(client, uid).json() == {"removed": False}
    with db.engine.begin() as c:
        connector_removal.overdue(c)
    assert len(overview(client)["connectors"]) == 2
    change("UPDATE site_connectors SET uninstall_requested=uninstall_requested-601 WHERE id=:i", i=uid)  # fmt: skip
    change("UPDATE site_connectors SET expires=expires-:s WHERE id=:i", i=code, s=9 * 86400)  # fmt: skip
    with db.engine.begin() as c:
        connector_removal.overdue(c)
    shown = overview(client)
    assert shown["connectors"] == []
    # The code was never a connector, so it is not listed as a removed one.
    assert [g["name"] for g in shown["removed"]] == ["branch-1"]
    # Or somebody does not want to wait.
    again = pair(client, "branch-3")
    site_exchange(again, EMPTY)
    assert remove(client, again["uid"]).json() == {"removed": False}
    assert remove(client, again["uid"], now=True).json() == {"removed": True}


def test_a_lost_box_is_blocked(client):
    prepare_site(client)
    identity = pair(client)
    site_exchange(identity, EMPTY)
    serial = rows("SELECT serial FROM site_connectors")[0][0]
    assert serial
    offline(identity["uid"])
    assert remove(client, identity["uid"], block=True).is_success
    [blocked] = client.get("/connectors/stock").json()["blocked"]
    assert blocked["serial"] == serial and blocked["by"] == "admin"
    assert overview(client)["removed"][0]["blocked"]


def test_other_organizations_see_nothing_of_it(client):
    prepare_site(client)
    identity = pair(client)
    site_exchange(identity, EMPTY)
    change("INSERT INTO organizations(id,name,networks,collector) SELECT 'x','X',networks,collector FROM organizations WHERE id='default'")  # fmt: skip
    change("INSERT INTO sites(tenant,name,networks) VALUES('x','Far','192.0.2.0/25')")
    change("UPDATE devices SET site=site")
    change("INSERT INTO remote_sites(tenant,site) VALUES('x','Far')")
    change("DELETE FROM connector_lines")
    change("UPDATE site_connectors SET tenant='x',site='Far' WHERE id=:i", i=identity["uid"])  # fmt: skip
    uid = identity["uid"]
    assert remove(client, uid).status_code == 404
    assert client.get(f"/connectors/{uid}/removal").status_code == 404
    assert client.get(f"/connectors/{uid}/log").status_code == 404
    assert client.get(f"/connectors/{uid}/log/file").status_code == 404
    r = client.post(f"/connectors/{uid}/restart", json={"what": "software"})
    assert r.status_code == 404
