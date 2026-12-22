"""Saved corrections to a site's network diagram: roles, scope, stale saves, cleaning."""

import json

import db
from test_app import login


def device(c, uid, site="A", tenant="default"):
    db.run(
        c,
        """INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret,latest,due)
        VALUES(:id,:t,'local',:s,:id,:ip,'nxos','x','{}',0)""",
        id=uid,
        t=tenant,
        s=site,
        ip=f"192.0.2.{sum(map(ord, uid)) % 250 + 1}",
    )


def prepare(client):
    login(client)
    with db.engine.begin() as c:
        for name in ("A", "B"):
            db.run(c, "INSERT INTO sites(tenant,name) VALUES('default',:n)", n=name)
        for uid, site in (("sw1", "A"), ("sw2", "A"), ("other", "B")):
            device(c, uid, site)


def cable(a, pa, b, pb):
    return {"a": {"device": a, "port": pa}, "b": {"device": b, "port": pb}}


def save(client, layout, revision=0, site="A"):
    return client.post(
        "/diagrams", json={"site": site, "revision": revision, "layout": layout}
    )


def test_saved_diagram(client):
    prepare(client)
    empty = client.get("/diagrams?site=A").json()
    assert empty["revision"] == 0 and empty["actor"] is None
    assert empty["layout"] == {"nodes": {}, "added": [], "hidden": []}
    layout = {
        "nodes": {
            "sw1": {"x": -40, "y": 10},
            "aps:sw1": {"x": 0, "y": 200},
            "clients:sw1": {"x": 9, "y": 9},
            "vs:sw1": {"x": 9, "y": 90},
        },
        "added": [cable("sw1", " Ethernet1/1 ", "sw2", "")],
        "hidden": [cable("sw1", "Ethernet1/2", "sw2", "Ethernet1/2")],
    }
    saved = save(client, layout)
    assert saved.status_code == 200 and saved.json()["revision"] == 1
    assert saved.json()["layout"]["nodes"] == layout["nodes"]
    assert saved.json()["layout"]["added"] == [cable("sw1", "Ethernet1/1", "sw2", None)]
    assert client.get("/diagrams?site=A").json()["layout"] == saved.json()["layout"]
    # The other site is untouched, and a save from an old copy is refused, not merged.
    assert client.get("/diagrams?site=B").json()["revision"] == 0
    assert save(client, {}, 0).status_code == 409
    assert save(client, {}, 7).status_code == 409
    assert client.get("/diagrams?site=A").json()["revision"] == 1
    assert save(client, {}, 1).json()["layout"] == empty["layout"]
    assert "edit network diagram" in str(client.get("/audit").json())


def test_diagram_refuses_bad_input(client):
    prepare(client)
    for layout in (
        {"added": [cable("sw1", None, "sw1", None)]},
        {"nodes": {"sw1": {"x": 10**7, "y": 0}}},
        {"nodes": {"sw1": {"x": 0, "y": 0, "html": "<b>"}}},
        {"added": [cable("sw1", "Eth1\n", "sw2", "a\x00b")]},
        {"extra": 1},
    ):
        assert save(client, layout).status_code == 422, layout
    assert save(client, {}, site="nowhere").status_code == 404
    assert client.get("/diagrams?site=nowhere").status_code == 404
    # Devices of another site never enter this one's diagram.
    kept = save(
        client,
        {
            "nodes": {"sw1": {"x": 0, "y": 0}, "other": {"x": 0, "y": 0}},
            "added": [cable("sw1", None, "other", None)],
        },
    ).json()["layout"]
    assert kept == {"nodes": {"sw1": {"x": 0, "y": 0}}, "added": [], "hidden": []}


def test_diagram_follows_devices_and_site(client):
    prepare(client)
    save(
        client,
        {
            "nodes": {"sw1": {"x": 1, "y": 2}, "sw2": {"x": 3, "y": 4}},
            "added": [cable("sw1", None, "sw2", None)],
        },
    )
    with db.engine.begin() as c:
        db.run(c, "UPDATE sites SET name='Renamed' WHERE name='B'")
        db.run(c, "UPDATE devices SET site='Renamed' WHERE id='sw2'")
    assert client.get("/diagrams?site=A").json()["layout"] == {
        "nodes": {"sw1": {"x": 1, "y": 2}},
        "added": [],
        "hidden": [],
    }
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM devices")
        db.run(c, "UPDATE sites SET name='A2' WHERE name='A'")
        assert db.run(c, "SELECT site FROM site_diagrams").scalar_one() == "A2"
        db.run(c, "DELETE FROM sites WHERE name='A2'")
        assert db.run(c, "SELECT count(*) FROM site_diagrams").scalar_one() == 0


def test_diagram_viewers_read_only(client):
    prepare(client)
    save(client, {"nodes": {"sw1": {"x": 5, "y": 6}}})
    client.post("/logout")
    login(client, "viewer")
    seen = client.get("/diagrams?site=A").json()
    assert seen["layout"]["nodes"] == {"sw1": {"x": 5, "y": 6}}
    assert save(client, {}, 1).status_code == 403
    with db.engine.connect() as c:
        layout = db.run(c, "SELECT layout FROM site_diagrams").scalar_one()
    assert json.loads(layout)["nodes"]
