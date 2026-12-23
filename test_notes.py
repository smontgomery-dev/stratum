"""Notes on sites, devices, ports, access points and clients (notes.py)."""

import json

import pytest

import db
from test_app import device, login

MAC = "00:11:22:33:44:0a"
PASSWORD = "only-for-testing"


@pytest.fixture
def at(client):
    """HQ with a switch, Lab without one, and a reader, a monitor and Lab's administrator."""
    login(client)
    for site in ("HQ", "Lab"):
        assert client.post("/sites", json={"name": site}).is_success
    body = dict(device, name="access-1", site="HQ", address="192.0.2.10")
    uid = client.post("/devices", json=body).json()["id"]
    for name, site, privilege in (
        ("reader", "HQ", "read"),
        ("watcher", "HQ", "monitor"),
        ("labadmin", "Lab", "full"),
    ):
        member = {
            "username": name,
            "password": PASSWORD,
            "access": "none",
            "sites": [{"site": site, "privilege": privilege}],
        }
        assert client.post("/members", json=member).is_success
    return uid


def subjects(uid):
    return [
        {"kind": "site", "site": "HQ"},
        {"kind": "device", "device": uid},
        {"kind": "port", "device": uid, "ref": "Gi1/0/1"},
        {"kind": "ap", "device": uid, "ref": "ap1"},
        {"kind": "vlan", "site": "HQ", "ref": "105"},
        {"kind": "client", "site": "HQ", "ref": MAC},
    ]


def add(client, about, text="Ask facilities first"):
    r = client.post("/notes", json={**about, "text": text})
    assert r.is_success, r.text
    return r.json()["notes"]


def read(client, about):
    r = client.post("/notes/about", json=about)
    assert r.is_success, r.text
    return r.json()["notes"]


def find(client, **data):
    r = client.post("/notes/search", json=data)
    assert r.is_success, r.text
    return r.json()


def test_every_subject_keeps_its_own_notes(client, at):
    for i, about in enumerate(subjects(at)):
        (note,) = add(client, about, f"note {i}\n\nsecond line")
        assert note["text"] == f"note {i}\n\nsecond line" and note["site"] == "HQ"
        assert note["author"] and note["editor"] is None
    for i, about in enumerate(subjects(at)):
        assert [n["text"][:6] for n in read(client, about)] == [f"note {i}"]
    # A MAC address in any spelling is the same client. Another port is another port.
    other = {"kind": "client", "site": "HQ", "ref": "0011.2233.440A"}
    assert len(read(client, other)) == 1
    assert read(client, {"kind": "port", "device": at, "ref": "Gi1/0/2"}) == []
    assert read(client, {"kind": "client", "site": "Lab", "ref": MAC}) == []


def test_edit_remove_and_the_audit_log(client, at):
    about = subjects(at)[2]
    (note,) = add(client, about)
    path = f"/notes/{note['id']}"
    (changed,) = client.post(path, json={"text": "Printer", "version": 1}).json()[
        "notes"
    ]
    assert changed["text"] == "Printer" and changed["editor"] == changed["author"]
    # Written against the version before: refused, so nobody's text is lost.
    late = client.post(path, json={"text": "Late", "version": 1})
    assert late.status_code == 409
    assert client.post(path + "/remove", json={}).json() == {"notes": []}
    assert client.post(path + "/remove", json={}).status_code == 404
    rows = [a for a in client.get("/audit").json() if a["action"].endswith(" note")]
    assert {r["action"] for r in rows} == {"remove note", "edit note", "add note"}
    assert {r["subject"] for r in rows} == {"port Gi1/0/1 on access-1"}
    import audit_log

    assert {audit_log.category(r["action"]) for r in rows} == {"devices"}
    with db.engine.connect() as c:
        kept = db.run(c, "SELECT detail FROM audit WHERE action='remove note'").scalar()
    assert json.loads(kept)["before"] == {"text": "Printer"}
    add(client, subjects(at)[5])
    assert MAC not in client.get("/audit").text


def test_what_is_refused(client, at):
    site = {"kind": "site", "site": "HQ"}
    for body, code in (
        ({**site, "text": " \n "}, 422),
        ({**site, "text": "x" * 4001}, 422),
        ({**site, "text": "a\x00b"}, 422),
        ({"kind": "site", "site": "Nowhere", "text": "x"}, 404),
        ({"kind": "device", "device": "none", "text": "x"}, 404),
        ({"kind": "port", "device": at, "text": "x"}, 422),
        ({"kind": "client", "site": "HQ", "ref": "••:44:0a", "text": "x"}, 422),
        ({"kind": "vlan", "site": "HQ", "ref": "4095", "text": "x"}, 422),
        ({"kind": "vlan", "site": "HQ", "ref": "guest", "text": "x"}, 422),
        ({"kind": "planet", "text": "x"}, 422),
    ):
        assert client.post("/notes", json=body).status_code == code, body


def test_who_reads_and_who_writes(client, at):
    made = [add(client, about)[0] for about in subjects(at)]
    login(client, "reader")
    for about in subjects(at)[:5]:
        assert len(read(client, about)) == 1
        r = client.post("/notes", json={**about, "text": "x"})
        assert r.status_code == 403
    # Clients are found by full MAC address, which readers never see.
    assert client.post("/notes/about", json=subjects(at)[5]).status_code == 403
    found = find(client)
    assert found["total"] == 5 and MAC not in json.dumps(found)
    path = f"/notes/{made[0]['id']}"
    assert client.post(path, json={"text": "x", "version": 1}).status_code == 403
    assert client.post(path + "/remove", json={}).status_code == 403
    login(client, "watcher")
    assert client.post("/notes/about", json=subjects(at)[1]).status_code == 403
    assert client.post("/notes/search", json={}).status_code == 403
    # Another site's administrator sees and changes nothing here.
    login(client, "labadmin")
    for about in subjects(at):
        assert client.post("/notes/about", json=about).status_code == 404
        r = client.post("/notes", json={**about, "text": "x"})
        assert r.status_code == 404
    assert find(client)["all"] == 0
    for n in made:
        r = client.post(f"/notes/{n['id']}", json={"text": "x", "version": 1})
        assert r.status_code == 404
        assert client.post(f"/notes/{n['id']}/remove", json={}).status_code == 404


def test_another_organization_sees_nothing(client, at):
    (note,) = add(client, subjects(at)[0])
    body = {
        "name": "Bravo",
        "collector": "bravo",
        "administrator": {"username": "bravo-admin", "password": PASSWORD},
    }
    assert client.post("/organizations", json=body).is_success
    login(client, "bravo-admin")
    assert find(client) == {"notes": [], "total": 0, "all": 0}
    for about in subjects(at):
        assert client.post("/notes/about", json=about).status_code == 404
    assert client.post(f"/notes/{note['id']}/remove", json={}).status_code == 404


def test_search(client, at):
    for about in subjects(at):
        add(client, about)
    with db.engine.begin() as c:
        latest = json.dumps({"access_points": [{"id": "ap1", "name": "AP-Lobby"}]})
        db.run(c, "UPDATE devices SET latest=:l WHERE id=:i", l=latest, i=at)
    name = {"site": "HQ", "mac": MAC, "name": "Front desk"}
    assert client.post("/clients/nickname", json=name).is_success
    for ask, kinds in (
        ({}, ["ap", "client", "device", "port", "site", "vlan"]),
        (
            {"q": "FACILITIES", "site": "HQ"},
            ["ap", "client", "device", "port", "site", "vlan"],
        ),
        ({"site": "Lab"}, []),
        ({"kind": "port"}, ["port"]),
        ({"q": "access-1"}, ["ap", "device", "port"]),
        ({"q": "gi1/0/1"}, ["port"]),
        ({"q": "vlan 105"}, ["vlan"]),
        ({"q": "lobby"}, ["ap"]),
        ({"q": "front desk"}, ["client"]),
        ({"q": "0011.2233.440a"}, ["client"]),
        ({"q": "100%"}, []),
    ):
        found = find(client, **ask)
        assert sorted(n["kind"] for n in found["notes"]) == kinds, ask
        assert found["total"] == len(kinds) and found["all"] == 6


def test_notes_follow_a_move_a_rename_and_a_removal(client, at):
    for about in subjects(at):
        add(client, about)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET site='Lab' WHERE id=:i", i=at)
    assert sorted(n["kind"] for n in find(client, site="Lab")["notes"]) == [
        "ap",
        "device",
        "port",
    ]
    login(client, "labadmin")
    assert len(read(client, subjects(at)[1])) == 1
    login(client)
    r = client.post("/sites", params={"original": "HQ"}, json={"name": "Head office"})
    assert r.is_success, r.text
    assert len(read(client, {"kind": "site", "site": "Head office"})) == 1
    import offboard

    with db.engine.begin() as c:
        offboard.purge(c, at)
    assert sorted(n["kind"] for n in find(client)["notes"]) == [
        "client",
        "site",
        "vlan",
    ]


def test_a_pinned_note_comes_first_and_is_not_an_edit(client, at):
    about = subjects(at)[1]
    (first,) = add(client, about, "Reboot only after 18:00")
    add(client, about, "Fan replaced")
    path = f"/notes/{first['id']}"
    body = {"text": first["text"], "version": 1, "pinned": True}
    top, _ = client.post(path, json=body).json()["notes"]
    assert (top["id"], top["pinned"], top["editor"]) == (first["id"], 1, None)
    assert top["updated"] == first["updated"]
    actions = [a["action"] for a in client.get("/audit").json()]
    assert "pin note" in actions and "edit note" not in actions


def test_markers_count_what_the_person_may_read(client, at):
    for about in subjects(at):
        add(client, about)
    add(client, subjects(at)[2])
    every = [
        ["ap", at, "ap1", 1],
        ["client", "HQ", MAC, 1],
        ["device", at, "", 1],
        ["port", at, "Gi1/0/1", 2],
        ["site", "HQ", "", 1],
        ["vlan", "HQ", "105", 1],
    ]
    assert client.get("/notes/marks").json() == every
    login(client, "reader")
    assert client.get("/notes/marks").json() == [m for m in every if m[0] != "client"]
    login(client, "labadmin")
    assert client.get("/notes/marks").json() == []
    login(client, "watcher")
    assert client.get("/notes/marks").status_code == 403
