"""Multi-tenancy: platform administrators provision organizations with their own
administrators, and an organization administrator never reaches another one.

The sweeps call every route as an administrator of one organization, with the
identifiers of another organization's site, device and people, so a new route
that forgets the tenant check fails here.
"""

import re

from fastapi.routing import APIRoute

from test_app import device, login

TENANT = "X-Stratum-Organization"
TEST_PASS = "only-for-testing"
# Anything that names Alpha's site, switch or people.
ALPHA = re.compile(r"alphasite|alphaswitch|192\.0\.2\.77|alpha-admin|alpha-noc")


def provision(client):
    """Alpha is the first organization; Bravo is created with its own administrator."""
    login(client)
    assert client.post("/sites", json={"name": "alphasite"}).is_success
    created = client.post(
        "/devices",
        json=dict(device, name="alphaswitch", site="alphasite", address="192.0.2.77"),
    )
    assert created.is_success, created.text
    for name in ("alpha-admin", "alpha-noc"):
        body = {"username": name, "password": TEST_PASS, "access": "full"}
        assert client.post("/members", json=body).is_success
    bravo = client.post(
        "/organizations",
        json={
            "name": "Bravo",
            "collector": "bravo",
            "administrator": {"username": "bravo-admin", "password": TEST_PASS},
        },
    )
    assert bravo.status_code == 201, bravo.text
    return created.json()["id"], bravo.json()["id"]


def test_new_organization_with_its_first_administrator(client):
    _, bravo = provision(client)
    overview = {o["name"]: o for o in client.get("/organizations/overview").json()}
    assert overview["Bravo"]["administrators"] == ["bravo-admin"]
    assert overview["Bravo"]["people"] == 1
    login(client, "bravo-admin")
    # Bravo is the only organization this account has, so it opens there.
    me = client.get("/inventory").json()["user"]
    assert me["tenant"] == bravo
    assert me["role"] == "admin" and not me["platform_admin"]
    assert [o["id"] for o in me["organizations"]] == [bravo]
    # Bravo's administrator runs Bravo: sites and people, no other organization.
    assert client.post("/sites", json={"name": "bravosite"}).is_success
    body = {"username": "bravo-noc", "password": TEST_PASS, "access": "read"}
    assert client.post("/members", json=body).is_success
    people = {m["username"] for m in client.get("/members").json()}
    assert people == {"bravo-admin", "bravo-noc"}
    assert [o["name"] for o in client.get("/organizations/overview").json()] == [
        "Bravo"
    ]
    # Creating organizations and appointing their administrators stays with the platform.
    assert (
        client.post("/organizations", json={"name": "C", "collector": "c"}).status_code
        == 403
    )
    add = {"organization": bravo, "username": "bravo-noc"}
    assert client.post("/organizations/administrators", json=add).status_code == 403


def test_platform_admin_adds_administrators_to_any_organization(client):
    _, bravo = provision(client)
    # An existing account is linked without a password and keeps its other access.
    add = {"organization": bravo, "username": "alpha-noc"}
    assert client.post("/organizations/administrators", json=add).is_success
    # A new account needs a password. Nobody changes their own access.
    add = {"organization": bravo, "username": "bravo-two"}
    assert client.post("/organizations/administrators", json=add).status_code == 422
    add["password"] = TEST_PASS
    assert client.post("/organizations/administrators", json=add).is_success
    add = {"organization": bravo, "username": "admin"}
    assert client.post("/organizations/administrators", json=add).status_code == 403
    add = {"organization": "f00", "username": "bravo-two"}
    assert client.post("/organizations/administrators", json=add).status_code == 404
    # A password for an existing account is refused instead of silently changed.
    add = {"organization": bravo, "username": "alpha-noc", "password": "x" * 20}
    assert client.post("/organizations/administrators", json=add).status_code == 409
    overview = {o["name"]: o for o in client.get("/organizations/overview").json()}
    assert overview["Bravo"]["administrators"] == [
        "alpha-noc",
        "bravo-admin",
        "bravo-two",
    ]
    # The change is logged in Bravo's change log, not the first organization's.
    client.headers[TENANT] = bravo
    actions = [(a["action"], a["subject"]) for a in client.get("/audit").json()]
    assert ("assign full access", "alpha-noc") in actions
    del client.headers[TENANT]
    assert not any(a["subject"] == "bravo-two" for a in client.get("/audit").json())
    # alpha-noc now chooses between both organizations.
    login(client, "alpha-noc")
    me = client.get("/inventory").json()["user"]
    assert sorted(o["id"] for o in me["organizations"]) == sorted(["default", bravo])


def test_a_new_organization_rolls_back_with_a_bad_administrator(client):
    login(client)
    body = {"name": "Charlie", "collector": "charlie"}
    body["administrator"] = {"username": "charlie-admin"}  # new account, no password
    assert client.post("/organizations", json=body).status_code == 422
    names = [o["name"] for o in client.get("/organizations/overview").json()]
    assert "Charlie" not in names


def test_organization_admin_cannot_open_another_organization(client):
    provision(client)
    login(client, "bravo-admin")
    client.headers[TENANT] = "default"
    assert client.get("/inventory").status_code == 403
    assert client.get("/members").status_code == 403
    assert client.post("/sites", json={"name": "x"}).status_code == 403


def _fill(route, uid):
    values = {"uid": uid, "site": "alphasite", "name": "alphasite"}
    path = re.sub(r"\{(\w+)\}", lambda m: str(values.get(m.group(1), "1")), route.path)
    query = {}
    for p in route.dependant.query_params:
        if p.field_info.is_required():
            if p.name == "username":
                query[p.name] = "alpha-admin"
            elif "id" in p.name or p.name == "device":
                query[p.name] = uid
            else:
                query[p.name] = values.get(p.name, "alphasite")
    return path, query


def _routes(*methods):
    import api

    for route in api.app.routes:
        if isinstance(route, APIRoute) and set(methods) & route.methods:
            yield route


def test_reads_never_show_another_organization(client):
    uid, _ = provision(client)
    login(client, "bravo-admin")
    leaks = []
    for route in _routes("GET"):
        path, query = _fill(route, uid)
        for params in (query, {**query, "site": "alphasite"}):
            r = client.get(path, params=params)
            assert r.status_code < 500, (route.path, r.text[:200])
            if r.is_success and (ALPHA.search(r.text) or uid in r.text):
                leaks.append(route.path)
    assert not leaks


def test_writes_never_touch_another_organization(client):
    uid, _ = provision(client)
    before = client.get("/inventory").json()
    login(client, "bravo-admin")
    body = {
        "site": "alphasite",
        "device": uid,
        "id": uid,
        "uid": uid,
        "name": "alphasite",
        "username": "alpha-admin",
        "devices": [uid],
        "sites": ["alphasite"],
        "confirm": "Default",
    }
    for route in _routes("POST", "PUT", "DELETE"):
        if route.path in ("/login", "/logout") or route.path.startswith("/auth/"):
            continue
        path, query = _fill(route, uid)
        method = min({"POST", "PUT", "DELETE"} & route.methods)
        r = client.request(method, path, params=query, json=body)
        assert r.status_code < 500, (route.path, r.text[:200])
    login(client)
    after = client.get("/inventory").json()
    assert [d["id"] for d in after["devices"]] == [d["id"] for d in before["devices"]]
    assert [d["name"] for d in after["devices"]] == ["alphaswitch"]
    assert "alphasite" in [s["name"] for s in after["sites"]]
    people = {m["username"]: m["access"] for m in client.get("/members").json()}
    assert people["alpha-admin"] == "full" and people["alpha-noc"] == "full"
    # Alpha's administrator can still sign in.
    login(client, "alpha-admin")
    assert client.get("/inventory").json()["user"]["tenant"] == "default"
