"""Organizations and sites: organization access, per-site privileges, tags and the overview."""

from pathlib import Path

from sqlalchemy import create_engine

import db
from test_app import login

TENANT = "X-Stratum-Organization"
SITE = "X-Stratum-Site"
TEST_PASS = "only-for-testing"


def grant(client, username, password=TEST_PASS, **body):
    body["username"] = username
    if password:
        body["password"] = password
    return client.post("/members", json=body)


def sites(client, *names, tags=None):
    for name in names:
        body = {"name": name}
        if tags and name in tags:
            body["tags"] = tags[name]
        assert client.post("/sites", json=body).is_success, name


def test_migration_keeps_every_membership(tmp_path):
    """035 turns the single role and site into organization access and site privileges."""
    engine = create_engine(f"sqlite:///{tmp_path}/old.db")
    with engine.begin() as c:
        db.run(c, "CREATE TABLE migrations(version TEXT PRIMARY KEY)")
        for f in sorted(Path(".").glob("[0-9][0-9][0-9].sql")):
            if f.name >= "035.sql":
                break
            for sql in f.read_text().split(";"):
                if sql.strip():
                    db.run(c, sql)
            db.run(c, "INSERT INTO migrations VALUES(:v)", v=f.name)
        for name in ("org-admin", "org-viewer", "site-admin", "site-viewer"):
            db.run(
                c,
                "INSERT INTO users(name,digest,role) VALUES(:n,'x','viewer')",
                n=name,
            )
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','West')")
        for name, role, site in (
            ("org-admin", "admin", None),
            ("org-viewer", "viewer", None),
            ("site-admin", "admin", "West"),
            ("site-viewer", "viewer", "West"),
        ):
            db.run(
                c,
                "INSERT INTO memberships(username,tenant,site,role) VALUES(:n,'default',:s,:r)",
                n=name,
                s=site,
                r=role,
            )
        for sql in Path("035.sql").read_text().split(";"):
            if sql.strip():
                db.run(c, sql)
        access = dict(
            db.run(c, "SELECT username,access FROM memberships ORDER BY username").all()
        )
        granted = db.run(
            c, "SELECT username,site,privilege FROM site_access ORDER BY username"
        ).all()
        # Site removal is no longer blocked by the older single-site column.
        db.run(c, "DELETE FROM sites WHERE name='West'")
        left = db.run(c, "SELECT COUNT(*) FROM site_access").scalar()
    engine.dispose()
    assert access == {
        "org-admin": "full",
        "org-viewer": "read",
        "site-admin": "none",
        "site-viewer": "none",
    }
    assert granted == [
        ("site-admin", "West", "full"),
        ("site-viewer", "West", "read"),
    ]
    assert left == 0


def test_site_privileges_across_sites(client):
    login(client)
    sites(client, "West", "East", "Lab")
    assert grant(
        client,
        "regional",
        access="none",
        sites=[
            {"site": "West", "privilege": "full"},
            {"site": "East", "privilege": "read"},
        ],
    ).is_success
    listed = {m["username"]: m for m in client.get("/members").json()}
    assert listed["regional"]["access"] == "none"
    assert [g["site"] for g in listed["regional"]["sites"]] == ["East", "West"]
    login(client, "regional")
    # The first granted site opens by default, read-only there.
    inventory = client.get("/inventory").json()
    assert inventory["user"]["scope"] == "East"
    assert inventory["user"]["role"] == "viewer"
    assert inventory["user"]["sites"] == ["East", "West"]
    assert [s["name"] for s in inventory["sites"]] == ["East", "West"]
    assert client.get("/members").status_code == 403
    # Choosing West gives Full there, and Full on a site lets them add read-only people.
    client.headers[SITE] = "West"
    assert client.get("/inventory").json()["user"]["role"] == "admin"
    assert grant(
        client,
        "west-noc",
        access="none",
        sites=[{"site": "West", "privilege": "monitor"}],
    ).is_success
    assert (
        grant(
            client,
            "nope",
            access="none",
            sites=[{"site": "East", "privilege": "read"}],
        ).status_code
        == 403
    )
    # An unknown or ungranted site falls back to a granted one.
    client.headers[SITE] = "Lab"
    assert client.get("/inventory").json()["user"]["scope"] == "East"
    del client.headers[SITE]
    # Organization pages stay with organization administrators.
    assert client.get("/organizations/overview").json() == []
    assert client.post("/sites", json={"name": "Mine"}).status_code == 403


def test_tag_grants_follow_new_sites(client):
    login(client)
    sites(client, "Store 1", "Office", tags={"Store 1": "retail east"})
    assert grant(
        client,
        "retail-ops",
        access="none",
        tags=[{"tag": "retail", "privilege": "read"}],
    ).is_success
    login(client, "retail-ops")
    assert client.get("/inventory").json()["user"]["sites"] == ["Store 1"]
    login(client)
    sites(client, "Store 2", tags={"Store 2": "retail"})
    login(client, "retail-ops")
    assert client.get("/inventory").json()["user"]["sites"] == ["Store 1", "Store 2"]
    # Removing the tag removes the access.
    login(client)
    assert client.post(
        "/sites?original=Store%201", json={"name": "Store 1", "tags": "east"}
    ).is_success
    login(client, "retail-ops")
    assert client.get("/inventory").json()["user"]["sites"] == ["Store 2"]


def test_monitor_only_hides_clients(client):
    login(client)
    sites(client, "West")
    assert grant(
        client, "wall", access="none", sites=[{"site": "West", "privilege": "monitor"}]
    ).is_success
    login(client, "wall")
    user = client.get("/inventory").json()["user"]
    assert user["monitor_only"] and user["role"] == "viewer"
    for path in ("/wired", "/wireless/clients", "/talkers"):
        assert client.get(path).status_code == 403, path


def test_invalid_grants(client):
    login(client)
    sites(client, "West")
    assert grant(client, "empty", access="none").status_code == 422
    assert (
        grant(
            client,
            "ghost",
            access="none",
            sites=[{"site": "Nowhere", "privilege": "read"}],
        ).status_code
        == 404
    )
    assert (
        grant(
            client,
            "bad",
            access="none",
            tags=[{"tag": "no spaces", "privilege": "read"}],
        ).status_code
        == 422
    )
    assert (
        client.post("/sites", json={"name": "Tagged", "tags": "a/b"}).status_code == 422
    )


def test_new_site_copies_alert_rules(client):
    login(client)
    sites(client, "West")
    assert client.post(
        "/alerts", json={"site": "West", "kind": "device", "channels": ["email"]}
    ).is_success
    assert client.post(
        "/sites", json={"name": "East", "tags": "dc", "copy_alerts": "West"}
    ).is_success
    rules = client.get("/alerts").json()["rules"]
    assert sorted((r["site"], r["kind"]) for r in rules) == [
        ("East", "device"),
        ("West", "device"),
    ]
    assert (
        client.post(
            "/sites", json={"name": "North", "copy_alerts": "Nowhere"}
        ).status_code
        == 404
    )
    tags = {s["name"]: s["tags"] for s in client.get("/inventory").json()["sites"]}
    assert tags["East"] == "dc"


def test_removing_a_site_keeps_access_safe(client):
    login(client)
    sites(client, "West", "East", tags={"West": "retail"})
    assert grant(
        client,
        "west-only",
        access="none",
        sites=[{"site": "West", "privilege": "read"}],
    ).is_success
    assert grant(
        client, "by-tag", access="none", tags=[{"tag": "retail", "privilege": "read"}]
    ).is_success
    # A site that someone has access to is not removed under them.
    assert client.post("/sites/remove", json={"name": "West"}).status_code == 409
    assert client.post("/members/revoke?username=west-only").is_success
    # Tag access does not block removal. With no tagged site left it opens
    # nothing, and it returns when a site gets the tag again.
    assert client.post("/sites/remove", json={"name": "West"}).is_success
    login(client, "by-tag")
    assert client.get("/inventory").status_code == 403
    login(client)
    sites(client, "Shop", tags={"Shop": "retail"})
    login(client, "by-tag")
    assert client.get("/inventory").json()["user"]["sites"] == ["Shop"]


def test_organizations_overview(client):
    login(client)
    sites(client, "West", tags={"West": "dc"})
    other = client.post(
        "/organizations", json={"name": "Customer B", "collector": "other"}
    ).json()["id"]
    client.headers[TENANT] = other
    sites(client, "Branch")
    assert grant(client, "b-admin", access="full").is_success
    del client.headers[TENANT]
    rows = {r["name"]: r for r in client.get("/organizations/overview").json()}
    assert set(rows) == {"Default organization", "Customer B"}
    assert rows["Default organization"]["sites"] == 1
    assert rows["Default organization"]["tags"] == ["dc"]
    assert rows["Customer B"]["people"] == 1
    assert rows["Customer B"]["status"] == "empty"
    # An organization administrator sees only their own organization.
    login(client, "b-admin")
    assert [r["name"] for r in client.get("/organizations/overview").json()] == [
        "Customer B"
    ]


def test_delete_organization(client):
    import db

    login(client)
    made = client.post(
        "/organizations", json={"name": "Scratch", "collector": "local", "networks": ""}
    ).json()["id"]
    gone = {"id": made, "confirm": "Scratch"}
    assert (
        client.post("/organizations/delete", json=dict(gone, confirm="x")).status_code
        == 422
    )
    first = {"id": "default", "confirm": "Default organization"}
    assert "cannot be deleted" in client.post("/organizations/delete", json=first).text
    headers = {"X-Stratum-Organization": made}
    assert client.post(
        "/sites", json={"name": "Shed", "networks": ""}, headers=headers
    ).is_success
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO site_connectors(id,tenant,site,name,expires)
            VALUES('c1',:t,'Shed','box',1)""",
            t=made,
        )
    refused = client.post("/organizations/delete", json=gone)
    assert refused.status_code == 409 and "1 connector" in refused.text
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET revoked=1 WHERE id='c1'")
    login(client, "viewer")
    assert client.post("/organizations/delete", json=gone).status_code == 403
    login(client)
    assert client.post("/organizations/delete", json=gone).json() is True
    with db.engine.connect() as c:
        for table in ("organizations", "sites", "site_connectors", "memberships"):
            column = "id" if table == "organizations" else "tenant"
            assert not db.run(
                c, f"SELECT 1 FROM {table} WHERE {column}=:t", t=made
            ).first()
        assert db.run(
            c, "SELECT 1 FROM audit WHERE action='delete organization'"
        ).first()
    assert client.post("/organizations/delete", json=gone).status_code == 404
    assert client.get("/inventory").is_success


def test_new_organization_starts_with_a_site_and_an_administrator(client):
    login(client)
    body = {
        "name": "Wingtip",
        "site": {"name": "Seattle", "location": "Seattle, WA"},
        "administrator": {"username": "wendy", "password": TEST_PASS},
    }
    made = client.post("/organizations", json=body)
    assert made.status_code == 201, made.text
    login(client, "wendy")
    seen = client.get("/inventory").json()
    assert seen["user"]["tenant"] == made.json()["id"]
    assert [(s["name"], s["location"]) for s in seen["sites"]] == [
        ("Seattle", "Seattle, WA")
    ]
    # All or nothing: an administrator who is refused leaves no organization behind.
    login(client)
    refused = {
        **body,
        "name": "Half",
        "administrator": {"username": "nobody-yet"},
    }
    assert client.post("/organizations", json=refused).status_code >= 400
    assert "Half" not in client.get("/organizations/overview").text
