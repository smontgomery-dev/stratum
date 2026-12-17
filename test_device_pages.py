"""Paged device listing: scope, filters and cursors. Isolated databases only."""

import json

import db
import poll
from test_app import login
from test_organizations import SITE, TENANT, grant


def seed(c, tenant, site, count, *, prefix="sw", status="online", net=0):
    t = db.now()
    secret = db.vault().encrypt(b'["fixture","fixture"]').decode()
    db.run(
        c,
        "INSERT INTO sites(tenant,name) VALUES(:t,:s) ON CONFLICT DO NOTHING",
        t=tenant,
        s=site,
    )
    for n in range(count):
        latest = {
            "status": status,
            "stamp": t,
            "model": "C9300",
            "release": "17.12",
            "ports": [
                {"port": f"Gi1/0/{p}", "state": "connected" if p < 3 else "down"}
                for p in range(1, 9)
            ],
        }
        db.run(
            c,
            """INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret,due,latest)
            VALUES(:id,:t,'local',:s,:name,:a,:p,:k,:due,:latest)""",
            id=f"{tenant}-{site}-{prefix}{n}",
            t=tenant,
            s=site,
            name=f"{site}-{prefix}{n:02d}",
            a=f"192.0.2.{net + n}",
            p="iosxe" if n % 2 else "nxos",
            k=secret,
            due=t + 120,
            latest=json.dumps(latest),
        )


def setup(client):
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO organizations(id,name,collector) VALUES('other','Other','local')",
        )
        seed(c, "default", "north", 7)
        seed(c, "default", "south", 5, net=20)
        seed(c, "default", "south", 1, prefix="down", status="error", net=40)
        seed(c, "other", "north", 4, net=60)
        # Never polled, and polled but overdue.
        db.run(c, "UPDATE devices SET latest=NULL WHERE id='default-north-sw0'")
        db.run(c, "UPDATE devices SET due=1 WHERE id='default-north-sw1'")


def pages(client, path, headers=None):
    seen, cursor, totals = [], "", set()
    while True:
        body = client.get(
            path + ("&cursor=" + cursor if cursor else ""), headers=headers or {}
        ).json()
        seen.extend(body["devices"])
        totals.add(body["total"])
        # Every page reports the whole filtered total, not what is left.
        assert len(totals) == 1
        cursor = body["next_cursor"]
        if not cursor:
            return seen, body["total"]


def test_tenant_isolation_and_cursor(client):
    login(client)
    setup(client)
    rows, total = pages(client, "/inventory/devices?limit=3")
    assert total == 13 and len(rows) == 13
    assert all(r["id"].startswith("default-") for r in rows)
    assert [r["name"] for r in rows] == sorted(r["name"] for r in rows)
    assert len({r["id"] for r in rows}) == 13
    inventory = {d["id"] for d in client.get("/inventory").json()["devices"]}
    assert inventory == {r["id"] for r in rows}
    # No port arrays, only counts.
    row = next(r for r in rows if r["id"] == "default-north-sw2")
    assert "ports" not in row and "latest" not in row
    assert row["port_count"] == 8 and row["ports_connected"] == 2
    other, total = pages(client, "/inventory/devices?limit=2", {TENANT: "other"})
    assert total == 4 and {r["id"] for r in other} == {
        f"other-north-sw{n}" for n in range(4)
    }
    # Another organization's cursor cannot reveal its rows here.
    body = client.get("/inventory/devices?limit=2", headers={TENANT: "other"}).json()
    mine = client.get(
        "/inventory/devices?limit=50&cursor=" + body["next_cursor"]
    ).json()
    assert all(r["id"].startswith("default-") for r in mine["devices"])


def test_filters_and_sorts(client):
    login(client)
    setup(client)

    def ids(query):
        body = client.get("/inventory/devices?limit=100&" + query).json()
        assert body["total"] == len(body["devices"])
        return [r["id"] for r in body["devices"]]

    assert len(ids("site=south")) == 6
    assert ids("q=DOWN") == ["default-south-down0"]
    assert ids("q=192.0.2.4") == ["default-north-sw4", "default-south-down0"]
    assert ids("q=%25") == [] and ids("q=_") == []
    assert len(ids("platform=nxos&site=north")) == 4
    assert ids("status=error") == ["default-south-down0"]
    assert ids("status=pending") == ["default-north-sw0"]
    assert ids("status=stale") == ["default-north-sw1"]
    assert len(ids("status=online")) == 10
    statuses = {
        r["id"]: r["status"]
        for r in client.get("/inventory/devices?limit=100").json()["devices"]
    }
    assert statuses["default-north-sw1"] == "stale"
    by_site, _ = pages(client, "/inventory/devices?limit=4&sort=site")
    assert [(r["site"], r["name"]) for r in by_site] == sorted(
        (r["site"], r["name"]) for r in by_site
    )
    by_platform, _ = pages(client, "/inventory/devices?limit=5&sort=platform")
    assert [r["platform"] for r in by_platform] == sorted(
        r["platform"] for r in by_platform
    )
    second = client.get("/inventory/devices?limit=5&offset=5").json()
    assert [r["id"] for r in second["devices"]] == ids("")[5:10]
    for bad in (
        "limit=0",
        "limit=501",
        "sort=latest",
        "status=gone",
        "cursor=!!",
        "cursor=WyJhIl0&offset=2",
        "offset=-1",
    ):
        assert client.get("/inventory/devices?" + bad).status_code == 422, bad


def test_site_scope(client):
    login(client)
    setup(client)
    assert grant(
        client,
        "regional",
        access="none",
        sites=[{"site": "south", "privilege": "read"}],
    ).is_success
    client.post("/logout")
    login(client, "regional")
    rows, total = pages(client, "/inventory/devices?limit=2", {SITE: "south"})
    assert total == 6 and {r["site"] for r in rows} == {"south"}
    # A site outside the grant falls back to the granted site, never widens it.
    body = client.get("/inventory/devices?site=north", headers={SITE: "north"}).json()
    assert body["total"] == 0 and body["devices"] == []
    body = client.get("/inventory/devices", headers={SITE: "south", TENANT: "other"})
    assert body.status_code == 403


def test_sample_status_and_pruning(client, monkeypatch):
    login(client)
    setup(client)
    monkeypatch.setenv("STRATUM_SAMPLE_DAYS", "1")
    t = db.now()
    with db.engine.begin() as c:
        for age in (3 * 86400, 2 * 86400, 90000, 100):
            db.run(
                c,
                "INSERT INTO samples(device,stamp,payload) VALUES('default-north-sw2',:t,'{\"status\": \"online\"}')",
                t=t - age,
            )
        poll.store_sample(c, "default-north-sw2", t, '{"status": "error"}', "error")
        # The poll trims only the most recently expired hour.
        assert db.run(c, "SELECT COUNT(*) FROM samples").scalar() == 4
    assert poll.prune_samples(step=3600) == 2
    with db.engine.connect() as c:
        rows = db.run(c, "SELECT stamp,status FROM samples ORDER BY stamp").all()
    assert [(t - s, status) for s, status in rows] == [(100, None), (0, "error")]
    for _ in range(2):
        buckets = client.get("/activity?hours=1").json()["buckets"]
        assert sum(b["online"] for b in buckets) == 1
        assert sum(b["error"] for b in buckets) == 1
        # Older rows gain the status column in batches; the chart is unchanged.
        assert poll.label_samples() == (1 if _ == 0 else 0)
    with db.engine.connect() as c:
        assert db.run(
            c, "SELECT status FROM samples ORDER BY stamp"
        ).scalars().all() == [
            "online",
            "error",
        ]
    monkeypatch.setenv("STRATUM_SAMPLE_DAYS", "bogus")
    assert poll.sample_retention() == 7 * 86400


def test_audit_and_wired_pages(client):
    login(client)
    setup(client)
    t = db.now()
    with db.engine.begin() as c:
        for n in range(5):
            db.run(
                c,
                """INSERT INTO audit(stamp,actor,action,subject,tenant)
                VALUES(:t,'admin','paged',:s,'default')""",
                t=t + 10 + n,
                s=f"entry-{n}",
            )
            db.run(
                c,
                """INSERT INTO wired_reports(device,stamp,expires,encrypted)
                VALUES(:d,:t,:e,:x)""",
                d=f"default-south-sw{n}",
                t=t,
                e=t + 600,
                x=db.vault()
                .encrypt(b'[{"port":"Gi1/0/1","mac":"02:00:00:00:00:01"}]')
                .decode(),
            )
        db.run(
            c,
            """INSERT INTO audit(stamp,actor,action,subject,tenant)
            VALUES(:t,'admin','paged','hidden','other')""",
            t=t + 20,
        )
    first = client.get("/audit?limit=2").json()
    assert [e["subject"] for e in first] == ["entry-4", "entry-3"]
    older = client.get(f"/audit?limit=2&before={first[-1]['stamp']}").json()
    assert [e["subject"] for e in older] == ["entry-2", "entry-1"]
    assert len(client.get("/audit").json()) <= 200
    assert client.get("/audit?limit=0").status_code == 422
    everything = client.get("/wired").json()
    assert len(everything) == 5
    page = client.get("/wired?limit=2").json()
    rest = client.get("/wired?limit=10&after=" + max(page)).json()
    assert sorted(page) + sorted(rest) == sorted(everything)
    assert client.get("/wired?limit=1001").status_code == 422


def test_page_bounds_and_cross_scope(client):
    login(client)
    setup(client)
    for path in (
        "/audit?before=99999999999999999999",
        "/audit?before=-1",
        "/audit?limit=1001",
        "/inventory/devices?offset=99999999999999999999",
        "/inventory/devices?cursor=" + "A" * 4096,
        "/wired?limit=-1",
    ):
        assert client.get(path).status_code == 422, path
    # A cursor is data: SQL in it is compared, never executed.
    from device_pages import encode_cursor

    evil = encode_cursor(["x' OR 1=1 --", "z"])
    body = client.get("/inventory/devices?cursor=" + evil).json()
    assert all(r["id"].startswith("default-") for r in body["devices"])
    assert client.get("/wired?after=x' OR '1'='1").json() == {}
    # Another organization's administrator sees only its own audit entries,
    # and cannot switch into this one.
    client.headers[TENANT] = "other"
    assert grant(client, "other-admin", access="full").is_success
    del client.headers[TENANT]
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO audit(stamp,actor,action,subject,tenant)
            VALUES(:t,'admin','platform','platform-only',NULL)""",
            t=db.now(),
        )
    login(client, "other-admin")
    entries = client.get("/audit?limit=1000").json()
    assert entries and all(e["subject"] != "platform-only" for e in entries)
    assert "default-" not in client.get("/audit?limit=1000").text
    for path in ("/audit", "/inventory/devices", "/wired"):
        assert client.get(path, headers={TENANT: "default"}).status_code == 403, path
    # A site-limited reader never pages outside its site, cursor or not.
    login(client)
    assert grant(
        client,
        "south-reader",
        access="none",
        sites=[{"site": "south", "privilege": "read"}],
    ).is_success
    login(client, "south-reader")
    first = client.get(
        "/inventory/devices?limit=1&sort=site", headers={SITE: "south"}
    ).json()
    north = encode_cursor(["a", "a", "a"])
    rest = client.get(
        "/inventory/devices?limit=50&sort=site&cursor=" + north, headers={SITE: "south"}
    ).json()
    assert first["total"] == 6 and {r["site"] for r in rest["devices"]} == {"south"}
    assert client.get("/audit", headers={SITE: "south"}).status_code == 403
