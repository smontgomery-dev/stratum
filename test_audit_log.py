import csv
import io
import json

import audit_log
import db
import tenancy
from test_administration import TEST_PASS, audit_rows, member
from test_app import login
from test_sso import (
    add_site,
    configure_duo,
    duo_keys,  # noqa: F401 - fixture
    duo_sign_in,
    finish_url,
    sign_in,
)


def add(*rows):
    with db.engine.begin() as c:
        for stamp, actor, action, subject, tenant, site in rows:
            db.run(
                c,
                """INSERT INTO audit(stamp,actor,action,subject,tenant,site)
                VALUES(:t,:a,:b,:s,:o,:p)""",
                t=stamp, a=actor, b=action, s=subject, o=tenant, p=site,
            )  # fmt: skip


def search(client, **params):
    answer = client.get("/audit/search", params=params)
    assert answer.status_code == 200, answer.text
    return answer.json()


def subjects(result):
    return [e["subject"] for e in result["entries"]]


def test_every_row_keeps_address_and_reference(client):
    login(client)
    saved = client.post("/sites", json={"name": "Depot", "tags": "retail"})
    assert saved.is_success
    row = audit_rows(client, "create site")[0]
    assert row["request_id"] == saved.headers["x-request-id"]
    assert row["ip"] == audit_rows(client, "login")[0]["subject"]
    # Work without a request (the worker, the server console) has neither.
    with db.engine.begin() as c:
        tenancy.log(c, "stratum", "Scheduled restart done", "x", "default")
    row = audit_rows(client, "Scheduled restart done")[0]
    assert row["ip"] is None and row["request_id"] is None


def test_before_and_after(client):
    login(client)
    client.post("/sites", json={"name": "Depot", "tags": "retail"})
    client.post("/sites?original=Depot", json={"name": "Depot", "tags": "retail north"})
    entry = search(client, q="edit site")["entries"][0]
    assert entry["detail"] == {
        "before": {"tags": "retail"},
        "after": {"tags": "retail north"},
    }
    rule = {"site": "Depot", "kind": "device", "channels": ["email"]}
    assert client.post("/alerts", json=rule).is_success
    assert search(client, q="alert rule")["entries"][0]["detail"] == {
        "before": {"channels": []},
        "after": {"channels": ["email"]},
    }
    # A secret is reported as changed, never with its value.
    assert tenancy.changes(
        {"password": "hunter2", "name": "a"}, {"password": "hunter3", "name": "a"}
    ) == {"before": {"password": "set"}, "after": {"password": "changed"}}
    assert tenancy.changes({"a": 1}, {"a": 1}) is None


def test_long_detail_stays_readable(client):
    login(client)
    with db.engine.begin() as c:
        tenancy.log(
            c, "admin", "edit big", "x", "default",
            detail={"before": {}, "after": {"list": ["y" * 100] * 200}},
        )  # fmt: skip
    assert search(client, q="edit big")["entries"][0]["detail"] == {
        "too_long": ["list"]
    }


def test_search_words_filters_and_time(client):
    login(client)
    add(
        (1000, "ana", "edit site", "100%_done", "default", "Harbor"),
        (2000, "ben", "Read config version", "v1", "default", "Harbor"),
        (3000, "ana", "Port change requested", "Gi1/0/1", "default", "Lab"),
        (4000, "ben", "login failed", "192.0.2.9", None, None),
    )
    assert subjects(search(client, q="ANA harbor")) == ["100%_done"]
    # Wildcards are ordinary characters.
    assert subjects(search(client, q="%_d")) == ["100%_done"]
    assert subjects(search(client, q="_/_/")) == []
    assert subjects(search(client, actor="ben", until=5000)) == ["192.0.2.9", "v1"]
    assert subjects(search(client, since=2000, until=3000)) == ["v1"]
    assert subjects(search(client, site="Lab")) == ["Gi1/0/1"]
    assert subjects(search(client, kind="viewed")) == ["v1"]
    assert subjects(search(client, kind="refused")) == ["192.0.2.9"]
    assert search(client, kind="automations")["entries"] == []
    for bad in ({"kind": "nope"}, {"since": -1}, {"before": 2**63}, {"limit": 0}):
        assert client.get("/audit/search", params=bad).status_code == 422
    options = client.get("/audit/options").json()
    assert options["actors"] == ["admin", "ana", "ben"]
    assert options["sites"] == ["Harbor", "Lab"]


def test_device_name_finds_rows_that_hold_its_id(client):
    from test_workflows import enroll

    login(client)
    uid = enroll(client)
    with db.engine.connect() as c:
        name = db.run(c, "SELECT name FROM devices WHERE id=:i", i=uid).scalar()
    client.post(f"/devices/{uid}/edit", json={"name": "core-9", "password": "s3cret-x"})
    assert name != "core-9"
    found = search(client, q="core-9")["entries"]
    assert {"enroll", "edit device"} <= {e["action"] for e in found}
    edit = next(e for e in found if e["action"] == "edit device")
    assert edit["device"] == "core-9"
    assert edit["detail"]["before"]["name"] == name
    assert edit["detail"]["after"] == {"name": "core-9", "password": "changed"}
    assert "s3cret-x" not in json.dumps(found)


def test_pages_neither_skip_nor_repeat(client):
    login(client)
    # Five rows share a second, across the end of a page.
    add(
        *[(100 + i // 5, "ana", "bulk", f"r{i:02}", "default", None) for i in range(20)]
    )
    seen, before = [], 0
    while True:
        page = search(client, q="bulk", limit=3, before=before)
        assert page["total"] == 20
        seen += subjects(page)
        before = page["next"]
        if not before:
            break
    assert sorted(seen) == [f"r{i:02}" for i in range(20)] and len(seen) == 20


def test_who_sees_what(client):
    login(client)
    client.post("/organizations", json={"id": "acme", "name": "Acme"})
    member(client, "ops")
    member(client, "noc", "read")
    add(
        (1000, "x", "edit site", "other organization", "acme", None),
        (1000, "x", "edit site", "ours", "default", None),
        (1000, "admin", "update single sign-on", "installation", None, None),
        (1000, "stranger", "login", "198.51.100.1", None, None),
        (1000, "ops", "login", "198.51.100.2", None, None),
        (1000, "ops", "change password", "198.51.100.3", None, None),
    )
    everything = subjects(search(client, until=2000))
    assert "other organization" not in everything
    assert {"ours", "installation", "198.51.100.1", "198.51.100.2"} <= set(everything)
    client.post("/logout")
    assert client.post(
        "/login", json={"username": "ops", "password": TEST_PASS}
    ).is_success
    # An organization administrator: their organization, and its people's sign-ins.
    assert set(subjects(search(client, until=2000))) == {"ours", "198.51.100.2"}
    assert "stranger" not in client.get("/audit/options").json()["actors"]
    export = client.post("/audit/export?until=2000").text
    assert "installation" not in export and "other organization" not in export
    client.post("/logout")
    login(client, "viewer")
    assert client.get("/audit/search").status_code == 403
    assert client.get("/audit/options").status_code == 403
    assert client.post("/audit/export").status_code == 403


def test_export_is_safe_and_recorded(client):
    login(client)
    add((1000, "=cmd()", "edit site", "+1", "default", "Harbor"))
    # Handing out the log needs the console's header, like any change.
    assert client.post("/audit/export", headers={"x-stratum": ""}).status_code == 403
    answer = client.post("/audit/export?site=Harbor")
    assert answer.headers["content-type"].startswith("text/csv")
    header, row = csv.reader(io.StringIO(answer.text))
    assert dict(zip(header, row))["Account"] == "'=cmd()"
    assert row[0] == "1970-01-01 00:16:40"
    entry = search(client, kind="viewed")["entries"][0]
    assert entry["subject"] == "1 rows"
    assert entry["detail"] == {"filters": {"site": "Harbor"}}


def test_every_action_has_a_sensible_category():
    for action, expected in {
        "login (cloudflare access)": "signin",
        "sso sign-in failed": "signin",
        "SNMP credential viewed": "viewed",
        "console opened configure": "console",
        "console access removed": "console",
        "trust certificate": "devices",
        "rotate connector certificate": "connectors",
        "assign full access": "people",
        "Okta group sync": "people",
        "create Okta account": "people",
        "edit site": "organizations",
        "Port change requested": "devices",
        "Automation run now": "automations",
        "update single sign-on": "settings",
        "Alert rule": "settings",
    }.items():
        assert audit_log.category(action) == expected, action


def test_single_sign_on_is_recorded(client, duo_keys):  # noqa: F811
    sign_in(client)
    add_site(client, "Lab", "lab")
    lab = {
        "group": "noc", "level": "site", "tenant": "default",
        "target": "Lab", "privilege": "read",
    }  # fmt: skip
    configure_duo(client, duo_keys[1], [lab, {"group": "boss", "level": "platform"}])
    rows = audit_rows(client, "update single sign-on")
    after = json.loads(rows[-1]["detail"])["after"]
    assert "boss → platform administrator (full)" in after["Duo: groups"]
    assert "noc → default site Lab (read)" in after["Duo: groups"]

    def enter(*groups):
        client.post("/logout")
        client.cookies.clear()
        page, _, _ = duo_sign_in(client, duo_keys, groups=groups)
        return client.get(finish_url(page), follow_redirects=False)

    who = "alex@example.net"
    assert enter("noc").status_code == 303
    logins = [r for r in audit_rows(client, "login") if r["actor"] == who]
    assert json.loads(logins[0]["detail"]) == {"method": "Duo"}
    created = json.loads(audit_rows(client, "create Duo account")[0]["detail"])
    assert any("Lab" in json.dumps(v) for v in created["after"].values())
    # The same groups change nothing, so nothing is written.
    enter("noc")
    assert audit_rows(client, "Duo group sync") == []
    # More access through a group is a change someone will look for.
    enter("noc", "boss")
    detail = json.loads(audit_rows(client, "Duo group sync")[0]["detail"])
    assert detail["before"]["platform administrator"] is False
    assert detail["after"]["platform administrator"] is True
    assert enter("strangers").status_code == 400
    reason = json.loads(audit_rows(client, "sso sign-in failed")[0]["detail"])["reason"]
    assert "none of your groups" in reason


def test_kept_for_years(client):
    import history

    login(client)
    t = db.now()
    limit = history.KINDS["audit"].compact * 86400
    add(
        (t - limit - 9999, "a", "edit site", "old", "default", None),
        (t - limit + 9999, "a", "edit site", "kept", "default", None),
    )
    history.prune(t)
    assert subjects(search(client, q="edit site")) == ["kept"]
