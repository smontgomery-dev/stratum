import json

import pytest

import db
import setup_guide
from db import now, run

PASSWORD = "only-for-testing"


def sign_in(client, name="admin"):
    client.cookies.clear()
    assert (
        client.post("/login", json={"username": name, "password": PASSWORD}).status_code
        == 200
    )


def steps(client, **headers):
    result = client.get("/setup-guide", headers=headers)
    assert result.status_code == 200, result.text
    return {s["id"]: s for s in result.json()["steps"]}


def done(client):
    return {k for k, s in steps(client).items() if s["done"]}


def execute(sql, **params):
    with db.engine.begin() as c:
        run(c, sql, **params)


def device(name="edge", tenant="default"):
    execute(
        """INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret,latest)
        VALUES(:n,:t,'local','HQ',:n,'192.0.2.9','eos','x','{}')""",
        n=name,
        t=tenant,
    )


def test_steps_follow_the_organization(client):
    sign_in(client)
    assert tuple(steps(client)) == setup_guide.STEPS
    assert done(client) == {"people"}  # The viewer account of the fixture.
    execute("DELETE FROM memberships")
    assert done(client) == set()

    org = client.get("/inventory").json()["user"]["organizations"][0]
    saved = client.post(
        "/organizations/current",
        json={
            "name": org["name"],
            "collector": "local",
            "networks": "192.0.2.0/24",
        },
    )
    assert saved.status_code == 200, saved.text
    assert done(client) == {"networks"}
    assert client.get("/setup-guide").json()["networks"] == "192.0.2.0/24"

    assert client.post("/sites", json={"name": "HQ"}).status_code == 200
    assert done(client) == {"networks", "sites"}

    # A device counts once it answered a poll, not when it is only enrolled.
    device()
    assert "devices" not in done(client)
    execute(
        "INSERT INTO samples(device,stamp,payload,status) VALUES('edge',:t,'{}','error')",
        t=now(),
    )
    assert "devices" not in done(client)
    execute(
        "INSERT INTO samples(device,stamp,payload,status) VALUES('edge',:t,'{}','online')",
        t=now() + 1,
    )
    assert "devices" in done(client)

    execute("INSERT INTO backup_jobs(device,hours,due) VALUES('edge',0,0)")
    assert "backups" not in done(client)
    execute("UPDATE backup_jobs SET hours=24")
    execute(
        """INSERT INTO syslog_senders(receiver,source,tenant,site,first_seen,last_seen,count)
        VALUES('local','192.0.2.9','default','HQ',1,1,1)"""
    )
    execute("UPDATE users SET mfa_secret='x' WHERE name='admin'")
    execute("INSERT INTO users(name,digest,role) VALUES('second','x','admin')")
    assert {"backups", "logs", "account", "people"} <= done(client)


def test_email_alerts_need_a_mailbox_recipients_and_a_rule(client):
    sign_in(client)
    client.post("/sites", json={"name": "HQ"})

    def rule(*channels):
        body = {"site": "HQ", "kind": "device", "channels": list(channels)}
        assert client.post("/alerts", json=body).status_code == 200

    def parts():
        return client.get("/setup-guide").json()["alerts"]

    assert parts() == {"mailbox": False, "recipients": False, "rule": False}
    rule("email")
    assert parts()["rule"] and "alerts" not in done(client)
    execute(
        """INSERT INTO mail_settings(tenant,provider,sender,recipients,status,updated,actor)
        VALUES('default','smtp','a@example.test',:r,'failing',1,'admin')""",
        r=json.dumps(["b@example.test"]),
    )
    assert "alerts" not in done(client)
    execute("UPDATE mail_settings SET status='ready'")
    assert "alerts" in done(client)
    rule()
    assert "alerts" not in done(client)
    rule("webhook")
    assert "alerts" in done(client)


def test_skip_and_hide_are_kept_for_the_organization(client):
    sign_in(client)
    assert client.get("/inventory").json()["guide_hidden"] is False
    changed = client.post("/setup-guide", json={"step": "connector"})
    assert changed.status_code == 200
    assert steps(client)["connector"]["skipped"]
    client.post("/setup-guide", json={"step": "logs"})
    client.post("/setup-guide", json={"step": "connector", "skipped": False})
    client.post("/setup-guide", json={"hidden": True})
    found = steps(client)
    assert found["logs"]["skipped"] and not found["connector"]["skipped"]
    assert client.get("/setup-guide").json()["hidden"] is True
    assert client.get("/inventory").json()["guide_hidden"] is True
    # The steps monitoring depends on cannot be skipped.
    for step in set(setup_guide.STEPS) - setup_guide.OPTIONAL:
        assert client.post("/setup-guide", json={"step": step}).status_code == 422


@pytest.mark.parametrize("access", ["full", "none"])
def test_only_organization_administrators_see_their_own(client, access):
    sign_in(client)
    client.post("/sites", json={"name": "HQ"})
    client.post("/setup-guide", json={"step": "logs"})
    other = client.post(
        "/organizations", json={"name": "Other", "collector": "local", "networks": ""}
    ).json()["id"]
    assert steps(client, **{"X-Stratum-Organization": other})["people"]["done"] is False

    body = {"username": "olivia", "password": PASSWORD, "access": access}
    if access == "none":
        body["sites"] = [{"site": "HQ", "privilege": "full"}]
    created = client.post("/members", json=body)
    assert created.status_code == 200, created.text
    sign_in(client, "olivia")
    if access == "none":  # A site administrator does not set up the organization.
        assert client.get("/setup-guide").status_code == 403
        assert client.post("/setup-guide", json={"hidden": True}).status_code == 403
    else:
        found = steps(client)
        assert tuple(found) == setup_guide.STEPS and found["logs"]["skipped"]
    sign_in(client, "viewer")
    assert client.get("/setup-guide").status_code == 403
    assert client.post("/setup-guide", json={"hidden": True}).status_code == 403
