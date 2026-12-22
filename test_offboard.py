"""Offboarding and replacing switches, and uninstalling site connectors. Synthetic data only."""

import asyncio
import json

import pytest

from test_app import device, login

PORTS = [
    {"port": "GigabitEthernet1/0/1", "state": "connected", "description": "AP lobby"},
    {"port": "GigabitEthernet1/0/2", "state": "notconnect", "description": None},
    {
        "port": "TenGigabitEthernet1/1/1",
        "state": "connected",
        "description": 'core "uplink"',
    },
]
LATEST = {
    "status": "online",
    "model": "C9300-48P",
    "serial": "FOC0000SIM",
    "release": "17.12.1",
    "hostname": "lab",
    "stamp": 1,
    "ports": PORTS,
}
CONFIG = "hostname lab\ninterface GigabitEthernet1/0/1\n description AP lobby\n"


def enroll(client, **extra):
    login(client)
    body = dict(device, platform="iosxe", **extra)
    r = client.post("/devices", json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def seed(uid, site=device["site"]):
    """Give a device the history offboarding must archive or delete."""
    import db

    with db.engine.begin() as c:
        db.run(
            c, "UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(LATEST), i=uid
        )
        db.run(c, "INSERT INTO samples(device,stamp,payload) VALUES(:i,1,'{}')", i=uid)
        db.run(
            c,
            "INSERT INTO config_versions VALUES('v1',:i,10,'d1',:e,'17.12.1')",
            i=uid,
            e=db.vault().encrypt(CONFIG.encode()).decode(),
        )
        db.run(
            c,
            "INSERT INTO version_sites VALUES('v1','default',:s,1)",
            s=site,
        )
        db.run(c, "INSERT INTO backup_jobs(device,hours,due) VALUES(:i,24,0)", i=uid)
        db.run(
            c,
            """INSERT INTO issues(id,device,kind,subject,severity,source,opened,seen)
            VALUES('is1',:i,'link_down','Te1/1/1','critical','poll',5,6)""",
            i=uid,
        )
        db.run(
            c,
            """INSERT INTO syslog_messages(id,tenant,site,device,stamp,source,severity,kind,message,transport,via)
            VALUES('m1','default',:s,:i,7,'192.0.2.20',3,'link_down','Interface down','udp','branch')""",
            s=site,
            i=uid,
        )
        db.run(
            c,
            """INSERT INTO alert_rules VALUES('default',:s,'port','["email"]',:snap,0)""",
            s=site,
            snap=json.dumps({uid + "/Gi1/0/1": False, "other/Gi1": True}),
        )


def counts(uid):
    import db

    with db.engine.connect() as c:
        return {
            t: db.run(c, f"SELECT COUNT(*) FROM {t} WHERE device=:i", i=uid).scalar()
            for t in (
                "samples",
                "config_versions",
                "issues",
                "syslog_messages",
                "backup_jobs",
            )
        }


# ---------------------------------------------------------------- configuration


@pytest.mark.parametrize(
    "platform",
    ["iosxe", "ios", "nxos", "eos", "junos", "os10", "aoscx", "aoss", "sonic"],
)
def test_undo_lines(platform):
    import offboard

    lines, notes = offboard.undo(
        platform, ["192.0.2.5", "192.0.2.6"], vrf="mgmt", api_off=True
    )
    text = "\n".join(lines)
    assert lines and notes
    assert "stratum" in text.lower()
    if platform not in ("aoscx",):
        assert "192.0.2.5" in text and "192.0.2.6" in text
    assert "<AUTH-SECRET>" not in text and "<PRIV-SECRET>" not in text
    # Undo only removes; it never adds a host or a user.
    assert not any(
        line.startswith(("snmp-server host", "logging host", "set ")) for line in lines
    )


def test_undo_controller_and_no_collector():
    import offboard

    assert offboard.undo("unifi", ["192.0.2.5"])[0] == []
    lines, notes = offboard.undo("nxos", [])
    assert "no snmp-server user stratum" in lines
    assert any("No connector address" in n for n in notes)


def test_port_descriptions():
    import offboard

    rename = [{"old": "GigabitEthernet1/0/", "new": "GigabitEthernet2/0/"}]
    lines = offboard.descriptions("iosxe", PORTS, rename)
    assert lines[:2] == ["interface GigabitEthernet2/0/1", " description AP lobby"]
    # Quotes are stripped; ports without a description are skipped.
    assert " description core  uplink" in lines
    assert not any("1/0/2" in line for line in lines)
    assert offboard.descriptions(
        "junos", [{"port": "ge-0/0/1", "description": "cam"}]
    ) == ['set interfaces ge-0/0/1 description "cam"']
    assert (
        offboard.descriptions(
            "iosxe", [{"port": "Gi1\nhostname x", "description": "y"}]
        )
        == []
    )


# ---------------------------------------------------------------- offboard


def test_offboard_archive(client):
    uid = enroll(client)
    seed(uid)
    plan = client.get(f"/devices/{uid}/offboard?vrf=mgmt&api=off")
    assert plan.status_code == 200, plan.text
    body = plan.json()
    assert body["counts"]["backups"] == 1 and body["counts"]["issues_open"] == 1
    assert "no restconf" in body["config"] and body["device"]["serial"] == "FOC0000SIM"
    assert "fixture-secret" not in plan.text
    assert client.get(f"/devices/{uid}/offboard?vrf=bad%20vrf").status_code == 422

    login(client, "viewer")
    assert client.get(f"/devices/{uid}/offboard").status_code == 403
    assert (
        client.post(f"/devices/{uid}/offboard", json={"confirm": "lab"}).status_code
        == 403
    )
    login(client)
    assert (
        client.post(f"/devices/{uid}/offboard", json={"confirm": "LAB"}).status_code
        == 422
    )
    done = client.post(f"/devices/{uid}/offboard", json={"confirm": "lab"})
    assert done.status_code == 200, done.text
    archive = done.json()["archive"]
    assert archive
    assert all(v == 0 for v in counts(uid).values())
    assert uid not in client.get("/inventory").text

    import db

    with db.engine.connect() as c:
        snap = db.run(c, "SELECT snapshot FROM alert_rules").scalar()
        stored = db.run(c, "SELECT encrypted FROM device_archives").scalar()
    assert json.loads(snap) == {"other/Gi1": True}
    # Archives are encrypted at rest and never hold the switch credentials.
    assert "hostname lab" not in stored
    assert "fixture-secret" not in db.vault().decrypt(stored.encode()).decode()

    listed = client.get("/archives").json()
    assert listed[0]["reason"] == "offboarded" and listed[0]["summary"]["versions"] == 1
    opened = client.get(f"/archives/{archive}").json()
    assert opened["latest"]["serial"] == "FOC0000SIM"
    assert opened["issues"][0]["kind"] == "link_down"
    assert opened["messages"][0]["message"] == "Interface down"
    assert "config" not in opened["versions"][0]
    assert (
        client.get(f"/archives/{archive}/versions/v1").json()["config"]
        == CONFIG.strip()
    )
    login(client, "viewer")
    assert client.get("/archives").status_code == 403
    login(client)
    audit = client.get("/audit").text
    assert (
        "offboard device (archived)" in audit
        and "Read archived config version" in audit
    )
    # The name and address can be used again at once.
    assert (
        client.post("/devices", json=dict(device, platform="iosxe")).status_code == 201
    )
    assert client.post(f"/archives/{archive}/delete", json={}).is_success
    assert client.get("/archives").json() == []


def test_offboard_delete_and_busy(client):
    import db

    uid = enroll(client)
    seed(uid)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET until_at=:t WHERE id=:i", t=db.now() + 60, i=uid)
    busy = client.post(f"/devices/{uid}/offboard", json={"confirm": "lab"})
    assert busy.status_code == 409
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET until_at=0 WHERE id=:i", i=uid)
    r = client.post(
        f"/devices/{uid}/offboard", json={"confirm": "lab", "history": "delete"}
    )
    assert r.status_code == 200 and r.json()["archive"] is None
    assert all(v == 0 for v in counts(uid).values())
    assert client.get("/archives").json() == []
    assert (
        client.post(f"/devices/{uid}/offboard", json={"confirm": "lab"}).status_code
        == 404
    )


def test_offboard_rotates_site_snmp(client):
    import db
    import syslog_intake

    uid = enroll(client)
    with db.engine.begin() as c:
        before = syslog_intake.ensure_snmp(c, "default", device["site"])
    r = client.post(
        f"/devices/{uid}/offboard", json={"confirm": "lab", "snmp": "rotate"}
    )
    assert r.json()["snmp_rotated"] is True
    with db.engine.begin() as c:
        after = syslog_intake.ensure_snmp(c, "default", device["site"])
    assert after["auth_password"] != before["auth_password"]
    assert after["username"] == "stratum"


def test_offboard_scope(client):
    uid = enroll(client)
    # A UniFi member is offboarded with its console, never alone.
    import db

    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector,parent,member)
            SELECT 'member1','ap-1','192.0.2.99',site,secret,tenant,'unifi-device',collector,id,'m1'
            FROM devices WHERE id=:i""",
            i=uid,
        )
    assert client.get("/devices/member1/offboard").status_code == 409
    assert client.get("/devices/missing/offboard").status_code == 404
    assert client.post(f"/devices/{uid}/offboard", json={"confirm": "lab"}).is_success
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT 1 FROM devices").first()


# ---------------------------------------------------------------- replace


def test_replace_hardware(client):
    import db

    uid = enroll(client)
    seed(uid)
    body = {
        "address": "192.0.2.30",
        "username": "monitor2",
        "password": "new-secret",
        "rename": [{"old": "GigabitEthernet1/0/", "new": "GigabitEthernet2/0/"}],
        "confirm": "lab",
    }
    r = client.post(f"/devices/{uid}/replace", json=body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["address"] == "192.0.2.30" and out["platform"] == "iosxe"
    assert "interface GigabitEthernet2/0/1" in out["restore"]
    assert out["backup"]["id"] == "v1"
    with db.engine.connect() as c:
        row = db.run(c, "SELECT * FROM devices WHERE id=:i", i=uid).mappings().one()
        open_issues = db.run(
            c, "SELECT COUNT(*) FROM issues WHERE device=:i AND closed IS NULL", i=uid
        ).scalar()
        due = db.run(c, "SELECT due FROM backup_jobs WHERE device=:i", i=uid).scalar()
    assert row["name"] == "lab" and row["address"] == "192.0.2.30"
    assert row["latest"] is None and row["due"] == 0
    assert json.loads(db.vault().decrypt(row["secret"].encode())) == [
        "monitor2",
        "new-secret",
    ]
    assert open_issues == 0 and due > 0
    # History stays with the record: backups and closed issues.
    c = counts(uid)
    assert c["config_versions"] == 1 and c["issues"] == 1
    archive = client.get("/archives").json()[0]
    assert (
        archive["reason"] == "replaced" and archive["summary"]["serial"] == "FOC0000SIM"
    )
    assert archive["summary"]["replaced_by"] == "192.0.2.30"
    assert client.get(f"/archives/{archive['id']}").json()["restore"] == out["restore"]
    assert "new-secret" not in client.get("/audit").text


def test_replace_validation_and_existing(client):
    uid = enroll(client)
    seed(uid)
    base = {"username": "u", "password": "p", "confirm": "lab"}
    assert client.post(f"/devices/{uid}/replace", json=base).status_code == 422
    assert (
        client.post(
            f"/devices/{uid}/replace", json=dict(base, address="198.51.100.1")
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/devices/{uid}/replace",
            json=dict(base, address="192.0.2.30", platform="unifi"),
        ).status_code
        == 422
    )
    # A new unit already added (for example adopted from discovery) is merged in.
    new = client.post(
        "/devices",
        json=dict(device, name="lab-new", address="192.0.2.31", platform="eos"),
    ).json()["id"]
    assert (
        client.post(
            f"/devices/{uid}/replace", json=dict(base, address="192.0.2.31")
        ).status_code
        == 409
    )
    r = client.post(f"/devices/{uid}/replace", json={"device": new, "confirm": "lab"})
    assert r.status_code == 200, r.text
    assert r.json()["platform"] == "eos" and r.json()["address"] == "192.0.2.31"
    inventory = client.get("/inventory").text
    assert "lab-new" not in inventory and "192.0.2.31" in inventory
    assert counts(uid)["config_versions"] == 1


# ---------------------------------------------------------------- connectors


def pair(client, name="branch-1"):
    import connectors

    r = client.post("/connectors", json={"name": name, "site": device["site"]})
    assert r.is_success, r.text
    return connectors.authenticate("cert-" + name, r.json()["code"])


def prepare_site(client):
    login(client)
    assert client.post(
        "/organizations/current", json={"name": "Main", "networks": "192.0.2.0/24"}
    ).is_success
    assert client.post(
        "/sites", json={"name": device["site"], "networks": "192.0.2.0/25"}
    ).is_success
    assert client.post("/devices", json=device).is_success


def test_connector_uninstall(client):
    import connector_hub as hub

    prepare_site(client)
    a, b = pair(client), pair(client, "branch-2")
    status = "/connectors?site=" + device["site"]
    ids = {c["name"]: c["id"] for c in client.get(status).json()["connectors"]}
    login(client, "viewer")
    assert (
        client.post(f"/connectors/{ids['branch-1']}/uninstall", json={}).status_code
        == 403
    )
    login(client)
    assert client.post(f"/connectors/{ids['branch-1']}/uninstall", json={}).is_success
    entry = next(
        c for c in client.get(status).json()["connectors"] if c["name"] == "branch-1"
    )
    assert entry["uninstall"] == "waiting"
    # It is told to uninstall and claims no new work; the other connector polls.
    reply = hub.exchange(a, {"poll": None, "check": None})
    assert reply.get("uninstall") is True and "poll" not in reply
    assert "poll" in hub.exchange(b, {"poll": None, "check": None})
    # Confirmation revokes it at once.
    assert hub.exchange(a, {"poll": None, "check": None, "uninstall": "done"}) == {
        "uninstalled": True
    }
    with pytest.raises(PermissionError):
        hub.exchange(a, {"poll": None, "check": None})
    view = client.get(status).json()
    assert [c["name"] for c in view["connectors"]] == ["branch-2"]
    assert view["uninstalled"][0]["name"] == "branch-1"
    assert "connector uninstalled" in client.get("/audit").text


def test_connector_forget(client):
    import connector_hub as hub

    prepare_site(client)
    a = pair(client)
    status = "/connectors?site=" + device["site"]
    uid = client.get(status).json()["connectors"][0]["id"]
    # "done" without a request does nothing.
    assert hub.exchange(a, {"poll": None, "check": None, "uninstall": "done"}) != {
        "uninstalled": True
    }
    assert client.post(f"/connectors/{uid}/forget", json={}).is_success
    with pytest.raises(PermissionError):
        hub.exchange(a, {"poll": None, "check": None})
    assert client.get(status).json()["connectors"] == []
    assert client.post(f"/connectors/{uid}/forget", json={}).status_code == 404
    assert client.post(f"/connectors/{uid}/uninstall", json={}).status_code == 404
    # The site can go back to the local polling worker.
    assert client.post("/connectors/local", json={"name": device["site"]}).is_success


def test_connector_side_uninstall(tmp_path):
    """The connector confirms, marks its state, removes its pairing and stays stopped."""
    import connector

    class Runtime:
        kind = "native"
        state = tmp_path / "state"

        def healthy(self):
            self.ok = True

    runtime = Runtime()
    folder = tmp_path / "site"
    folder.mkdir()
    for name in ("key.pem", "cert.pem", "ca.pem"):
        (folder / name).write_text("x")
    connector.decommission(folder, runtime)
    assert connector.marker(folder, runtime).exists()
    assert sorted(p.name for p in folder.iterdir()) == ["ca.pem"]
    states = []
    # A restarted install sees the marker and never connects.
    asyncio.run(
        connector.run("hub.example", folder, notify=states.append, runtime=runtime)
    )
    assert states == ["uninstalled"]


def test_connector_channel_uninstall(tmp_path, monkeypatch):
    """Through the real channel loop: hold, confirm, then decommission and stop."""
    from contextlib import asynccontextmanager

    import connector

    sent = []

    class Link:
        def __init__(self):
            self.replies = ["paired", json.dumps({"uninstall": True})]

        async def send(self, text):
            sent.append(text)
            if text.startswith("{"):
                message = json.loads(text)
                if message.get("uninstall") == "done":
                    self.replies.append(json.dumps({"uninstalled": True}))
                elif len(self.replies) == 0:
                    self.replies.append("{}")

        async def recv(self):
            return self.replies.pop(0)

    @asynccontextmanager
    async def outbound(*_args, **_kw):
        yield Link()

    monkeypatch.setattr(connector, "outbound", outbound)
    monkeypatch.setattr(connector, "context_for", lambda folder: None)
    monkeypatch.setattr(connector, "PERIOD", 0)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setenv("CONNECTOR_INTAKE", "")

    class Runtime:
        kind = "native"
        state = tmp_path / "state"
        mode = "current"
        healthy_called = False

        def describe(self):
            return {"code": "x"}

        def healthy(self):
            Runtime.healthy_called = True

        def stage(self, offer):
            return False

    folder = tmp_path / "site"
    folder.mkdir()
    (folder / "key.pem").write_text("x")
    states = []
    asyncio.run(
        asyncio.wait_for(
            connector.run(
                "hub.example", folder, notify=states.append, runtime=Runtime()
            ),
            5,
        )
    )
    messages = [json.loads(m) for m in sent if m.startswith("{")]
    assert "uninstall" not in messages[0]
    assert messages[-1]["uninstall"] == "done" and messages[-1]["hold"] is True
    assert states[-1] == "uninstalled" and "uninstalling" in states
    assert not (folder / "key.pem").exists() and Runtime.healthy_called
