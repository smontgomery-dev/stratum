import db
import poll
from test_app import device, login


def enroll(client, platform="iosxe", name="lab", address="192.0.2.20"):
    uid = client.post(
        "/devices", json=dict(device, platform=platform, name=name, address=address)
    ).json()["id"]
    d = poll.claim()
    assert d["id"] == uid
    poll.record(
        d,
        {
            "status": "online",
            "release": "17.12",
            "model": "C9300",
            "ports": [
                {"port": "Gi1", "speed": "1G", "vlan": "10"},
                {"port": "Gi2", "vlan": "trunk"},
            ],
        },
    )
    return uid


def test_guard(client):
    login(client)
    a = enroll(client)
    b = enroll(client, name="other", address="192.0.2.21")

    def send(k, fields, members, **kw):
        return client.post(
            "/change-plans",
            json=dict(site="sandbox", kind=k, fields=fields, members=members, **kw),
        )

    fields = {"vlan": "125", "svi": "192.0.2.1/24", "gateway": a}
    plan = send("vlan", fields, {}).json()
    assert len(plan["devices"]) == 2 and "Gi2" in plan["devices"][0]["after"]
    assert (
        send("vlan", fields, {}, approve=plan["digest"]).json()["state"] == "rehearsed"
    )
    assert (
        send("vlan", dict(fields, vlan="200"), {}, approve=plan["digest"]).status_code
        == 409
    )
    assert send("lacp", {"channel": "1"}, {a: ["Gi1"], b: ["Gi1"]}).is_success
    assert (
        send(
            "profile", {"vlan": "1", "mode": "Access", "fast": "Enable"}, {a: ["Gi2"]}
        ).status_code
        == 422
    )
    assert send("neighbors", {"protocols": "LLDP"}, {a: []}).is_success
    assert send("firmware", {"version": "17.13", "batch": "1"}, {a: []}).is_success
    assert len(client.get("/change-plans").json()) == 1
    with db.engine.begin() as c:
        assert "Gi2" not in db.run(c, "SELECT plan FROM change_plans").scalar()
    login(client, "viewer")
    assert send("vlan", fields, {}, approve=plan["digest"]).status_code == 403


def test_wireless_and_site_onboarding(client):
    login(client)
    uid = enroll(client, "c9800")
    request = {
        "kind": "wireless",
        "site": "sandbox",
        "members": {uid: []},
        "fields": {"ssid": "Fixture", "group": "North", "vlan": "123"},
    }
    plan = client.post("/change-plans", json=request).json()
    assert plan["devices"][0]["after"] == "SSID Fixture → VLAN 123 · AP group North"
    assert client.post(
        "/organizations/current", json={"name": "Main", "networks": "192.0.2.0/24"}
    ).is_success
    site = {
        "kind": "bootstrap",
        "site": "Branch",
        "fields": {"networks": "192.0.2.128/25", "location": "Lab"},
    }
    plan = client.post("/change-plans", json=site).json()
    assert not any(
        s["name"] == "Branch" for s in client.get("/inventory").json()["sites"]
    )
    assert (
        client.post("/change-plans", json=dict(site, approve=plan["digest"])).json()[
            "state"
        ]
        == "created"
    )
    assert any(s["name"] == "Branch" for s in client.get("/inventory").json()["sites"])
    assert client.post("/change-plans", json=site).status_code == 422
