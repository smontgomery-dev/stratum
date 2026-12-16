from test_app import login
from test_backups import capture
from test_workflows import enroll


def test_compliance(client):
    login(client)
    uid = enroll(client)
    data = {"site": "sandbox", "templates": ["ntp", "lldp", "ssh"]}
    assert client.post("/compliance", json=data).is_success
    assert (
        client.get("/compliance").json()["devices"][0]["checks"]["ntp"] == "Unavailable"
    )
    capture(client, uid, "ntp server private.lab\nno lldp run\ntransport input ssh")
    report = client.get("/compliance")
    assert "private.lab" not in report.text
    assert report.json()["devices"][0]["checks"] == {
        "ntp": "Pass",
        "ssh": "Pass",
        "lldp": "Fail",
    }
    login(client, "viewer")
    assert client.post("/compliance", json=data).status_code == 403
