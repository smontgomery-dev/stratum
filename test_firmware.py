from test_app import login
from test_workflows import enroll


def test_targets(client):
    login(client)
    enroll(client)
    for v, status in (("", "No target"), ("17.13", "Mismatch"), ("17.12", "Compliant")):
        assert client.post(
            "/firmware", json={"platform": "iosxe", "version": v}
        ).is_success
        d = client.get("/firmware").json()["devices"][0]
        assert d["status"] == status and d["model"] == "C9300"
    login(client, "viewer")
    assert client.get("/firmware").is_success
    assert (
        client.post(
            "/firmware", json={"platform": "iosxe", "version": "17.15"}
        ).status_code
        == 403
    )
