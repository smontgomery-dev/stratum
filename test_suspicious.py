"""Suspicious clients (Security tab). Synthetic samples and isolated databases only."""

import json

import pytest

import suspicious
from test_app import device, login
from test_issues import Clock, poll_with, sample
from test_recommendations import CONNECTION, FakeAI


@pytest.fixture
def switch(client):
    login(client)
    return client.post("/devices", json=dict(device, platform="iosxe")).json()["id"]


@pytest.fixture
def clock(monkeypatch):
    clock = Clock(monkeypatch)
    monkeypatch.setattr(suspicious, "now", lambda: clock.t)
    return clock


def entry(port, mac, ip=None, name=None, vlan=10):
    return {"port": port, "mac": mac, "vlan": vlan, "ip": ip, "name": name}


def found(client, **params):
    data = client.get("/suspicious", params=params).json()
    return {(f["rule"], f["port"]): f for f in data["findings"]}, data


def test_replugs_on_access_ports_only(client, switch, clock):
    poll_with(switch, sample())
    # Five unplugs on a desk port, and five on the uplink to core-1.
    for _ in range(5):
        for state in ("notconnect", "connected"):
            clock.t += 120
            poll_with(switch, sample({"Gi1/0/1": state, "Te1/1/1": state}))
    rules, data = found(client)
    replug = rules["port_replug", "Gi1/0/1"]
    assert replug["severity"] == "low" and replug["count"] == 5
    assert replug["device_name"] == "lab"
    assert {"label": "Unplugged in 24 hours", "value": 5} in replug["evidence"]
    assert ("port_replug", "Te1/1/1") not in rules  # infrastructure, not a desk
    assert data["watched"] == {"switches": 1, "access_ports": 2}
    # A day later the 24-hour count is empty again.
    clock.t += 86400 + 60
    poll_with(switch, sample())
    rules, _ = found(client)
    assert ("port_replug", "Gi1/0/1") not in rules


def test_mac_table_signals(client, switch, clock):
    learned = [
        # Nine devices behind one desk port: an unmanaged switch.
        *[entry("Gi1/0/2", f"00:1b:21:00:00:{i:02x}") for i in range(9)],
        # A cloned MAC on two desk ports.
        entry("Gi1/0/1", "00:1b:21:aa:bb:cc", "10.0.10.5", "pc-5"),
        entry("Gi1/0/2", "00:1b:21:aa:bb:cc"),
        # Two MACs answering for one address (ARP spoofing or a conflict).
        entry("Gi1/0/1", "00:1b:21:00:00:01", "10.0.10.9"),
        entry("Te1/1/1", "00:50:56:12:34:56", "10.0.10.9"),
        # The HSRP virtual MAC shares the gateway address on purpose.
        entry("Te1/1/1", "00:00:0c:07:ac:0a", "10.0.10.1"),
        entry("Te1/1/1", "00:1b:21:99:99:99", "10.0.10.1"),
        # A randomized MAC at a desk.
        entry("Gi1/0/1", "02:42:ac:11:00:02"),
    ]
    poll_with(switch, sample(_learned=learned))
    rules, data = found(client)
    many = rules["many_macs", "Gi1/0/2"]
    assert many["severity"] == "medium" and many["count"] == 10
    assert many["clients_total"] == 10 and len(many["clients"]) == 8
    clone = rules["mac_two_ports", "Gi1/0/1"]
    assert clone["severity"] == "high" and clone["macs"] == ["00:1b:21:aa:bb:cc"]
    spoof = next(f for f in data["findings"] if f["rule"] == "ip_two_macs")
    assert spoof["ips"] == ["10.0.10.9"] and len(spoof["macs"]) == 2
    assert not any(
        f["rule"] == "ip_two_macs" and "10.0.10.1" in f["ips"] for f in data["findings"]
    )
    random = rules["random_mac", "Gi1/0/1"]
    assert random["macs"] == ["02:42:ac:11:00:02"]
    # Two other signals on Gi1/0/1 lift the low finding to medium.
    assert random["signals_on_port"] >= 2 and random["severity"] == "medium"
    assert data["counts"]["high"] >= 2
    # Viewers see the finding but not full addresses.
    client.post("/logout")
    login(client, "viewer")
    rules, _ = found(client)
    masked = rules["mac_two_ports", "Gi1/0/1"]
    assert masked["macs"] == ["••:••:••:aa:bb:cc"]
    assert all(c["ip"] is None for c in masked["clients"])


def test_ip_phone_allowance_and_trunks(client, switch, clock):
    phone = {
        "port": "Gi1/0/1",
        "remote_name": "SEP001122",
        "remote_address": None,
        "remote_port": "Port 1",
        "protocol": "CDP",
        "platform": "Cisco IP Phone 8845",
        "capabilities": ["telephone", "bridge"],
    }
    result = sample(
        _learned=[entry("Gi1/0/1", f"00:1b:21:00:01:{i:02x}") for i in range(4)]
        + [entry("Te1/1/1", f"00:1b:21:00:02:{i:02x}") for i in range(40)]
    )
    result["neighbors"] = result["neighbors"] + [phone]
    poll_with(switch, result)
    rules, _ = found(client)
    assert ("many_macs", "Te1/1/1") not in rules
    # Four MACs with a phone counts as three. A fifth is one too many.
    assert ("many_macs", "Gi1/0/1") not in rules
    result["_learned"].append(entry("Gi1/0/1", "00:1b:21:00:01:09"))
    clock.t += 120
    poll_with(switch, result)
    rules, _ = found(client)
    assert rules["many_macs", "Gi1/0/1"]["severity"] == "low"


def test_issues_and_syslog_signals(client, switch, clock):
    import db
    import issues
    import syslog_intake

    poll_with(switch, sample())
    with db.engine.begin() as c:
        issues.port_event(
            c, switch, "Gi1/0/2", "err", clock.t, "syslog", reason="bpduguard"
        )
        issues.port_event(
            c, switch, "Gi1/0/1", "err", clock.t, "syslog", reason="link-flap"
        )
        issues.open_issue(
            c,
            switch,
            "mac_flap",
            "VLAN 10: Gi1/0/1 and Gi1/0/2",
            clock.t,
            "syslog",
            detail="MAC ••:••:••:aa:bb:cc",
        )
    # The new syslog kind for client security violations.
    for text, kind in (
        (
            (
                "%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by "
                "MAC address 0011.2233.4455 on port GigabitEthernet1/0/1."
            ),
            "client_security",
        ),
        (
            (
                "%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on "
                "untrusted port, message type: DHCPOFFER, MAC sa: 0011.2233.4466"
            ),
            "client_security",
        ),
        (
            (
                "%PM-4-ERR_DISABLE: psecure-violation error detected on Gi1/0/1, putting "
                "Gi1/0/1 in err-disable state"
            ),
            "err_disabled",
        ),
    ):
        msg = syslog_intake.classify(syslog_intake.Message(text=text, severity=4))
        assert msg.kind == kind, text
    first = syslog_intake.classify(
        syslog_intake.Message(
            text="%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, "
            "caused by MAC address 0011.2233.4455 on port GigabitEthernet1/0/1.",
            severity=2,
        )
    )
    assert first.subject == "Gi1/0/1"
    with db.engine.begin() as c:
        for i in range(6):
            db.run(
                c,
                """INSERT INTO syslog_messages(id,tenant,site,device,stamp,source,severity,kind,subject,
                message,transport,via) VALUES(:id,'default','sandbox',:d,:t,'192.0.2.20',2,
                'client_security','Gi1/0/1',:m,'udp','local')""",
                id=f"m{i}",
                d=switch,
                t=clock.t - i * 60,
                m=first.text,
            )
    rules, data = found(client)
    bpdu = rules["err_disabled_security", "Gi1/0/2"]
    assert bpdu["severity"] == "high"
    assert {"label": "Reason", "value": "bpduguard"} in bpdu["evidence"]
    assert (
        "err_disabled_security",
        "Gi1/0/1",
    ) not in rules  # link-flap is not security
    logs = rules["security_logs", "Gi1/0/1"]
    assert logs["severity"] == "high" and logs["count"] == 6
    assert logs["macs"] == ["00:11:22:33:44:55"]
    assert {"label": "Type", "value": "port security"} in logs["evidence"]
    assert any(f["rule"] == "mac_flap" for f in data["findings"])


def test_after_hours_needs_a_time_zone(client, switch, clock):
    # 1_800_000_000 is Fri 15 Jan 2027 08:00 UTC: 03:00 in New York.
    poll_with(switch, sample({"Gi1/0/1": "notconnect"}))
    clock.t += 60
    poll_with(switch, sample())
    rules, data = found(client)
    assert ("after_hours", "Gi1/0/1") not in rules and data["time_zone"] is False
    assert client.post(
        "/sites/sandbox/timezone", json={"timezone": "America/New_York"}
    ).is_success
    rules, data = found(client)
    night = rules["after_hours", "Gi1/0/1"]
    assert night["severity"] == "low" and data["time_zone"] is True
    assert "America/New_York" in night["evidence"][0]["value"]


def test_mark_expected_and_reset(client, switch, clock):
    poll_with(
        switch,
        sample(
            _learned=[entry("Gi1/0/2", f"00:1b:21:00:00:{i:02x}") for i in range(9)]
        ),
    )
    rules, data = found(client)
    fid = rules["many_macs", "Gi1/0/2"]["id"]
    assert data["counts"]["medium"] == 1
    assert client.post(
        "/suspicious/expected", json={"finding": fid, "note": "Lab hub"}
    ).is_success
    rules, data = found(client)
    assert rules["many_macs", "Gi1/0/2"]["expected"]["note"] == "Lab hub"
    assert data["counts"]["medium"] == 0 and data["expected"] == 1
    assert "marked expected" in client.get("/audit").text
    assert (
        client.post(
            "/suspicious/expected", json={"finding": "many_macs:nope"}
        ).status_code
        == 404
    )
    client.post("/logout")
    login(client, "viewer")
    assert (
        client.post("/suspicious/expected/reset", json={"finding": fid}).status_code
        == 403
    )
    client.post("/logout")
    login(client)
    assert client.post("/suspicious/expected/reset", json={"finding": fid}).is_success
    _, data = found(client)
    assert data["counts"]["medium"] == 1 and data["expected"] == 0


@pytest.fixture
def ai(monkeypatch):
    import httpx

    import ai_review

    fake = FakeAI()
    monkeypatch.setattr(ai_review, "TRANSPORT", httpx.MockTransport(fake))
    real = ai_review.threading.Thread

    def thread(target, args=(), **options):
        # The server's own pool also starts threads, always with a name.
        if "name" in options:
            return real(target=target, args=args, **options)
        return type("T", (), {"start": lambda self: target(*args)})()

    monkeypatch.setattr(ai_review.threading, "Thread", thread)
    return fake


def test_ai_review_of_suspicious_clients(client, switch, clock, ai):
    import ai_review

    poll_with(
        switch,
        sample(
            _learned=[
                entry("Gi1/0/2", f"00:1b:21:00:00:{i:02x}", name="kiosk")
                for i in range(9)
            ]
        ),
    )
    view = client.get("/suspicious/ai").json()
    assert view == {
        "connected": False,
        "model": None,
        "sites": {"sandbox": False},
        "reports": [],
    }
    client.post("/recommendations/ai/connection", json=CONNECTION)
    assert client.post("/suspicious/ai", json={"site": "sandbox"}).status_code == 409
    client.post("/recommendations/ai/sites", json={"site": "sandbox", "enabled": True})
    uid = client.post("/suspicious/ai", json={"site": "sandbox"}).json()["id"]
    request = json.loads(ai.requests[-1].read().decode())
    assert request["messages"][0]["content"] == suspicious.SYSTEM_PROMPT
    content = request["messages"][1]["content"]
    assert content.startswith("Review these suspicious clients.")
    assert "many_macs" in content and "kiosk" in content
    assert "fixture-secret" not in content and "test-ai-key" not in content
    report = client.get(f"/recommendations/ai/reviews/{uid}").json()
    assert report["state"] == "done" and report["kind"] == "clients"
    assert report["findings"] == 1
    listed = client.get("/suspicious/ai", params={"site": "sandbox"}).json()
    assert [r["id"] for r in listed["reports"]] == [uid] and listed["sites"]["sandbox"]
    # Site reviews and client reviews are listed apart; the site review sees a summary.
    assert client.get("/recommendations/ai/reviews").json()["reports"] == []
    site = client.post("/recommendations/ai/reviews", json={"site": "sandbox"}).json()[
        "id"
    ]
    sent = json.loads(ai.requests[-1].read().decode())["messages"][1]["content"]
    assert '"suspicious_clients"' in sent and "Many MAC addresses" in sent
    assert [
        r["id"] for r in client.get("/recommendations/ai/reviews").json()["reports"]
    ] == [site]
    preview = client.get("/suspicious/ai/preview", params={"site": "sandbox"}).json()
    assert preview["system"] == suspicious.SYSTEM_PROMPT
    assert preview["data"]["findings"][0]["rule"] == "many_macs"
    assert "AI review of suspicious clients requested" in client.get("/audit").text
    # Viewers cannot run or read it.
    client.post("/logout")
    login(client, "viewer")
    assert client.post("/suspicious/ai", json={"site": "sandbox"}).status_code == 403
    assert client.get("/suspicious/ai").status_code == 403
    assert ai_review.KINDS["clients"]


def test_helpers():
    assert suspicious.mac_text("0011.2233.4455") == "00:11:22:33:44:55"
    assert suspicious.mac_text("nonsense") is None
    assert suspicious.local_admin("02:42:ac:11:00:02")
    assert not suspicious.local_admin("00:1b:21:00:00:01")
    assert not suspicious.local_admin("03:00:00:00:00:01")  # multicast
    assert suspicious.access_ports(
        {
            "ports": [
                {"port": "Po1", "state": "connected", "vlan": "10"},
                {"port": "Gi1/0/1", "state": "connected", "vlan": "trunk"},
                {"port": "Gi1/0/2", "state": "connected", "vlan": "10"},
            ]
        }
    ).keys() == {"Gi1/0/2"}


def test_same_address_range_at_two_sites_is_no_conflict(client, switch, clock):
    """Branch offices often use the same private range. One address with one MAC address at
    each site is two networks, not ARP spoofing, and a laptop carried from one site to the
    other is not a cloned MAC address."""
    other = client.post(
        "/devices",
        json=dict(
            device, name="branch", address="192.0.2.21", site="branch", platform="iosxe"
        ),
    ).json()["id"]

    def poll_with(uid, result):  # the one that is asked for, not the one that is due
        import db

        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=:t WHERE id<>:i", t=clock.t + 9999, i=uid)
        globals()["poll_with"](uid, result)

    poll_with(
        switch,
        sample(
            _learned=[
                entry("Gi1/0/1", "00:1b:21:00:00:01", "192.168.1.10", "pc-a"),
                entry("Gi1/0/2", "00:1b:21:77:77:77", "192.168.1.30", "laptop"),
            ]
        ),
    )
    poll_with(
        other,
        sample(
            _learned=[
                entry("Gi1/0/1", "00:1b:21:00:00:02", "192.168.1.10", "pc-b"),
                entry("Gi1/0/2", "00:1b:21:77:77:77", "192.168.1.31", "laptop"),
            ]
        ),
    )
    _, data = found(client)
    assert not [
        f for f in data["findings"] if f["rule"] in ("ip_two_macs", "mac_two_ports")
    ]
    # Within one site it still counts.
    poll_with(
        other,
        sample(
            _learned=[
                entry("Gi1/0/1", "00:1b:21:00:00:02", "192.168.1.10", "pc-b"),
                entry("Gi1/0/2", "00:1b:21:00:00:03", "192.168.1.10", "pc-c"),
            ]
        ),
    )
    _, data = found(client)
    spoof = [f for f in data["findings"] if f["rule"] == "ip_two_macs"]
    assert len(spoof) == 1 and spoof[0]["site"] == "branch"
    assert spoof[0]["macs"] == ["00:1b:21:00:00:02", "00:1b:21:00:00:03"]


def test_a_site_administrator_watches_a_listed_client_again(client, switch):
    """A client on a threat list has no switch. Its site is in the id of the finding."""
    import db

    finding = "threat_destination:sandbox:10.0.0.50"
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO suspicious_expected(tenant,finding,rule,device,note,actor,stamp)
            VALUES('default',:f,'threat_destination',NULL,NULL,'admin',1)""",
            f=finding,
        )
    someone = {"name": "pat", "role": "admin", "tenant": "default", "sites": None}
    with pytest.raises(Exception) as refused:
        suspicious.reset_expected(
            dict(someone, scope="elsewhere"), suspicious.Reset(finding=finding)
        )
    assert refused.value.status_code == 404
    assert suspicious.reset_expected(
        dict(someone, scope="sandbox"), suspicious.Reset(finding=finding)
    ) == {"ok": True}
    with db.engine.connect() as c:
        assert not db.run(c, "SELECT 1 FROM suspicious_expected").first()


def test_an_old_mark_counts_only_at_its_own_site(client, switch, clock):
    """Marks from before ids named the site have no site in their id. The switch stored
    with the mark says where it belongs."""
    import db

    other = client.post(
        "/devices",
        json=dict(
            device, name="branch", address="192.0.2.21", site="branch", platform="iosxe"
        ),
    ).json()["id"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:t WHERE id<>:i", t=clock.t + 9999, i=other)
    poll_with(
        other,
        sample(
            _learned=[
                entry("Gi1/0/1", "00:1b:21:00:00:02", "192.168.1.10", "pc-b"),
                entry("Gi1/0/2", "00:1b:21:00:00:03", "192.168.1.10", "pc-c"),
            ]
        ),
    )
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO suspicious_expected(tenant,finding,rule,device,note,actor,stamp)
            VALUES('default','ip_two_macs:192.168.1.10','ip_two_macs',:d,'Their printer','pat',1)""",
            d=switch,
        )

    def spoof():
        _, data = found(client)
        return next(f for f in data["findings"] if f["rule"] == "ip_two_macs")

    finding = spoof()
    assert finding["site"] == "branch" and not finding["expected"]
    reset = {"finding": finding["id"]}
    assert client.post("/suspicious/expected/reset", json=reset).status_code == 404
    with db.engine.begin() as c:
        db.run(c, "UPDATE suspicious_expected SET device=:d", d=other)
    assert spoof()["expected"]["note"] == "Their printer"
    assert client.post("/suspicious/expected/reset", json=reset).is_success
    assert not spoof()["expected"]
