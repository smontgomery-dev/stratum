import asyncio

import httpx

import backups
import config_reader
import config_restore
import db
import poll
from conftest import site_exchange
from test_app import login
from test_workflows import enroll


def capture(client, uid, value):
    base = f"/devices/{uid}/backups"
    assert client.post(base, json={"hours": 6, "immediate": True}).json()["queued"]
    d = poll.claim()
    assert d["backup"]
    poll.record(d, {"release": "17.12", "status": "online", "_config": value})
    return client.get(base).json()["versions"]


def test_acl_projection(client):
    login(client)
    uid = enroll(client)

    def url(vid):
        return f"/devices/{uid}/backups/{vid}/acls"

    first = capture(
        client,
        uid,
        "hostname unrelated\nip access-list EDGE\n 10 permit tcp any any eq 443\n 20 deny ip any any\ninterface Ethernet1/1\n description private\naccess-list 11 permit host 192.0.2.5",
    )[0]["id"]
    native = {
        "native": {
            "ip": {
                "Cisco-IOS-XE-acl:access-list": {
                    "extended": [
                        {
                            "name": "LAB",
                            "access-list-seq-rule": [
                                {"sequence": 15, "ace-rule": {"action": "deny"}}
                            ],
                        }
                    ]
                }
            }
        }
    }
    latest = capture(client, uid, "\n".join(config_reader.flatten(native)))[0]["id"]
    result = client.get(url(first))
    assert "private" not in result.text and "unrelated" not in result.text
    lists = result.json()["lists"]
    assert [(a["name"], a["family"], a["entries"]) for a in lists] == [
        ("EDGE", "ipv4", ["10 permit tcp any any eq 443", "20 deny ip any any"]),
        ("11", "ipv4", ["permit host 192.0.2.5"]),
    ]
    assert lists[0]["rules"][0]["text"] == "10 permit tcp any any eq 443"
    assert lists[1]["rules"][0]["text"] == "permit ip host 192.0.2.5 any"
    assert (
        "LAB" in client.get(url(latest)).text and "deny" in client.get(url(latest)).text
    )
    assert client.get(url("missing")).status_code == 404
    login(client, "viewer")
    assert client.get(url(first)).status_code == 403


def test_backup(client):
    login(client)
    uid = enroll(client)
    base = f"/devices/{uid}/backups"

    def get(req):
        assert str(req.url).endswith("native?content=config")
        return httpx.Response(
            200, json={"native": {"hostname": "lab", "password": "sensitive"}}
        )

    result = {"status": "online", "release": "17.12.2"}
    asyncio.run(
        config_reader.capture(
            "iosxe",
            "192.0.2.20",
            ["monitor", "fixture"],
            result,
            httpx.MockTransport(get),
        )
    )
    config = result["_config"]
    assert "sensitive" not in config and "hostname" in config
    assert len(capture(client, uid, config)) == 1
    versions = capture(client, uid, config)
    assert len(versions) == 1
    path = base + "/" + versions[0]["id"]
    assert client.get(path).json()["config"] == config
    with db.engine.connect() as c:
        for query in (
            "SELECT latest FROM devices",
            "SELECT encrypted FROM config_versions",
            "SELECT payload FROM samples",
        ):
            assert all("hostname" not in row[0] for row in db.run(c, query))
    login(client, "viewer")
    assert client.get(path).status_code == 403


def test_compare(client):
    login(client)
    uid = enroll(client)
    first = capture(client, uid, "a\nb")[0]["id"]
    last = next(v["id"] for v in capture(client, uid, "a\nc\nd") if v["id"] != first)
    path = f"/devices/{uid}/comparison?left={first}&right="
    rows = client.get(path + last).json()["rows"]
    assert rows[0][0] == "equal" and rows[1][2:] == ["b", 2, "c"] and rows[2][1] is None
    assert client.get(path + "missing").status_code == 404
    login(client, "viewer")
    assert client.get(path + last).status_code == 403


def test_moving_device_requires_new_capture(client):
    login(client)
    uid = enroll(client)
    history = f"/devices/{uid}/backups"
    first = capture(client, uid, "hostname old")[0]["id"]
    assert client.post(f"/devices/{uid}/site", json={"name": "other"}).is_success
    assert client.get(history).json() == {"schedule": {}, "versions": []}
    assert client.get(history + "/" + first).status_code == 404
    assert len(capture(client, uid, "hostname new")) == 1
    assert client.get(history + "/" + first).status_code == 404


# ------------------------------------------------------------ what leaves the device


def test_redaction():
    text = """hostname lab
ntp clock-period 36028797
username bob privilege 15 secret 9 $9$abcdef
enable secret 5 $1$abc$def
snmp-server community public RO
snmp-server host 192.0.2.9 version 2c hunter2
snmp-server user mon network-admin auth md5 0xabc priv 0xdef localizedkey
archive
 path ftp://saver:hunter2@192.0.2.8/cfg
crypto pki certificate chain SELF
 certificate self-signed 01
  30820330 30820218 A0030201 02020101 300D0609 2A864886
  0D010105 0500
router bgp 65000
 neighbor 192.0.2.1 password 7 0822455D0A16
 neighbor 192.0.2.1 remote-as 65001
interface Vlan10"""
    clean = config_reader.sanitize(text)
    for secret in (
        "hunter2",
        "bob",
        "$9$",
        "$1$",
        "public",
        "0xabc",
        "0822",
        "3082",
        "0500",
    ):
        assert secret not in clean, secret
    assert "clock-period" not in clean
    lines = clean.split("\n")
    assert "enable secret [redacted]" in lines
    assert "snmp-server host [redacted]" in lines
    assert " path ftp://[redacted]@192.0.2.8/cfg" in lines
    assert " neighbor 192.0.2.1 remote-as 65001" in lines
    # Stored versions are redacted again whenever they are read.
    assert config_reader.sanitize(clean) == clean
    # JSON keeps the setting, which names no value.
    row = '/native/enable/secret/secret = "$9$abc"'
    assert config_reader.sanitize(row) == "/native/enable/secret/secret = [redacted]"


def grab(platform, release, answer, account=("monitor", "fixture"), status="online"):
    result = {"status": status, "release": release}
    asyncio.run(
        config_reader.capture(
            platform, "192.0.2.20", list(account), result, httpx.MockTransport(answer)
        )
    )
    return result["_config"], result["_config_error"]


def test_failure_reasons(client):
    def reply(status, body=""):
        return lambda _: httpx.Response(status, text=body)

    def slow(_):
        raise httpx.ReadTimeout("secret detail")

    def eos(text):
        return lambda _: httpx.Response(200, json={"result": [{"output": text}]})

    assert grab("iosxe", "17.12.2", reply(401)) == (None, "denied")
    assert grab("iosxe", "17.12.2", reply(500)) == (None, "unreadable")
    assert grab("iosxe", "17.12.2", slow) == (None, "timeout")
    assert grab("iosxe", "12.2", reply(200)) == (None, "release")
    assert grab("iosxe", "17.12.2", reply(200), status="error") == (None, "offline")
    assert grab("eos", "4.30.5M", eos("% Invalid input")) == (None, "incomplete")
    huge = "hostname lab\n" + "x" * (config_reader.LIMIT + 1)
    assert grab("eos", "4.30.5M", eos(huge)) == (None, "too_large")


FORTIOS = """#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=api
#conf_file_ver=1887219023456
config system global
    set hostname "edge"
end
config system admin
    edit "admin"
        set password ENC SH2abcdef
    next
end
config vpn certificate local
    edit "Fortinet_CA"
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIabc
-----END ENCRYPTED PRIVATE KEY-----"
    next
end
config switch-controller managed-switch
    edit "S124EF0000000001"
    next
end
"""


def test_fortigate(client):
    release = "v7.6.1,build3457,241127 (GA.F)"
    asked = []

    def gate(request):
        asked.append((request.method, request.url.path, dict(request.url.params)))
        assert request.headers["authorization"] == "Bearer TOKEN"
        if request.method == "GET":
            return httpx.Response(405)
        return httpx.Response(200, text=FORTIOS)

    config, error = grab("fortigate", release, gate, ("mon", "a\nb\nTOKEN"))
    assert error is None
    assert 'set hostname "edge"' in config and "S124EF0000000001" in config
    assert not any(x in config for x in ("SH2", "MIIabc", "conf_file_ver"))
    path = "/api/v2/monitor/system/config/backup"
    assert asked == [
        ("GET", path, {"scope": "global"}),
        ("POST", path, {"scope": "global"}),
    ]
    # No token, a token without the rights, and an answer that is not a configuration.
    assert grab("fortigate", release, gate, ("mon", "a\nb")) == (None, "token")
    login_ = ("mon", "a\nb\nTOKEN")
    assert grab("fortigate", release, lambda _: httpx.Response(403), login_) == (
        None,
        "denied",
    )
    assert grab(
        "fortigate", release, lambda _: httpx.Response(200, text="<html>"), login_
    ) == (None, "incomplete")


# ------------------------------------------------------------ schedules and retries


def job(uid):
    with db.engine.connect() as c:
        return dict(
            db.run(c, "SELECT * FROM backup_jobs WHERE device=:i", i=uid)
            .mappings()
            .one()
        )


def again(uid, **values):
    """Let the device's next poll start now, with its backup due unless told otherwise."""
    values = {"due": 1, **values}
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0,until_at=0,lease=NULL WHERE id=:i", i=uid)
        sets = ",".join(f"{k}=:{k}" for k in values)
        db.run(c, f"UPDATE backup_jobs SET {sets} WHERE device=:i", i=uid, **values)
    d = poll.claim()
    assert d["id"] == uid
    return d


def test_failed_captures_retry_and_alert_once(client):
    login(client)
    uid = enroll(client)
    rule = {"site": "sandbox", "kind": "backup", "channels": ["webhook"]}
    assert client.post("/alerts", json=rule).is_success
    base = f"/devices/{uid}/backups"
    assert client.post(base, json={"hours": 168}).is_success
    waits = []
    for _ in range(5):
        d = again(uid)
        poll.record(d, {"status": "online", "_config": None, "_config_error": "denied"})
        waits.append(job(uid)["due"] - job(uid)["checked"])
    # A weekly backup that failed does not wait a week.
    assert waits == [300, 600, 1200, 2400, 4800]
    shown = client.get(base).json()["schedule"]
    assert shown["state"] == "failing" and "rights" in shown["why"]
    assert client.get("/backups").json()["devices"][0]["state"] == "failing"

    def told():
        return [e["message"] for e in client.get("/alerts").json()["events"]]

    assert len(told()) == 1 and "backup failing" in told()[0]
    poll.record(again(uid), {"status": "online", "_config": "hostname lab"})
    assert len(told()) == 2 and any("working again" in m for m in told())
    held = job(uid)
    assert held["fails"] == 0 and held["good"] and held["reason"] is None
    # A device that is down has its own alert.
    for _ in range(4):
        poll.record(again(uid), {"status": "error", "reason": "Timeout"})
    assert len(told()) == 2
    assert client.get(base).json()["schedule"]["state"] == "offline"


def test_one_capture_gives_up(client):
    login(client)
    uid = enroll(client)
    base = f"/devices/{uid}/backups"
    assert client.post(base, json={"immediate": True}).json()["queued"]
    for left in (True, True, False):
        poll.record(again(uid), {"status": "online", "_config": None})
        assert bool(job(uid)["due"]) is left
    assert job(uid)["hours"] == 0


def test_capture_asked_for_during_a_poll_is_not_lost(client):
    """A connector's poll that left without the backup flag must not count as a failure."""
    import connectors
    from test_config_save import ADDRESS
    from test_connectors import EMPTY, prepare

    pairing = prepare(client)
    identity = connectors.authenticate("cert1", pairing["code"])
    with db.engine.begin() as c:
        uid = db.run(c, "SELECT id FROM devices WHERE address=:a", a=ADDRESS).scalar()
        db.run(c, "UPDATE devices SET platform='iosxe' WHERE id=:i", i=uid)
    base = f"/devices/{uid}/backups"
    work = site_exchange(identity, EMPTY)["poll"]
    assert work["backup"] is False
    assert client.post(base, json={"immediate": True}).is_success

    def deliver(work, **extra):
        result = {"status": "online", **extra}
        site_exchange(
            identity, {"poll": {"id": work["id"], "result": result}, "check": None}
        )
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=0,until_at=0 WHERE id=:i", i=uid)

    deliver(work)
    assert client.get(base).json()["schedule"]["state"] == "waiting"
    work = site_exchange(identity, EMPTY)["poll"]
    assert work["backup"] is True
    # The reason is one of a fixed set; anything else a connector sends is dropped.
    deliver(work, _config=None, _config_error="<b>vendor text</b>")
    assert job(uid)["reason"] == "unreadable"
    with db.engine.begin() as c:
        db.run(c, "UPDATE backup_jobs SET due=1 WHERE device=:i", i=uid)
    deliver(site_exchange(identity, EMPTY)["poll"], _config="hostname edge")
    assert len(client.get(base).json()["versions"]) == 1


def test_site_schedule(client):
    login(client)
    first = enroll(client)
    assert client.post(
        "/backups/policy", json={"site": "sandbox", "hours": 24}
    ).is_success
    # A device that had no schedule, and one added later, both follow the site.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=first)
    d = poll.claim()
    assert d["backup"] and job(first)["hours"] == 24
    poll.record(d, {"status": "online", "_config": "hostname lab"})
    second = enroll(client, name="late", address="192.0.2.21")
    assert job(second)["hours"] == 24
    # A schedule of its own survives a change at the site, unless it is replaced.
    base = f"/devices/{second}/backups"
    assert client.post(base, json={"hours": 1}).is_success
    client.post("/backups/policy", json={"site": "", "hours": 12})
    assert (job(first)["hours"], job(second)["hours"]) == (12, 1)
    assert client.post(base, json={"follow": True}).is_success
    assert (job(second)["hours"], job(second)["own"]) == (12, 0)
    client.post(base, json={"hours": 0})
    assert job(second)["hours"] == 0 and job(second)["due"] == 0
    client.post(
        "/backups/policy", json={"site": "sandbox", "hours": 6, "replace": True}
    )
    assert job(second)["hours"] == 6
    client.post("/backups/policy", json={"site": "sandbox", "hours": 0})
    assert job(first)["due"] == 0
    seen = client.get("/backups").json()
    assert seen["policies"] == {"sandbox": 0} and len(seen["devices"]) == 2
    assert client.post(
        "/backups/devices", json={"devices": [first, second], "immediate": True}
    ).json() == {"queued": True, "devices": 2}
    missing = {"devices": [first, "missing"], "immediate": True}
    assert client.post("/backups/devices", json=missing).status_code == 404
    login(client, "viewer")
    assert client.get("/backups").status_code == 403
    body = {"site": "sandbox", "hours": 1}
    assert client.post("/backups/policy", json=body).status_code == 403


def test_platforms_without_backups_are_named(client):
    login(client)
    uid = enroll(client)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='asa' WHERE id=:i", i=uid)
    refused = client.post(f"/devices/{uid}/backups", json={"hours": 24})
    assert refused.status_code == 422 and "SNMP" in refused.json()["detail"]
    client.post("/backups/policy", json={"site": "sandbox", "hours": 24})
    seen = client.get("/backups").json()
    assert not seen["devices"] and "SNMP" in seen["without"][0]["why"]
    # Its poll does not start a backup that can only fail.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=uid)
    assert poll.claim()["backup"] is False


def test_change_message_brings_the_capture_forward(client):
    login(client)
    uid = enroll(client)
    capture(client, uid, "hostname lab")
    t = db.now()

    def after(**values):
        sets = ",".join(f"{k}=:{k}" for k in values)
        with db.engine.begin() as c:
            db.run(c, f"UPDATE backup_jobs SET {sets} WHERE device=:i", i=uid, **values)
            backups.changed(c, uid)
        return job(uid)["due"]

    assert abs(after(due=t + 9000, checked=t - 5000) - t - 60) <= 2
    # Never more often than every ten minutes, and never later than planned.
    assert after(due=t + 9000, checked=t - 100) == t + 500
    assert after(due=t + 5, checked=t - 5000) == t + 5
    assert after(due=0, checked=t - 5000, hours=0) == 0


# ------------------------------------------------------------ versions


def test_better_redaction_is_not_a_change(client):
    login(client)
    uid = enroll(client)
    capture(client, uid, "hostname lab\nenable secret 5 x\nntp server 192.0.2.1")
    # As an earlier release stored it.
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE config_versions SET digest='old',encrypted=:e",
            e=db.vault()
            .encrypt(b"hostname lab\n[redacted]\nntp server 192.0.2.1")
            .decode(),
        )
    same = capture(client, uid, "hostname lab\nenable secret 5 x\nntp server 192.0.2.1")
    assert len(same) == 1
    path = f"/devices/{uid}/backups/{same[0]['id']}"
    assert "enable secret [redacted]" in client.get(path).json()["config"]
    found = capture(
        client, uid, "hostname lab\nenable secret 5 x\nntp server 192.0.2.2"
    )
    assert [(v["added"], v["removed"]) for v in found] == [(1, 1), (None, None)]


def test_json_lists_compare_by_name():
    def config(*names):
        rows = [{"name": n, "mtu": 1500 + i} for i, n in enumerate(names, 1)]
        return "\n".join(config_reader.flatten({"interface": rows}))

    old, new = config("Gi2", "Gi3"), config("Gi1", "Gi2", "Gi3")
    new = new.replace("1503", "1502x").replace("1502\n", "1501\n")
    lines = backups.readable(old)
    assert lines[0] == "/interface[Gi2]/mtu = 1501"
    added, removed = backups.tally(old, new)
    # One new interface and one changed MTU, not every line after the first.
    assert (added, removed) == (3, 1)
    # The same name twice cannot name a position.
    twice = backups.readable(config("Gi1", "Gi1"))
    assert twice[0].startswith("/interface[0]")


def test_comparison_folds_unchanged_lines():
    a = [f"line {i}" for i in range(1000)]
    b = list(a)
    b[500] = "changed"
    rows = backups.difference(a, b, 3)
    assert [r[0] for r in rows] == ["skip", *["equal"] * 3, "replace"] + [
        "equal"
    ] * 3 + ["skip"]
    assert rows[0][1] + rows[-1][1] + 7 == 1000
    assert rows[3] == ["equal", 500, "line 499", 500, "line 499"]
    assert rows[5] == ["equal", 502, "line 501", 502, "line 501"]
    assert len(backups.difference(a, b)) == 1000
    assert backups.difference(a, a, 3) == [["skip", 1000]]


def test_notes_and_retention(client):
    login(client)
    uid = enroll(client)
    for i in range(14):
        capture(client, uid, f"hostname lab{i}")
    listed = client.get(f"/devices/{uid}/backups").json()["versions"]
    assert len(listed) == 14
    oldest = f"/devices/{uid}/backups/{listed[-1]['id']}/note"
    assert client.post(oldest, json={"note": " Before  move ", "kept": True}).is_success
    with db.engine.begin() as c:
        # Stored in the same second here; retention goes by age.
        for i, v in enumerate(listed):
            db.run(
                c,
                "UPDATE config_versions SET stamp=:t WHERE id=:v",
                t=100 - i,
                v=v["id"],
            )
        assert backups.prune(c, 1000) == 3
    left = client.get(f"/devices/{uid}/backups").json()["versions"]
    assert len(left) == 11
    assert left[-1]["note"] == "Before move" and left[-1]["kept"] is True
    assert (
        client.post(
            f"/devices/{uid}/backups/missing/note", json={"note": "x"}
        ).status_code
        == 404
    )


# ------------------------------------------------------------ restore plans


def test_restore_plan(client):
    login(client)
    uid = enroll(client)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='nxos' WHERE id=:i", i=uid)
    old = "hostname lab\nvlan 1,10,20\ninterface Ethernet1/1\n  description uplink\n  switchport trunk allowed vlan 10,20"
    new = old.replace("1,10,20", "1,10,30").replace("uplink", "spare")
    first = capture(client, uid, old)[0]["id"]
    capture(client, uid, new + "\nsnmp-server community public")
    r = client.get(f"/devices/{uid}/backups/{first}/restore").json()
    assert r["supported"]
    assert r["lines"] == [
        "vlan 20",
        "interface Ethernet1/1",
        " description uplink",
        "exit",
        "no vlan 30",
    ]
    assert r["manual"] and "snmp-server community" in r["manual"][0]
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='junos' WHERE id=:i", i=uid)
    r = client.get(f"/devices/{uid}/backups/{first}/restore").json()
    assert not r["supported"] and "rollback" in r["notes"][0]
    login(client, "viewer")
    assert client.get(f"/devices/{uid}/backups/{first}/restore").status_code == 403


def lines(current, target, platform="ios"):
    r = config_restore.plan(platform, current, target)
    return r["lines"], r["manual"]


def test_restore_lines():
    port = "interface Gi1/0/1\n switchport mode access\n switchport access vlan 10\n shutdown"
    now = "interface Gi1/0/1\n switchport mode access\n switchport access vlan 20"
    assert lines(now, port)[0] == [
        "interface Gi1/0/1",
        " switchport access vlan 10",
        " shutdown",
        "exit",
    ]
    assert lines(port, now)[0] == [
        "interface Gi1/0/1",
        " no shutdown",
        " switchport access vlan 20",
        "exit",
    ]
    # A trunk list is replaced whole, never removed first: that would allow every VLAN.
    a = "interface Gi1\n switchport trunk allowed vlan 10,20"
    b = "interface Gi1\n switchport trunk allowed vlan 10\n switchport trunk allowed vlan add 30"
    assert lines(a, b)[0][1:-1] == [
        " switchport trunk allowed vlan 10",
        " switchport trunk allowed vlan add 30",
    ]
    assert not any("no switchport trunk" in x for x in lines(b, a)[0])
    # New sections come before what uses them, removals last.
    assert lines("interface Vlan30\n mtu 1500", "ip route 0.0.0.0 0.0.0.0 192.0.2.1")[
        0
    ] == ["ip route 0.0.0.0 0.0.0.0 192.0.2.1", "no interface Vlan30"]
    # A physical port cannot be deleted, a secret cannot be written.
    out, manual = lines("interface Gi2\n shutdown", "enable secret [redacted]")
    assert out == [] and len(manual) == 2
    # Rule order: numbered rules change one by one, others mean writing the list again.
    out, _ = lines(
        "ip access-list extended A\n 10 permit ip any any",
        "ip access-list extended A\n 10 deny ip any any\n 20 permit ip any any",
    )
    assert out == [
        "ip access-list extended A",
        " no 10",
        " 10 deny ip any any",
        " 20 permit ip any any",
        "exit",
    ]
    out, manual = lines(
        "ip access-list extended A\n permit ip any any",
        "ip access-list extended A\n deny ip any any\n permit ip any any",
    )
    assert out[0] == "no ip access-list extended A" and len(out) == 5 and manual
    # Banner text is not configuration lines.
    banner = "banner motd ^C\nno shutdown\n^C\nhostname a"
    out, manual = lines(banner, "hostname a")
    assert out == [] and "banner" in manual[0]
    assert lines(banner, banner) == ([], [])
    out, manual = lines(
        "vlan 10\n   untagged 1-4\n   exit", "vlan 10\n   untagged 1-8\n   exit", "aoss"
    )
    assert out == [] and len(manual) == 2
