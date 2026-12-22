import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine

import alerts
import backups
import compliance
import compliance_checks as checks
import config_reader
import db
from test_app import login
from test_backups import capture
from test_delegation import grant
from test_workflows import enroll

GOOD = {
    "ios": """hostname sw
username admin privilege 15 secret 9 $9$abc
no ip http server
ip http secure-server
ip name-server 192.0.2.53
ip ssh version 2
lldp run
logging host 192.0.2.5
logging host 192.0.2.6 vrf Mgmt-vrf
logging buffered 8192
ntp server vrf Mgmt-vrf 192.0.2.1 key 4 prefer
ntp server 192.0.2.2
snmp-server group STRATUM v3 priv
banner login ^C
Authorized   use only
^C
line con 0
 exec-timeout 0 0
line vty 0 4
 exec-timeout 10 0
 transport input ssh
line vty 5 15
 transport input ssh""",
    "nxos": """hostname nx
feature nxapi
feature lldp
username admin password 5 $5$x role network-admin
banner motd #Authorized use only
second line#
ip name-server 192.0.2.53 use-vrf management
ntp server 192.0.2.1 use-vrf management key 4
ntp server 192.0.2.2 use-vrf management
logging server 192.0.2.5 6 use-vrf management
logging server 192.0.2.6
snmp-server user admin network-admin auth md5 0xabc priv 0xabc
snmp-server globalEnforcePriv
nxapi https port 443
line vty
  exec-timeout 10""",
    "eos": """hostname eos
username admin secret sha512 $6$x
ip name-server vrf MGMT 192.0.2.53
logging vrf MGMT host 192.0.2.5
logging host 192.0.2.6 514
logging buffered 1000
ntp server vrf MGMT 192.0.2.1 prefer
ntp server 192.0.2.2
snmp-server group STRATUM v3 priv
banner login
Authorized use only
EOF
management api http-commands
   protocol https
   no shutdown
management ssh
   idle-timeout 10""",
    "cbs": """hostname cbs
username admin password encrypted x
no ip http server
ip name-server 192.0.2.53
ip ssh server
logging host 192.0.2.5
logging host 192.0.2.6
sntp server 192.0.2.1 poll
sntp server 192.0.2.2
snmp-server group STRATUM v3 priv
banner login ^C
Authorized use only
^C""",
    "aoscx": """hostname cx
user admin group administrators password ciphertext AQB
ntp server 192.0.2.1 iburst
ntp server 192.0.2.2
logging 192.0.2.5 vrf mgmt
logging 192.0.2.6
logging facility local6
ssh server vrf mgmt
session-timeout 10
snmpv3 user stratum auth sha auth-pass ciphertext SeCrEtOnE priv aes priv-pass ciphertext SeCrEtTwo
ip dns server-address 192.0.2.53 vrf mgmt
banner motd ^
Authorized use only
^""",
    "aoss": """hostname "pc"
password manager
console idle-timeout 600
no telnet-server
no web-management
logging 192.0.2.5
logging 192.0.2.6
timesync ntp
ntp server 192.0.2.1 iburst
ntp server 192.0.2.2 iburst
snmpv3 enable
snmpv3 only
snmp-server community "public" unrestricted
ip dns server-address priority 1 192.0.2.53
banner motd "Authorized use only\"""",
    "fortigate": """config system global
    set admintimeout 10
    set hostname "fg"
    set pre-login-banner enable
end
config system interface
    edit "wan1"
        set allowaccess ping https ssh
    next
end
config system dns
    set primary 192.0.2.53
end
config log syslogd setting
    set status enable
    set server "192.0.2.5"
end
config log syslogd2 setting
    set status enable
    set server "192.0.2.6"
end
config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "192.0.2.1"
        next
        edit 2
            set server "192.0.2.2"
        next
    end
end
config system snmp user
    edit "stratum"
        set security-level auth-priv
        set auth-pwd ENC abc
    next
end""",
}
XE = {
    "Cisco-IOS-XE-native:native": {
        "banner": {"login": {"banner": "Authorized use only"}},
        "ip": {
            "Cisco-IOS-XE-http:http": {"server": False, "secure-server": True},
            "name-server": {"no-vrf": ["192.0.2.53"]},
            "ssh": {"ssh-version": "2"},
        },
        "Cisco-IOS-XE-lldp:lldp": {"run": [None]},
        "logging": {
            "host": {
                "ipv4-host-list": [{"ipv4-host": "192.0.2.5"}],
                "ipv4-host-vrf-list": [{"ipv4-host": "192.0.2.6", "vrf": "Mgmt-vrf"}],
            }
        },
        "ntp": {
            "Cisco-IOS-XE-ntp:server": {
                "server-list": [{"ip-address": "192.0.2.1", "key": 4}],
                "vrf": [
                    {
                        "name": "Mgmt-vrf",
                        "server-list": [{"ip-address": "192.0.2.2"}],
                    }
                ],
            }
        },
        "snmp-server": {
            "Cisco-IOS-XE-snmp:group": [
                {"id": "S", "v3": {"security-level-list": [{"security-level": "priv"}]}}
            ]
        },
        "line": {
            "vty": [
                {
                    "first": 0,
                    "last": 4,
                    "exec-timeout": {"minutes": 10, "seconds": 0},
                    "transport": {"input": {"input": ["ssh"]}},
                }
            ]
        },
    }
}
SERVERS = {
    "ntp": {"values": ["192.0.2.1", "192.0.2.2"], "only": True},
    "logging": {"values": ["192.0.2.5", "192.0.2.6"], "only": True},
    "dns": {"values": ["192.0.2.53"], "only": True},
}
FULL = (
    {k: {} for k in checks.CATALOG} | SERVERS | {"banner": {"text": "authorized use"}}
)


def outcome(platform, text, wanted, lines=()):
    text = config_reader.sanitize(text)
    found = checks.evaluate(
        platform,
        text,
        backups.readable(text),
        [{"id": "b", "checks": wanted, "lines": list(lines)}],
    )
    return {x["key"]: x for x in found}


@pytest.mark.parametrize("platform", [*GOOD, "iosxe"])
def test_every_platform_can_meet_a_full_baseline(platform):
    text = GOOD.get(platform) or "\n".join(config_reader.flatten(XE))
    found = {
        k: (x["state"], x["words"]) for k, x in outcome(platform, text, FULL).items()
    }
    expected = {k: "pass" for k in FULL}
    if platform == "fortigate":
        expected |= {"banner": "unknown", "lldp": "na"}
    if platform == "aoscx":
        expected["http"] = "na"
    assert {k: v[0] for k, v in found.items()} == expected, found


BAD = {
    "ios": "hostname a\nip http server\nip ssh version 1\nsnmp-server community x RO\nline vty 0 4\n exec-timeout 0 0\n transport input telnet ssh\nline vty 5 15\n transport input all",
    "nxos": "hostname a\nfeature telnet\nno feature ssh\nnxapi http port 80\nsnmp-server community x group network-operator",
    "eos": "hostname a\nsnmp-server community x ro\nno lldp run\nmanagement api http-commands\n   protocol http\nmanagement telnet\n   no shutdown\nmanagement ssh\n   shutdown",
    "cbs": "hostname a\nip telnet server\nip http server\nno lldp run\nsnmp-server community x ro\nline ssh\n exec-timeout 60",
    "aoscx": "hostname a\ntelnet server vrf default\nsession-timeout 0\nno lldp\nsnmp-server community x",
    "aoss": 'hostname "a"\nno ip ssh\nno lldp run\nsnmp-server community "public"',
    "fortigate": 'config system interface\n    edit "a"\n        set allowaccess http telnet\n    next\nend\nconfig system global\n    set admintimeout 480\nend\nconfig system snmp community\n    edit 1\n    next\nend',
}


@pytest.mark.parametrize("platform", BAD)
def test_every_platform_fails_an_insecure_configuration(platform):
    found = {k: x["state"] for k, x in outcome(platform, BAD[platform], FULL).items()}
    not_there = {"fortigate": {"lldp"}, "aoscx": {"http"}}.get(platform, set())
    assert {k for k, s in found.items() if s != "fail"} == not_there, found


def test_doubt_is_not_a_pass():
    # Nothing in the backup answers these.
    found = outcome("ios", "hostname a\ninterface Vlan1", FULL)
    assert found["telnet"]["state"] == found["http"]["state"] == "unknown"
    # Without transport input the default of the release decides.
    found = outcome("ios", "hostname a\nline vty 0 4\n login local", FULL)
    assert found["telnet"]["state"] == "fail" and found["timeout"]["state"] == "pass"
    # Old FortiGate backups hid the heading above the communities.
    text = "config system global\nend\n[redacted]\n    edit 1\n    next\nend"
    old = [{"id": "b", "checks": {"snmp_community": {}}, "lines": []}]
    assert checks.evaluate("fortigate", text, [], old)[0]["state"] == "unknown"
    # Old backups hid the command words of redacted lines.
    text = "hostname a\n[redacted]"
    assert checks.evaluate("ios", text, [], old)[0]["state"] == "unknown"
    assert outcome("sonic", '/x = "y"', FULL)["ntp"]["state"] == "unknown"
    assert outcome("junos", '/x = "y"', FULL)["telnet"]["state"] == "unknown"
    assert outcome("unifi", '/x = "y"', FULL)["ssh"]["state"] == "unknown"


def test_junos_and_openconfig():
    native = {
        "system": [
            {
                "ntp": [{"server": [{"name": [{"data": "192.0.2.1"}]}]}],
                "syslog": [{"host": [{"name": [{"data": "192.0.2.5"}]}]}],
                "services": [{"telnet": [None]}],
            }
        ],
        "snmp": [{"community": [{"name": [{"data": "public"}]}]}],
    }
    text = "\n".join(config_reader.flatten({"configuration": [native]}))
    found = outcome("junos", text, {k: {} for k in checks.CATALOG})
    states = {
        k: found[k]["state"] for k in ("ntp", "logging", "telnet", "snmp_community")
    }
    assert states == {
        "ntp": "pass",
        "logging": "pass",
        "telnet": "fail",
        "snmp_community": "fail",
    }
    data = {
        "openconfig-system:system": {
            "ntp": {"servers": {"server": [{"address": "192.0.2.9"}]}}
        }
    }
    text = "\n".join(config_reader.flatten(data))
    wanted = {"ntp": {"values": ["192.0.2.1"]}}
    assert outcome("sonic", text, wanted)["ntp"]["words"] == "Missing 192.0.2.1"


def test_servers_and_fixes():
    text = "hostname a\nntp server 192.0.2.1\nntp server 192.0.2.9\nline vty 0 4\n transport input telnet"
    wanted = {"ntp": {"values": ["192.0.2.1", "192.0.2.2"], "only": True}, "telnet": {}}
    found = outcome("ios", text, wanted)
    assert found["ntp"]["words"] == "Missing 192.0.2.2. Not in the baseline: 192.0.2.9"
    assert found["ntp"]["fix"] == ["ntp server 192.0.2.2"]
    assert found["telnet"]["fix"] == ["line vty 0 4", " transport input ssh"]
    vty = {"native": {"line": {"vty": [{"first": 0, "last": 15}]}}}
    found = outcome("iosxe", "\n".join(config_reader.flatten(vty)), {"telnet": {}})
    assert found["telnet"]["fix"][0] == "line vty 0 15"
    assert checks.host("2001:DB8:0::1") == checks.host("2001:db8::1")


def rule(mode, text, under="", platforms=()):
    return {"mode": mode, "text": text, "under": under, "platforms": list(platforms)}


def test_own_lines():
    text = """hostname a
no ip source-route
ip http server
interface Gi1/0/1
 switchport mode access
 spanning-tree bpduguard enable
interface Gi1/0/2
 switchport mode access
interface Vlan1
 shutdown"""
    rules = [
        rule("require", "no  ip source-route"),
        rule("forbid", "ip http *"),
        rule("require", "spanning-tree bpduguard enable", "interface Gi*"),
        rule("forbid", "shutdown", "interface Vlan1"),
        rule("require", "x", platforms=["nxos"]),
        rule("require", "x", "router bgp *"),
    ]
    found = list(outcome("ios", text, {}, rules).values())
    assert [x["state"] for x in found] == ["pass", "fail", "fail", "fail", "na", "na"]
    assert found[1]["fix"] == ["no ip http server"]
    assert found[2]["words"] == "Missing under interface Gi1/0/2"
    assert found[2]["fix"] == ["interface Gi1/0/2", " spanning-tree bpduguard enable"]
    assert found[3]["fix"] == ["interface Vlan1", " no shutdown"]
    assert checks.like("a*b*c", "aXbXc") and not checks.like("a*b*c", "ac")
    assert checks.like("*", "") and not checks.like("ab*b", "ab")
    # Pathological patterns stay fast.
    assert not checks.like("*a" * 100 + "b", "a" * 100_000)


def test_redaction_keeps_what_checks_need():
    clean = config_reader.sanitize(GOOD["aoscx"])
    assert "SeCrEt" not in clean and "snmpv3 user [redacted]" in clean
    clean = config_reader.sanitize(GOOD["ios"])
    assert "ntp server vrf Mgmt-vrf 192.0.2.1 key 4 prefer" in clean
    assert "ntp authentication-key" not in config_reader.sanitize(
        "hostname a\nntp authentication-key 4 md5 abc"
    )
    assert config_reader.sanitize("ntp server secret.example key 4") == "[redacted]"
    # A better redaction is not a change on the device.
    assert backups.same("a\n[redacted]", "a\nntp server 192.0.2.1 key 4")


def baseline(client, **kw):
    body = {"name": "Core", "sites": ["sandbox"], "checks": {"ntp": {}, "telnet": {}}}
    r = client.post("/compliance/baselines", json=body | kw)
    assert r.is_success, r.text
    return r.json()["id"]


def device(client):
    return client.get("/compliance").json()["devices"][0]


GOOD_XE = "hostname a\nntp server private.lab\nline vty 0 4\n transport input ssh"
BAD_XE = GOOD_XE.replace("input ssh", "input telnet")


def test_drift(client):
    login(client)
    uid = enroll(client)
    assert device(client)["state"] == "none"
    bid = baseline(client)
    assert device(client)["state"] == "nobackup"
    assert client.post(
        "/alerts", json={"site": "sandbox", "kind": "compliance", "channels": ["teams"]}
    ).is_success

    def messages():
        events = client.get("/alerts").json()["events"]
        return [e["message"] for e in events if e["kind"] == "compliance"]

    capture(client, uid, GOOD_XE)
    report = client.get("/compliance")
    assert "private.lab" not in report.text and device(client)["state"] == "ok"
    assert messages() == []
    capture(client, uid, BAD_XE)
    found = device(client)
    assert found["state"] == "drifted"
    assert [(x["name"], x["drifted"]) for x in found["failing"]] == [
        ("Telnet is off", True)
    ]
    assert messages() == ["lab · drifted from its baseline. Telnet is off"]
    # Another change that leaves the same check broken is not a second alert.
    capture(client, uid, BAD_XE + "\nip routing")
    assert device(client)["failing"][0]["since"] == found["failing"][0]["since"]
    assert device(client)["state"] == "drifted" and len(messages()) == 1

    detail = client.get(f"/devices/{uid}/compliance").json()
    telnet = next(x for x in detail["items"] if x["key"] == "telnet")
    assert telnet["fix"] == ["line vty 0 4", " transport input ssh"]
    assert telnet["drifted"] and telnet["baseline"] == bid
    with db.engine.connect() as c:
        stored = db.run(c, "SELECT results FROM compliance_results").scalar()
    assert "private.lab" not in stored and "vty" not in stored

    capture(client, uid, GOOD_XE)
    assert device(client)["state"] == "ok"
    assert max(messages()) == "lab · meets its baseline again"

    # A stricter baseline makes a device fail, but the device did not drift.
    baseline(client, id=bid, checks={"ntp": {"values": ["192.0.2.1"]}})
    found = device(client)
    assert found["state"] == "failing" and not found["failing"][0]["drifted"]
    assert len(messages()) == 2
    assert client.post(f"/compliance/baselines/{bid}/remove").is_success
    assert device(client)["state"] == "none"
    assert client.post(f"/compliance/baselines/{bid}/remove").status_code == 404


def test_exceptions_and_suggestion(client):
    login(client)
    uid = enroll(client)
    url = f"/devices/{uid}/compliance"
    assert client.get(url + "/suggestion").status_code == 409
    capture(client, uid, BAD_XE)
    found = client.get(url + "/suggestion").json()["checks"]
    assert found["ntp"] == {"values": ["private.lab"], "only": False}
    assert found["timeout"] == {"minutes": 10} and "telnet" not in found
    bid = baseline(client)
    assert device(client)["state"] == "failing"
    body = {"baseline": bid, "item": "telnet", "reason": "Old lab switch"}
    assert client.post(url + "/exceptions", json=body).is_success
    assert (
        client.post(url + "/exceptions", json=body | {"item": "x"}).status_code == 404
    )
    assert device(client)["state"] == "ok"
    assert device(client)["counts"]["accepted"] == 1
    items = client.get(url).json()["items"]
    assert items[1]["accepted"]["reason"] == "Old lab switch"
    capture(client, uid, GOOD_XE)
    capture(client, uid, BAD_XE)
    assert client.get("/alerts").json()["events"] == []
    client.post(url + "/exceptions", json=body | {"reason": ""})
    assert device(client)["state"] == "drifted"


def test_baseline_rules(client):
    login(client)

    def post(**kw):
        return client.post(
            "/compliance/baselines",
            json={"name": "a", "everywhere": True, "checks": {"ntp": {}}} | kw,
        )

    assert post(checks={}).status_code == 422
    assert post(checks={"nope": {}}).status_code == 422
    assert post(everywhere=False).status_code == 422
    assert post(everywhere=False, sites=["nope"]).status_code == 404
    assert post(platforms=["ups"]).status_code == 422
    assert post(checks={"ntp": {"values": ["a b"]}}).status_code == 422
    line = {"mode": "require", "text": "snmp-server community private RO"}
    refused = post(lines=[line])
    assert refused.status_code == 422 and "private" not in refused.text
    assert post(lines=[line | {"text": "no ip source-route"}]).is_success
    assert post(id="nope").status_code == 404


def test_scope(client):
    login(client)
    uid = enroll(client)
    capture(client, uid, GOOD_XE)
    client.post("/sites", json={"name": "West"})
    everywhere = baseline(client, name="All", everywhere=True, sites=[])
    both = baseline(client, name="Both", sites=["sandbox", "West"])
    here = baseline(client, name="Here")
    assert grant(client, "west", "admin", "West").is_success
    login(client, "west")
    report = client.get("/compliance").json()
    assert report["devices"] == []
    assert {b["name"]: (b["sites"], b["editable"]) for b in report["baselines"]} == {
        "All": ([], False),
        "Both": (["West"], False),
    }
    for bid, code in ((everywhere, 403), (both, 403), (here, 404)):
        assert client.post(f"/compliance/baselines/{bid}/remove").status_code == code
    body = {"name": "x", "checks": {"ntp": {}}}
    for scope in ({"everywhere": True}, {"sites": ["sandbox"]}):
        assert (
            client.post("/compliance/baselines", json=body | scope).status_code == 403
        )
    own = client.post("/compliance/baselines", json=body | {"sites": ["West"]})
    assert client.post(f"/compliance/baselines/{own.json()['id']}/remove").is_success
    assert client.get(f"/devices/{uid}/compliance").status_code == 404
    assert client.get(f"/devices/{uid}/compliance/suggestion").status_code == 404
    login(client, "viewer")
    assert client.get("/compliance").status_code == 403
    assert client.post("/compliance/baselines", json=body).status_code == 403
    assert client.get(f"/devices/{uid}/compliance").status_code == 403


def test_a_broken_check_never_stops_a_poll(client, monkeypatch):
    login(client)
    uid = enroll(client)
    baseline(client)
    monkeypatch.setitem(checks.CHECKS, "ntp", lambda c, o: 1 / 0)
    assert len(capture(client, uid, GOOD_XE)) == 1
    assert device(client)["state"] == "unreadable"


def test_a_slow_report_does_not_undo_a_newer_backup(client):
    login(client)
    uid = enroll(client)
    baseline(client)
    capture(client, uid, GOOD_XE)
    with db.engine.begin() as c:
        compliance._store(c, uid, "v", "stale", "r", {}, 1, was="older")
        held = db.run(c, "SELECT digest FROM compliance_results").scalar()
    assert held != "stale"


def test_large_fleet_continues_in_the_next_request(client, monkeypatch):
    login(client)
    uid = enroll(client)
    capture(client, uid, GOOD_XE)
    baseline(client)
    monkeypatch.setattr(compliance, "BUDGET", -1)
    assert client.get("/compliance").json()["pending"] == 1
    monkeypatch.setattr(compliance, "BUDGET", 2)
    report = client.get("/compliance").json()
    assert report["pending"] == 0 and report["devices"][0]["state"] == "ok"


def test_site_templates_become_baselines(tmp_path):
    """Migration 099 on the tables it touches."""
    engine = create_engine(f"sqlite:///{tmp_path}/old.db")
    with engine.begin() as c:
        for sql in (
            "CREATE TABLE organizations(id TEXT PRIMARY KEY)",
            "CREATE TABLE sites(tenant TEXT,name TEXT,PRIMARY KEY(tenant,name))",
            "CREATE TABLE devices(id TEXT PRIMARY KEY)",
            "INSERT INTO organizations VALUES('a'),('b')",
            "INSERT INTO sites VALUES('a','East'),('b','East'),('b','W')",
            Path("019.sql").read_text(),
        ):
            db.run(c, sql.rstrip().rstrip(";"))
        for t, s, x in (
            ("a", "East", '["ntp"]'),
            ("b", "East", '["ssh"]'),
            ("b", "W", "[]"),
        ):
            db.run(c, "INSERT INTO config_policies VALUES(:t,:s,:x)", t=t, s=s, x=x)
        for sql in Path("099.sql").read_text().split(";"):
            if sql.strip():
                db.run(c, sql)
        found = compliance._load(c, "b")
    assert [(b["name"], b["sites"], b["checks"]) for b in found] == [
        ("East", ["East"], {"ssh": {}})
    ]


def test_alert_rule_is_not_evaluated_by_polling(client):
    login(client)
    enroll(client)
    client.post(
        "/alerts", json={"site": "sandbox", "kind": "compliance", "channels": ["teams"]}
    )
    alerts.evaluate()
    with db.engine.connect() as c:
        assert db.run(c, "SELECT snapshot FROM alert_rules").scalar() == json.dumps({})
