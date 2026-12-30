"""Syslog and SNMPv3 trap intake: parsing, the connector receiver and the hub side."""

import asyncio
import json
import os
import socket
import ssl
import subprocess

import pytest

import db
import hub_traffic
import site_receiver
import snmp_trap
import syslog_intake as intake
from conftest import NET_SNMP_TRAP
from test_app import login
from test_workflows import enroll

CASES = [
    (
        "<187>123: Dec 16 20:00:00.123 UTC: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down",
        "link_down",
        "Gi1/0/1",
        3,
    ),
    (
        "<189>124: sw1: *Dec 16 20:00:01.123: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/1, changed state to up",
        "link_up",
        "Gi1/0/1",
        5,
    ),
    (
        "<189>%BGP-5-ADJCHANGE: neighbor 192.0.2.2 Down BGP Notification sent",
        "neighbor_down",
        "BGP 192.0.2.2",
        5,
    ),
    (
        "<189>%BGP-5-ADJCHANGE: neighbor 10.0.0.1 vpn vrf BLUE Up",
        "neighbor_up",
        "BGP 10.0.0.1 (VRF BLUE)",
        5,
    ),
    (
        "<189>%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on GigabitEthernet0/1 from FULL to DOWN, Neighbor Down: Dead timer expired",
        "neighbor_down",
        "OSPF 10.0.0.2",
        5,
    ),
    (
        "<188>%PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/5, putting Gi1/0/5 in err-disable state",
        "err_disabled",
        "Gi1/0/5",
        4,
    ),
    (
        "<188>%SW_MATM-4-MACFLAP_NOTIF: Host 0011.2233.4455 in vlan 10 is flapping between port Gi1/0/1 and port Gi1/0/2",
        "mac_flap",
        "0011.2233.4455",
        4,
    ),
    (
        "<185>%PLATFORM_ENV-1-FAN: Faulty fan detected",
        "hardware",
        "fan",
        1,
    ),
    (
        "<189>2026 Dec 16 20:00:00 n9k %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/1 is down (Link failure)",
        "link_down",
        "Eth1/1",
        5,
    ),
    (
        "<189>2026 Dec 16 20:00:00 n9k %ETHPORT-2-IF_DOWN_ERROR_DISABLED: Interface Ethernet1/5 is down (Error disabled. Reason:BPDUGuard)",
        "err_disabled",
        "Eth1/5",
        2,
    ),
    (
        "<189>Dec 16 20:00:00 eos1 Ebra: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state to down",
        "link_down",
        "Et1",
        5,
    ),
    (
        "<189>Dec 16 20:00:00 eos1 Bgp: %BGP-5-ADJCHANGE: peer 10.0.0.2 (VRF default AS 65001) old state Established event Stop new state Idle",
        "neighbor_down",
        "BGP 10.0.0.2",
        5,
    ),
    (
        "<28>Dec 16 20:00:00 mx1 mib2d[1234]: SNMP_TRAP_LINK_DOWN: ifIndex 520, ifAdminStatus up(1), ifOperStatus down(2), ifName ge-0/0/1",
        "link_down",
        "ge-0/0/1",
        4,
    ),
    (
        "<28>Dec 16 20:00:00 mx1 rpd[1234]: BGP_NEIGHBOR_STATE_CHANGED: BGP peer 10.0.0.2 (External AS 65001) changed state from Established to Idle (event RecvNotify) (instance master)",
        "neighbor_down",
        "BGP 10.0.0.2",
        4,
    ),
    (
        "<28>Dec 16 20:00:00 mx1 chassisd[99]: CHASSISD_FAN_FAILURE: Fan Tray 0 Fan 1 failed",
        "hardware",
        "Fan Tray 0",
        3,
    ),
    (
        "<29>Dec 16 20:00:00 mx1 mgd[5]: UI_COMMIT: User 'admin' requested 'commit' operation (comment: none)",
        "config_change",
        None,
        5,
    ),
    (
        "<28>Dec 16 20:00:00 mx1 sshd[5]: SSHD_LOGIN_FAILED: Login failed for user 'root' from host '10.0.0.5'",
        "auth_failure",
        "10.0.0.5",
        4,
    ),
    (
        "<189>1 2026-12-16T20:00:00.123Z os10 dn_ifm 123 - - Node.1-Unit.1:PRI [event], Dell EMC (OS10) %IFM_OSTATE_DN: Interface operational state is down :ethernet1/1/1",
        "link_down",
        "ethernet1/1/1",
        5,
    ),
    (
        '<190>1 2026-12-16T20:00:00Z cx1 hpe-ifmgrd - - [meta sequenceId="1"] Event|403|LOG_INFO|AMM|1/1|Link status for interface 1/1/1 is down',
        "link_down",
        "1/1/1",
        6,
    ),
    ("<14>Dec 16 20:00:00 aoss ports: port 1 is now off-line", "link_down", "1", 6),
    ("<11>Dec 16 20:00:00 sw1 app: unexpected thing broke", "other_error", None, 3),
    ("<14>Dec 16 20:00:00 sw1 app: all good", "info", None, 6),
]


@pytest.mark.parametrize(("raw", "kind", "subject", "severity"), CASES)
def test_parse(raw, kind, subject, severity):
    msg = intake.parse(raw)
    assert (msg.kind, msg.subject, msg.severity) == (kind, subject, severity)


def test_parse_fields_and_redaction():
    msg = intake.parse(
        '<189>1 2026-12-16T20:00:00.1Z sw9 app 1 ID47 [x a="]"] hello\x07 world'
    )
    assert (msg.host, msg.tag, msg.facility, msg.text) == (
        "sw9",
        "app",
        23,
        "hello  world",
    )
    text = intake.sanitize(
        "username admin password 7 0822455D0A16 secret 5 $1$abc community secret Pa55"
    )
    assert "0822455D0A16" not in text and "$1$abc" not in text and "Pa55" not in text
    assert (
        intake.mask_users("Login failed [user: bob] from x")
        == "Login failed [user: ***] from x"
    )
    assert len(intake.parse("<14>" + "x" * 5000).text) == intake.MAX_TEXT


# ------------------------------------------------------------------ SNMPv3

CREDS = snmp_trap.Credentials("stratum", "sha", "auth-secret-1", "aes", "priv-secret-2")
ENGINE = bytes.fromhex("80000009030001020304")
LINK_DOWN = [
    ("1.3.6.1.2.1.2.2.1.1.3", 0x02, b"\x03"),
    ("1.3.6.1.2.1.2.2.1.7.3", 0x02, b"\x01"),
    ("1.3.6.1.2.1.2.2.1.8.3", 0x02, b"\x02"),
    ("1.3.6.1.2.1.31.1.1.1.1.3", 0x04, b"GigabitEthernet1/0/3"),
]


def test_rfc3414_key_localization():
    engine = bytes.fromhex("000000000000000000000002")
    assert (
        snmp_trap.localized_key("maplesyrup", "sha", engine).hex()
        == "6695febc9288e36282235fc7151f128497b38f3f"
    )


@pytest.mark.parametrize("auth", sorted(snmp_trap.AUTH))
def test_trap_roundtrip(auth):
    creds = snmp_trap.Credentials(
        "stratum", auth, "auth-secret-1", "aes", "priv-secret-2"
    )
    data = snmp_trap.encode_trap(
        creds, ENGINE, 3, 1000, "1.3.6.1.6.3.1.1.5.3", LINK_DOWN
    )
    trap = snmp_trap.Receiver(creds).decode(data)
    assert trap["oid"] == "1.3.6.1.6.3.1.1.5.3" and trap["user"] == "stratum"
    msg = intake.trap_message(trap)
    assert (msg.kind, msg.subject, msg.state, msg.severity) == (
        "link_down",
        "Gi1/0/3",
        "down",
        3,
    )
    assert "ifOperStatus=down" in msg.text


def test_trap_refusals():
    data = snmp_trap.encode_trap(
        CREDS, ENGINE, 3, 1000, "1.3.6.1.6.3.1.1.5.3", LINK_DOWN
    )
    for creds, reason in (
        (
            snmp_trap.Credentials(
                "other", "sha", "auth-secret-1", "aes", "priv-secret-2"
            ),
            "unknown user",
        ),
        (
            snmp_trap.Credentials(
                "stratum", "sha", "wrong-secret", "aes", "priv-secret-2"
            ),
            "authentication failed",
        ),
        (
            snmp_trap.Credentials(
                "stratum", "sha256", "auth-secret-1", "aes", "priv-secret-2"
            ),
            "wrong auth protocol",
        ),
        (None, "no credentials"),
    ):
        with pytest.raises(snmp_trap.Refused, match=reason):
            snmp_trap.Receiver(creds).decode(data)
    # Wrong privacy secret: authenticates, but does not decrypt.
    with pytest.raises(snmp_trap.Refused):
        snmp_trap.Receiver(
            snmp_trap.Credentials(
                "stratum", "sha", "auth-secret-1", "aes", "other-secret"
            )
        ).decode(data)
    # Tampering anywhere breaks the HMAC.
    tampered = bytearray(data)
    tampered[-3] ^= 1
    with pytest.raises(snmp_trap.Refused, match="authentication failed"):
        snmp_trap.Receiver(CREDS).decode(bytes(tampered))
    # v2c: community strings are refused outright.
    v2c = bytes.fromhex(
        "302902010104067075626c6963a71c02010102010002010030113010060a2b060106030101040100060228"
    )
    with pytest.raises(snmp_trap.Refused, match="v1/v2c"):
        snmp_trap.Receiver(CREDS).decode(v2c)
    # Replays from before the engine's last reboot or far in the past are refused.
    receiver = snmp_trap.Receiver(CREDS)
    receiver.decode(
        snmp_trap.encode_trap(CREDS, ENGINE, 3, 5000, "1.3.6.1.6.3.1.1.5.4", [])
    )
    with pytest.raises(snmp_trap.Refused, match="time window"):
        receiver.decode(
            snmp_trap.encode_trap(CREDS, ENGINE, 2, 5000, "1.3.6.1.6.3.1.1.5.4", [])
        )
    with pytest.raises(snmp_trap.Refused, match="time window"):
        receiver.decode(
            snmp_trap.encode_trap(CREDS, ENGINE, 3, 4000, "1.3.6.1.6.3.1.1.5.4", [])
        )


def test_trap_mapping():
    bgp = intake.trap_message(
        {
            "oid": "1.3.6.1.2.1.15.7.2",
            "vars": [["1.3.6.1.2.1.15.3.1.2.192.0.2.9", "integer", 1]],
        }
    )
    assert (bgp.kind, bgp.subject) == ("neighbor_down", "BGP 192.0.2.9")
    ospf = intake.trap_message(
        {
            "oid": "1.3.6.1.2.1.14.16.2.2",
            "vars": [["1.3.6.1.2.1.14.10.1.6.10.0.0.2.0", "integer", 8]],
        }
    )
    assert (ospf.kind, ospf.subject) == ("neighbor_up", "OSPF 10.0.0.2")
    fan = intake.trap_message({"oid": "1.3.6.1.4.1.9.9.13.3.0.4", "vars": []})
    assert (fan.kind, fan.severity) == ("hardware", 2)
    unknown = intake.trap_message({"oid": "1.3.6.1.4.1.99999.1", "vars": []})
    assert unknown.kind == "info" and unknown.text.startswith("1.3.6.1.4.1.99999.1")


def free_port(kind=socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(not NET_SNMP_TRAP, reason="net-snmp snmptrap not installed")
def test_net_snmp_trap_interop(tmp_path):
    """A real SNMPv3 authPriv trap from net-snmp's snmptrap reaches the receiver."""

    async def run():
        box = site_receiver.Intake(tmp_path, accept=lambda address: True)
        port = free_port()
        await box.start({"snmp"}, host="127.0.0.1", ports={"snmp": port})
        base = [NET_SNMP_TRAP, "-v3", "-l", "authPriv", "-u", "stratum", "-a", "SHA"]
        base += ["-e", "0x8000000903000102030405", "-M", "/dev/null", "-m", ""]
        trap = [f"udp:127.0.0.1:{port}", "", "1.3.6.1.6.3.1.1.5.3"]
        trap += [
            "1.3.6.1.2.1.2.2.1.1.7",
            "i",
            "7",
            "1.3.6.1.2.1.31.1.1.1.1.7",
            "s",
            "Ethernet1/7",
        ]
        good = ["-A", "auth-secret-1", "-x", "AES", "-X", "priv-secret-2"]
        bad = ["-A", "auth-secret-X", "-x", "AES", "-X", "priv-secret-2"]
        for secrets_ in (good, bad):
            await asyncio.to_thread(
                subprocess.run, base + secrets_ + trap, check=True, timeout=10
            )
        for _ in range(50):
            if box.counts["snmp"] == 2:
                break
            await asyncio.sleep(0.05)
        box.close()
        return box

    box = asyncio.run(run())
    records = box.peek()
    assert len(records) == 2 and records[0]["transport"] == "snmp"
    # The connector passes on both. The server has the secrets and reads them.
    traps, tally = intake.Traps(), hub_traffic.Tally()
    secrets_ = {"auth_password": "auth-secret-1", "priv_password": "priv-secret-2"}
    traps.configure(
        {"username": "stratum", "auth": "sha", "priv": "aes", "digest": "d1"} | secrets_
    )
    good, bad = (traps.open(record, tally) for record in records)
    assert "sealed" not in good and bad is None
    msg = intake.trap_message(good["trap"])
    assert (msg.kind, msg.subject) == ("link_down", "Eth1/7")
    assert tally.reasons("snmp") == {"SNMP authentication failed": 1}


def test_receiver_syslog_udp_and_tls(tmp_path):
    async def run():
        box = site_receiver.Intake(
            tmp_path, accept=lambda address: address == "127.0.0.1"
        )
        ports = {"udp": free_port(), "tls": free_port(socket.SOCK_STREAM)}
        await box.start({"udp", "tls"}, host="127.0.0.1", ports=ports)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, remote_addr=("127.0.0.1", ports["udp"])
        )
        transport.sendto(
            b"<187>%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down"
        )
        transport.close()
        client = ssl.create_default_context(
            cafile=str(tmp_path / "syslog-tls" / "cert.pem")
        )
        client.check_hostname = False
        _reader, writer = await asyncio.open_connection(
            "127.0.0.1", ports["tls"], ssl=client
        )
        one = b"<189>%SYS-5-CONFIG_I: Configured from console by admin"
        two = b"<14>newline framed message\n"
        writer.write(str(len(one)).encode() + b" " + one + two)
        await writer.drain()
        for _ in range(50):
            if len(box.buffer) == 3:
                break
            await asyncio.sleep(0.05)
        writer.close()
        # Plain TCP to the TLS port is refused by the handshake; nothing is buffered.
        _r2, w2 = await asyncio.open_connection("127.0.0.1", ports["tls"])
        w2.write(b"<14>not tls\n")
        await w2.drain()
        await asyncio.sleep(0.2)
        w2.close()
        box.close()
        return box

    box = asyncio.run(run())
    records = box.peek()
    assert [r["transport"] for r in records] == ["udp", "tls", "tls"]
    assert records[2]["raw"] == "<14>newline framed message"
    status = box.status()
    assert (
        status["listening"].keys() == {"udp", "tls"}
        and "BEGIN CERTIFICATE" in status["certificate"]
    )
    box.delivered(2)
    assert len(box.buffer) == 1


def test_receiver_limits(tmp_path, monkeypatch):
    box = site_receiver.Intake(
        tmp_path, accept=lambda address: address.startswith("192.0.2.")
    )
    box.syslog(b"<14>x", "198.51.100.1", "udp")
    assert box.refused["outside management ranges"] == 1 and not box.buffer
    monkeypatch.setattr(site_receiver, "BURST", 5)
    monkeypatch.setattr(site_receiver, "RATE", 0)
    for _ in range(8):
        box.syslog(b"<14>x", "192.0.2.5", "udp")
    assert len(box.buffer) == 5 and box.refused["rate limited"] == 3
    monkeypatch.setattr(site_receiver, "BUFFER", 5)
    box.syslog(b"<14>y", "192.0.2.6", "udp")
    assert len(box.buffer) == 5 and box.refused["buffer full"] == 1
    box.trap(b"\x30\x00", "192.0.2.7")
    assert box.refused["SNMP malformed"] == 1


# ------------------------------------------------------------------ hub side


def remote_for(c):
    return {"id": "conn-1", "tenant": "default", "site": "sandbox"}


def test_hub_store_and_analysis(client):
    login(client)
    uid = enroll(client)  # 192.0.2.20 in site sandbox
    lines = [
        "<187>%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down",
        "<189>%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to up",
    ] * 3 + [
        "<185>%PLATFORM_ENV-1-FAN: Faulty fan detected",
        "<188>%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: bob] [Source: 192.0.2.99]",
    ]
    records = [
        {"source": "192.0.2.20", "raw": raw, "transport": "udp"} for raw in lines
    ]
    records.append(
        {"source": "192.0.2.77", "raw": "<14>from nobody", "transport": "udp"}
    )
    records.append(
        {
            "source": "192.0.2.20",
            "transport": "snmp",
            "trap": {"oid": "1.3.6.1.6.3.1.1.5.1", "vars": []},
        }
    )
    with db.engine.begin() as c:
        replies = intake.accept_from_site(
            c,
            remote_for(c),
            {
                "syslog": records,
                "intake": {"listening": {"udp": 5514}},
                "snmp_digest": None,
            },
            lambda remote, address: address.startswith("192.0.2."),
        )
    # A connector from before the server read the traps is told to forget its secrets.
    assert replies["snmp"] == {"digest": "server"}
    found = client.get("/syslog/messages?severity=7").json()["messages"]
    assert len(found) == 9 and all(m["device"] == uid for m in found)
    assert {m["transport"] for m in found} == {"udp", "snmp"}
    # % and _ are searched as typed.
    for term, count in (("PLATFORM_ENV", 1), ("sec_login", 1), ("LINK_3", 0), ("%", 8)):
        hits = client.get("/syslog/messages", params={"severity": 7, "q": term})
        assert len(hits.json()["messages"]) == count, term
    errors = client.get("/syslog/messages?severity=3").json()["messages"]
    assert {m["kind"] for m in errors} == {"link_down", "hardware"}
    summary = client.get("/syslog/summary").json()
    kinds = {f["kind"]: f for f in summary["findings"]}
    assert (
        kinds["port_flap"]["subject"] == "Gi1/0/1"
        and kinds["port_flap"]["tone"] == "critical"
    )
    assert kinds["hardware"]["tone"] == "critical" and kinds["device_restart"]
    assert summary["total"] == 9 and summary["timeline"]
    status = client.get("/syslog/status").json()
    assert status["unknown"][0]["source"] == "192.0.2.77"
    assert status["receivers"][0]["status"]["listening"] == {"udp": 5514}
    # The unknown sender's text is not kept.
    with db.engine.connect() as c:
        assert not db.run(
            c, "SELECT 1 FROM syslog_messages WHERE source='192.0.2.77'"
        ).first()


def test_viewer_scope_and_masking(client):
    login(client)
    enroll(client)
    with db.engine.begin() as c:
        intake.accept_from_site(
            c,
            remote_for(c),
            {
                "syslog": [
                    {
                        "source": "192.0.2.20",
                        "raw": "<188>%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: bob]",
                    }
                ]
            },
            lambda remote, address: True,
        )
    client.post("/logout")
    login(client, "viewer")
    shown = client.get("/syslog/messages").json()["messages"][0]["message"]
    assert "bob" not in shown and "***" in shown
    # Nor does a search tell a viewer that the name is there.

    def found(q):
        return client.get("/syslog/messages", params={"q": q}).json()["messages"]

    assert found("bob") == [] and found("BOB") == []
    assert len(found("login failed")) == 1 and len(found("sec_login")) == 1
    assert client.get("/syslog/status").status_code == 403
    assert client.get("/events").status_code == 403
    assert (
        client.post(
            "/syslog/snmp", json={"site": "sandbox", "enabled": False}
        ).status_code
        == 403
    )


def test_viewer_search_looks_past_hidden_hits(client):
    """Hits that only a hidden name explains do not use up the page."""
    login(client)
    enroll(client)
    raw = "<188>%SEC_LOGIN-4-LOGIN_FAILED: "
    with db.engine.begin() as c:
        for i in range(5):
            text = "Login failed [user: bob]" if i else "Cable of bob failed"
            intake.accept_from_site(
                c,
                remote_for(c),
                {"syslog": [{"source": "192.0.2.20", "raw": raw + text}]},
                lambda remote, address: True,
            )
        db.run(
            c, "UPDATE syslog_messages SET stamp=stamp-9 WHERE message LIKE 'Cable%'"
        )
    ask = {"q": "bob", "limit": 2}
    assert len(client.get("/syslog/messages", params=ask).json()["messages"]) == 2
    client.post("/logout")
    login(client, "viewer")
    (only,) = client.get("/syslog/messages", params=ask).json()["messages"]
    assert "Cable of bob failed" in only["message"]


def test_snmp_credentials_delivery(client):
    login(client)
    enroll(client)
    bad = {
        "site": "sandbox",
        "auth_password": "same-secret",
        "priv_password": "same-secret",
    }
    assert client.post("/syslog/snmp", json=bad).status_code == 422
    assert (
        client.post("/syslog/snmp", json={"site": "sandbox", "auth": "md5"}).status_code
        == 422
    )
    good = {
        "site": "sandbox",
        "auth_password": "auth-secret-1",
        "priv_password": "priv-secret-2",
    }
    assert client.post("/syslog/snmp", json=good).is_success
    listed = client.get("/syslog/status").json()["snmp"]["sandbox"]
    assert listed["username"] == "stratum" and "auth_password" not in listed
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO site_connectors(id,tenant,site,name,expires) VALUES('conn-1','default','sandbox','a',0)",
        )
        remote = remote_for(c)
        # No connector is sent the secrets. An older one that holds some drops them.
        old = {"intake": {}, "snmp_digest": "ab" * 32}
        reply = intake.accept_from_site(c, remote, old, None)
        assert reply == {"snmp": {"digest": "server"}}
        old["snmp_digest"] = "server"
        assert intake.accept_from_site(c, remote, old, None) == {}
        assert intake.accept_from_site(c, remote, {"intake": {}}, None) == {}
        # The wizard's helper returns the stored values, and rotation changes them.
        first = intake.ensure_snmp(c, "default", "sandbox")
        assert first["priv_password"] == "priv-secret-2"
        rotated = intake.rotate_snmp(c, "default", "sandbox")
        assert (
            rotated["auth_password"] != "auth-secret-1"
            and len(rotated["auth_password"]) == 24
        )
    # The connector passes a trap on as it came. The server reads it with the secrets.
    box = site_receiver.Intake(accept=lambda address: True)
    names = ("username", "auth", "priv", "auth_password", "priv_password")

    def heard(user, at):
        creds = snmp_trap.Credentials.load({k: user[k] for k in names})
        oid = "1.3.6.1.6.3.1.1.5.4"
        box.trap(snmp_trap.encode_trap(creds, ENGINE, 1, at, oid, LINK_DOWN), "192.0.2.20")  # fmt: skip

    hub_traffic.TALLY.clear()
    heard(rotated, 10)
    heard(rotated | {"auth_password": "not-this-one-at-all"}, 11)
    records = box.peek()
    assert [r["transport"] for r in records] == ["snmp", "snmp"]
    assert "stratum" not in json.dumps(records)
    with db.engine.begin() as c:
        (read,) = intake.open_traps(c, remote, records)
        assert read["trap"]["oid"] == "1.3.6.1.6.3.1.1.5.4" and "sealed" not in read
        intake.accept_from_site(c, remote, {"intake": box.status()}, None)
        status = json.loads(db.run(c, "SELECT status FROM syslog_receivers").scalar())
    assert status["snmp"] is True
    assert status["refused"] == {"SNMP authentication failed": 1}
    assert client.post(
        "/syslog/snmp", json={"site": "sandbox", "enabled": False}
    ).is_success
    with db.engine.connect() as c:
        audit = db.run(c, "SELECT action FROM audit WHERE action LIKE 'SNMPv3%'").all()
    assert sorted(a[0] for a in audit) == [
        "SNMPv3 trap user removed",
        "SNMPv3 trap user set",
    ]


def test_native_hosts_listen_on_configured_ports(tmp_path, monkeypatch):
    """The Windows service has no port mapping; it sets the standard ports."""
    monkeypatch.setenv(
        "CONNECTOR_INTAKE_PORTS", "udp=514, tls=6514,snmp=162,bad=1,tcp=x"
    )
    assert site_receiver.configured_ports() == {"udp": 514, "tls": 6514, "snmp": 162}
    port = free_port()
    monkeypatch.setenv("CONNECTOR_INTAKE_PORTS", f"udp={port}")

    async def run():
        box = site_receiver.Intake(tmp_path, accept=lambda address: True)
        await box.start({"udp"}, host="127.0.0.1")
        try:
            return dict(box.listening)
        finally:
            box.close()

    assert asyncio.run(run()) == {"udp": port}


def test_dhcp_listener_forwards_client_requests(tmp_path):
    """An extra ip helper-address copies client DHCP requests to the connector."""
    import base64

    import site_receiver

    assert "dhcp" not in site_receiver.enabled()  # off unless asked for
    packet = bytearray(300)
    packet[0:3] = b"\x01\x01\x06"
    packet[236:240] = b"\x63\x82\x53\x63"
    packet[240:247] = b"\x37\x05\x01\x03\x06\x0f\x1f"
    box = site_receiver.Intake(tmp_path, accept=lambda address: address == "10.0.0.1")
    box.dhcp(bytes(packet), "10.0.0.1")
    (record,) = box.peek()
    assert record["source"] == "10.0.0.1" and record["transport"] == "udp"
    tag = "<134>1 - - stratum-dhcp-packet - - - "
    assert record["raw"].startswith(tag)
    assert base64.b64decode(record["raw"][len(tag) :]) == bytes(packet)
    assert box.status()["received"] == {"dhcp": 1}
    # Replies, other hardware, short or oversized packets and unknown senders are dropped.
    reply = bytearray(packet)
    reply[0] = 2
    for bad in (
        bytes(reply),
        bytes(packet[:200]),
        bytes(packet) + bytes(1300),
        b"junk",
    ):
        box.dhcp(bad, "10.0.0.1")
    box.dhcp(bytes(packet), "192.0.2.9")
    assert len(box.peek()) == 1
    assert box.refused["DHCP malformed"] == 4
    assert box.refused["outside management ranges"] == 1


HOLD = """import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if sys.argv[2] == "shared":
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[3], int(sys.argv[1])))
print("bound", flush=True)
sys.stdin.read()
"""


@pytest.mark.parametrize("sharing", ["plain", "shared"])
def test_port_held_by_another_program(tmp_path, monkeypatch, sharing):
    """A real conflict: the other listener works, the owner is named, and syslog
    comes back by itself when the program ends."""
    import subprocess
    import sys

    port, other = free_port(), free_port()
    holder = subprocess.Popen(
        [sys.executable, "-c", HOLD, str(port), sharing, "0.0.0.0"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    logged = []
    monkeypatch.setattr(site_receiver, "RETRY", 0.1)
    monkeypatch.setattr(
        site_receiver, "note", lambda name, text=None, **_: logged.append((name, text))
    )

    async def run():
        assert holder.stdout.readline().strip() == b"bound"
        box = site_receiver.Intake(tmp_path, accept=lambda address: True)
        await box.start({"udp", "snmp"}, "0.0.0.0", {"udp": port, "snmp": other})
        try:
            taken = box.status()
            assert taken["listening"] == {"snmp": other}
            assert taken["ports"] == {"udp": port, "snmp": other}
            owner = taken["conflicts"]["udp"]["owner"]
            if sys.platform == "win32":
                assert owner.lower().startswith("python")
            assert f"UDP {port} is in use by " in taken["failed"]["udp"]
            # Settings from the hub do not hide it, and it is logged once.
            await asyncio.sleep(0.5)
            assert "udp" in box.status()["failed"]
            assert [n for n, _ in logged].count("syslog.listener.failed") == 1
            assert f"UDP {port}" in dict(logged)["syslog.listener.failed"]
            holder.communicate(b"")
            for _ in range(100):
                if "udp" in box.listening:
                    break
                await asyncio.sleep(0.05)
            freed = box.status()
            assert freed["listening"] == {"udp": port, "snmp": other}
            assert freed["failed"] == {} and freed["conflicts"] == {}
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as device:
                device.sendto(b"<14>back", ("127.0.0.1", port))
            for _ in range(100):
                if box.buffer:
                    break
                await asyncio.sleep(0.05)
            assert box.peek()[0]["raw"] == "<14>back"
        finally:
            box.close()

    try:
        asyncio.run(run())
    finally:
        holder.kill()
        holder.wait()


@pytest.mark.skipif(os.name != "nt", reason="Windows shares UDP ports")
def test_no_program_can_share_the_port_unseen():
    """Another program on one address of this host would take its packets."""
    port = free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one:
        one.bind(("127.0.0.1", port))
        with pytest.raises(OSError):
            site_receiver.datagram_socket("0.0.0.0", port)
    with (
        site_receiver.datagram_socket("0.0.0.0", port),
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as late,
    ):
        late.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with pytest.raises(OSError):
            late.bind(("0.0.0.0", port))


def test_docker_status_names_the_host_port(tmp_path, monkeypatch):
    box = site_receiver.Intake(tmp_path)
    box.listening.update(udp=5514, tls=6514, snmp=5162)
    monkeypatch.setenv(
        "CONNECTOR_PUBLISHED", "udp=0.0.0.0:5514,tls=0.0.0.0:6514,snmp=127.0.0.1:"
    )
    monkeypatch.setenv("CONNECTOR_BUSY", "snmp:162:snmptrapd")
    status = box.status()
    # Up in the container but closed on the host is not "listening".
    assert status["listening"] == {"udp": 5514, "tls": 6514}
    assert status["ports"] == {"udp": 5514, "tls": 6514, "snmp": 162}
    assert status["conflicts"] == {"snmp": {"port": 162, "owner": "snmptrapd"}}
    assert status["failed"] == {"snmp": "UDP 162 is in use by snmptrapd"}
    monkeypatch.setenv("CONNECTOR_BUSY", "")
    assert box.status()["failed"] == {"snmp": "Not published on the host"}


def test_console_shows_ports_and_conflicts():
    import json
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("needs node")
    script = """
    const src = require('fs').readFileSync('syslog.js', 'utf8');
    const start = src.indexOf('function receiverPorts'), end = src.indexOf('const intakePorts');
    const f = new Function(src.slice(start, end) + 'return receiverPorts;')();
    console.log(JSON.stringify(JSON.parse(process.argv[1]).map(s => f(s))));
    """
    states = [
        # Before 0.9.0: no ports field, the page says what it said.
        {"listening": {"udp": 5514, "snmp": 5162}, "failed": {"tls": "OSError"}},
        {
            "listening": {"udp": 5514, "tls": 6514},
            "ports": {"udp": 5514, "tls": 6514, "snmp": 162},
            "conflicts": {"snmp": {"port": 162, "owner": "nmsmanager.exe"}},
            "failed": {"snmp": "UDP 162 is in use by nmsmanager.exe"},
        },
    ]
    done = subprocess.run(
        [node, "-e", script, json.dumps(states)],
        capture_output=True,
        encoding="utf-8",
        check=True,
    )
    old, new = json.loads(done.stdout)
    assert old["ports"] == ["Syslog UDP 514", "SNMPv3 traps UDP 162"]
    assert old["failed"] == ["tls: OSError"] and old["notes"] == []
    assert new["ports"] == ["Syslog UDP 5514", "Syslog TLS 6514"]
    assert "Set syslog to UDP port 5514 on the devices." in new["notes"]
    assert any("162 is held by nmsmanager.exe" in note for note in new["notes"])
