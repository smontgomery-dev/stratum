"""Sign-in logs of RADIUS servers and switches. The lines are written after each
vendor's documented format, with made-up names and addresses. None came from a real
server."""

import pytest

import radius_logs
from radius_logs import Assembler, named, parse, reason, switch

HEAD = "<181>Dec 22 10:15:30 ise01 "
ISE_FAILED = (
    HEAD + "CISE_Failed_Attempts 0000012345 1 0 2026-12-22 10:15:30.123 -05:00 0001234567 5400 "
    "NOTICE Failed-Attempt: Authentication failed, ConfigVersionId=123, Device IP Address=10.0.0.2, "
    "Device Port=1645, DestinationIPAddress=10.0.0.9, DestinationPort=1812, RadiusPacketType=AccessRequest, "
    "UserName=CORP\\\\dana, Protocol=Radius, NetworkDeviceName=sw-floor2, User-Name=dana, "
    "NAS-IP-Address=10.0.0.2, NAS-Port=50114, Service-Type=Framed, Called-Station-ID=00-11-22-33-44-55, "
    "Calling-Station-ID=AA-BB-CC-00-11-22, NAS-Port-Type=Ethernet, NAS-Port-Id=GigabitEthernet1/0/14, "
    "cisco-av-pair=service-type=Framed, cisco-av-pair=audit-session-id=0A00000200000031, "
    "cisco-av-pair=method=dot1x, "
    "FailureReason=24408 User authentication against Active Directory failed since user has entered the wrong password, "
    "Step=11001, Step=11017, AuthenticationMethod=MSCHAPV2, EapAuthentication=EAP-MSCHAPv2, EapTunnel=PEAP, "
    "Response={RadiusPacketType=AccessReject; },"
)  # fmt: skip
ISE_PASSED = (
    HEAD + "CISE_Passed_Authentications 0000012346 1 0 2026-12-22 10:16:01.004 -05:00 0001234570 5200 "
    "NOTICE Passed-Authentication: Authentication succeeded, ConfigVersionId=123, Device IP Address=10.0.0.2, "
    "UserName=host/pc-114.corp.example, Protocol=Radius, NetworkDeviceName=sw-floor2, NAS-IP-Address=10.0.0.2, "
    "NAS-Port-Id=GigabitEthernet1/0/14, Calling-Station-ID=AA-BB-CC-00-11-22, Framed-IP-Address=10.0.20.31, "
    "cisco-av-pair=method=dot1x, AuthenticationMethod=x509_PKI, EapAuthentication=EAP-TLS, "
    "SelectedAuthorizationProfiles=Corp-Access, AuthorizationPolicyMatchedRule=Domain computers, "
    "Subject - Common Name=pc-114.corp.example, Issuer - Common Name=Example Issuing CA, "
    "Serial Number=61 00 00 0A 2B, Days to Expiry=12, Subject=CN\\=pc-114.corp.example\\,OU\\=Computers,"
)  # fmt: skip


def test_ise_failed_sign_in():
    got = parse(ISE_FAILED, "10.0.0.9")
    assert got == {
        "type": "auth",
        "origin": "ise",
        "outcome": "failed",
        "user": "CORP\\dana",
        "mac": "aa:bb:cc:00:11:22",
        "nas": "10.0.0.2",
        "nas_name": "sw-floor2",
        "port": "GigabitEthernet1/0/14",
        "method": "dot1x",
        "protocol": "PEAP / EAP-MSCHAPv2",
        "detail": "24408 User authentication against Active Directory failed since user has entered the wrong password",
        "server": "ise01",
        "reason": "credentials",
    }


def test_ise_passed_sign_in_with_a_certificate():
    got = parse(ISE_PASSED, "10.0.0.9")
    assert got["outcome"] == "passed" and "reason" not in got
    assert got["ip"] == "10.0.20.31" and got["policy"] == "Domain computers"
    assert got["protocol"] == "EAP-TLS" and got["method"] == "dot1x"
    assert got["certificate"] == {
        "subject": "pc-114.corp.example",
        "issuer": "Example Issuing CA",
        "serial": "6100000a2b",
        "days": 12,
    }


def test_ise_messages_in_parts_are_put_together():
    cut = ISE_FAILED.index("FailureReason")
    body = ISE_FAILED[len(HEAD + "CISE_Failed_Attempts 0000012345 1 0 ") :]
    cut -= len(HEAD + "CISE_Failed_Attempts 0000012345 1 0 ")
    first = HEAD + "CISE_Failed_Attempts 0000012345 2 0 " + body[:cut]
    second = HEAD + "CISE_Failed_Attempts 0000012345 2 1 " + body[cut:]
    held = Assembler()
    assert parse(second, "10.0.0.9", held) is None  # any order
    assert parse(first, "10.0.0.8", held) is None  # another server's message
    got = parse(first, "10.0.0.9", held)
    assert got["reason"] == "credentials" and got["mac"] == "aa:bb:cc:00:11:22"
    assert not [k for k in held.parts if k[1] == "10.0.0.9"]
    # Two organizations with a server at the same address never share parts.
    held = Assembler()
    assert parse(second, "10.0.0.9", held, ("one", "hq")) is None
    assert parse(first, "10.0.0.9", held, ("two", "hq")) is None
    assert parse(first, "10.0.0.9", held, ("one", "hq"))["reason"] == "credentials"
    assert list(held.parts) == [(("two", "hq"), "10.0.0.9", "CISE_Failed_Attempts", "0000012345")]  # fmt: skip


def test_ise_accounting_and_what_is_left_out():
    line = (
        HEAD + "CISE_RADIUS_Accounting 0000070618 1 0 2026-12-22 11:11:47.028 -05:00 0000000042 3001 "
        "NOTICE Radius-Accounting: RADIUS Accounting stop request, ConfigVersionId=5, Device IP Address=10.0.0.2, "
        "UserName=dana, NetworkDeviceName=sw-floor2, NAS-IP-Address=10.0.0.2, NAS-Port-Id=Gi1/0/14, "
        "Framed-IP-Address=10.0.20.31, Calling-Station-ID=AA-BB-CC-00-11-22, NAS-Port-Type=Ethernet, "
        "Acct-Status-Type=Stop, Acct-Session-Id=0000002A, Acct-Session-Time=3600, Acct-Input-Octets=500, "
        "Acct-Output-Octets=9000, Acct-Terminate-Cause=User Request, cisco-av-pair=vlan-id=20,"
    )  # fmt: skip
    assert parse(line, "10.0.0.9") == {
        "type": "accounting",
        "kind": "stop",
        "user": "dana",
        "mac": "aa:bb:cc:00:11:22",
        "ip": "10.0.20.31",
        "nas": "10.0.0.2",
        "nas_name": "sw-floor2",
        "port": "Gi1/0/14",
        "medium": 15,
        "session": "0000002A",
        "seconds": 3600,
        "rx": 500,
        "tx": 9000,
        "cause": "User Request",
        "vlan": "20",
    }
    # Device administration (TACACS+) and other categories are not sign-ins to the network.
    assert parse(ISE_FAILED.replace("Protocol=Radius", "Protocol=Tacacs"), "x") is None
    assert (
        parse(
            HEAD + "CISE_Administrative_and_Operational_Audit 0000000001 1 0 x=1,", "x"
        )
        is None
    )


def test_clearpass_session_log():
    line = (
        "<143>Dec 22 10:15:31 2026-12-22 10:15:31,151 10.0.0.9 Stratum sign-ins 12 1 0 "
        "Common.Username=dana,Common.Service=Corp 802.1X Wireless,Common.Roles=[Employee], [User Authenticated],"
        "Common.Host-MAC-Address=aabbcc001122,Common.NAS-IP-Address=10.0.0.2,Common.NAS-Port=7,"
        "Common.Request-Timestamp=2026-12-22 10:15:30+00,Common.Login-Status=REJECT,Common.Error-Code=216,"
        "RADIUS.Auth-Method=EAP-PEAP,EAP-MSCHAPv2,Common.Enforcement-Profiles=[Deny Access Profile]"
    )  # fmt: skip
    got = parse(line, "10.0.0.9")
    assert got["outcome"] == "failed" and got["reason"] == "credentials"
    assert got["user"] == "dana" and got["mac"] == "aa:bb:cc:00:11:22"
    assert got["nas"] == "10.0.0.2" and got["port"] == "7"
    assert got["protocol"] == "EAP-PEAP,EAP-MSCHAPv2" and got["method"] == "dot1x"
    assert (
        got["detail"] == "ClearPass error 216"
        and got["policy"] == "Deny Access Profile"
    )
    ok = line.replace("REJECT", "ACCEPT").replace("Error-Code=216", "Error-Code=0")
    assert parse(ok, "x")["outcome"] == "passed"
    # Its own words win over the number when both are there.
    said = line + ",Common.Alerts=User account is locked out"
    assert parse(said, "x")["reason"] == "account_locked"
    timed = line.replace("REJECT", "TIMEOUT").replace("=216", "=9002")
    assert parse(timed, "x")["reason"] == "eap_timeout"
    accounting = (
        "<143>Dec 22 10:20:00 cppm Stratum accounting 13 1 0 RADIUS.Acct-Username=dana,"
        "RADIUS.Acct-Calling-Station-Id=AA-BB-CC-00-11-22,RADIUS.Acct-Framed-IP-Address=10.0.20.31,"
        "RADIUS.Acct-NAS-IP-Address=10.0.0.2,RADIUS.Acct-NAS-Port=7,RADIUS.Acct-Session-Id=R0001,"
        "RADIUS.Acct-Status-Type=Interim-Update,RADIUS.Acct-Session-Time=600,RADIUS.Acct-Input-Octets=77"
    )
    got = parse(accounting, "x")
    assert got["type"] == "accounting" and got["kind"] == "update"
    assert got["session"] == "R0001" and got["seconds"] == 600 and got["rx"] == 77


@pytest.mark.parametrize(
    "line,want",
    [
        (
            "<30>Dec 22 10:15:30 radius1 radiusd[812]: (42) Login OK: [dana] (from client sw-floor2 port 50114 cli AA-BB-CC-00-11-22)",
            {"outcome": "passed", "user": "dana", "mac": "aa:bb:cc:00:11:22", "nas_name": "sw-floor2", "port": "50114", "server": "radius1"},
        ),
        (
            ("Mon Dec 22 10:15:30 2026 : Auth: (11577) Login incorrect (mschap: MS-CHAP2-Response is incorrect): "
            "[corp\\larry/<via Auth-Type = eap>] (from client ap-lobby port 0 cli 02-00-00-00-00-01 via TLS tunnel)"),
            {"outcome": "failed", "user": "corp\\larry", "reason": "credentials", "method": "dot1x"},
        ),
        (
            ("radiusd[9]: (7) Login incorrect (No Auth-Type found: rejecting the user via Post-Auth-Type = Reject): "
            "[aabbcc001122/aabbcc001122] (from client sw1 port 14 cli AA-BB-CC-00-11-22)"),
            {"outcome": "failed", "user": "aabbcc001122", "method": "mab"},
        ),
        (
            "radiusd[9]: Invalid user: [guest] (from client sw1 port 3)",
            {"outcome": "failed", "user": "guest", "reason": "unknown_user", "mac": ""},
        ),
    ],
)  # fmt: skip
def test_freeradius(line, want):
    got = parse(line, "10.0.0.9")
    assert got["origin"] == "freeradius"
    assert {k: got.get(k) for k in want} == want


def test_freeradius_never_keeps_a_logged_password():
    line = "radiusd[9]: (3) Login incorrect: [dana/Winter2026!] (from client sw1 port 14 cli AA-BB-CC-00-11-22)"
    got = parse(line, "x")
    assert got["user"] == "dana" and got["reason"] == "credentials"
    assert "Winter2026" not in str(got)
    # The outer half of a tunnelled sign-in names nobody.
    outer = "radiusd[9]: (4) Login OK: [anonymous] (from client sw1 port 14 cli AA-BB-CC-00-11-22)"
    assert parse(outer, "x") is None


NPS_DENIED = (
    "<13>Dec 22 10:15:30 NPS01 Microsoft-Windows-Security-Auditing[624]: Network Policy Server denied access to a user.\r\n\r\n"
    "Contact the Network Policy Server administrator for more information.\r\n\r\nUser:\r\n\tSecurity ID:\t\t\tNULL SID\r\n"
    "\tAccount Name:\t\t\tdana\r\n\tAccount Domain:\t\t\tCORP\r\n\tFully Qualified Account Name:\tCORP\\dana\r\n\r\n"
    "Client Machine:\r\n\tSecurity ID:\t\t\tNULL SID\r\n\tAccount Name:\t\t\t-\r\n\tFully Qualified Account Name:\t-\r\n"
    "\tCalled Station Identifier:\t\t00-11-22-33-44-55:Staff WiFi\r\n\tCalling Station Identifier:\t\tAA-BB-CC-00-11-22\r\n\r\n"
    "NAS:\r\n\tNAS IPv4 Address:\t\t10.0.0.2\r\n\tNAS IPv6 Address:\t\t-\r\n\tNAS Identifier:\t\t\tap-lobby\r\n"
    "\tNAS Port-Type:\t\t\tWireless - IEEE 802.11\r\n\tNAS Port:\t\t\t1\r\n\r\nRADIUS Client:\r\n"
    "\tClient Friendly Name:\t\tap-lobby\r\n\tClient IP Address:\t\t\t10.0.0.2\r\n\r\nAuthentication Details:\r\n"
    "\tConnection Request Policy Name:\tSecure Wireless Connections\r\n\tNetwork Policy Name:\t\tStaff wireless\r\n"
    "\tAuthentication Provider:\t\tWindows\r\n\tAuthentication Server:\t\tNPS01.corp.example\r\n"
    "\tAuthentication Type:\t\tPEAP\r\n\tEAP Type:\t\t\tMicrosoft: Secured password (EAP-MSCHAP v2)\r\n"
    "\tAccount Session Identifier:\t\t-\r\n\tLogging Results:\t\t\tAccounting information was written to the local log file.\r\n"
    "\tReason Code:\t\t\t16\r\n\tReason:\t\t\t\tAuthentication failed due to a user credentials mismatch. "
    "Either the user name provided does not map to an existing user account or the password was incorrect."
)  # fmt: skip


@pytest.mark.parametrize(
    "line",
    [
        NPS_DENIED,
        NPS_DENIED.replace("\r\n", "#015#012").replace("\t", "#011"),
        NPS_DENIED.replace("\r\n", "\\r\\n").replace("\t", "\\t"),
    ],
)
def test_nps_event_text_as_forwarders_send_it(line):
    got = parse(line, "10.0.0.9")
    assert got["origin"] == "nps" and got["outcome"] == "failed"
    assert got["user"] == "CORP\\dana" and got["mac"] == "aa:bb:cc:00:11:22"
    assert (
        got["nas"] == "10.0.0.2"
        and got["nas_name"] == "ap-lobby"
        and got["port"] == "1"
    )
    assert got["reason"] == "credentials" and got["policy"] == "Staff wireless"
    assert got["protocol"].startswith("PEAP / Microsoft: Secured password")
    assert got["ssid"] == "Staff WiFi" and got["server"] == "NPS01.corp.example"


def test_nps_as_json_and_granted():
    line = (
        '<14>Dec 22 10:16:00 NPS01 nxlog: {"EventID":6272,"Hostname":"NPS01","SubjectUserName":"dana",'
        '"FullyQualifiedSubjectUserName":"CORP\\\\dana","CallingStationID":"AA-BB-CC-00-11-22",'
        '"NASIPv4Address":"10.0.0.2","NASIdentifier":"sw-floor2","NASPort":"50114","NASPortType":"Ethernet",'
        '"NetworkPolicyName":"Wired 802.1X","AuthenticationType":"EAP","EAPType":"Microsoft: Smart Card or other certificate",'
        '"ReasonCode":"0","Reason":"The operation completed successfully."}'
    )
    got = parse(line, "x")
    assert got["outcome"] == "passed" and got["user"] == "CORP\\dana"
    assert got["nas_name"] == "sw-floor2" and got["method"] == "dot1x"
    granted = NPS_DENIED.replace("denied access to", "granted access to")
    assert parse(granted, "x")["outcome"] == "passed"
    # A number alone is enough when the text says nothing Stratum knows.
    odd = (
        line.replace("6272", "6273")
        .replace('"0"', '"36"')
        .replace("The operation completed successfully.", "See the event log.")
    )
    assert parse(odd, "x")["reason"] == "account_locked"
    assert parse('<14>Dec 22 10:16:00 NPS01 nxlog: {"EventID":4624}', "x") is None


def test_numbers_that_are_not_numbers_do_not_stop_the_reader():
    """str.isdigit accepts "²" and int() refuses it. A log line may hold anything."""
    odd = ISE_PASSED.replace("Days to Expiry=12", "Days to Expiry=--1²")
    assert "certificate" not in parse(odd, "x")
    assert parse(ISE_PASSED, "x")["certificate"]["days"] == 12
    assert parse('<14>Dec 22 10:16:00 NPS01 nxlog: {"EventID":"627²"}', "x") is None
    assert radius_logs._int("36²") is None and radius_logs._medium("1²") is None
    assert radius_logs._int(" 36 ") == 36 and radius_logs._medium("19") == 19


@pytest.mark.parametrize(
    "text,want",
    [
        ("22056 Subject not found in the applicable identity store(s)", "unknown_user"),
        ("22040 Wrong password or invalid shared secret", "credentials"),
        ("24415 User authentication against Active Directory failed since user's account is locked out", "account_locked"),
        ("24407 User authentication against Active Directory failed since user is required to change password at next logon", "password_expired"),
        ("12321 PEAP failed SSL/TLS handshake because the client rejected the ISE local-certificate", "server_cert"),
        ("12511 Unexpectedly received TLS alert message; treating as a rejection by the client", "server_cert"),
        ("12514 EAP-TLS failed SSL/TLS handshake because of an unknown CA in the client certificates chain", "cert_untrusted"),
        ("12516 EAP-TLS failed SSL/TLS handshake because of an expired certificate in the client certificates chain", "cert_expired"),
        ("5440 Endpoint abandoned EAP session and started new", "eap_timeout"),
        ("5411 Supplicant stopped responding to ISE", "eap_timeout"),
        ("15039 Rejected per authorization profile", "policy"),
        ("11007 Could not locate Network Device or AAA Client", "unknown_nas"),
        ("11036 The Message-Authenticator RADIUS attribute is invalid", "bad_secret"),
        ("12003 Failed to negotiate EAP because EAP-TLS not allowed in the Allowed Protocols", "method"),
        ("24401 Could not establish connection with ACS Active Directory agent; Active Directory operation failed", "directory"),
        ("The certificate chain was issued by an authority that is not trusted.", "cert_untrusted"),
        ("The user account is disabled.", "account_disabled"),
        ("The connection request did not match any configured network policy.", "policy"),
        ("The user attempted to use an authentication method that is not enabled on the matching network policy.", "method"),
        ("eap_peap: TLS Alert read:fatal:unknown CA", "cert_untrusted"),
        ("something nobody wrote down", "other"),
        ("", "other"),
    ],
)  # fmt: skip
def test_reasons_in_plain_words(text, want):
    assert reason(text) == want
    assert want in radius_logs.REASONS


def test_a_mac_sign_in_has_no_password_to_get_wrong():
    assert (
        reason("22056 Subject not found in the applicable identity store(s)", "mab")
        == "unknown_device"
    )
    assert reason("Wrong password", "mab") == "unknown_device"
    assert all(len(v) == 3 and all(v) for v in radius_logs.REASONS.values())


def test_names_are_compared_without_their_domain():
    assert (
        radius_logs.who("CORP\\Dana") == radius_logs.who("dana@corp.example") == "dana"
    )
    assert radius_logs.who("host/pc-114.corp.example") == "host/pc-114.corp.example"
    assert radius_logs.person("CORP\\Dana")
    for name in (
        "",
        "PC-114$",
        "host/pc-114.corp.example",
        "anonymous",
        "aa-bb-cc-00-11-22",
        "aabbcc001122",
    ):
        assert not radius_logs.person(name)


@pytest.mark.parametrize(
    "line,want",
    [
        (
            ("<189>4611: Dec 22 10:15:30.111: %DOT1X-5-FAIL: Switch 1 R0/0: sessmgrd: Authentication failed for client "
            "(aabb.cc00.1122) with reason (Cred Fail) on Interface Gi1/0/14 AuditSessionID 0A00000200000031 Username: dana"),
            {"outcome": "failed", "mac": "aa:bb:cc:00:11:22", "port": "Gi1/0/14", "reason": "credentials", "user": "dana", "method": "dot1x"},
        ),
        (
            "<189>4612: %DOT1X-5-SUCCESS: Authentication successful for client (aabb.cc00.1122) on Interface Gi1/0/14 AuditSessionID 0A0000",
            {"outcome": "passed", "mac": "aa:bb:cc:00:11:22", "port": "Gi1/0/14", "method": "dot1x"},
        ),
        (
            "<189>4613: %MAB-5-FAIL: Authentication failed for client (0011.2233.4455) on Interface Gi1/0/3 AuditSessionID 0A0001",
            {"outcome": "failed", "reason": "unknown_device", "method": "mab"},
        ),
        (
            "<189>4614: %DOT1X-5-FAIL: Authentication failed for client (aabb.cc00.1122) with reason (AAA Server Down) on Interface Gi1/0/14",
            {"outcome": "failed", "reason": "server_down"},
        ),
        (
            ("<189>4615: %SESSION_MGR-5-FAIL: Switch 1 R0/0: sessmgrd: Authorization failed or unapplied for client (aabb.cc00.1122) "
            "on Interface GigabitEthernet1/0/14 AuditSessionID 0A00. Failure Reason: VLAN Failure. Failed attribute name vlan-id."),
            {"outcome": "failed", "reason": "policy", "detail": "VLAN Failure"},
        ),
        ("<187>%RADIUS-4-RADIUS_DEAD: RADIUS server 10.0.0.9:1812,1813 is not responding.", {"type": "outage", "server": "10.0.0.9", "down": True}),
        ("<187>%RADIUS-4-RADIUS_ALIVE: RADIUS server 10.0.0.9:1812,1813 is being marked alive.", {"type": "outage", "server": "10.0.0.9", "down": False}),
        ("<187>%RADIUS-3-ALLDEADSERVER: Group ISE: No active radius servers found. Id 12.", {"type": "outage", "server": "", "down": True}),
        ("<187>%RADIUS-6-SERVERALIVE: Group ISE: Radius server 10.0.0.9:1812,1813 is responding again (previously dead).", {"type": "outage", "server": "10.0.0.9", "down": False}),
    ],
)  # fmt: skip
def test_what_switches_say(line, want):
    assert radius_logs.QUICK.search(line)
    got = switch(line)
    assert {k: got.get(k) for k in want} == want


def test_switch_lines_that_are_not_sign_ins():
    assert (
        switch(
            "%AUTHMGR-5-SUCCESS: Authorization succeeded for client (aabb.cc00.1122) on Interface Gi1/0/14"
        )
        is None
    )
    assert (
        switch(
            "%AUTHMGR-5-START: Starting 'dot1x' for client (aabb.cc00.1122) on Interface Gi1/0/14"
        )
        is None
    )
    assert switch("%LINK-3-UPDOWN: Interface Gi1/0/14, changed state to up") is None
    assert (
        parse("<30>Dec 22 10:15:30 host sshd[1]: Accepted password for root", "x")
        is None
    )
    assert parse(None) is None and parse("x" * 80_000) is None


@pytest.mark.parametrize(
    "user,name,realm,account",
    [
        ("CORP\\dana.reyes", "dana.reyes", "CORP", "user"),
        ("dana@corp.example", "dana", "corp.example", "user"),
        ("Dana", "Dana", "", "user"),
        ("host/pc-114.corp.example", "pc-114.corp.example", "", "computer"),
        ("CORP\\PC-114$", "PC-114", "CORP", "computer"),
        ("aabbcc001122", "", "", "mac"),
        ("AA-BB-CC-00-11-22", "", "", "mac"),
        ("anonymous@corp.example", "", "corp.example", "hidden"),
        ("", "", "", "none"),
    ],
)
def test_names_in_the_parts_a_person_reads(user, name, realm, account):
    assert named(user) == {"name": name, "realm": realm, "account": account}
