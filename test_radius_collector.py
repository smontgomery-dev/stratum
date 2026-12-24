"""RADIUS at the site connector: accounting packets, answers, limits, the listener,
and the checks of a RADIUS server. Every packet is built by hand and the RADIUS
server is a small one in this file. Nothing reaches a real device."""

import asyncio
import datetime
import socket
import ssl
import struct

import pytest

import radius_collector as rc
from radius_collector import Collector

NOW = 1_800_000_010.0
SECRET = "site-shared-secret"
SERVER, SWITCH = "10.0.0.9", "10.0.0.2"
SETTINGS = {"digest": "d1", "port": 1813}


def text(kind, value):
    return (kind, value.encode())


def number(kind, value):
    return (kind, struct.pack(">I", value))


def accounting(attributes, ident=7, secret=SECRET):
    """An Accounting-Request with the Request Authenticator RFC 2866 asks for."""
    body = rc.encode(rc.ACCOUNTING_REQUEST, ident, bytes(16), attributes)
    return body[:4] + rc.md5(body, secret.encode()) + body[20:]


def cisco(pair):
    value = pair.encode()
    return (26, struct.pack(">IBB", 9, 1, len(value) + 2) + value)


def aruba(kind, value):
    return (26, struct.pack(">IBB", 14823, kind, len(value) + 2) + value)


START = [
    number(40, 1),
    text(1, "CORP\\dana"),
    text(31, "AA-BB-CC-00-11-22"),
    text(30, "00-11-22-33-44-55"),
    (8, socket.inet_aton("10.0.20.31")),
    (4, socket.inet_aton(SWITCH)),
    text(32, "sw-floor2"),
    text(87, "GigabitEthernet1/0/14"),
    number(5, 50114),
    number(61, 15),
    text(44, "0000002A"),
    (81, b"\x01" + b"20"),
    cisco("audit-session-id=0A00000200000031"),
    cisco("method=dot1x"),
]


def collector():
    c = Collector(accept=lambda address: address.startswith("10."))
    c.configure(rc.settings(SETTINGS))
    return c


def heard(c, packet, source, moment=NOW):
    """What the server answers to a packet that this connector passes on, or None."""
    if not c.receive(packet, source, moment):
        return None
    reply = rc.response(packet, SECRET.encode())
    if reply:
        c.proven(source)
    return reply


def records(c, moment=NOW):
    """The records the server makes of the connector's next exchange."""
    sent = c.message(moment).get("records", [])
    read = [rc.opened(one, SECRET.encode())[1] for one in sent]
    return [r for r in read if r]


def test_settings_are_checked():
    assert rc.settings({"digest": ""}) is None  # off
    # A secret has no place here, whoever sends one.
    assert rc.settings(SETTINGS | {"secret": SECRET}) == SETTINGS
    for bad in (None, {}, SETTINGS | {"port": 514}, SETTINGS | {"port": "1813"}):
        with pytest.raises((ValueError, TypeError)):
            rc.settings(bad)


def test_a_session_start_is_answered_and_read():
    c = collector()
    packet = accounting(START)
    reply = heard(c, packet, SERVER, NOW)
    # RFC 2866: MD5 over the answer, the request's authenticator and the secret.
    assert reply[0] == rc.ACCOUNTING_RESPONSE and reply[1] == 7 and len(reply) == 20
    assert reply[4:] == rc.md5(reply[:4], packet[4:20], SECRET.encode())
    sent = c.message(NOW)
    # The connector cannot read it: it has no secret, and passes on what it heard.
    (kept,) = sent["records"]
    assert kept.keys() == {"source", "at", "sealed"}
    assert records(c) == [
        {
            "kind": "start",
            "user": "CORP\\dana",
            "mac": "aa:bb:cc:00:11:22",
            "ap": "00:11:22:33:44:55",
            "ip": "10.0.20.31",
            "nas": SWITCH,
            "nas_name": "sw-floor2",
            "port": "GigabitEthernet1/0/14",
            "medium": 15,
            "session": "0000002A",
            "vlan": "20",
            "audit": "0A00000200000031",
            "method": "dot1x",
            "source": SERVER,
            "at": int(NOW),
        }
    ]
    assert sent["clock"] == int(NOW) and sent["digest"] == "d1"
    c.delivered(sent)
    assert "records" not in c.message(NOW)


def test_a_stop_carries_time_data_and_cause():
    c = collector()
    stop = [
        number(40, 2),
        text(1, "dana"),
        text(31, "aabb.cc00.1122"),
        text(30, "00-11-22-33-44-55:Staff WiFi"),
        text(44, "s9"),
        number(46, 3600),
        number(42, 500),
        number(52, 2),  # two times 4 GB more
        number(43, 9000),
        number(49, 1),
        number(41, 30),
        number(61, 19),
        aruba(1, b"employee"),
        aruba(6, b"ap-lobby"),
        aruba(2, struct.pack(">I", 30)),
    ]
    heard(c, accounting(stop), SWITCH, NOW)
    (found,) = records(c)
    assert found["kind"] == "stop" and found["seconds"] == 3600 and found["cause"] == 1
    assert found["rx"] == 500 + (2 << 32) and found["tx"] == 9000
    assert found["ap"] == "00:11:22:33:44:55" and found["ssid"] == "Staff WiFi"
    assert found["role"] == "employee" and found["ap_name"] == "ap-lobby"
    assert found["vlan"] == "30" and found["mac"] == "aa:bb:cc:00:11:22"
    assert found["at"] == int(NOW) - 30  # Acct-Delay-Time


def test_a_wrong_secret_gets_no_answer():
    c = collector()
    assert heard(c, accounting(START, secret="another-secret"), SERVER, NOW) is None
    # The connector cannot tell. The server reads it and refuses it.
    (kept,) = c.message(NOW)["records"]
    assert rc.opened(kept, SECRET.encode()) == (False, None)
    assert rc.opened(kept | {"sealed": "%"}, SECRET.encode()) == (False, None)
    assert not c.senders[SERVER].proven


def test_made_up_senders_do_not_keep_a_real_one_out():
    """A source address is easy to forge. Senders that never proved the shared secret
    make room for new ones; a sender that proved it is never forgotten."""
    c = collector()
    assert heard(c, accounting(START), SWITCH, NOW)
    wrong = accounting(START, secret="another-secret")
    for n in range(rc.SENDERS + 40):
        assert heard(c, wrong, f"10.9.{n // 250}.{n % 250 + 1}", NOW + n) is None
    assert len(c.senders) == rc.SENDERS and SWITCH in c.senders
    assert "too many senders" not in c.refused
    assert "10.9.0.1" not in c.senders  # the one heard longest ago went first
    assert heard(c, accounting(START, ident=8), "10.8.0.1", NOW + 999)
    # Only when every place is held by a sender that proved the secret is one refused.
    for s in c.senders.values():
        s.proven = True
    assert heard(c, accounting(START, ident=9), "10.7.0.1", NOW + 999) is None
    assert c.refused["too many senders"] == 1


def test_only_the_sites_networks_and_only_accounting():
    c = collector()
    assert heard(c, accounting(START), "203.0.113.9", NOW) is None
    assert c.refused["outside management ranges"] == 1
    request = rc.encode(
        rc.ACCESS_REQUEST, 1, bytes(16), [text(1, "dana"), (2, b"x" * 16)]
    )
    assert heard(c, request, SERVER, NOW) is None
    assert heard(c, b"\x04\x01\x00", SERVER, NOW) is None
    assert heard(c, b"\x04\x01\x00\x20" + bytes(20), SERVER, NOW) is None
    assert c.refused["not accounting"] == 1 and c.refused["malformed"] == 2
    assert "records" not in c.message(NOW)
    off = Collector(accept=lambda address: True)
    assert not off.receive(accounting(START), SERVER, NOW)
    assert off.message(NOW) == {"digest": None}


def test_a_repeat_is_answered_but_counted_once():
    c = collector()
    packet = accounting(START)
    assert heard(c, packet, SERVER, NOW) == heard(c, packet, SERVER, NOW + 5)
    assert len(c.message(NOW)["records"]) == 1
    # The same identifier later is a new packet.
    heard(c, packet, SERVER, NOW + 120)
    assert len(c.message(NOW)["records"]) == 2


def test_proxy_state_goes_back_in_order():
    c = collector()
    packet = accounting([*START, (33, b"first"), (33, b"second")])
    reply = heard(c, packet, SERVER, NOW)
    _code, _ident, authenticator, attributes = rc.decode(reply)
    assert attributes == [(33, b"first"), (33, b"second")]
    assert authenticator == rc.md5(reply[:4], packet[4:20], reply[20:], SECRET.encode())


def test_a_restart_of_a_switch_and_packets_without_a_session():
    c = collector()
    heard(c, accounting([number(40, 7), (4, socket.inet_aton(SWITCH))]), SWITCH, NOW)
    # Answered, but there is nothing to keep.
    assert heard(c, accounting([number(40, 1), text(1, "dana")], 8), SWITCH, NOW)
    assert heard(c, accounting([text(1, "dana")], 9), SWITCH, NOW)
    assert records(c) == [
        {"kind": "on", "nas": SWITCH, "source": SWITCH, "at": int(NOW)}
    ]


def test_passwords_and_unknown_attributes_are_never_kept():
    c = collector()
    heard(
        c,
        accounting([*START, (2, b"p" * 16), (25, b"class"), (200, b"x")]),
        SERVER,
        NOW,
    )
    (found,) = records(c)
    assert "p" * 16 not in str(found) and set(found) <= {
        "kind", "user", "mac", "ap", "ip", "nas", "nas_name", "port", "medium",
        "session", "vlan", "audit", "method", "source", "at",
    }  # fmt: skip


def test_the_queue_is_bounded_and_survives_a_lost_exchange(monkeypatch):
    monkeypatch.setattr(rc, "QUEUE", 5)
    monkeypatch.setattr(rc, "SEND", 3)
    c = collector()
    for i in range(8):
        heard(c, accounting([number(40, 1), text(44, f"s{i}")], i), SERVER, NOW)
    assert c.refused["buffer full"] == 3
    first = c.message(NOW)
    assert [r["session"] for r in records(c)] == ["s3", "s4", "s5"]
    # Not delivered: the same records travel again.
    assert c.message(NOW)["records"] == first["records"]
    c.delivered(first)
    assert [r["session"] for r in records(c)] == ["s6", "s7"]
    c.configure(None)
    assert c.message(NOW) == {"digest": "d1"} and not c.queue


def test_the_activity_view_hears_about_every_packet(monkeypatch):
    calls = []

    class Activity:
        def saw(self, *a):
            calls.append(("saw", *a))

        def refuse(self, *a):
            calls.append(("refuse", *a))

    monkeypatch.setattr(rc.site_receiver, "ACTIVITY", Activity(), raising=False)
    c = collector()
    good, bad = accounting(START), accounting(START, secret="another-secret")
    c.receive(good, SERVER, NOW)
    c.receive(bad[:9], SERVER, NOW)
    assert calls == [
        ("saw", "radius-acct", SERVER, len(good)),
        ("refuse", "radius-acct", SERVER, "malformed", 9),
    ]
    assert SECRET not in str(calls) and "dana" not in str(calls)


def free():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_the_listener_answers_on_its_port(monkeypatch):
    monkeypatch.delenv("CONNECTOR_KIND", raising=False)
    monkeypatch.delenv("CONNECTOR_RADIUS_PUBLISHED", raising=False)

    async def run():
        port = free()
        c = Collector(accept=lambda address: True)
        c.host = "127.0.0.1"
        c.configure(rc.settings(SETTINGS | {"port": port}))
        await c.task
        assert c.status()["port"] == port and c.status()["failed"] is None
        packet = accounting(START)
        # Without a server to ask there is no answer, but the packet is kept.
        with pytest.raises(TimeoutError):
            await rc.ask("127.0.0.1", port, packet, wait=0.05)
        assert records(c)[0]["user"] == "CORP\\dana"

        def server(source, data, answer):
            answer(rc.response(data, SECRET.encode()))
            return True

        c.hear = server
        reply, ms = await rc.ask("127.0.0.1", port, packet)
        assert reply[0] == rc.ACCOUNTING_RESPONSE and ms >= 0
        assert len(records(c)) == 1 and c.senders["127.0.0.1"].proven
        # A second collector cannot have the port, and says who holds it.
        other = Collector(accept=lambda address: True)
        other.host = "127.0.0.1"
        other.configure(rc.settings(SETTINGS | {"port": port}))
        await asyncio.sleep(0.05)
        assert "in use" in other.status()["failed"]
        other.close()
        c.configure(None)
        await c.task
        assert c.open is None
        c.close()

    asyncio.run(run())


def test_docker_reports_the_port_its_host_publishes(monkeypatch):
    monkeypatch.setenv("CONNECTOR_KIND", "docker")
    monkeypatch.setenv("CONNECTOR_RADIUS_PUBLISHED", "accounting=0.0.0.0:11813")
    assert rc.published() == 11813
    c = collector()
    assert c.target() == 1813  # inside the container the port never moves
    monkeypatch.setenv("CONNECTOR_RADIUS_PUBLISHED", "accounting=127.0.0.1:")
    assert rc.published() is None
    monkeypatch.delenv("CONNECTOR_RADIUS_PUBLISHED")
    assert rc.published() is None  # an install from before this feature
    monkeypatch.delenv("CONNECTOR_KIND")
    assert rc.published() is False


# ------------------------------------------------------------ a RADIUS server


def certificate(tmp_path, days=45):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "radius.example.test")])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Issuing CA")])
    start = datetime.datetime(2026, 12, 1, tzinfo=datetime.UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0xABC123)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "cert.pem").write_bytes(made.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return made, int((start + datetime.timedelta(days=days)).timestamp())


class Radius(asyncio.DatagramProtocol):
    """A RADIUS server for the checks: answers Status-Server, rejects sign-ins, and
    speaks PEAP far enough to show its certificate, in fragments."""

    def __init__(self, secret=SECRET, folder=None, first=rc.EAP_PEAP, silent=False):
        self.secret = secret.encode()
        self.folder, self.first, self.silent = folder, first, silent
        self.seen: list = []
        self.pending: list[bytes] = []
        self.tls = None
        self.cancelled = False

    def connection_made(self, transport):
        self.transport = transport

    def reply(self, code, request, attributes, addr):
        body = rc.encode(code, request[1], bytes(16), attributes)
        signed = rc.md5(body[:4], request[4:20], body[20:], self.secret)
        self.transport.sendto(body[:4] + signed + body[20:], addr)

    def datagram_received(self, data, addr):
        code, _ident, _authenticator, attributes = rc.decode(data)
        self.seen.append((code, dict(attributes)))
        if self.silent:
            return
        signature = next(v for k, v in attributes if k == 80)
        blank = data.replace(signature, bytes(16), 1)
        assert rc.hmac_md5(self.secret, blank) == signature
        if code == rc.STATUS_SERVER:
            return self.reply(rc.ACCESS_ACCEPT, data, [], addr)
        message = b"".join(v for k, v in attributes if k == 79)
        if not message:
            return self.reply(rc.ACCESS_REJECT, data, [], addr)
        self.eap(data, message, addr)

    def challenge(self, request, eap, addr):
        chunks = [eap[i : i + 253] for i in range(0, len(eap), 253)]
        attributes = [*((79, c) for c in chunks), (24, b"state-1")]
        self.reply(rc.ACCESS_CHALLENGE, request, attributes, addr)

    def eap(self, request, message, addr):
        ident, kind = message[1], message[4]
        if kind == 1:  # identity
            if self.first != rc.EAP_PEAP:
                return self.challenge(
                    request, rc._eap(1, ident + 1, self.first, b"x"), addr
                )
            return self.challenge(
                request, rc._eap(1, ident + 1, rc.EAP_PEAP, b"\x20"), addr
            )
        if kind == 3:  # Nak
            assert rc.EAP_PEAP in message[5:]
            return self.challenge(
                request, rc._eap(1, ident + 1, rc.EAP_PEAP, b"\x20"), addr
            )
        payload = message[6:]
        if payload[:1] == b"\x15":
            self.cancelled = True
            return self.reply(rc.ACCESS_REJECT, request, [], addr)
        if payload:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.folder / "cert.pem", self.folder / "key.pem")
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            self.tls = context.wrap_bio(incoming, outgoing, server_side=True)
            incoming.write(payload)
            with pytest.raises(ssl.SSLWantReadError):
                self.tls.do_handshake()
            flight = outgoing.read()
            self.pending = [flight[i : i + 400] for i in range(0, len(flight), 400)]
            first = self.pending.pop(0)
            flags = bytes([0xC0 if self.pending else 0x80])
            body = flags + struct.pack(">I", len(flight)) + first
            return self.challenge(
                request, rc._eap(1, ident + 1, rc.EAP_PEAP, body), addr
            )
        piece = self.pending.pop(0)
        flags = b"\x40" if self.pending else b"\x00"
        return self.challenge(
            request, rc._eap(1, ident + 1, rc.EAP_PEAP, flags + piece), addr
        )


async def serving(**more):
    loop = asyncio.get_running_loop()
    transport, server = await loop.create_datagram_endpoint(
        lambda: Radius(**more), local_addr=("127.0.0.1", 0)
    )
    return transport, server, transport.get_extra_info("sockname")[1]


def checking(port, mode="status", **more):
    server = {"id": "s1", "address": "127.0.0.1", "port": port, "check": mode}
    server |= {"certificate": False} | more
    return rc.Checker(SECRET.encode(), [server], lambda a: True, None), server


def test_status_server_and_a_test_sign_in_measure_the_answer():
    async def run():
        transport, server, port = await serving()
        c, s = checking(port)
        got = await c.check(s)
        assert got["server"] == "s1" and "error" not in got and got["ms"] >= 0
        assert server.seen[-1][0] == rc.STATUS_SERVER
        c, s = checking(port, "login")
        got = await c.check(s)
        assert "error" not in got and got["mode"] == "login"
        code, attributes = server.seen[-1]
        assert code == rc.ACCESS_REQUEST
        assert attributes[1] == rc.CHECK_USER.encode() and len(attributes[2]) == 16
        transport.close()

    asyncio.run(run())


def test_a_check_tells_silence_from_a_wrong_secret(monkeypatch):
    monkeypatch.setattr(rc, "CHECK_WAIT", 0.05)

    async def run():
        transport, server, port = await serving(silent=True)
        c, s = checking(port)
        assert (await c.check(s))["error"] == "timeout"
        assert len(server.seen) == rc.CHECK_TRIES  # asked again before giving up
        transport.close()
        transport, server, port = await serving(secret="what-the-server-has")
        server.datagram_received = lambda data, addr: server.reply(
            rc.ACCESS_ACCEPT, data, [], addr
        )
        c, s = checking(port)
        got = await c.check(s)
        assert got["error"] == "secret" and "ms" in got
        transport.close()
        # Outside the site's networks nothing is sent at all.
        c, s = checking(port)
        c.reach = lambda address: False
        assert (await c.check(s))["error"] == "outside"

    asyncio.run(run())


@pytest.mark.parametrize("first", [rc.EAP_PEAP, 4])
def test_the_servers_certificate_is_read_and_the_sign_in_called_off(tmp_path, first):
    _made, expires = certificate(tmp_path)

    async def run():
        transport, server, port = await serving(folder=tmp_path, first=first)
        c, s = checking(port, certificate=True)
        got = await c.certificate(s)
        transport.close()
        return got, server

    got, server = asyncio.run(run())
    assert got["certificate"] == {
        "subject": "radius.example.test",
        "issuer": "Example Issuing CA",
        "starts": expires - 45 * 86400,
        "expires": expires,
        "serial": "abc123",
        "fingerprint": got["certificate"]["fingerprint"],
    }
    assert len(got["certificate"]["fingerprint"]) == 64
    assert server.cancelled and len(server.seen) >= 4  # a fragment was fetched
    # No real account: the outer name is "anonymous" and no password is sent.
    assert all(a[1] == b"stratum-health-check" and 2 not in a for _, a in server.seen)


def test_a_server_that_rejects_the_test_says_so(tmp_path):
    async def run():
        transport, server, port = await serving()
        server.eap = lambda request, message, addr: server.reply(
            rc.ACCESS_REJECT, request, [], addr
        )
        c, s = checking(port)
        got = await c.certificate(s)
        transport.close()
        return got

    assert asyncio.run(run())["certificate_error"] == "rejected"


def test_the_handshake_reader():
    assert rc.leaf(b"") is None
    with pytest.raises(rc.NoCertificate):
        rc.leaf(b"\x15\x03\x03\x00\x02\x02\x28")  # an alert
    done = b"\x0e\x00\x00\x00"
    with pytest.raises(rc.NoCertificate):
        rc.leaf(b"\x16\x03\x03" + struct.pack(">H", len(done)) + done)
    der = b"D" * 300
    listed = len(der).to_bytes(3, "big") + der
    message = (
        b"\x0b"
        + (len(listed) + 3).to_bytes(3, "big")
        + len(listed).to_bytes(3, "big")
        + listed
    )
    whole = b"\x16\x03\x03" + struct.pack(">H", len(message)) + message
    assert rc.leaf(whole) == der
    assert rc.leaf(whole[:-10]) is None  # still on its way
    # Split over two records, as long certificates are.
    a, b = message[:100], message[100:]
    split = b"".join(b"\x16\x03\x03" + struct.pack(">H", len(p)) + p for p in (a, b))
    assert rc.leaf(split) == der
