"""The read-only SNMP manager and the firewall driver, against a small agent."""

import asyncio

import pytest

import drivers
import snmp_trap as snmp
from snmp_trap import _children, _enc, _enc_int, _enc_oid, _tlv

ENGINE = b"\x80\x00\x30\x44\x04agent-one"
CREDS = {
    "username": "stratum",
    "auth": "sha256",
    "auth_password": "authentication-pw",
    "priv": "aes",
    "priv_password": "privacy-password",
}
SYS = "1.3.6.1.2.1.1."
IFX = "1.3.6.1.2.1.31.1.1.1."
IF = "1.3.6.1.2.1.2.2.1."
FORTI = "1.3.6.1.4.1.12356.101.4.1."


def text(value):
    return 0x04, value.encode()


def number(value, tag=0x02):
    return tag, _enc_int(value)[2:]


def tree():
    data = {
        SYS + "1.0": text("FortiGate-60F"),
        SYS + "2.0": (0x06, _enc_oid("1.3.6.1.4.1.12356.101.1.641")[2:]),
        SYS + "3.0": number(8640000, 0x43),
        SYS + "5.0": text("edge-fw"),
        "1.3.6.1.2.1.47.1.1.1.1.13.1": text("FGT_60F"),
        "1.3.6.1.4.1.12356.100.1.1.1.0": text("FGT60FTK00000000"),
        FORTI + "1.0": text("v7.4.4,build2662,240514 (GA.F)"),
        FORTI + "3.0": number(7, 0x42),
        FORTI + "4.0": number(41, 0x42),
        FORTI + "6.0": number(50),
        FORTI + "7.0": number(200),
        FORTI + "8.0": number(1234, 0x42),
        FORTI + "11.0": number(15, 0x42),
        "1.3.6.1.4.1.12356.101.13.1.1.0": number(1),
        "1.3.6.1.4.1.12356.101.12.1.1.0": number(2),
    }
    for i, (name, alias, up, mbps) in enumerate(
        (("wan1", "Internet", 1, 1000), ("internal", "", 1, 1000), ("dmz", "", 2, 0)), 1
    ):
        data[f"{IFX}1.{i}"] = text(name)
        data[f"{IFX}18.{i}"] = text(alias)
        data[f"{IFX}15.{i}"] = number(mbps, 0x42)
        data[f"{IFX}6.{i}"] = number(1_000_000 * i, 0x46)
        data[f"{IFX}10.{i}"] = number(500_000 * i, 0x46)
        data[f"{IF}8.{i}"] = number(up)
        data[f"{IF}7.{i}"] = number(2 if name == "dmz" else 1)
    return data


def key(oid):
    return tuple(int(n) for n in oid.split("."))


class Agent(asyncio.DatagramProtocol):
    """Answers GET and GETBULK from `data`, as v2c or SNMPv3 authPriv."""

    def __init__(self, data, community=None, credentials=None):
        self.data, self.community = data, community
        self.credentials = credentials
        self.seen: list[int] = []
        self.steps = 0

    def connection_made(self, transport):
        self.transport = transport

    def answer(self, tag, request, repeat, oids):
        self.seen.append(tag)
        ordered = sorted(self.data, key=key)
        binds = []
        if tag == 0xA0:
            for oid in oids:
                kind, raw = self.data.get(oid, (0x80, b""))
                binds.append(_enc(0x30, _enc_oid(oid) + _enc(kind, raw)))
        else:
            after = [o for o in ordered if key(o) > key(oids[0])][:repeat]
            for oid in after:
                value = self.data[oid]
                if oid.startswith((IFX + "6.", IFX + "10.")):
                    # Counters move between reads: 1 Mbit/s in, half that out.
                    self.steps += 1
                    value = number(snmp._uint(value[1]) + self.steps * 250_000, 0x46)
                binds.append(_enc(0x30, _enc_oid(oid) + _enc(*value)))
            if len(after) < repeat:
                binds.append(_enc(0x30, _enc_oid(oids[0]) + _enc(0x82, b"")))
        return _enc(
            0xA2,
            _enc_int(request) + _enc_int(0) + _enc_int(0) + _enc(0x30, b"".join(binds)),
        )

    def report(self, oid, addr):
        q = drivers.Query(credentials=self.credentials)
        q.engine, q.boots, q.engine_time = ENGINE, 4, 1000
        binds = _enc(0x30, _enc_oid(oid) + _enc(0x41, b"\x01"))
        pdu = _enc(0xA8, _enc_int(0) + _enc_int(0) + _enc_int(0) + _enc(0x30, binds))
        self.transport.sendto(q._v3(pdu, False), addr)

    def request(self, body, start, end):
        fields = _children(body, start, end)
        request = snmp._int(body[fields[0][1] : fields[0][2]])
        repeat = snmp._int(body[fields[2][1] : fields[2][2]])
        oids = [
            snmp._oid(body[_children(body, s, e)[0][1] : _children(body, s, e)[0][2]])
            for _, s, e in _children(body, fields[3][1], fields[3][2])
        ]
        return request, repeat, oids

    def datagram_received(self, data, addr):
        _, s, e = _tlv(data, 0)
        parts = _children(data, s, e)
        if snmp._int(data[parts[0][1] : parts[0][2]]) == 1:
            if data[parts[1][1] : parts[1][2]].decode() != self.community:
                return  # a wrong community gets no answer
            request, repeat, oids = self.request(data, parts[2][1], parts[2][2])
            pdu = self.answer(parts[2][0], request, repeat, oids)
            message = _enc(
                0x30, _enc_int(1) + _enc(0x04, self.community.encode()) + pdu
            )
            return self.transport.sendto(message, addr)
        # SNMPv3. A message that names no engine is discovery.
        usm = _children(data, *_tlv(data, parts[2][1])[1:])
        if not data[usm[0][1] : usm[0][2]]:
            return self.report("1.3.6.1.6.3.15.1.1.4.0", addr)
        if data[usm[3][1] : usm[3][2]].decode() != self.credentials.username:
            return self.report("1.3.6.1.6.3.15.1.1.3.0", addr)
        q = drivers.Query(credentials=self.credentials)
        try:
            # The manager's own reader verifies and decrypts a request just as well.
            q._read_v3(data)
        except drivers.QueryError as problem:
            wrong = "privacy" in str(problem)
            return self.report(
                "1.3.6.1.6.3.15.1.1." + ("6.0" if wrong else "5.0"), addr
            )
        salt = data[usm[5][1] : usm[5][2]]
        key_ = snmp.localized_key(self.credentials.priv_password, "sha256", ENGINE)[:16]
        iv = q.boots.to_bytes(4, "big") + q.engine_time.to_bytes(4, "big") + salt
        dec = snmp.Cipher(snmp.algorithms.AES(key_), snmp.CFB(iv)).decryptor()
        body = dec.update(data[parts[3][1] : parts[3][2]]) + dec.finalize()
        scoped = _children(body, *_tlv(body, 0)[1:])
        request, repeat, oids = self.request(body, scoped[2][1], scoped[2][2])
        q.engine, q.boots, q.engine_time = ENGINE, 4, 1000
        q.clock = snmp.time.monotonic()
        self.transport.sendto(
            q._v3(self.answer(scoped[2][0], request, repeat, oids), True), addr
        )


async def serve(**how):
    loop = asyncio.get_running_loop()
    transport, agent = await loop.create_datagram_endpoint(
        lambda: Agent(tree(), **how), local_addr=("127.0.0.1", 0)
    )
    return transport, agent, transport.get_extra_info("sockname")[1]


def run(work, **how):
    async def main():
        transport, agent, port = await serve(**how)
        try:
            return await work(port), agent
        finally:
            transport.close()

    return asyncio.run(main())


def credentials(**change):
    return snmp.Credentials.load(dict(CREDS, **change))


def test_v3_get_and_walk():
    async def work(port):
        q = await drivers.Query.open("127.0.0.1", port, credentials=credentials())
        try:
            scalars = await q.get([SYS + "5.0", FORTI + "8.0", "1.3.9.9.0"])
            return scalars, await q.walk(IFX + "1")
        finally:
            q.close()

    (scalars, names), agent = run(work, credentials=credentials())
    assert scalars == {SYS + "5.0": b"edge-fw", FORTI + "8.0": 1234}
    assert names == {"1": b"wan1", "2": b"internal", "3": b"dmz"}
    # Read only: nothing but GET and GETBULK ever left the manager.
    assert set(agent.seen) <= {0xA0, 0xA5}


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"auth_password": "not-the-password"}, "Wrong authentication password"),
        ({"priv_password": "not-the-password"}, "Wrong privacy password"),
        ({"username": "someone"}, "Unknown SNMPv3 user"),
    ],
)
def test_v3_says_what_is_wrong(change, reason):
    async def work(port):
        q = await drivers.Query.open(
            "127.0.0.1", port, credentials=credentials(**change)
        )
        try:
            with pytest.raises(drivers.QueryError, match=reason):
                await q.get([SYS + "5.0"])
        finally:
            q.close()

    run(work, credentials=credentials())


def test_firewall_driver(monkeypatch):
    import remote_results

    monkeypatch.setenv("MANAGEMENT_CIDRS", "127.0.0.0/8")
    monkeypatch.setattr(drivers, "permitted", lambda address: True)

    async def work(port):
        v3 = await drivers.observe(
            "fortigate",
            "127.0.0.1",
            (f"stratum;port={port}", "authentication-pw\nprivacy-password"),
            True,
        )
        bad = await drivers.observe(
            "fortigate", "127.0.0.1", (f"stratum;port={port}", "wrong-password"), False
        )
        return v3, bad

    (sample, bad), _ = run(work, credentials=credentials())
    assert bad == {
        "status": "error",
        "reason": "Wrong authentication password or protocol",
    }
    clean = remote_results.normalize(sample, "fortigate", routing_enabled=True)
    assert clean["status"] == "online"
    # The simulated agent publishes no routing MIBs: each table reads as unavailable.
    assert clean["_routing"] == dict.fromkeys(("IPv4", "IPv6", "BGP", "OSPF"))
    del clean["_routing"]
    assert clean["hostname"] == "edge-fw" and clean["model"] == "FGT_60F"
    assert clean["serial"] == "FGT60FTK00000000" and clean["release"] == "7.4.4"
    assert clean["uptime_seconds"] == 86400
    assert clean["health"] == {
        "cpu": 7,
        "memory": 41,
        "disk": 25,
        "sessions": 1234,
        "session_rate": 15,
        "tunnels": 2,
        "ha": "standalone",
    }
    wan, inside, dmz = clean["ports"]
    assert wan["port"] == "wan1" and wan["description"] == "Internet"
    assert wan["state"] == "connected" and wan["speed"] == 1000
    assert wan["rx_bps"] > 0 and wan["tx_bps"] > 0
    assert inside["description"] is None and dmz["state"] == "disabled"


def test_v2c_and_silence(monkeypatch):
    monkeypatch.setattr(drivers, "permitted", lambda address: True)
    monkeypatch.setattr(drivers.Query, "timeout", 0.2, raising=False)

    async def work(port):
        good = await drivers.SnmpFirewall().collect(
            "127.0.0.1", f"v2c;port={port}", "lab"
        )
        original = drivers.Query.__init__

        def quick(self, *a, **k):
            original(self, *a, **k)
            self.timeout = 0.2

        monkeypatch.setattr(drivers.Query, "__init__", quick)
        silent = await drivers.SnmpFirewall().collect(
            "127.0.0.1", f"v2c;port={port}", "wrong"
        )
        return good, silent

    (good, silent), _ = run(work, community="lab")
    assert good["status"] == "online" and good["health"]["sessions"] == 1234
    assert silent["status"] == "error" and "No SNMP answer" in silent["reason"]


def test_an_ignored_sign_in_is_not_called_no_answer(monkeypatch):
    """Net-SNMP and others drop a request with the wrong privacy password silently."""
    monkeypatch.setattr(drivers, "permitted", lambda address: True)
    monkeypatch.setattr(Agent, "request", lambda *_: None)
    original = drivers.Query.__init__

    def quick(self, *a, **k):
        original(self, *a, **k)
        self.timeout = 0.2

    monkeypatch.setattr(drivers.Query, "__init__", quick)

    async def work(port):
        session = await drivers.Query.open("127.0.0.1", port, credentials=credentials())
        session.engine = b"\x80\x00\x1f\x88\x80\x01"  # It answered discovery.
        try:
            await session.get(["1.3.6.1.2.1.1.5.0"])
        except drivers.QueryError as problem:
            return str(problem)
        finally:
            session.close()

    problem, _ = run(work, credentials=credentials())
    assert "ignores this sign-in" in problem
