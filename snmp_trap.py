"""SNMPv3 trap decoding for the site connector (authPriv only).

Only SNMPv3 with the User-based Security Model is accepted, and only with both
authentication and privacy (msgFlags authPriv). v1 and v2c traps carry a
plain-text community string and are refused.

- Authentication: HMAC-SHA-96 (RFC 3414) and HMAC-SHA-2 224/256/384/512
  (RFC 7860). MD5 is refused.
- Privacy: AES-128 in CFB mode (RFC 3826). DES and the non-standard AES-192/256
  key extensions are refused.
- Keys are localized from the passwords with the sender's authoritative engine
  ID (RFC 3414 A.2), so engine IDs need not be configured; a cache keeps the
  expensive password-to-key step to once per engine.
- Timeliness (RFC 3414 3.2 step 7 as applied to notifications): a per-engine
  record of engineBoots and engineTime refuses replays older than 150 seconds.

Informs (confirmed notifications) need this receiver to be the authoritative
engine and answer; they are not supported. Configure traps.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:  # pragma: no cover - older cryptography
    from cryptography.hazmat.primitives.ciphers.modes import CFB  # type: ignore[assignment,no-redef]

AUTH = {
    # name: (hash, truncated MAC length)
    "sha": (hashlib.sha1, 12),
    "sha224": (hashlib.sha224, 16),
    "sha256": (hashlib.sha256, 24),
    "sha384": (hashlib.sha384, 32),
    "sha512": (hashlib.sha512, 48),
}
PRIV = ("aes",)
WINDOW = 150
MAX_MESSAGE = 8192


class Refused(Exception):
    """A trap that is not accepted. str() is a short, safe reason."""


# ------------------------------------------------------------------ BER


def _tlv(data: bytes, i: int):
    if i + 2 > len(data):
        raise Refused("malformed")
    tag = data[i]
    length = data[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > len(data):
            raise Refused("malformed")
        length = int.from_bytes(data[i : i + n], "big")
        i += n
    if i + length > len(data):
        raise Refused("malformed")
    return tag, i, i + length


def _children(data: bytes, start: int, end: int):
    out = []
    i = start
    while i < end:
        tag, vs, ve = _tlv(data, i)
        out.append((tag, vs, ve))
        i = ve
    if i != end:
        raise Refused("malformed")
    return out


def _int(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True) if raw else 0


def _uint(raw: bytes) -> int:
    return int.from_bytes(raw, "big") if raw else 0


def _oid(raw: bytes) -> str:
    if not raw:
        raise Refused("malformed")
    first = raw[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    value = 0
    for b in raw[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _value(tag: int, raw: bytes):
    """(type, printable value) for a varbind value."""
    if tag == 0x02:
        return "integer", _int(raw)
    if tag == 0x04:
        try:
            text = raw.decode("utf-8")
            if text.isprintable():
                return "string", text[:512]
        except UnicodeDecodeError:
            pass
        return "hex", raw[:256].hex()
    if tag == 0x05:
        return "null", None
    if tag == 0x06:
        return "oid", _oid(raw)
    if tag == 0x40 and len(raw) == 4:
        return "ip", ".".join(str(b) for b in raw)
    if tag in (0x41, 0x42, 0x46):
        return "counter", _uint(raw)
    if tag == 0x43:
        return "timeticks", _uint(raw)
    if tag in (0x80, 0x81, 0x82):
        return "missing", None
    return "opaque", raw[:256].hex()


# ------------------------------------------------------------------ USM


_keys: dict[tuple, bytes] = {}


def password_key(password: str, hash_fn) -> bytes:
    """RFC 3414 A.2.2 (and RFC 7860): hash of the password repeated to 1 MiB."""
    if len(password) < 8:
        raise Refused("password too short")
    data = password.encode()
    return hash_fn((data * (1048576 // len(data) + 1))[:1048576]).digest()


def localized_key(password: str, auth: str, engine: bytes) -> bytes:
    key = (password, auth, engine)
    cached = _keys.get(key)
    if cached is None:
        hash_fn = AUTH[auth][0]
        ku = password_key(password, hash_fn)
        cached = hash_fn(ku + engine + ku).digest()
        if len(_keys) > 512:
            _keys.clear()
        _keys[key] = cached
    return cached


@dataclass
class Credentials:
    username: str
    auth: str
    auth_password: str
    priv: str
    priv_password: str

    @classmethod
    def load(cls, data: dict | None):
        if not data:
            return None
        auth, priv = data.get("auth"), data.get("priv")
        if auth not in AUTH or priv not in PRIV:
            raise ValueError("Unsupported SNMPv3 protocols")
        return cls(
            str(data["username"]),
            auth,
            str(data["auth_password"]),
            priv,
            str(data["priv_password"]),
        )


class Receiver:
    """Decodes traps for one set of credentials and remembers engine clocks."""

    def __init__(self, credentials: Credentials | None = None):
        self.credentials = credentials
        self.clocks: dict[bytes, tuple[int, int, float]] = {}

    def timely(self, engine: bytes, boots: int, engine_time: int) -> bool:
        seen = self.clocks.get(engine)
        moment = time.monotonic()
        if seen:
            last_boots, last_time, at = seen
            expected = last_time + int(moment - at)
            if boots < last_boots or (
                boots == last_boots and engine_time < expected - WINDOW
            ):
                return False
            if boots == last_boots and engine_time < last_time:
                return True  # within the window but older: accept, keep the newer clock
        if len(self.clocks) > 4096:
            self.clocks.clear()
        self.clocks[engine] = (boots, engine_time, moment)
        return True

    def decode(self, data: bytes) -> dict:
        if len(data) > MAX_MESSAGE:
            raise Refused("too large")
        tag, s, e = _tlv(data, 0)
        if tag != 0x30 or e != len(data):
            raise Refused("malformed")
        parts = _children(data, s, e)
        if not parts or parts[0][0] != 0x02:
            raise Refused("malformed")
        version = _int(data[parts[0][1] : parts[0][2]])
        if version in (0, 1):
            raise Refused("v1/v2c refused")
        if version != 3 or len(parts) != 4:
            raise Refused("malformed")
        header = _children(data, parts[1][1], parts[1][2])
        if len(header) != 4:
            raise Refused("malformed")
        flags = _uint(data[header[2][1] : header[2][2]])
        model = _int(data[header[3][1] : header[3][2]])
        if model != 3:
            raise Refused("not USM")
        if flags & 0x03 != 0x03:
            raise Refused("not authPriv")
        if parts[2][0] != 0x04:
            raise Refused("malformed")
        tag, ss, se = _tlv(data, parts[2][1])
        if tag != 0x30:
            raise Refused("malformed")
        usm = _children(data, ss, se)
        if len(usm) != 6:
            raise Refused("malformed")
        engine = data[usm[0][1] : usm[0][2]]
        boots = _uint(data[usm[1][1] : usm[1][2]])
        engine_time = _uint(data[usm[2][1] : usm[2][2]])
        user = data[usm[3][1] : usm[3][2]].decode("utf-8", "replace")
        auth_start, auth_end = usm[4][1], usm[4][2]
        salt = data[usm[5][1] : usm[5][2]]
        creds = self.credentials
        if creds is None:
            raise Refused("no credentials")
        if not hmac.compare_digest(user.encode(), creds.username.encode()):
            raise Refused("unknown user")
        if not 5 <= len(engine) <= 32:
            raise Refused("bad engine ID")
        hash_fn, mac_len = AUTH[creds.auth]
        if auth_end - auth_start != mac_len:
            raise Refused("wrong auth protocol")
        key = localized_key(creds.auth_password, creds.auth, engine)
        whole = data[:auth_start] + b"\x00" * mac_len + data[auth_end:]
        expected = hmac.new(key, whole, hash_fn).digest()[:mac_len]
        if not hmac.compare_digest(expected, data[auth_start:auth_end]):
            raise Refused("authentication failed")
        if not self.timely(engine, boots, engine_time):
            raise Refused("outside time window")
        if parts[3][0] != 0x04 or len(salt) != 8:
            raise Refused("not encrypted")
        priv_key = localized_key(creds.priv_password, creds.auth, engine)[:16]
        iv = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + salt
        decryptor = Cipher(algorithms.AES(priv_key), CFB(iv)).decryptor()
        plain = decryptor.update(data[parts[3][1] : parts[3][2]]) + decryptor.finalize()
        return self._scoped(plain, engine, user)

    def _scoped(self, plain: bytes, engine: bytes, user: str) -> dict:
        tag, s, e = _tlv(plain, 0)  # trailing padding after the PDU is allowed
        if tag != 0x30:
            raise Refused("decryption failed")
        scoped = _children(plain, s, e)
        if len(scoped) != 3:
            raise Refused("decryption failed")
        pdu_tag, ps, pe = scoped[2]
        if pdu_tag == 0xA6:
            raise Refused("informs not supported")
        if pdu_tag != 0xA7:
            raise Refused("not a trap")
        fields = _children(plain, ps, pe)
        if len(fields) != 4:
            raise Refused("malformed")
        binds = []
        for _, bs, be in _children(plain, fields[3][1], fields[3][2])[:64]:
            pair = _children(plain, bs, be)
            if len(pair) != 2 or pair[0][0] != 0x06:
                raise Refused("malformed")
            oid = _oid(plain[pair[0][1] : pair[0][2]])
            kind, value = _value(pair[1][0], plain[pair[1][1] : pair[1][2]])
            binds.append([oid, kind, value])
        trap_oid = next((v for o, k, v in binds if o == "1.3.6.1.6.3.1.1.4.1.0"), None)
        uptime = next((v for o, k, v in binds if o == "1.3.6.1.2.1.1.3.0"), None)
        if not trap_oid:
            raise Refused("no trap OID")
        return {
            "oid": trap_oid,
            "uptime": uptime,
            "engine": engine.hex(),
            "user": user,
            "vars": [
                b
                for b in binds
                if b[0] not in ("1.3.6.1.6.3.1.1.4.1.0", "1.3.6.1.2.1.1.3.0")
            ],
        }


# ------------------------------------------------------------------ encoding (tests and tools)


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _enc(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def _enc_int(n: int, tag=0x02) -> bytes:
    raw = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return _enc(tag, raw)


def _enc_oid(oid: str) -> bytes:
    nums = [int(x) for x in oid.split(".")]
    out = bytearray([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out.extend(reversed(chunk))
    return _enc(0x06, bytes(out))


def encode_trap(
    creds: Credentials,
    engine: bytes,
    boots: int,
    engine_time: int,
    trap_oid: str,
    binds: list[tuple[str, int, bytes]],
    salt: bytes = b"\x00" * 7 + b"\x01",
    uptime: int = 100,
) -> bytes:
    """Build an authPriv SNMPv3 trap. binds: (oid, BER tag, raw value)."""
    hash_fn, mac_len = AUTH[creds.auth]
    vbs = [
        _enc(0x30, _enc_oid("1.3.6.1.2.1.1.3.0") + _enc_int(uptime, 0x43)),
        _enc(0x30, _enc_oid("1.3.6.1.6.3.1.1.4.1.0") + _enc_oid(trap_oid)),
    ] + [_enc(0x30, _enc_oid(o) + _enc(t, v)) for o, t, v in binds]
    pdu = _enc(
        0xA7, _enc_int(1) + _enc_int(0) + _enc_int(0) + _enc(0x30, b"".join(vbs))
    )
    scoped = _enc(0x30, _enc(0x04, engine) + _enc(0x04, b"") + pdu)
    priv_key = localized_key(creds.priv_password, creds.auth, engine)[:16]
    iv = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + salt
    enc = Cipher(algorithms.AES(priv_key), CFB(iv)).encryptor()
    encrypted = enc.update(scoped) + enc.finalize()

    def build(mac: bytes) -> bytes:
        usm = _enc(
            0x30,
            _enc(0x04, engine)
            + _enc_int(boots)
            + _enc_int(engine_time)
            + _enc(0x04, creds.username.encode())
            + _enc(0x04, mac)
            + _enc(0x04, salt),
        )
        header = _enc(
            0x30, _enc_int(7) + _enc_int(65507) + _enc(0x04, b"\x03") + _enc_int(3)
        )
        return _enc(
            0x30, _enc_int(3) + header + _enc(0x04, usm) + _enc(0x04, encrypted)
        )

    blank = build(b"\x00" * mac_len)
    key = localized_key(creds.auth_password, creds.auth, engine)
    return build(hmac.new(key, blank, hash_fn).digest()[:mac_len])


# ------------------------------------------------------------------ read-only queries
#
# A small SNMP manager for monitoring devices that offer nothing better (firewalls).
# It sends GET and GETBULK only: there is no SET in this file. SNMPv3 authPriv uses
# the same protocols the trap receiver accepts. v2c is offered because some devices
# have nothing else; its community string crosses the network in plain text.

REPORTS = {
    "1.3.6.1.6.3.15.1.1.1.0": "The device does not accept this security level",
    "1.3.6.1.6.3.15.1.1.2.0": "clock",
    "1.3.6.1.6.3.15.1.1.3.0": "Unknown SNMPv3 user",
    "1.3.6.1.6.3.15.1.1.4.0": "Unknown SNMP engine",
    "1.3.6.1.6.3.15.1.1.5.0": "Wrong authentication password or protocol",
    "1.3.6.1.6.3.15.1.1.6.0": "Wrong privacy password or protocol",
}


class QueryError(Exception):
    """A query the device refused. str() is safe to show."""


def _pdu(tag: int, request: int, a: int, b: int, oids) -> bytes:
    binds = b"".join(_enc(0x30, _enc_oid(o) + b"\x05\x00") for o in oids)
    return _enc(tag, _enc_int(request) + _enc_int(a) + _enc_int(b) + _enc(0x30, binds))


def _read_pdu(data: bytes, start: int, end: int):
    fields = _children(data, start, end)
    if len(fields) != 4:
        raise QueryError("Malformed SNMP answer")
    binds = []
    for _, bs, be in _children(data, fields[3][1], fields[3][2])[:256]:
        pair = _children(data, bs, be)
        if len(pair) != 2 or pair[0][0] != 0x06:
            raise QueryError("Malformed SNMP answer")
        tag = pair[1][0]
        raw = data[pair[1][1] : pair[1][2]]
        kind, value = _value(tag, raw)
        if tag == 0x04:
            value = raw[:512]  # the caller decides: text, MAC or bytes
        binds.append((_oid(data[pair[0][1] : pair[0][2]]), kind, value))
    return (
        _int(data[fields[0][1] : fields[0][2]]),
        _int(data[fields[1][1] : fields[1][2]]),
        binds,
    )


class Query:
    """One device, one UDP socket. `await Query.open(...)`, then get() and walk()."""

    def __init__(self, community=None, credentials: Credentials | None = None):
        if (community is None) == (credentials is None):
            raise ValueError("Give a community or SNMPv3 credentials")
        self.community = community
        self.credentials = credentials
        self.engine = b""
        self.boots = 0
        self.engine_time = 0
        self.clock = 0.0
        self.request = int.from_bytes(
            hashlib.sha256(str(time.time_ns()).encode()).digest()[:3], "big"
        )
        self.salt = int.from_bytes(
            hashlib.sha256(str(id(self)).encode()).digest()[:8], "big"
        )
        self.transport = None
        self.waiting = None
        self.timeout = 3.0

    @classmethod
    async def open(cls, address, port=161, *, community=None, credentials=None):
        import asyncio

        self = cls(community, credentials)
        loop = asyncio.get_running_loop()

        class Link(asyncio.DatagramProtocol):
            def datagram_received(link, data, addr):
                if self.waiting and not self.waiting.done():
                    self.waiting.set_result(data)

            def error_received(link, exc):
                if self.waiting and not self.waiting.done():
                    self.waiting.set_exception(
                        QueryError("SNMP port closed or unreachable")
                    )

        self.transport, _ = await loop.create_datagram_endpoint(
            Link, remote_addr=(str(address), int(port))
        )
        return self

    def close(self):
        if self.transport:
            self.transport.close()

    async def _exchange(self, message: bytes) -> bytes:
        import asyncio

        for _ in range(2):
            self.waiting = asyncio.get_running_loop().create_future()
            self.transport.sendto(message)
            try:
                return await asyncio.wait_for(self.waiting, self.timeout)
            except TimeoutError:
                continue
        raise QueryError(
            "No SNMP answer. Check that SNMP is enabled and allowed from the connector"
        )

    # -- v3 ---------------------------------------------------------------

    def _v3(self, pdu: bytes, secure: bool) -> bytes:
        creds = self.credentials
        scoped = _enc(0x30, _enc(0x04, self.engine) + _enc(0x04, b"") + pdu)
        self.request += 1
        header = _enc(
            0x30,
            _enc_int(self.request & 0x7FFFFFFF)
            + _enc_int(65507)
            + _enc(0x04, b"\x07" if secure else b"\x04")
            + _enc_int(3),
        )
        if not secure:
            usm = _enc(
                0x30,
                _enc(0x04, self.engine)
                + _enc_int(self.boots)
                + _enc_int(self.engine_time)
                + _enc(0x04, b"")
                + _enc(0x04, b"")
                + _enc(0x04, b""),
            )
            return _enc(0x30, _enc_int(3) + header + _enc(0x04, usm) + scoped)
        hash_fn, mac_len = AUTH[creds.auth]
        engine_time = self.engine_time + int(time.monotonic() - self.clock)
        self.salt = (self.salt + 1) % 2**64
        salt = self.salt.to_bytes(8, "big")
        priv_key = localized_key(creds.priv_password, creds.auth, self.engine)[:16]
        iv = self.boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + salt
        enc = Cipher(algorithms.AES(priv_key), CFB(iv)).encryptor()
        encrypted = enc.update(scoped) + enc.finalize()

        def build(mac: bytes) -> bytes:
            usm = _enc(
                0x30,
                _enc(0x04, self.engine)
                + _enc_int(self.boots)
                + _enc_int(engine_time)
                + _enc(0x04, creds.username.encode())
                + _enc(0x04, mac)
                + _enc(0x04, salt),
            )
            return _enc(
                0x30, _enc_int(3) + header + _enc(0x04, usm) + _enc(0x04, encrypted)
            )

        key = localized_key(creds.auth_password, creds.auth, self.engine)
        return build(
            hmac.new(key, build(b"\x00" * mac_len), hash_fn).digest()[:mac_len]
        )

    def _open_v3(self, data: bytes):
        """(pdu tag, error status, binds) of a v3 answer; learns the engine clock."""
        try:
            return self._read_v3(data)
        except Refused:
            raise QueryError("Malformed SNMP answer") from None

    def _read_v3(self, data: bytes):
        creds = self.credentials
        tag, s, e = _tlv(data, 0)
        parts = _children(data, s, e)
        if tag != 0x30 or len(parts) != 4 or _int(data[parts[0][1] : parts[0][2]]) != 3:
            raise QueryError("Malformed SNMP answer")
        header = _children(data, parts[1][1], parts[1][2])
        flags = _uint(data[header[2][1] : header[2][2]]) if len(header) == 4 else 0
        tag, ss, se = _tlv(data, parts[2][1])
        usm = _children(data, ss, se)
        if tag != 0x30 or len(usm) != 6:
            raise QueryError("Malformed SNMP answer")
        engine = data[usm[0][1] : usm[0][2]]
        boots = _uint(data[usm[1][1] : usm[1][2]])
        engine_time = _uint(data[usm[2][1] : usm[2][2]])
        if not 5 <= len(engine) <= 32:
            raise QueryError("Malformed SNMP answer")
        if flags & 0x01:
            hash_fn, mac_len = AUTH[creds.auth]
            a, b = usm[4][1], usm[4][2]
            key = localized_key(creds.auth_password, creds.auth, engine)
            whole = data[:a] + b"\x00" * (b - a) + data[b:]
            if b - a != mac_len or not hmac.compare_digest(
                hmac.new(key, whole, hash_fn).digest()[:mac_len], data[a:b]
            ):
                raise QueryError("The device's answer failed authentication")
        self.engine, self.boots, self.engine_time = engine, boots, engine_time
        self.clock = time.monotonic()
        body = data[parts[3][1] : parts[3][2]]
        if flags & 0x02:
            if parts[3][0] != 0x04 or not flags & 0x01:
                raise QueryError("Malformed SNMP answer")
            salt = data[usm[5][1] : usm[5][2]]
            priv_key = localized_key(creds.priv_password, creds.auth, engine)[:16]
            iv = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + salt
            dec = Cipher(algorithms.AES(priv_key), CFB(iv)).decryptor()
            body = dec.update(body) + dec.finalize()
            try:
                tag, s, e = _tlv(body, 0)
            except Refused:
                raise QueryError("Wrong privacy password or protocol") from None
        else:
            body = data
            tag, s, e = parts[3]
        if tag != 0x30:
            raise QueryError("Wrong privacy password or protocol")
        scoped = _children(body, s, e)
        if len(scoped) != 3:
            raise QueryError("Malformed SNMP answer")
        pdu_tag, ps, pe = scoped[2]
        _, status, binds = _read_pdu(body, ps, pe)
        if pdu_tag == 0xA2 and not flags & 0x02:
            raise QueryError("The device answered without encryption")
        return pdu_tag, status, binds

    async def _ask(self, tag: int, a: int, b: int, oids):
        if self.community is not None:
            self.request += 1
            message = _enc(
                0x30,
                _enc_int(1)
                + _enc(0x04, self.community.encode())
                + _pdu(tag, self.request & 0x7FFFFFFF, a, b, oids),
            )
            data = await self._exchange(message)
            t, s, e = _tlv(data, 0)
            parts = _children(data, s, e)
            if t != 0x30 or len(parts) != 3 or parts[2][0] != 0xA2:
                raise QueryError("Malformed SNMP answer")
            _, status, binds = _read_pdu(data, parts[2][1], parts[2][2])
            return binds if status == 0 else []
        if not self.engine:
            # Discovery: an empty request makes the device report its engine and clock.
            tag0, _, _ = self._open_v3(
                await self._exchange(self._v3(_pdu(0xA0, 0, 0, 0, []), False))
            )
            if tag0 != 0xA8:
                raise QueryError("The device did not answer SNMPv3 discovery")
        for _ in range(2):
            self.request += 1
            pdu = _pdu(tag, self.request & 0x7FFFFFFF, a, b, oids)
            pdu_tag, status, binds = self._open_v3(
                await self._exchange(self._v3(pdu, True))
            )
            if pdu_tag == 0xA8:
                reason = REPORTS.get(
                    binds[0][0] if binds else "", "The device refused the query"
                )
                if reason == "clock":
                    continue  # _open_v3 took the device's clock: ask once more
                raise QueryError(reason)
            return binds if status == 0 else []
        raise QueryError("The device keeps refusing the clock in the query")

    async def get(self, oids) -> dict:
        """{oid: value} for scalars. Missing ones are left out."""
        out = {}
        oids = list(oids)
        for i in range(0, len(oids), 20):
            for oid, kind, value in await self._ask(0xA0, 0, 0, oids[i : i + 20]):
                if kind != "missing":
                    out[oid] = value
        return out

    async def walk(self, prefix: str, limit=2048) -> dict:
        """{index: value} for one table column, by GETBULK."""
        out: dict = {}
        cursor = prefix
        while len(out) < limit:
            binds = await self._ask(0xA5, 0, 25, [cursor])
            if not binds:
                break
            for oid, kind, value in binds:
                if not oid.startswith(prefix + ".") or kind == "missing":
                    return out
                out[oid[len(prefix) + 1 :]] = value
            if binds[-1][0] == cursor:
                break
            cursor = binds[-1][0]
        return out
