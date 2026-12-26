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
    from cryptography.hazmat.primitives.ciphers.modes import (
        CFB,  # type: ignore[assignment,no-redef]
    )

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


_stretched: dict[tuple[str, str], bytes] = {}


def localized_key(password: str, auth: str, engine: bytes) -> bytes:
    key = (password, auth, engine)
    cached = _keys.get(key)
    if cached is None:
        hash_fn = AUTH[auth][0]
        # The megabyte-long step depends only on the password, so do it once:
        # a flood of made-up engine IDs then costs one small hash each.
        ku = _stretched.get((password, auth))
        if ku is None:
            if len(_stretched) > 16:
                _stretched.clear()
            ku = _stretched[(password, auth)] = password_key(password, hash_fn)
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


def envelope(data: bytes) -> list:
    """The outer parts of an SNMPv3 authPriv message. Refused for anything else. Needs
    no secrets: a site connector checks this much before it passes a trap on."""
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
    return parts


class Receiver:
    """Decodes traps for one set of credentials and remembers engine clocks."""

    def __init__(self, credentials: Credentials | None = None):
        self.credentials = credentials
        # The same user's new secrets while its switches change to them one by one.
        self.next: Credentials | None = None
        self.clocks: dict[bytes, tuple[int, int, float]] = {}

    def timely(self, engine: bytes, boots: int, engine_time: int, moment=None) -> bool:
        seen = self.clocks.get(engine)
        moment = time.monotonic() if moment is None else moment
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

    def decode(self, data: bytes, moment: float | None = None) -> dict:
        """moment: when it arrived, in seconds, for a trap that waited on its way here."""
        parts = envelope(data)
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
        whole = data[:auth_start] + b"\x00" * mac_len + data[auth_end:]

        def signed(by):
            key = localized_key(by.auth_password, by.auth, engine)
            expected = hmac.new(key, whole, hash_fn).digest()[:mac_len]
            return hmac.compare_digest(expected, data[auth_start:auth_end])

        if not signed(creds):
            if self.next is None or not signed(self.next):
                raise Refused("authentication failed")
            creds = self.next
        if not self.timely(engine, boots, engine_time, moment):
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
