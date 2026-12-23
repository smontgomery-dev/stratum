"""The owner's publisher key, in this Windows account's own key storage.

It cannot be exported, and Windows asks for its password at every signature. It is
used only on the computer where Stratum is built (outer_build.py), never at a site
and never on a server.
"""

import base64
import contextlib
import hashlib

import connector_keys
from connector_keys import CNG_SOFTWARE, NCRYPT_SILENT, Unavailable

NAME = "StratumPublisher"
PROTECT_KEY, FORCE_HIGH_PROTECTION = 0x1, 0x2


def _open(api, silent=False):
    provider = api.provider(CNG_SOFTWARE)
    key = api.c.c_void_p()
    try:
        if api.lib.NCryptOpenKey(
            provider, api.c.byref(key), NAME, 0, NCRYPT_SILENT if silent else 0
        ):
            raise Unavailable("The publisher key is not in this Windows account.")
    finally:
        api.free(provider)
    return key


def _sign(api, key, data, flags):
    digest = hashlib.sha256(data).digest()
    size, buffer = api.c.c_ulong(0), api.c.create_string_buffer(64)
    status = api.lib.NCryptSignHash(
        key, None, digest, len(digest), buffer, 64, api.c.byref(size), flags
    )
    return None if status or size.value != 64 else buffer.raw


def create():
    """Make the key. Returns its public half as base64 DER."""
    api = connector_keys._Ncrypt()
    with contextlib.suppress(Unavailable):
        api.free(_open(api, silent=True))
        raise SystemExit("This Windows account already has a publisher key.")
    c = api.c

    class Policy(c.Structure):
        _fields_ = (
            ("version", c.c_ulong),
            ("flags", c.c_ulong),
            ("title", c.c_wchar_p),
            ("name", c.c_wchar_p),
            ("description", c.c_wchar_p),
        )

    provider = api.provider(CNG_SOFTWARE)
    key = c.c_void_p()
    try:
        if api.lib.NCryptCreatePersistedKey(
            provider, c.byref(key), "ECDSA_P256", NAME, 0, 0
        ):
            raise Unavailable("Windows could not create the key.")
        never = c.c_ulong(0)
        policy = Policy(
            1,
            PROTECT_KEY | FORCE_HIGH_PROTECTION,
            "Stratum publisher key",
            "Stratum publisher key",
            "Approves a new Stratum app for every site computer.",
        )
        if api.lib.NCryptSetProperty(
            key, "Export Policy", c.byref(never), 4, 0
        ) or api.lib.NCryptSetProperty(
            key, "UI Policy", c.byref(policy), c.sizeof(policy), 0
        ):
            raise Unavailable("Windows could not protect the key.")
        if api.lib.NCryptFinalizeKey(key, 0):
            raise Unavailable("The key was not created.")
        # Believe what it does, not what was asked for.
        if api.export(key, "ECCPRIVATEBLOB") is not None:
            raise Unavailable("Windows would export the key.")
        if _sign(api, key, b"check", NCRYPT_SILENT) is not None:
            raise Unavailable("Windows would sign without asking.")
        public = api.public(key)
    except BaseException:
        api.delete(key)
        raise
    else:
        api.free(key)
    finally:
        api.free(provider)
    return base64.b64encode(public).decode()


def sign(data):
    """Sign after Windows has asked for the password. DER, as outer_update checks it."""
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    api = connector_keys._Ncrypt()
    key = _open(api)
    try:
        raw = _sign(api, key, data, 0)
    finally:
        api.free(key)
    if raw is None:
        raise SystemExit("Not approved: nothing was signed.")
    return encode_dss_signature(
        int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    )
