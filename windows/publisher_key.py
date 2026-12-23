"""The owner's publisher key, in this Windows account's own key storage.

It cannot be exported, and Windows asks for its password at every signature. It is
used only on the computer where Stratum is built (outer_build.py), never at a site
and never on a server.

Windows may remember the password for the rest of a process, and right after the key
was made it needs none at all. So every signature, and the check that Windows asks,
runs in a process of its own (this file as a program).
"""

import base64
import contextlib
import hashlib
import subprocess
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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


def _apart(command, data=b""):
    return subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), command],
        input=data,
        stdout=subprocess.PIPE,
        check=False,
    )


def asks():
    """Whether Windows refuses to sign when it may not show its password window."""
    api = connector_keys._Ncrypt()
    key = _open(api, silent=True)
    try:
        return _sign(api, key, b"check", NCRYPT_SILENT) is None
    finally:
        api.free(key)


def remove():
    api = connector_keys._Ncrypt()
    with contextlib.suppress(Unavailable):
        api.delete(_open(api, silent=True))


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
        public = api.public(key)
    except BaseException:
        api.delete(key)
        raise
    else:
        api.free(key)
    finally:
        api.free(provider)
    said = _apart("asks").stdout.strip()
    if said != b"asks":
        remove()
        if said != b"signs":
            raise SystemExit("The new key could not be checked, so it was removed.")
        raise SystemExit(
            "Windows would sign without asking for a password, so the key was removed. "
            "Run this again and set a password in the Windows window."
        )
    return base64.b64encode(public).decode()


def sign(data):
    """Sign after Windows has asked for the password, every time."""
    done = _apart("sign", data)
    if done.returncode or not done.stdout:
        raise SystemExit("Not approved: nothing was signed.")
    return base64.b64decode(done.stdout)


def _sign_here(data):
    """Sign after Windows has asked for the password. DER, as outer_update checks it."""
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    api = connector_keys._Ncrypt()
    key = _open(api)
    try:
        raw = _sign(api, key, data, 0)
    finally:
        api.free(key)
    if raw is None:
        raise SystemExit(1)
    return encode_dss_signature(
        int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["asks"]:
        print("asks" if asks() else "signs")
    elif sys.argv[1:] == ["sign"]:
        print(base64.b64encode(_sign_here(sys.stdin.buffer.read())).decode())
    else:
        raise SystemExit("Used by outer_build.py")
