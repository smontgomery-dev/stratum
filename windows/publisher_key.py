"""The owner's publisher key, in this Windows account's own key storage.

It cannot be exported, and Windows asks for its password at every signature. It is
used only on the computer where Stratum is built (outer_build.py), never at a site
and never on a server.

Windows asks when the key is opened, and may remember the password for the rest of a
process; right after the key was made it needs none at all. So every signature, and
the check that Windows asks, runs in a process of its own (this file as a program).
"""

import base64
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
# What Windows answers when it would have to show its password window and may not,
# and when there is no such key. Anything else is unexpected and shown as it is.
MUST_ASK, NO_KEY = 0x80090022, 0x80090016


def _open(api, flags=0):
    """(status, key handle). The handle is only good when the status is 0."""
    provider = api.provider(CNG_SOFTWARE)
    key = api.c.c_void_p()
    try:
        status = api.lib.NCryptOpenKey(provider, api.c.byref(key), NAME, 0, flags)
    finally:
        api.free(provider)
    return status & 0xFFFFFFFF, key


def _sign(api, key, data, flags=0):
    """(status, 64 byte signature)."""
    digest = hashlib.sha256(data).digest()
    size, buffer = api.c.c_ulong(0), api.c.create_string_buffer(64)
    status = api.lib.NCryptSignHash(
        key, None, digest, len(digest), buffer, 64, api.c.byref(size), flags
    )
    return status & 0xFFFFFFFF, buffer.raw if size.value == 64 else None


def _apart(command, data=b""):
    return subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), command],
        input=data,
        stdout=subprocess.PIPE,
        check=False,
    )


def state(api):
    """Without any window: "missing", "asks", "signs" (without asking), or what
    Windows answered instead."""
    status, key = _open(api, NCRYPT_SILENT)
    if status == NO_KEY:
        return "missing"
    if status == MUST_ASK:
        return "asks"
    if status:
        return f"open {status:#010x}"
    try:
        status, _ = _sign(api, key, b"check", NCRYPT_SILENT)
    finally:
        api.free(key)
    if status == MUST_ASK:
        return "asks"
    return f"sign {status:#010x}" if status else "signs"


def _new(api):
    c = api.c

    class Policy(c.Structure):
        _fields_ = (
            ("version", c.c_ulong),
            ("flags", c.c_ulong),
            ("title", c.c_wchar_p),
            ("name", c.c_wchar_p),
            ("description", c.c_wchar_p),
        )

    def must(status, what):
        if status:
            raise SystemExit(f"{what} (Windows code {status & 0xFFFFFFFF:#010x})")

    provider = api.provider(CNG_SOFTWARE)
    key = c.c_void_p()
    try:
        must(
            api.lib.NCryptCreatePersistedKey(
                provider, c.byref(key), "ECDSA_P256", NAME, 0, 0
            ),
            "Windows could not create the key.",
        )
        never = c.c_ulong(0)
        policy = Policy(
            1,
            PROTECT_KEY | FORCE_HIGH_PROTECTION,
            "Stratum publisher key",
            "Stratum publisher key",
            "Approves a new Stratum app for every site computer.",
        )
        for name, value in (("Export Policy", never), ("UI Policy", policy)):
            must(
                api.lib.NCryptSetProperty(
                    key, name, c.byref(value), c.sizeof(value), 0
                ),
                "Windows could not protect the key.",
            )
        must(api.lib.NCryptFinalizeKey(key, 0), "The key was not created.")
    except BaseException:
        api.delete(key)
        raise
    finally:
        api.free(provider)
    return key


def _public(api, key):
    try:
        return api.public(key)
    except Unavailable:
        # Windows wants to ask here too. api.export never lets it.
        quiet = api.export
        api.export = lambda key, kind: _export_asking(api, key, kind)
        try:
            return api.public(key)
        finally:
            api.export = quiet


def _export_asking(api, key, kind):
    size, blob = api.c.c_ulong(0), api.c.create_string_buffer(256)
    status = api.lib.NCryptExportKey(
        key, None, kind, None, blob, 256, api.c.byref(size), 0
    )
    if status:
        raise SystemExit(
            f"The public half was not read (Windows code {status & 0xFFFFFFFF:#010x})."
        )
    return blob.raw[: size.value]


def create():
    """Make the key, or go on with the one an earlier try left. Returns its public
    half as base64 DER. A key that fails a check stays, and is never put to use."""
    api = connector_keys._Ncrypt()
    before = state(api)
    if before == "missing":
        key = _new(api)
    elif before == "asks":
        print("The key of an earlier try is here. Enter the password you gave it.")
        status, key = _open(api)
        if status:
            raise SystemExit(f"The key was not opened (Windows code {status:#010x}).")
    else:
        raise SystemExit(f"The key in this Windows account is not usable: {before}.")
    try:
        # Believe what it does, not what was asked for.
        if api.export(key, "ECCPRIVATEBLOB") is not None:
            raise SystemExit("Windows would export the key. It is not used.")
        public = _public(api, key)
    finally:
        api.free(key)
    said = _apart("state").stdout.decode().strip()
    if said != "asks":
        raise SystemExit(
            f"Windows does not ask before it uses the key ({said or 'no answer'}). "
            "It is not used."
        )
    return base64.b64encode(public).decode()


def sign(data):
    """Sign after Windows has asked for the password, every time."""
    done = _apart("sign", data)
    if done.returncode or not done.stdout:
        raise SystemExit("Not approved: nothing was signed.")
    return base64.b64decode(done.stdout)


def _sign_here(data):
    """DER, as outer_update checks it."""
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    api = connector_keys._Ncrypt()
    status, key = _open(api)
    if status:
        raise SystemExit(f"The key was not opened (Windows code {status:#010x}).")
    try:
        status, raw = _sign(api, key, data)
    finally:
        api.free(key)
    if status or raw is None:
        raise SystemExit(f"Windows did not sign (Windows code {status:#010x}).")
    return encode_dss_signature(
        int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["state"]:
        print(state(connector_keys._Ncrypt()))
    elif sys.argv[1:] == ["sign"]:
        print(base64.b64encode(_sign_here(sys.stdin.buffer.read())).decode())
    else:
        raise SystemExit("Used by outer_build.py")
