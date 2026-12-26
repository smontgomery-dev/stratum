"""Where a site connector keeps its private key.

A connector proves itself to the hub with an ECDSA P-256 key and a certificate
the hub signed for it. This module decides where that key lives, best first:

  tpm       Linux: a TPM 2.0 key (tpm2-tools). The key is created inside the TPM
            with fixedtpm, fixedparent and sensitivedataorigin, so no command
            exports it. The site keeps only a blob that this TPM alone can load.
  cng-tpm   Windows: a key in the Microsoft Platform Crypto Provider (the TPM).
  cng       Windows without a usable TPM: the Microsoft Software Key Storage
            Provider with export refused. Windows encrypts the key with DPAPI
            for the service account and refuses the standard private key
            exports. It is still software: an administrator of that computer
            with the right tools can get it out. Only a TPM rules that out.
  file      Anything else: a PEM file only the connector's account can read
            (mode 600). Anyone who can read the file can copy the key.

A protected key cannot be given to Python's TLS, so key.pem then holds a
reference instead of a key ("STRATUM KEY REFERENCE") and every proof is a
signature made through sign(). connector_link uses that for the end-to-end
channel, directly to the hub and through Cloudflare Tunnel alike.

CONNECTOR_KEY_STORE=file keeps keys in files (for a host whose TPM misbehaves).
The connector reports the store it uses and the best one it could use; the hub
shows both and rotates a file key into a protected store at the next check-in.

Only the standard library and cryptography are used here, and ctypes without
ctypes.wintypes: the Windows app's frozen Python carries no more than that.
"""

import base64
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FILE, TPM, CNG_TPM, CNG = "file", "tpm", "cng-tpm", "cng"
STORES = (TPM, CNG_TPM, CNG, FILE)
PROTECTED = (TPM, CNG_TPM, CNG)
MARK = "STRATUM KEY REFERENCE"
HEAD = f"-----BEGIN {MARK}-----"
TAIL = f"-----END {MARK}-----"
LIMIT = 16384


class Unavailable(OSError):
    """A key store that cannot be used here. The text is safe to report."""


def _spki(public) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _reference(value: dict) -> bytes:
    body = base64.b64encode(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return ("\n".join([HEAD, *lines, TAIL]) + "\n").encode("ascii")


def claim_code(public) -> str:
    """The code a new box shows until Stratum takes it in: 80 bits of the SHA-256 of
    its public key. It is not a secret. Only the box that holds the private key can
    use it, so it may be read out, photographed or printed on a label."""
    code = base64.b32encode(hashlib.sha256(_spki(public)).digest()[:10]).decode()
    return "-".join(code[i : i + 4] for i in range(0, 16, 4))


class FileKey:
    """A key in a PEM file. The only kind TLS itself can use."""

    store = FILE
    protected = False

    def __init__(self, key):
        self.key = key

    def public_key(self):
        return self.key.public_key()

    def sign(self, data: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

        if isinstance(self.key, ec.EllipticCurvePrivateKey):
            return self.key.sign(data, ec.ECDSA(hashes.SHA256()))
        if isinstance(self.key, rsa.RSAPrivateKey):
            return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        raise Unavailable("Unsupported key")

    def pem(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def destroy(self):
        """Nothing outside the file: removing the file removes the key."""


# --------------------------------------------------------------------- TPM 2.0
# tpm2-tools, one short command per step. The storage parent is the standard
# ECC primary of the owner hierarchy, which the TPM derives again from its seed
# every time, so nothing has to be made persistent. The key's public and wrapped
# private parts are kept in the reference; only this TPM can load them.

TPM_TOOLS = (
    "tpm2_createprimary",
    "tpm2_create",
    "tpm2_load",
    "tpm2_sign",
    "tpm2_flushcontext",
)
TPM_ATTRIBUTES = "sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth"
TPM_TIMEOUT = 30


def _tpm_env():
    env = dict(os.environ)
    if not env.get("TPM2TOOLS_TCTI"):
        env["TPM2TOOLS_TCTI"] = "device:/dev/tpmrm0"
    return env


def tpm_present() -> bool:
    if sys.platform == "win32":
        return False
    if any(shutil.which(tool) is None for tool in TPM_TOOLS):
        return False
    if os.environ.get("TPM2TOOLS_TCTI"):
        return True
    return os.access("/dev/tpmrm0", os.R_OK | os.W_OK)


def _scratch():
    """A private folder for the TPM tools' files. Nothing in it is secret: the
    private part only ever leaves the TPM wrapped. The image is read-only, so
    the state folder is the fallback."""
    for base in (None, os.environ.get("CONNECTOR_STATE")):
        try:
            return tempfile.TemporaryDirectory(prefix="stratum-tpm-", dir=base)
        except OSError:
            continue
    raise Unavailable("No writable folder for the TPM tools")


def _tpm(folder, *command):
    """Run one tool and release what it loaded. Its output is never kept:
    only whether it worked."""
    env = _tpm_env()
    try:
        done = subprocess.run(
            command,
            cwd=folder,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=TPM_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Unavailable("The TPM tools did not run") from None
    finally:
        # Without a resource manager a loaded object stays in the TPM's few
        # slots. Behind /dev/tpmrm0 this only touches this connection.
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                ["tpm2_flushcontext", "-t"],
                cwd=folder,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=TPM_TIMEOUT,
                check=False,
            )
    if done.returncode != 0:
        raise Unavailable("The TPM refused the request")


def _tpm_primary(folder):
    _tpm(folder, "tpm2_createprimary", "-Q", "-C", "o", "-G", "ecc256", "-c", "p.ctx")


class TpmKey:
    store = TPM
    protected = True

    def __init__(self, public: bytes, private: bytes, spki: bytes):
        self.public, self.private, self.spki = public, private, spki

    @classmethod
    def create(cls):
        with _scratch() as folder:
            _tpm_primary(folder)
            _tpm(
                folder,
                "tpm2_create",
                "-Q",
                "-C",
                "p.ctx",
                "-G",
                "ecc256:ecdsa-sha256",
                "-a",
                TPM_ATTRIBUTES,
                "-u",
                "k.pub",
                "-r",
                "k.priv",
            )
            public = (Path(folder) / "k.pub").read_bytes()
            private = (Path(folder) / "k.priv").read_bytes()
        return cls(public, private, _tpm_public(public))

    def public_key(self):
        from cryptography.hazmat.primitives import serialization

        return serialization.load_der_public_key(self.spki)

    def sign(self, data: bytes) -> bytes:
        with _scratch() as folder:
            path = Path(folder)
            (path / "k.pub").write_bytes(self.public)
            (path / "k.priv").write_bytes(self.private)
            (path / "digest").write_bytes(hashlib.sha256(data).digest())
            _tpm_primary(folder)
            _tpm(
                folder,
                "tpm2_load",
                "-Q",
                "-C",
                "p.ctx",
                "-u",
                "k.pub",
                "-r",
                "k.priv",
                "-c",
                "k.ctx",
            )
            _tpm(
                folder,
                "tpm2_sign",
                "-Q",
                "-c",
                "k.ctx",
                "-g",
                "sha256",
                "-d",
                "-f",
                "plain",
                "-o",
                "sig",
                "digest",
            )
            return (path / "sig").read_bytes()

    def pem(self) -> bytes:
        return _reference(
            {
                "v": 1,
                "store": TPM,
                "public": base64.b64encode(self.public).decode(),
                "private": base64.b64encode(self.private).decode(),
                "spki": base64.b64encode(self.spki).decode(),
            }
        )

    def destroy(self):
        """The TPM holds nothing for this key: without the blob it is gone."""


def _tpm_public(blob: bytes) -> bytes:
    """SubjectPublicKeyInfo from a TPM2B_PUBLIC for an ECC P-256 key.

    Read from the structure itself (TPM 2.0 Part 2, TPMT_PUBLIC): the unique
    field, two size-prefixed 32-byte coordinates, is the last thing in it."""
    from cryptography.hazmat.primitives.asymmetric import ec

    if len(blob) < 70 or int.from_bytes(blob[:2], "big") != len(blob) - 2:
        raise Unavailable("Unexpected TPM key")
    if blob[2:4] != b"\x00\x23" or blob[-68:-66] != b"\x00\x20":  # TPM_ALG_ECC
        raise Unavailable("Unexpected TPM key")
    if blob[-34:-32] != b"\x00\x20":
        raise Unavailable("Unexpected TPM key")
    x = int.from_bytes(blob[-66:-34], "big")
    y = int.from_bytes(blob[-32:], "big")
    try:
        public = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except ValueError:
        raise Unavailable("Unexpected TPM key") from None
    return _spki(public)


# ------------------------------------------------------------- Windows CNG
# ncrypt.dll through ctypes. Keys belong to the account that makes them: the
# connector service creates its own, so nothing has to be shared between the
# person who installs and the service.

CNG_PLATFORM = "Microsoft Platform Crypto Provider"
CNG_SOFTWARE = "Microsoft Software Key Storage Provider"
CNG_PROVIDERS = {CNG_TPM: CNG_PLATFORM, CNG: CNG_SOFTWARE}
NCRYPT_SILENT = 0x40
ECDSA_P256_PUBLIC_MAGIC = 0x31534345


class _Ncrypt:
    def __init__(self):
        import ctypes

        if sys.platform != "win32":
            raise Unavailable("Not Windows")
        self.c = ctypes
        lib = ctypes.WinDLL("ncrypt.dll")
        handle, text, number = ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong
        pointer, raw = ctypes.POINTER, ctypes.c_void_p
        signatures = {
            "NCryptOpenStorageProvider": [pointer(handle), text, number],
            "NCryptCreatePersistedKey": [
                handle,
                pointer(handle),
                text,
                text,
                number,
                number,
            ],
            "NCryptOpenKey": [handle, pointer(handle), text, number, number],
            "NCryptSetProperty": [handle, text, raw, number, number],
            "NCryptFinalizeKey": [handle, number],
            "NCryptExportKey": [
                handle,
                handle,
                text,
                raw,
                raw,
                number,
                pointer(number),
                number,
            ],
            "NCryptSignHash": [
                handle,
                raw,
                raw,
                number,
                raw,
                number,
                pointer(number),
                number,
            ],
            "NCryptDeleteKey": [handle, number],
            "NCryptFreeObject": [handle],
        }
        for name, arguments in signatures.items():
            function = getattr(lib, name)
            function.argtypes = arguments
            function.restype = ctypes.c_long
        self.lib = lib

    def provider(self, name):
        handle = self.c.c_void_p()
        if self.lib.NCryptOpenStorageProvider(self.c.byref(handle), name, 0) != 0:
            raise Unavailable("The key storage provider is not available")
        return handle

    def free(self, handle):
        if handle:
            self.lib.NCryptFreeObject(handle)

    def delete(self, key):
        """Remove a key from its provider. Deleting also releases the handle.

        The TPM provider refuses the silent flag here (NTE_BAD_FLAGS, seen on
        Windows 11), so the call is repeated without it. Neither shows a window
        for a key without a PIN."""
        if not key:
            return
        if self.lib.NCryptDeleteKey(key, NCRYPT_SILENT) == 0:
            return
        if self.lib.NCryptDeleteKey(key, 0) != 0:
            self.free(key)

    def export(self, key, kind):
        """A key blob, or None when the provider refuses to export it."""
        size = self.c.c_ulong(0)
        if (
            self.lib.NCryptExportKey(
                key, None, kind, None, None, 0, self.c.byref(size), NCRYPT_SILENT
            )
            != 0
            or not size.value
        ):
            return None
        buffer = self.c.create_string_buffer(size.value)
        if (
            self.lib.NCryptExportKey(
                key,
                None,
                kind,
                None,
                buffer,
                size.value,
                self.c.byref(size),
                NCRYPT_SILENT,
            )
            != 0
        ):
            return None
        return buffer.raw[: size.value]

    def public(self, key) -> bytes:
        from cryptography.hazmat.primitives.asymmetric import ec

        blob = self.export(key, "ECCPUBLICBLOB")
        if (
            not blob
            or len(blob) != 72
            or int.from_bytes(blob[:4], "little") != ECDSA_P256_PUBLIC_MAGIC
            or int.from_bytes(blob[4:8], "little") != 32
        ):
            raise Unavailable("Unexpected key from the provider")
        x = int.from_bytes(blob[8:40], "big")
        y = int.from_bytes(blob[40:72], "big")
        return _spki(ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key())


class CngKey:
    protected = True

    def __init__(self, store: str, name: str, spki: bytes):
        self.store, self.name, self.spki = store, name, spki

    @classmethod
    def create(cls, store):
        api = _Ncrypt()
        provider = api.provider(CNG_PROVIDERS[store])
        name = "StratumConnector-" + secrets.token_hex(12)
        key = api.c.c_void_p()
        try:
            if (
                api.lib.NCryptCreatePersistedKey(
                    provider, api.c.byref(key), "ECDSA_P256", name, 0, 0
                )
                != 0
            ):
                raise Unavailable("The provider could not create a key")
            # 0: no export of any kind. The TPM provider never exports and may
            # refuse the property itself, which is as good.
            policy = api.c.c_ulong(0)
            status = api.lib.NCryptSetProperty(
                key, "Export Policy", api.c.byref(policy), 4, NCRYPT_SILENT
            )
            if status != 0 and store != CNG_TPM:
                raise Unavailable("The provider could not lock the key")
            if api.lib.NCryptFinalizeKey(key, NCRYPT_SILENT) != 0:
                raise Unavailable("The provider could not create a key")
            if api.export(key, "ECCPRIVATEBLOB") is not None:
                raise Unavailable("The provider would export the key")
            made = cls(store, name, api.public(key))
        except BaseException:
            api.delete(key)
            raise
        else:
            api.free(key)
        finally:
            api.free(provider)
        return made

    def _open(self, api):
        provider = api.provider(CNG_PROVIDERS[self.store])
        key = api.c.c_void_p()
        try:
            if (
                api.lib.NCryptOpenKey(
                    provider, api.c.byref(key), self.name, 0, NCRYPT_SILENT
                )
                != 0
            ):
                raise Unavailable("The key is not in the provider")
        finally:
            api.free(provider)
        return key

    def public_key(self):
        from cryptography.hazmat.primitives import serialization

        return serialization.load_der_public_key(self.spki)

    def sign(self, data: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.utils import (
            encode_dss_signature,
        )

        api = _Ncrypt()
        key = self._open(api)
        try:
            digest = hashlib.sha256(data).digest()
            size = api.c.c_ulong(0)
            buffer = api.c.create_string_buffer(64)
            if (
                api.lib.NCryptSignHash(
                    key,
                    None,
                    digest,
                    len(digest),
                    buffer,
                    64,
                    api.c.byref(size),
                    NCRYPT_SILENT,
                )
                != 0
                or size.value != 64
            ):
                raise Unavailable("The provider could not sign")
        finally:
            api.free(key)
        raw = buffer.raw
        return encode_dss_signature(
            int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        )

    def pem(self) -> bytes:
        return _reference(
            {
                "v": 1,
                "store": self.store,
                "name": self.name,
                "spki": base64.b64encode(self.spki).decode(),
            }
        )

    def destroy(self):
        with contextlib.suppress(Unavailable, OSError):
            api = _Ncrypt()
            api.delete(self._open(api))


# ---------------------------------------------------------------- choosing

_best: dict[str, str] = {}
# Stores that failed in this process are not offered again until it restarts.
_failed: set[str] = set()


def _candidates():
    choice = os.environ.get("CONNECTOR_KEY_STORE", "").strip().lower()
    if choice == FILE:
        return ()
    if sys.platform == "win32":
        found = (CNG_TPM, CNG)
    elif tpm_present():
        found = (TPM,)
    else:
        found = ()
    if choice in PROTECTED:
        found = tuple(store for store in found if store == choice)
    return tuple(store for store in found if store not in _failed)


def _create(store):
    key = TpmKey.create() if store == TPM else CngKey.create(store)
    try:
        check(key)
    except Unavailable:
        key.destroy()
        raise
    return key


def check(key):
    """A key is only used once it has signed and the signature verifies."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    probe = secrets.token_bytes(32)
    public = key.public_key()
    if not isinstance(public, ec.EllipticCurvePublicKey):
        raise Unavailable("Unexpected key")
    try:
        public.verify(key.sign(probe), probe, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise Unavailable("The key store returned a wrong signature") from None


def best() -> str:
    """The strongest store that works here right now. Tried once per process:
    a key is really created, used and removed."""
    if "store" in _best and _best["store"] not in _failed:
        return _best["store"]
    found = FILE
    for store in _candidates():
        try:
            _create(store).destroy()
        except (Unavailable, OSError, ValueError):
            _failed.add(store)
            continue
        found = store
        break
    _best["store"] = found
    return found


def generate():
    """A new P-256 key in the best store that works, a file key otherwise."""
    from cryptography.hazmat.primitives.asymmetric import ec

    for store in _candidates():
        try:
            return _create(store)
        except (Unavailable, OSError, ValueError):
            _failed.add(store)
            _best.pop("store", None)
    return FileKey(ec.generate_private_key(ec.SECP256R1()))


def load_pem(data: bytes):
    """The key a key.pem names: a PEM private key, or a reference to a store."""
    if not isinstance(data, bytes | bytearray) or len(data) > LIMIT * 4:
        raise ValueError("Invalid key file")
    text = bytes(data).lstrip()
    if not text.startswith(HEAD.encode()):
        from cryptography.hazmat.primitives import serialization

        try:
            return FileKey(serialization.load_pem_private_key(bytes(data), None))
        except TypeError:
            return FileKey(serialization.load_pem_private_key(bytes(data), b""))
    body = text.decode("ascii").replace(HEAD, "").replace(TAIL, "")
    if len(body) > LIMIT:
        raise ValueError("Invalid key file")
    value = json.loads(base64.b64decode("".join(body.split()), validate=True))
    if not isinstance(value, dict) or value.get("v") != 1:
        raise ValueError("Invalid key file")

    def field(name):
        item = value.get(name)
        if not isinstance(item, str):
            raise TypeError("Invalid key file")
        return base64.b64decode(item, validate=True)

    store = value.get("store")
    if store == TPM:
        public = field("public")
        # The public key comes from the TPM's own structure, not from a field
        # someone could edit beside it.
        try:
            return TpmKey(public, field("private"), _tpm_public(public))
        except Unavailable:
            raise ValueError("Invalid key file") from None
    if store in (CNG_TPM, CNG):
        name = value.get("name")
        if not isinstance(name, str) or not name.startswith("StratumConnector-"):
            raise ValueError("Invalid key file")
        return CngKey(store, name, field("spki"))
    raise ValueError("Invalid key file")


def load(path):
    return load_pem(Path(path).read_bytes())


def store_of(path) -> str | None:
    """Which store a key.pem uses, without touching the store."""
    try:
        return load(path).store
    except (OSError, ValueError, TypeError):
        return None


# ------------------------------------------------------- certificate request


def _der(tag: int, body: bytes) -> bytes:
    size = len(body)
    if size < 0x80:
        return bytes([tag, size]) + body
    encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(encoded)]) + encoded + body


ECDSA_SHA256 = bytes.fromhex("300a06082a8648ce3d040302")


def request(key, common="stratum-site") -> str:
    """A PKCS #10 request signed by key, wherever the key lives. PEM.

    cryptography can only sign a request with a key it holds, so the few fixed
    fields are encoded here and the store makes the signature."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])
    info = _der(
        0x30,
        b"\x02\x01\x00"  # version 1
        + name.public_bytes()
        + _spki(key.public_key())
        + b"\xa0\x00",  # no attributes
    )
    signature = key.sign(info)
    der = _der(0x30, info + ECDSA_SHA256 + _der(0x03, b"\x00" + signature))
    parsed = x509.load_der_x509_csr(der)
    if not parsed.is_signature_valid:
        raise Unavailable("The key store returned a wrong signature")
    return parsed.public_bytes(serialization.Encoding.PEM).decode("ascii")


LABELS = {
    TPM: "TPM 2.0",
    CNG_TPM: "TPM 2.0 (Windows)",
    CNG: "Windows key storage (software)",
    FILE: "File on disk",
}
