"""Off-box copies of system backups, encrypted before they leave this server.

A backup folder (system_backup.py) holds the database, the key that decrypts device
credentials and the connector identity in the clear, so it never leaves the host as it
is. This module packs a folder into one file, encrypts it with a passphrase, and keeps
copies at a destination outside the server:

    s3://BUCKET/PREFIX              Amazon S3 and anything that speaks its API
                                    (Backblaze B2, Cloudflare R2, Wasabi, MinIO)
    sftp://USER@HOST:PORT/FOLDER    any server or NAS with SFTP
    file:///offsite                 a folder mounted from somewhere else (NFS, SMB)

The passphrase is the only thing needed to read a copy, on any machine. It is made by
./stratumctl backup offsite, shown once, and kept in .env on this server. Without it
the copies cannot be read by anyone, including on this server after a rebuild.

File format, so a copy can be read without Stratum:

    "STRATUM-BACKUP-1\\n"  log2(N) r p   salt(16)   nonce prefix(7)        the header
    then chunks of up to 1 MiB of a tar archive, each AES-256-GCM with
    nonce = prefix | chunk number (4, big endian) | 1 for the last chunk else 0,
    the header as associated data, and the 16 byte tag after the ciphertext.
    key = scrypt(passphrase, salt, N, r, p), 32 bytes.

A missing, repeated, reordered or cut chunk fails authentication, so a copy opens
completely or not at all.

Output and status name backups, destinations and counts only: never keys, the
passphrase or sign-in details.
"""

import asyncio
import base64
import contextlib
import datetime
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import tarfile
import tempfile
import time
import urllib.parse
from pathlib import Path
from xml.etree import ElementTree

from updater import StepFailed

MAGIC = b"STRATUM-BACKUP-1\n"
HEADER = len(MAGIC) + 3 + 16 + 7
CHUNK = 1 << 20
TAG = 16
# scrypt: 32 MiB of memory for each try at a passphrase.
LOG2_N, R, P = 15, 8, 1
SUFFIX = ".sbk"
COPY = re.compile(r"stratum-([A-Za-z0-9][A-Za-z0-9._-]{0,80})\.sbk")
MEMBER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}")
# verified.json says a restore was tried on this server: it is not part of a backup.
LEFT_OUT = ("verified.json",)
PART = 64 * 2**20
RETRY = 30 * 60


def copy_name(backup):
    return f"stratum-{backup}{SUFFIX}"


# ------------------------------------------------------------------ passphrase


def new_passphrase():
    """150 random bits in groups that can be read aloud and typed."""
    text = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")[:30]
    return "-".join(text[i : i + 5] for i in range(0, 30, 5))


def _key(passphrase, salt, log2_n=LOG2_N, r=R, p=P):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    text = (passphrase or "").strip()
    if len(text) < 12:
        raise StepFailed(
            "The backup passphrase is missing or shorter than 12 characters"
        )
    return Scrypt(salt=salt, length=32, n=1 << log2_n, r=r, p=p).derive(text.encode())


# ------------------------------------------------------------------ sealing


class _Sealer:
    """A write-only file that encrypts what tarfile writes into it."""

    def __init__(self, out, passphrase):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        salt, self.prefix = secrets.token_bytes(16), secrets.token_bytes(7)
        self.header = MAGIC + bytes((LOG2_N, R, P)) + salt + self.prefix
        self.aead = AESGCM(_key(passphrase, salt))
        self.out, self.count, self.held = out, 0, bytearray()
        out.write(self.header)

    def _emit(self, data, last):
        if self.count >= 2**32:
            raise StepFailed("The backup is too large for one copy")
        nonce = self.prefix + self.count.to_bytes(4, "big") + bytes((int(last),))
        self.out.write(self.aead.encrypt(nonce, bytes(data), self.header))
        self.count += 1

    def write(self, data):
        self.held += data
        # One byte is always held back, so the last chunk is known when it is written.
        while len(self.held) > CHUNK:
            self._emit(self.held[:CHUNK], False)
            del self.held[:CHUNK]
        return len(data)

    def finish(self):
        self._emit(self.held, True)


class _Opener:
    """A read-only file that gives tarfile the decrypted archive."""

    def __init__(self, source, passphrase):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.header = source.read(HEADER)
        if len(self.header) != HEADER or not self.header.startswith(MAGIC):
            raise StepFailed("This file is not an encrypted Stratum backup")
        log2_n, r, p = self.header[len(MAGIC) : len(MAGIC) + 3]
        # Limits on what a file may ask this server to spend on its key.
        if not (10 <= log2_n <= 20 and 1 <= r <= 16 and 1 <= p <= 4):
            raise StepFailed("This file is not an encrypted Stratum backup")
        salt = self.header[len(MAGIC) + 3 : len(MAGIC) + 19]
        self.prefix = self.header[len(MAGIC) + 19 :]
        self.aead = AESGCM(_key(passphrase, salt, log2_n, r, p))
        self.source, self.count, self.held, self.done = source, 0, b"", False
        self.at = 0
        self.ahead = source.read(CHUNK + TAG)

    def _next(self):
        from cryptography.exceptions import InvalidTag

        block, self.ahead = self.ahead, self.source.read(CHUNK + TAG)
        last = not self.ahead
        nonce = self.prefix + self.count.to_bytes(4, "big") + bytes((int(last),))
        try:
            plain = self.aead.decrypt(nonce, block, self.header)
        except InvalidTag:
            raise StepFailed(
                "The passphrase does not open this copy"
                if self.count == 0
                else "The copy is damaged or cut short"
            ) from None
        self.count += 1
        self.done = last
        return plain

    def read(self, size=-1):
        parts, have = [], 0
        while size < 0 or have < size:
            if self.at >= len(self.held):
                if self.done:
                    break
                self.held, self.at = self._next(), 0
                continue
            end = len(self.held) if size < 0 else self.at + size - have
            piece = self.held[self.at : end]
            self.at += len(piece)
            have += len(piece)
            parts.append(piece)
        return b"".join(parts)


def seal(folder, out, passphrase):
    """Write the files of a backup folder into one encrypted file. Returns its size."""
    folder, out = Path(folder), Path(out)
    names = sorted(
        p.name
        for p in folder.iterdir()
        if p.is_file() and not p.is_symlink() and p.name not in LEFT_OUT
    )
    if "manifest.json" not in names or any(not MEMBER.fullmatch(n) for n in names):
        raise StepFailed(f"{folder.name} is not a backup folder")
    old = os.umask(0o077)
    try:
        with out.open("wb") as target:
            sealer = _Sealer(target, passphrase)
            with tarfile.open(
                fileobj=sealer, mode="w|", format=tarfile.PAX_FORMAT
            ) as tar:  # type: ignore[call-overload]
                for name in names:
                    info = tar.gettarinfo(folder / name, arcname=name)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mode = 0o600
                    with (folder / name).open("rb") as source:
                        tar.addfile(info, source)
            sealer.finish()
    except BaseException:
        out.unlink(missing_ok=True)
        raise
    finally:
        os.umask(old)
    return out.stat().st_size


def unseal(source, folder, passphrase):
    """Decrypt a copy into a new backup folder. Nothing is left behind on failure."""
    source, folder = Path(source), Path(folder)
    old = os.umask(0o077)
    try:
        folder.mkdir(mode=0o700)
        try:
            with source.open("rb") as sealed:
                opener = _Opener(sealed, passphrase)
                with tarfile.open(fileobj=opener, mode="r|") as tar:  # type: ignore[call-overload]
                    seen = set()
                    for member in tar:
                        name = member.name
                        if (
                            not member.isfile()
                            or not MEMBER.fullmatch(name)
                            or name in seen
                        ):
                            raise StepFailed("The copy holds an unexpected file")
                        seen.add(name)
                        data = tar.extractfile(member)
                        with (folder / name).open("wb") as out:
                            shutil.copyfileobj(data, out, CHUNK)  # type: ignore[arg-type]
                # Whatever follows the archive must still authenticate to the end.
                while opener.read(CHUNK):
                    pass
            if "manifest.json" not in seen:
                raise StepFailed("The copy holds no backup")
        except tarfile.TarError:
            raise StepFailed("The copy is damaged or cut short") from None
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    finally:
        os.umask(old)
    return folder


# ------------------------------------------------------------------ a mounted folder


class Folder:
    def __init__(self, path):
        self.path = Path(path)
        self.label = "a mounted folder"

    def _ready(self):
        if not self.path.is_dir():
            raise StepFailed("The off-box folder is not mounted")

    def put(self, name, source):
        self._ready()
        part = self.path / (name + ".part")
        try:
            shutil.copyfile(source, part)
            os.replace(part, self.path / name)
        except OSError as exc:
            part.unlink(missing_ok=True)
            raise StepFailed(
                f"Could not write to the off-box folder ({type(exc).__name__})"
            ) from None

    def names(self):
        self._ready()
        return {p.name: p.stat().st_size for p in self.path.iterdir() if p.is_file()}

    def get(self, name, target):
        self._ready()
        try:
            shutil.copyfile(self.path / name, target)
        except OSError as exc:
            raise StepFailed(
                f"Could not read from the off-box folder ({type(exc).__name__})"
            ) from None

    def delete(self, name):
        (self.path / name).unlink(missing_ok=True)


# ------------------------------------------------------------------ S3


def _sha256(data=b""):
    return hashlib.sha256(data).hexdigest()


def _quote(text, safe="-_.~"):
    return urllib.parse.quote(text, safe=safe)


def sign(
    method, host, path, query, headers, payload_hash, *, key, secret, region, when
):
    """AWS Signature Version 4 for S3. Returns the Authorization header.

    headers are the ones to sign besides host; path is not yet encoded."""
    stamp, day = when.strftime("%Y%m%dT%H%M%SZ"), when.strftime("%Y%m%d")
    signed = {
        "host": host,
        **{k.lower(): " ".join(str(v).split()) for k, v in headers.items()},
    }
    names = ";".join(sorted(signed))
    canonical = "\n".join(
        [
            method,
            _quote(path, safe="/-_.~"),
            "&".join(
                f"{_quote(k)}={_quote(v)}" for k, v in sorted((query or {}).items())
            ),
            "".join(f"{k}:{signed[k]}\n" for k in sorted(signed)),
            names,
            payload_hash,
        ]
    )
    scope = f"{day}/{region}/s3/aws4_request"
    text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, _sha256(canonical.encode())])
    step = ("AWS4" + secret).encode()
    for part in (day, region, "s3", "aws4_request"):
        step = hmac.new(step, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(step, text.encode(), hashlib.sha256).hexdigest()
    return (
        f"AWS4-HMAC-SHA256 Credential={key}/{scope},SignedHeaders={names},"
        f"Signature={signature}"
    )


class S3:
    """Just enough of the S3 API: put (in parts when large), list, get, delete."""

    def __init__(self, bucket, prefix="", *, key, secret, region="", endpoint=""):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,62}", bucket or ""):
            raise StepFailed("The bucket name is not valid")
        if not key or not secret:
            raise StepFailed("The bucket's access key and secret are not set")
        self.bucket, self.key, self.secret = bucket, key, secret
        self.region = region or "us-east-1"
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        if endpoint:
            url = urllib.parse.urlsplit(endpoint)
            if url.scheme not in ("https", "http") or not url.hostname:
                raise StepFailed("The S3 endpoint must be an https:// address")
            self.secure, self.host = url.scheme == "https", url.netloc
            self.base = f"/{bucket}"
        else:
            self.secure = True
            self.host = f"{bucket}.s3.{self.region}.amazonaws.com"
            self.base = ""
        self.label = f"bucket {bucket}"

    def _open(self):
        kind = (
            http.client.HTTPSConnection if self.secure else http.client.HTTPConnection
        )
        return kind(self.host, timeout=120)

    def _call(self, method, name="", query=None, body=b"", sha=None, length=None):
        """(status, headers, connection). The caller reads and closes."""
        path = f"{self.base}/{self.prefix}{name}" if name else self.base or "/"
        when = datetime.datetime.now(datetime.UTC)
        sha = sha or _sha256(body if isinstance(body, bytes) else b"")
        headers = {
            "x-amz-content-sha256": sha,
            "x-amz-date": when.strftime("%Y%m%dT%H%M%SZ"),
        }
        headers["Authorization"] = sign(
            method,
            self.host,
            path,
            query,
            headers,
            sha,
            key=self.key,
            secret=self.secret,
            region=self.region,
            when=when,
        )
        headers["Content-Length"] = str(
            length if length is not None else len(body)  # type: ignore[arg-type]
        )
        target = _quote(path, safe="/-_.~")
        if query:
            target += "?" + "&".join(
                f"{_quote(k)}={_quote(v)}" for k, v in sorted(query.items())
            )
        connection = self._open()
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            connection.close()
            raise StepFailed(
                f"Could not reach the bucket ({type(exc).__name__})"
            ) from None
        if response.status >= 300:
            detail = response.read(4096)
            connection.close()
            found = re.search(rb"<Code>([A-Za-z0-9]{1,60})</Code>", detail)
            code = found[1].decode() if found else ""
            raise StepFailed(
                f"The bucket refused the request (HTTP {response.status}"
                + (f", {code})" if code else ")")
            )
        return response, connection

    def _done(self, *args, **kwargs):
        response, connection = self._call(*args, **kwargs)
        try:
            return response.read(), response
        finally:
            connection.close()

    def put(self, name, source):
        source = Path(source)
        size = source.stat().st_size
        if size <= PART:
            data = source.read_bytes()
            self._done("PUT", name, body=data)
            return
        text, _ = self._done("POST", name, {"uploads": ""})
        found = re.search(rb"<UploadId>([^<]{1,1024})</UploadId>", text)
        if not found:
            raise StepFailed("The bucket did not start a multipart upload")
        upload = found[1].decode()
        try:
            tags = []
            with source.open("rb") as handle:
                number = 0
                while block := handle.read(PART):
                    number += 1
                    _, response = self._done(
                        "PUT",
                        name,
                        {"partNumber": str(number), "uploadId": upload},
                        body=block,
                    )
                    tags.append((number, response.getheader("ETag") or ""))
            listing = "".join(
                f"<Part><PartNumber>{n}</PartNumber><ETag>{_xml(tag)}</ETag></Part>"
                for n, tag in tags
            )
            body = f"<CompleteMultipartUpload>{listing}</CompleteMultipartUpload>"
            text, _ = self._done("POST", name, {"uploadId": upload}, body=body.encode())
            # S3 can answer 200 and still report a failure in the body.
            if b"<Error>" in text:
                raise StepFailed("The bucket could not put the parts together")
        except BaseException:
            with contextlib.suppress(StepFailed):
                self._done("DELETE", name, {"uploadId": upload})
            raise

    def names(self):
        found, token = {}, ""
        while True:
            query = {"list-type": "2", "prefix": self.prefix}
            if token:
                query["continuation-token"] = token
            text, _ = self._done("GET", "", query)
            try:
                root = ElementTree.fromstring(text)
            except ElementTree.ParseError:
                raise StepFailed("The bucket's list could not be read") from None
            space = root.tag[: root.tag.index("}") + 1] if "}" in root.tag else ""
            for item in root.iter(space + "Contents"):
                key = item.findtext(space + "Key") or ""
                if key.startswith(self.prefix) and "/" not in key[len(self.prefix) :]:
                    found[key[len(self.prefix) :]] = int(
                        item.findtext(space + "Size") or 0
                    )
            token = root.findtext(space + "NextContinuationToken") or ""
            if root.findtext(space + "IsTruncated") != "true" or not token:
                return found

    def get(self, name, target):
        response, connection = self._call("GET", name)
        try:
            with open(target, "wb") as out:
                shutil.copyfileobj(response, out, CHUNK)
        except (OSError, http.client.HTTPException) as exc:
            raise StepFailed(
                f"The download from the bucket stopped ({type(exc).__name__})"
            ) from None
        finally:
            connection.close()

    def delete(self, name):
        self._done("DELETE", name)


def _xml(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ------------------------------------------------------------------ SFTP


def new_ssh_key():
    """(private key in OpenSSH form, public key line) for signing in to an SFTP server."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    return (
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        ).decode(),
        public_line(private),
    )


def public_line(private):
    from cryptography.hazmat.primitives import serialization

    if isinstance(private, str):
        private = serialization.load_ssh_private_key(private.encode(), None)
    return (
        private.public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        .decode()
        + " stratum-backup"
    )


class Sftp:
    """An SFTP server whose host key was confirmed when the destination was set up."""

    def __init__(self, host, port, user, path, *, hostkey, key="", password=""):
        if not host or not user or not path.startswith("/"):
            raise StepFailed("Give the SFTP destination as USER@HOST:PORT/FOLDER")
        if not hostkey:
            raise StepFailed("The SFTP server's host key is not confirmed yet")
        if not key and not password:
            raise StepFailed("No key or password is set for the SFTP server")
        self.host, self.port, self.user = host, int(port or 22), user
        self.path = path.rstrip("/") or "/"
        self.hostkey, self.key, self.password = hostkey, key, password
        self.label = f"SFTP server {host}"

    def _run(self, work):
        import asyncssh

        async def session():
            options: dict = {
                "port": self.port,
                "username": self.user,
                # Only the key confirmed at setup, whatever name or address is used.
                "known_hosts": f"* {self.hostkey}\n".encode(),
                "config": None,
                "agent_path": None,
                "client_keys": [asyncssh.import_private_key(self.key)]
                if self.key
                else None,
                "password": self.password or None,
                "connect_timeout": 30,
                "keepalive_interval": 30,
            }
            async with (
                asyncssh.connect(self.host, **options) as connection,
                connection.start_sftp_client() as sftp,
            ):
                return await work(sftp)

        try:
            return asyncio.run(session())
        except asyncssh.HostKeyNotVerifiable:
            raise StepFailed(
                "The SFTP server's host key changed since it was confirmed. "
                "Run ./stratumctl backup offsite sftp again if that is expected"
            ) from None
        except asyncssh.PermissionDenied:
            raise StepFailed("The SFTP server refused the sign-in") from None
        except asyncssh.SFTPError as exc:
            raise StepFailed(
                f"The SFTP server refused the file ({type(exc).__name__})"
            ) from None
        except (OSError, asyncssh.Error, TimeoutError) as exc:
            raise StepFailed(
                f"Could not reach the SFTP server ({type(exc).__name__})"
            ) from None

    def _at(self, name):
        return f"{self.path.rstrip('/')}/{name}"

    def put(self, name, source):
        async def work(sftp):
            await sftp.makedirs(self.path, exist_ok=True)
            await sftp.put(str(source), self._at(name + ".part"))
            try:
                await sftp.posix_rename(self._at(name + ".part"), self._at(name))
            except Exception:  # noqa: BLE001 - servers without the extension
                with contextlib.suppress(Exception):
                    await sftp.remove(self._at(name))
                await sftp.rename(self._at(name + ".part"), self._at(name))

        self._run(work)

    def names(self):
        async def work(sftp):
            if not await sftp.isdir(self.path):
                return {}
            return {
                str(entry.filename): int(entry.attrs.size or 0)
                for entry in await sftp.readdir(self.path)
                if entry.filename not in (".", "..")
            }

        return self._run(work)

    def get(self, name, target):
        async def work(sftp):
            await sftp.get(self._at(name), str(target))

        self._run(work)

    def delete(self, name):
        async def work(sftp):
            await sftp.remove(self._at(name))

        self._run(work)


def host_key(host, port):
    """The key an SFTP server shows, for a person to confirm: (line, fingerprint)."""
    import asyncssh

    async def ask():
        return await asyncssh.get_server_host_key(host, int(port or 22))

    try:
        key = asyncio.run(asyncio.wait_for(ask(), 30))
    except (OSError, asyncssh.Error, TimeoutError) as exc:
        raise StepFailed(
            f"Could not reach the SFTP server ({type(exc).__name__})"
        ) from None
    if key is None:
        raise StepFailed("The SFTP server showed no host key")
    return key.export_public_key().decode().strip(), key.get_fingerprint()


# ------------------------------------------------------------------ settings


def destination(env=None):
    """The configured destination, or None when off-box copies are off."""
    env = os.environ if env is None else env

    def get(name):
        return (env.get(name) or "").strip().strip("'")

    where = get("STRATUM_OFFSITE")
    if not where:
        return None
    url = urllib.parse.urlsplit(where)
    if url.scheme == "s3":
        return S3(
            url.netloc,
            url.path,
            key=get("STRATUM_OFFSITE_S3_KEY"),
            secret=get("STRATUM_OFFSITE_S3_SECRET"),
            region=get("STRATUM_OFFSITE_S3_REGION"),
            endpoint=get("STRATUM_OFFSITE_S3_ENDPOINT"),
        )
    if url.scheme == "sftp":
        key = get("STRATUM_OFFSITE_SFTP_KEY")
        try:
            key = base64.b64decode(key, validate=True).decode() if key else ""
            port = url.port
        except ValueError:
            raise StepFailed("The saved SFTP settings cannot be read") from None
        return Sftp(
            url.hostname or "",
            port,
            urllib.parse.unquote(url.username or ""),
            url.path,
            hostkey=get("STRATUM_OFFSITE_SFTP_HOSTKEY"),
            key=key,
            password=get("STRATUM_OFFSITE_SFTP_PASSWORD"),
        )
    if url.scheme == "file" and url.path.startswith("/"):
        return Folder(url.path)
    raise StepFailed("STRATUM_OFFSITE must start with s3://, sftp:// or file://")


def passphrase(env=None):
    env = os.environ if env is None else env
    return (env.get("STRATUM_OFFSITE_PASSPHRASE") or "").strip().strip("'")


def keep(env=None):
    env = os.environ if env is None else env
    try:
        return max(1, int(env.get("STRATUM_OFFSITE_KEEP") or 30))
    except ValueError:
        return 30


# ------------------------------------------------------------------ the work


@contextlib.contextmanager
def _scratch(backups):
    """A private folder beside the backups, for the encrypted file on its way."""
    with tempfile.TemporaryDirectory(dir=backups, prefix=".offsite-") as folder:
        os.chmod(folder, 0o700)
        yield Path(folder)


def copies(dest):
    """[(backup name, size)] of the copies at the destination, newest first."""
    found = []
    for name, size in dest.names().items():
        match = COPY.fullmatch(name)
        if match:
            found.append((match[1], size))
    return sorted(found, reverse=True)


def push(backups, target, dest, secret, keeping=30):
    """Encrypt one backup folder, copy it out and remove the oldest copies."""
    target = Path(target)
    with _scratch(backups) as scratch:
        sealed = scratch / copy_name(target.name)
        need = sum(p.stat().st_size for p in target.iterdir() if p.is_file())
        if shutil.disk_usage(scratch).free < need + 50 * 2**20:
            raise StepFailed("Not enough free space to encrypt the backup")
        size = seal(target, sealed, secret)
        dest.put(sealed.name, sealed)
    present = copies(dest)
    if (target.name, size) not in present:
        raise StepFailed("The copy did not arrive whole at the destination")
    removed = []
    for name, _ in present[keeping:]:
        if name != target.name:
            dest.delete(copy_name(name))
            removed.append(name)
    return {"backup": target.name, "size": size, "removed": removed}


def fetch(backups, dest, secret, name="", into=None):
    """Download and decrypt a copy into a backup folder. Returns the folder.

    Without a name, the newest copy. into is where the folder goes; by default the
    backups folder itself, where ./stratumctl restore finds it."""
    present = copies(dest)
    if not present:
        raise StepFailed("There are no copies at the destination yet")
    if name in ("", "latest"):
        name = present[0][0]
    elif name not in {n for n, _ in present}:
        raise StepFailed(f"No copy of {name} at the destination")
    folder = Path(into or backups) / name
    if folder.exists():
        raise StepFailed(f"{name} is already in the backups folder")
    with _scratch(backups) as scratch:
        sealed = scratch / copy_name(name)
        dest.get(sealed.name, sealed)
        unseal(sealed, folder, secret)
    return folder


def probe(dest, secret):
    """Prove the destination takes, returns and removes a file, and that the
    passphrase works, before anything depends on it."""
    with tempfile.TemporaryDirectory() as scratch:
        folder = Path(scratch) / "probe"
        folder.mkdir()
        word = secrets.token_hex(16)
        (folder / "manifest.json").write_text(json.dumps({"probe": word}))
        name = f"stratum-probe-{secrets.token_hex(4)}.tmp"
        seal(folder, Path(scratch) / name, secret)
        dest.put(name, Path(scratch) / name)
        try:
            if name not in dest.names():
                raise StepFailed("The test file did not arrive at the destination")
            dest.get(name, Path(scratch) / "back")
            unseal(Path(scratch) / "back", Path(scratch) / "opened", secret)
            back = json.loads((Path(scratch) / "opened" / "manifest.json").read_text())
            if back != {"probe": word}:
                raise StepFailed("The test file came back changed")
        finally:
            dest.delete(name)
    return True


# ------------------------------------------------------------------ status


def read_status(backups):
    try:
        found = json.loads((Path(backups) / "offsite.json").read_text())
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def note(backups, part, **values):
    """Record the last push or check. Names, sizes and times only."""
    status = read_status(backups)
    status[part] = {"stamp": int(time.time()), **values}
    if values.get("ok"):
        status[part + "_ok"] = status[part]
    path = Path(backups) / "offsite.json"
    path.write_text(json.dumps(status))
    path.chmod(0o600)
    return status


def due(status, part, every, retry=RETRY):
    """Whether a push or check should run now: not done for `every` seconds, and the
    last failed try was long enough ago to try again."""
    last = (status.get(part) or {}).get("stamp") or 0
    good = (status.get(part + "_ok") or {}).get("stamp") or 0
    now = time.time()
    return now - good >= every and now - last >= min(every, retry)
