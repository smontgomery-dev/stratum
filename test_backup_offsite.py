"""Encrypted off-box copies of system backups (backup_offsite.py).

A folder, an S3 server and an SFTP server that run inside the test: nothing leaves
this machine."""

import asyncio
import datetime
import http.server
import json
import re
import shutil
import tarfile
import threading
import time
import urllib.parse

import pytest

import backup_offsite as offsite
import system_backup
from test_updater import system  # noqa: F401
from updater import StepFailed

SECRET = "CORRECT-HORSE-BATTERY-STAPLE"


def folder_of(tmp_path, **files):
    folder = tmp_path / "20261223-010203.000000001-abcdef123456"
    folder.mkdir()
    files = {"manifest.json": b"{}", **files}
    for name, data in files.items():
        (folder / name.replace("_", ".")).write_bytes(data)
    return folder


# ------------------------------------------------------------------ encryption


def test_a_copy_opens_only_whole_and_with_the_passphrase(tmp_path):
    big = bytes(range(256)) * 9000  # more than two chunks
    folder = folder_of(tmp_path, database_sql=big, key=b"k" * 44, verified_json=b"{}")
    sealed = tmp_path / "copy.sbk"
    size = offsite.seal(folder, sealed, SECRET)
    data = sealed.read_bytes()
    assert size == len(data) and data.startswith(offsite.MAGIC)
    # Nothing of the backup is readable in the file, and it is private.
    assert b"manifest.json" not in data and b"k" * 44 not in data
    assert big[:4096] not in data
    assert sealed.stat().st_mode & 0o077 == 0

    opened = offsite.unseal(sealed, tmp_path / "opened", SECRET)
    assert (opened / "database.sql").read_bytes() == big
    assert (opened / "key").read_bytes() == b"k" * 44
    # What says "restored here" is not part of a backup.
    assert sorted(p.name for p in opened.iterdir()) == [
        "database.sql",
        "key",
        "manifest.json",
    ]
    assert all(p.stat().st_mode & 0o077 == 0 for p in opened.iterdir())

    def refused(blob, words, secret=SECRET):
        (tmp_path / "bad.sbk").write_bytes(blob)
        with pytest.raises(StepFailed, match=words):
            offsite.unseal(tmp_path / "bad.sbk", tmp_path / "bad", secret)
        assert not (tmp_path / "bad").exists()

    refused(data, "passphrase does not open", "another-passphrase-entirely")
    refused(data[:-1], "damaged or cut short")
    chunk = offsite.CHUNK + offsite.TAG
    head = offsite.HEADER
    # The last chunk missing, two chunks swapped, one flipped bit, a changed header.
    refused(data[: head + 2 * chunk], "damaged or cut short")
    swapped = (
        data[:head]
        + data[head + chunk : head + 2 * chunk]
        + data[head : head + chunk]
        + data[head + 2 * chunk :]
    )
    refused(swapped, "passphrase does not open|damaged")
    flipped = bytearray(data)
    flipped[head + chunk + 5] ^= 1
    refused(bytes(flipped), "damaged or cut short")
    refused(b"not a backup at all", "not an encrypted Stratum backup")
    costly = bytearray(data)
    costly[len(offsite.MAGIC)] = 30  # asks for a gigabyte-sized key derivation
    refused(bytes(costly), "not an encrypted Stratum backup")
    with pytest.raises(StepFailed, match="shorter than 12"):
        offsite.seal(folder, tmp_path / "weak.sbk", "short")
    assert not (tmp_path / "weak.sbk").exists()


def test_a_copy_cannot_write_outside_its_folder(tmp_path):
    """A file that decrypts correctly is still only allowed plain file names."""
    for name, kind in (("../escaped", None), ("link", tarfile.SYMTYPE), ("a/b", None)):
        sealed = tmp_path / "evil.sbk"
        with sealed.open("wb") as out:
            sealer = offsite._Sealer(out, SECRET)
            with tarfile.open(fileobj=sealer, mode="w|") as tar:
                info = tarfile.TarInfo(name)
                if kind:
                    info.type, info.linkname = kind, "/etc/passwd"
                    tar.addfile(info)
                else:
                    info.size = 1
                    tar.addfile(info, __import__("io").BytesIO(b"x"))
            sealer.finish()
        with pytest.raises(StepFailed, match="unexpected file"):
            offsite.unseal(sealed, tmp_path / "out", SECRET)
        assert not (tmp_path / "out").exists() and not (tmp_path / "escaped").exists()


def test_passphrases_are_long_and_differ():
    made = {offsite.new_passphrase() for _ in range(20)}
    assert len(made) == 20
    assert all(re.fullmatch(r"([A-Z2-7]{5}-){5}[A-Z2-7]{5}", p) for p in made)


# ------------------------------------------------------------------ S3


def test_signature_matches_the_examples_amazon_publishes():
    """Amazon S3 API Reference, "Signature Calculations for the Authorization Header:
    Transferring Payload in a Single Chunk": the worked examples and their results."""
    common = {
        "key": "AKIAIOSFODNN7EXAMPLE",
        "secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "region": "us-east-1",
        "when": datetime.datetime(2013, 5, 24, tzinfo=datetime.UTC),
    }
    host = "examplebucket.s3.amazonaws.com"
    empty = offsite._sha256()
    stamp = "20130524T000000Z"
    got = offsite.sign(
        "GET",
        host,
        "/test.txt",
        {},
        {"range": "bytes=0-9", "x-amz-content-sha256": empty, "x-amz-date": stamp},
        empty,
        **common,
    )
    assert got.endswith(
        "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    )
    assert "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date," in got
    body = offsite._sha256(b"Welcome to Amazon S3.")
    got = offsite.sign(
        "PUT",
        host,
        "/test$file.text",
        {},
        {
            "date": "Fri, 24 May 2013 00:00:00 GMT",
            "x-amz-content-sha256": body,
            "x-amz-date": stamp,
            "x-amz-storage-class": "REDUCED_REDUNDANCY",
        },
        body,
        **common,
    )
    assert got.endswith(
        "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
    )
    got = offsite.sign(
        "GET",
        host,
        "/",
        {"max-keys": "2", "prefix": "J"},
        {"x-amz-content-sha256": empty, "x-amz-date": stamp},
        empty,
        **common,
    )
    assert got.endswith(
        "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    )
    got = offsite.sign(
        "GET",
        host,
        "/",
        {"lifecycle": ""},
        {"x-amz-content-sha256": empty, "x-amz-date": stamp},
        empty,
        **common,
    )
    assert got.endswith(
        "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
    )


class Bucket(http.server.BaseHTTPRequestHandler):
    """A small S3: it signs every request again from what arrived on the wire, and
    answers 403 like S3 when that differs from what the client signed."""

    objects: dict = {}  # noqa: RUF012 - reset by the fixture
    uploads: dict = {}  # noqa: RUF012
    seen: list = []  # noqa: RUF012
    page = 1000

    def log_message(self, *_):
        pass

    def _answer(self, status, body=b"", **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        sent = self.headers["Authorization"]
        names = re.search(r"SignedHeaders=([^,]+)", sent)[1].split(";")
        expected = offsite.sign(
            self.command,
            self.headers["Host"],
            urllib.parse.unquote(url.path),
            query,
            {n: self.headers[n] for n in names if n != "host"},
            self.headers["x-amz-content-sha256"],
            key="test-key",
            secret="test-secret",
            region="us-east-1",
            when=datetime.datetime.strptime(
                self.headers["x-amz-date"], "%Y%m%dT%H%M%SZ"
            ),
        )
        if (
            sent != expected
            or offsite._sha256(body) != self.headers["x-amz-content-sha256"]
        ):
            return self._answer(
                403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>"
            )
        bucket, _, key = urllib.parse.unquote(url.path).lstrip("/").partition("/")
        if bucket != "vault":
            return self._answer(404, b"<Error><Code>NoSuchBucket</Code></Error>")
        self.seen.append((self.command, key, tuple(sorted(query))))
        if self.command == "PUT" and "uploadId" in query:
            self.uploads[query["uploadId"]][int(query["partNumber"])] = body
            return self._answer(200, ETag=f'"part{query["partNumber"]}"')
        if self.command == "PUT":
            self.objects[key] = body
            return self._answer(200)
        if self.command == "POST" and "uploads" in query:
            self.uploads["upload-1"] = {}
            return self._answer(200, b"<R><UploadId>upload-1</UploadId></R>")
        if self.command == "POST":
            parts = self.uploads.pop(query["uploadId"])
            listed = [int(n) for n in re.findall(rb"<PartNumber>(\d+)<", body)]
            assert listed == sorted(parts) and b'"part1"' in body
            self.objects[key] = b"".join(parts[n] for n in listed)
            return self._answer(200, b"<CompleteMultipartUploadResult/>")
        if self.command == "DELETE" and "uploadId" in query:
            self.uploads.pop(query["uploadId"], None)
            return self._answer(204)
        if self.command == "DELETE":
            self.objects.pop(key, None)
            return self._answer(204)
        if key:
            if key not in self.objects:
                return self._answer(404, b"<Error><Code>NoSuchKey</Code></Error>")
            return self._answer(200, self.objects[key])
        keys = sorted(k for k in self.objects if k.startswith(query["prefix"]))
        start = int(query.get("continuation-token") or 0)
        shown = keys[start : start + self.page]
        more = start + self.page < len(keys)
        rows = "".join(
            f"<Contents><Key>{k}</Key><Size>{len(self.objects[k])}</Size></Contents>"
            for k in shown
        )
        return self._answer(
            200,
            (
                '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                f"<IsTruncated>{str(more).lower()}</IsTruncated>{rows}"
                + (
                    f"<NextContinuationToken>{start + self.page}</NextContinuationToken>"
                    if more
                    else ""
                )
                + "</ListBucketResult>"
            ).encode(),
        )

    do_GET = do_PUT = do_POST = do_DELETE = _handle


@pytest.fixture
def bucket():
    Bucket.objects, Bucket.uploads, Bucket.seen, Bucket.page = {}, {}, [], 1000
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Bucket)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield offsite.S3(
        "vault",
        "stratum/site a",
        key="test-key",
        secret="test-secret",
        endpoint=f"http://127.0.0.1:{server.server_port}",
    )
    server.shutdown()
    server.server_close()


def test_s3_put_list_get_and_delete(bucket, tmp_path, monkeypatch):
    source = tmp_path / "copy"
    source.write_bytes(b"0123456789" * 1000)
    bucket.put("stratum-a.sbk", source)
    assert Bucket.objects == {"stratum/site a/stratum-a.sbk": source.read_bytes()}
    # A large file goes up in parts and arrives as one.
    monkeypatch.setattr(offsite, "PART", 3000)
    bucket.put("stratum-b.sbk", source)
    assert Bucket.objects["stratum/site a/stratum-b.sbk"] == source.read_bytes()
    assert not Bucket.uploads
    assert sum(1 for s in Bucket.seen if "partNumber" in s[2]) == 4
    # Other people's files beside ours, and a long list that comes in pages.
    Bucket.objects["stratum/site a/deeper/x"] = b"1"
    Bucket.objects["elsewhere/stratum-z.sbk"] = b"1"
    Bucket.page = 1
    assert bucket.names() == {"stratum-a.sbk": 10000, "stratum-b.sbk": 10000}
    bucket.get("stratum-b.sbk", tmp_path / "back")
    assert (tmp_path / "back").read_bytes() == source.read_bytes()
    bucket.delete("stratum-a.sbk")
    assert list(bucket.names()) == ["stratum-b.sbk"]
    with pytest.raises(StepFailed, match=r"HTTP 404, NoSuchKey"):
        bucket.get("stratum-missing.sbk", tmp_path / "none")
    # A wrong secret is refused, and the message holds no key.
    wrong = offsite.S3(
        "vault", key="test-key", secret="wrong", endpoint=f"http://{bucket.host}"
    )
    with pytest.raises(StepFailed, match="SignatureDoesNotMatch") as refused:
        wrong.names()
    assert "wrong" not in str(refused.value) and "test-key" not in str(refused.value)
    # A failed part leaves no half upload behind.
    Bucket.seen.clear()
    monkeypatch.setattr(
        offsite, "_xml", lambda _: (_ for _ in ()).throw(StepFailed("stop"))
    )
    with pytest.raises(StepFailed):
        bucket.put("stratum-c.sbk", source)
    assert not Bucket.uploads and "stratum/site a/stratum-c.sbk" not in Bucket.objects


def test_s3_addresses_and_settings():
    aws = offsite.destination(
        {
            "STRATUM_OFFSITE": "s3://my-backups/stratum",
            "STRATUM_OFFSITE_S3_KEY": "'AKIA'",
            "STRATUM_OFFSITE_S3_SECRET": "'s/e+c'",
            "STRATUM_OFFSITE_S3_REGION": "eu-west-1",
        }
    )
    assert aws.host == "my-backups.s3.eu-west-1.amazonaws.com" and aws.secure
    assert aws.base == "" and aws.prefix == "stratum/" and aws.secret == "s/e+c"
    assert "AKIA" not in aws.label
    other = offsite.destination(
        {
            "STRATUM_OFFSITE": "s3://b2-bucket",
            "STRATUM_OFFSITE_S3_KEY": "k",
            "STRATUM_OFFSITE_S3_SECRET": "s",
            "STRATUM_OFFSITE_S3_ENDPOINT": "https://s3.us-west-004.backblazeb2.com",
        }
    )
    assert other.host == "s3.us-west-004.backblazeb2.com" and other.base == "/b2-bucket"
    assert offsite.destination({}) is None
    for bad in (
        {"STRATUM_OFFSITE": "s3://bucket"},
        {"STRATUM_OFFSITE": "ftp://host/x"},
        {"STRATUM_OFFSITE": "sftp://user@host/backups"},
        {
            "STRATUM_OFFSITE": "sftp://user@host/backups",
            "STRATUM_OFFSITE_SFTP_PASSWORD": "p",
        },
    ):
        with pytest.raises(StepFailed):
            offsite.destination(bad)


# ------------------------------------------------------------------ SFTP


@pytest.fixture
def sftp_server(tmp_path):
    """An SFTP server on a loopback port, confined to a folder, in a thread."""
    import asyncssh

    root = tmp_path / "nas"
    root.mkdir()
    host = asyncssh.generate_private_key("ssh-ed25519")
    private, public = offsite.new_ssh_key()
    (tmp_path / "authorized").write_text(public + "\n")
    loop = asyncio.new_event_loop()
    started = threading.Event()
    box: dict = {}

    class Server(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return username == "backup" and password == "nas-password"

    async def serve():
        box["server"] = await asyncssh.listen(
            "127.0.0.1",
            0,
            server_factory=Server,
            server_host_keys=[host],
            authorized_client_keys=str(tmp_path / "authorized"),
            sftp_factory=lambda chan: asyncssh.SFTPServer(chan, chroot=str(root)),
        )
        started.set()

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(serve())
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    assert started.wait(10)
    port = box["server"].get_port()
    yield {
        "root": root,
        "port": port,
        "key": private,
        "hostkey": host.export_public_key().decode().strip(),
    }
    loop.call_soon_threadsafe(box["server"].close)
    loop.call_soon_threadsafe(loop.stop)


def test_sftp_put_list_get_and_delete(sftp_server, tmp_path):
    s = sftp_server
    dest = offsite.Sftp(
        "127.0.0.1", s["port"], "backup", "/stratum", hostkey=s["hostkey"], key=s["key"]
    )
    assert dest.names() == {}  # the folder is made on the first copy
    source = tmp_path / "copy"
    source.write_bytes(b"sealed" * 5000)
    dest.put("stratum-a.sbk", source)
    dest.put("stratum-a.sbk", source)  # again over the same name
    assert dest.names() == {"stratum-a.sbk": 30000}
    assert (s["root"] / "stratum" / "stratum-a.sbk").read_bytes() == source.read_bytes()
    dest.get("stratum-a.sbk", tmp_path / "back")
    assert (tmp_path / "back").read_bytes() == source.read_bytes()
    dest.delete("stratum-a.sbk")
    assert dest.names() == {}
    # The key the server shows is what a person confirms at setup.
    line, fingerprint = offsite.host_key("127.0.0.1", s["port"])
    assert line == s["hostkey"] and fingerprint.startswith("SHA256:")
    # A password works too, a wrong one does not, and neither appears in the error.
    by_password = offsite.Sftp(
        "127.0.0.1",
        s["port"],
        "backup",
        "/stratum",
        hostkey=s["hostkey"],
        password="nas-password",
    )
    assert by_password.names() == {}
    by_password.password = "not-the-password"
    with pytest.raises(StepFailed, match="refused the sign-in") as refused:
        by_password.names()
    assert "not-the-password" not in str(refused.value)
    # Another server answering at that address is not trusted with the backups.
    import asyncssh

    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    impostor = offsite.Sftp(
        "127.0.0.1",
        s["port"],
        "backup",
        "/stratum",
        hostkey=other.strip(),
        key=s["key"],
    )
    with pytest.raises(StepFailed, match="host key changed"):
        impostor.put("stratum-a.sbk", source)
    assert dest.names() == {}
    # The settings ./stratumctl writes give the same destination.
    import base64

    made = offsite.destination(
        {
            "STRATUM_OFFSITE": f"sftp://backup@127.0.0.1:{s['port']}/stratum",
            "STRATUM_OFFSITE_SFTP_KEY": base64.b64encode(s["key"].encode()).decode(),
            "STRATUM_OFFSITE_SFTP_HOSTKEY": f"'{s['hostkey']}'",
        }
    )
    assert made.names() == {} and "backup" not in made.label


# ------------------------------------------------------------------ the whole way


@pytest.fixture
def away(system, tmp_path, monkeypatch):  # noqa: F811
    """A system with scheduled backups and a mounted folder as its destination."""
    nas = tmp_path / "nas"
    nas.mkdir()
    monkeypatch.setenv("STRATUM_OFFSITE", f"file://{nas}")
    monkeypatch.setenv("STRATUM_OFFSITE_PASSPHRASE", SECRET)
    monkeypatch.setenv("STRATUM_OFFSITE_KEEP", "2")
    return system | {"nas": nas, "backups": system["up"].backups}


def test_scheduler_copies_out_checks_and_reports(away, monkeypatch):
    up, nas, backups = away["up"], away["nas"], away["backups"]
    first = system_backup.create(up, "scheduled", "a" * 40)
    system_backup.offsite_turn(up)
    copies = sorted(p.name for p in nas.iterdir())
    assert copies == [f"stratum-{first.name}.sbk"]
    sealed = (nas / copies[0]).read_bytes()
    # The key that decrypts device credentials never leaves in the clear.
    assert away["key"].encode() not in sealed and b"SQLite format" not in sealed
    status = offsite.read_status(backups)
    assert status["pushed"]["ok"] and status["pushed"]["backup"] == first.name
    assert status["pushed"]["where"] == "a mounted folder"
    # The first copy is checked right away: downloaded, decrypted and restored.
    assert status["checked"]["ok"] and status["checked"]["full"]
    assert "restore" in status["checked"]["checks"]
    assert any("key decrypts" in c for c in status["checked"]["checks"])
    assert not list(backups.glob(".offsite-*"))
    assert SECRET not in json.dumps(status)
    # Nothing new: nothing is sent or checked again.
    before = (nas / copies[0]).stat().st_mtime_ns
    system_backup.offsite_turn(up)
    assert (nas / copies[0]).stat().st_mtime_ns == before
    # Later backups go out as they are made, and the oldest copies are removed.
    names = [first.name]
    for _ in range(2):
        names.append(system_backup.create(up, "scheduled", "a" * 40).name)
        system_backup.offsite_turn(up)
    assert sorted(p.name for p in nas.iterdir()) == [
        f"stratum-{n}.sbk" for n in names[1:]
    ]
    assert offsite.read_status(backups)["pushed"]["removed"] == [names[0]]
    # What the console is told: times and outcomes, nothing else.
    system_backup.publish(up)
    told = json.loads((away["state"] / "backup-status.json").read_text())
    assert told["offsite"] and told["pushed_ok"]["ok"] and told["checked_ok"]["full"]
    assert set(told) == {
        "stamp",
        "hours",
        "newest",
        "failed",
        "offsite",
        "pushed",
        "pushed_ok",
        "checked",
        "checked_ok",
    }
    assert "backup" not in told["pushed_ok"]


def test_failures_are_recorded_and_tried_again_later(away, monkeypatch):
    up, nas, backups = away["up"], away["nas"], away["backups"]
    target = system_backup.create(up, "scheduled", "a" * 40)
    shutil.rmtree(nas)  # the share is not mounted
    system_backup.offsite_turn(up)
    status = offsite.read_status(backups)
    assert not status["pushed"]["ok"] and "not mounted" in status["pushed"]["error"]
    assert "pushed_ok" not in status and "checked" not in status
    # It comes back, but a failed try is not repeated every minute.
    nas.mkdir()
    system_backup.offsite_turn(up)
    assert not list(nas.iterdir())
    real = time.time()
    monkeypatch.setattr(time, "time", lambda: real + offsite.RETRY + 1)
    system_backup.offsite_turn(up)
    assert [p.name for p in nas.iterdir()] == [f"stratum-{target.name}.sbk"]
    # A copy that was damaged at the destination fails its check, and says so.
    copy = next(nas.iterdir())
    data = bytearray(copy.read_bytes())
    data[-40] ^= 1
    copy.write_bytes(bytes(data))
    with pytest.raises(StepFailed, match="damaged"):
        system_backup.offsite_check(up)
    status = offsite.read_status(backups)
    assert not status["checked"]["ok"] and status["checked_ok"]["ok"]
    assert not list(backups.glob(".offsite-*"))
    # A wrong passphrase on a rebuilt server is refused in plain words.
    monkeypatch.setenv("STRATUM_OFFSITE_PASSPHRASE", "not-the-right-passphrase")
    assert system_backup.main(["offsite", "fetch"]) == 1
    # An unusable destination is recorded too, without stopping local backups.
    monkeypatch.setenv("STRATUM_OFFSITE", "s3://bucket")
    system_backup.offsite_turn(up)
    assert "access key" in offsite.read_status(backups)["pushed"]["error"]


def test_a_rebuilt_server_restores_from_the_copy(away, capsys):
    """Lose the backups folder, keep the destination and the passphrase."""
    up, backups = away["up"], away["backups"]
    assert system_backup.main(["offsite", "test"]) == 0
    assert not list(away["nas"].iterdir())  # the test file is removed again
    target = system_backup.create(up, "manual", "a" * 40)
    assert system_backup.main(["offsite", "push", target.name]) == 0
    kept = {p.name: p.read_bytes() for p in target.iterdir()}
    shutil.rmtree(backups)
    database = away["state"] / "stratum.db"
    database.write_bytes(b"lost")
    capsys.readouterr()
    assert system_backup.main(["offsite", "list"]) == 0
    assert capsys.readouterr().out.split()[0] == target.name
    assert system_backup.main(["offsite", "fetch", "latest"]) == 0
    assert capsys.readouterr().out.strip() == target.name
    back = {p.name: p.read_bytes() for p in (backups / target.name).iterdir()}
    assert back == kept
    assert system_backup.main(["offsite", "fetch", target.name]) == 1  # already here
    assert system_backup.main(["restore", target.name]) == 0
    assert database.read_bytes() == kept["stratum.db"]
    assert system_backup.main(["offsite", "check"]) == 0
    assert system_backup.main(["offsite", "status"]) == 0
    shown = capsys.readouterr().out
    assert "restored into a throwaway database" in shown and SECRET not in shown


def test_health_page_findings(client, monkeypatch):
    import db
    import updates
    from test_app import login

    login(client)

    def found(**status):
        path = db.root / "backup-status.json"
        if status:
            base = {"stamp": db.now(), "hours": 24, "newest": db.now(), "failed": False}
            path.write_text(json.dumps(base | status))
        return {f["id"]: f for f in updates.backup_findings()}

    # No schedule here: nothing is claimed either way.
    assert found() == {}
    seen = found(offsite=False)
    assert set(seen) == {"backup-local"} and seen["backup-local"]["tone"] == "info"
    ok = {"stamp": db.now(), "ok": True}
    assert found(offsite=True, pushed_ok=ok, checked_ok=ok, checked=ok) == {}
    old = {"stamp": db.now() - 3 * 86400, "ok": True}
    assert set(found(offsite=True, pushed_ok=old)) == {"backup-offsite"}
    failed = {"stamp": db.now(), "ok": False}
    assert set(found(offsite=True, pushed_ok=ok, checked_ok=old, checked=failed)) == {
        "backup-restore-check"
    }
    assert set(found(offsite=False, failed=True)) == {"backup-failed", "backup-local"}
    assert set(found(offsite=False, newest=db.now() - 3 * 86400)) == {
        "backup-failed",
        "backup-local",
    }
    assert set(found(stamp=db.now() - 86400)) == {"backup-stopped"}
    shown = client.get("/system/posture").json()["findings"]
    assert "backup-stopped" in {f["id"] for f in shown}
    assert "/" not in next(f for f in shown if f["id"] == "backup-stopped")[
        "text"
    ].replace("./stratumctl", "")
