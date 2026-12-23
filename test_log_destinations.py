"""Event IDs and the journal folder / external PostgreSQL log destinations."""

import datetime
import glob
import json
import logging
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

import events
import log_destinations as dest
from test_app import login


def test_event_ids():
    ids = [e.id for e in events.CATALOG.values()]
    assert len(ids) == len(set(ids))
    ranges = {
        "system": (1000, 1099),
        "http": (1100, 1199),
        "auth": (1200, 1299),
        "audit": (1300, 1399),
        "poll": (1400, 1499),
        "check": (1400, 1499),
        "alert": (1500, 1599),
        "connector": (1600, 1699),
        "syslog": (1700, 1749),
        "flows": (1750, 1799),
        "log": (1800, 1899),
        "cluster": (1900, 1999),
        "console": (1600, 1699),
        "database": (2000, 2099),
        "radius": (2100, 2199),
        "app": (9000, 9099),
    }
    for name, event in events.CATALOG.items():
        low, high = ranges[name.split(".")[0]]
        assert low <= event.id <= high, name
    record = logging.LogRecord("x", logging.WARNING, __file__, 1, "m", (), None)
    record.event = "auth.login.failed"
    assert events.describe(record)["event_id"] == 1201
    assert " 1201 auth.login.failed" in events.TextFormatter().format(record)
    plain = logging.LogRecord("x", logging.INFO, __file__, 1, "m", (), None)
    assert events.describe(plain)["event_id"] == 9000
    # The documented catalog lists every ID.
    doc = Path("docs/logging.md").read_text()
    for name, event in events.CATALOG.items():
        assert f"| {event.id} | `{name}` |" in doc, name


def test_directory_must_stay_inside_allowed_roots(client, tmp_path, monkeypatch):
    import db

    assert dest.directory_for("") == Path(db.root).resolve() / "logs"
    assert dest.directory_for("journal") == Path(db.root).resolve() / "journal"
    for bad in ("/etc", "../../etc", str(Path(db.root) / ".." / "x")):
        with pytest.raises(dest.Problem):
            dest.directory_for(bad)
    monkeypatch.setenv("STRATUM_LOG_ROOTS", str(tmp_path))
    assert dest.directory_for(str(tmp_path / "a")) == (tmp_path / "a").resolve()


def test_journal_rotation(tmp_path, monkeypatch):
    monkeypatch.setenv("STRATUM_LOG_ROOTS", str(tmp_path))
    import db

    monkeypatch.setattr(db, "root", tmp_path)
    writer = dest.JournalWriter(
        {"directory": str(tmp_path / "j"), "max_mb": 1, "keep": 2}, "api"
    )
    writer.limit = 2000
    entry = {"event_id": 1000, "event": "system.started", "message": "x" * 300}
    for _ in range(40):
        writer.write([entry])
    writer.close()
    names = sorted(p.name for p in (tmp_path / "j").iterdir())
    assert names == ["stratum-api.jsonl", "stratum-api.jsonl.1", "stratum-api.jsonl.2"]
    if os.name == "posix":
        assert oct((tmp_path / "j" / "stratum-api.jsonl.1").stat().st_mode)[-3:] == "640"
    line = (tmp_path / "j" / "stratum-api.jsonl.1").read_text().splitlines()[0]
    assert json.loads(line)["event_id"] == 1000


def journal_settings(directory="journal", **extra):
    return {
        "level": "info",
        "journal": {"enabled": True, "directory": directory, "max_mb": 5, "keep": 3},
        "postgres": {"enabled": False},
        **extra,
    }


def test_settings_api_and_journal(client, monkeypatch):
    import db

    login(client)
    assert (
        client.get("/settings/logging").json()["settings"]["journal"]["enabled"]
        is False
    )
    bad = journal_settings("/etc")
    response = client.post("/settings/logging", json=bad)
    assert response.status_code == 422 and "inside" in response.json()["detail"]
    weak = {
        "postgres": {
            "enabled": True,
            "host": "/var/run/postgresql",
            "database": "d",
            "user": "u",
            "password": "p",
        }
    }
    assert client.post("/settings/logging", json=weak).status_code == 422
    insecure = {
        "postgres": {
            "enabled": True,
            "host": "db",
            "database": "d",
            "user": "u",
            "password": "p",
            "sslmode": "disable",
        }
    }
    assert client.post("/settings/logging", json=insecure).status_code == 422
    tested = client.post("/settings/logging/test", json=journal_settings()).json()
    assert tested == {"ok": True, "results": {"journal": "ok"}}
    assert client.post("/settings/logging", json=journal_settings()).is_success
    # A running service picks the setting up and journals its events with IDs.
    events.reset()
    events.setup("api")
    try:
        dest.manager.reload_now()
        time.sleep(0.3)
        assert (
            client.post(
                "/login", json={"username": "admin", "password": "wrong-password-9"}
            ).status_code
            == 401
        )
        dest.manager.flush()
        lines = (
            (Path(db.root) / "journal" / "stratum-api.jsonl").read_text().splitlines()
        )
        records = [json.loads(line) for line in lines]
        failed = [r for r in records if r["event"] == "auth.login.failed"]
        assert failed and failed[0]["event_id"] == 1201
        assert "wrong-password-9" not in "\n".join(lines)
        status = client.get("/settings/logging").json()["status"]["api"]
        assert status["journal"] == "ok" and status["postgres"] is None
    finally:
        events.reset()
    with db.engine.connect() as c:
        actions = [
            a
            for (a,) in db.run(
                c, "SELECT action FROM audit WHERE action='Log destinations'"
            )
        ]
    assert actions == ["Log destinations"]
    client.post("/logout")
    login(client, "viewer")
    assert client.get("/settings/logging").status_code == 403
    assert client.post("/settings/logging", json=journal_settings()).status_code == 403


# ------------------------------------------------------------------ PostgreSQL over TLS

BINS = sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"))


def _run(args, **kw):
    if os.geteuid() == 0:
        args = ["runuser", "-u", "postgres", "--", *args]
    return subprocess.run(args, check=True, capture_output=True, **kw)


def _certificates(folder: Path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test log CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (folder / "server.crt").write_bytes(leaf.public_bytes(pem))
    (folder / "server.key").write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return ca.public_bytes(pem).decode()


@pytest.fixture
def postgres_tls():
    if not BINS or (os.geteuid() == 0 and not shutil.which("runuser")):
        pytest.skip("PostgreSQL server binaries not installed")
    binaries = Path(BINS[-1]).parent
    folder = Path(tempfile.mkdtemp(prefix="stratum-logpg-"))
    if os.geteuid() == 0:
        shutil.chown(folder, "postgres")
    data = folder / "data"
    secret = folder / "pw"
    secret.write_text("log-db-secret-1\n")
    if os.geteuid() == 0:
        shutil.chown(secret, "postgres")
    _run(
        [
            str(binaries / "initdb"),
            "-D",
            str(data),
            "-U",
            "postgres",
            "-A",
            "scram-sha-256",
            "--pwfile",
            str(secret),
        ]
    )
    ca = _certificates(data)
    for name in ("server.crt", "server.key"):
        os.chmod(data / name, 0o600)
        if os.geteuid() == 0:
            shutil.chown(data / name, "postgres")
    with (data / "postgresql.conf").open("a") as conf:
        conf.write(
            "ssl = on\nssl_cert_file = 'server.crt'\nssl_key_file = 'server.key'\n"
        )
    (data / "pg_hba.conf").write_text("hostssl all all 127.0.0.1/32 scram-sha-256\n")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    _run(
        [
            str(binaries / "pg_ctl"),
            "-D",
            str(data),
            "-o",
            f"-p {port} -k {folder} -h 127.0.0.1",
            "-w",
            "start",
            "-l",
            str(folder / "log"),
        ]
    )
    try:
        yield {"port": port, "ca": ca}
    finally:
        _run([str(binaries / "pg_ctl"), "-D", str(data), "-m", "immediate", "stop"])
        shutil.rmtree(folder, ignore_errors=True)


def pg_settings(port, ca, **changes):
    postgres = {
        "enabled": True,
        "host": "localhost",
        "port": port,
        "database": "postgres",
        "user": "postgres",
        "password": "log-db-secret-1",
        "sslmode": "verify-full",
        "table": "stratum_events",
        "ca_pem": ca,
    }
    postgres.update(changes)
    return {"level": "info", "journal": {"enabled": False}, "postgres": postgres}


def test_postgres_destination_over_tls(client, postgres_tls):
    import db

    port, ca = postgres_tls["port"], postgres_tls["ca"]
    login(client)
    # Wrong CA: certificate verification fails before any credentials are used.
    other = _certificates(Path(tempfile.mkdtemp()))
    result = client.post("/settings/logging/test", json=pg_settings(port, other)).json()
    assert not result["ok"] and "SSL error" in result["results"]["postgres"]
    wrong = client.post(
        "/settings/logging/test", json=pg_settings(port, ca, password="nope-nope")
    ).json()
    assert not wrong["ok"] and "nope-nope" not in json.dumps(wrong)
    assert client.post("/settings/logging/test", json=pg_settings(port, ca)).json()[
        "ok"
    ]
    saved = client.post("/settings/logging", json=pg_settings(port, ca)).json()
    assert (
        saved["settings"]["postgres"]["has_password"]
        and saved["settings"]["postgres"]["has_ca"]
    )
    assert "log-db-secret-1" not in json.dumps(
        saved
    ) and "BEGIN CERTIFICATE" not in json.dumps(saved)
    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT config,secret FROM log_settings WHERE name='destinations'"
        ).first()
    assert "log-db-secret-1" not in stored[0] + stored[1]
    # Saving again with a blank password keeps the stored one.
    keep = pg_settings(port, None, password=None)
    assert client.post("/settings/logging/test", json=keep).json()["ok"]
    events.reset()
    events.setup("api")
    try:
        dest.manager.reload_now()
        time.sleep(0.3)
        client.post(
            "/login", json={"username": "admin", "password": "wrong-password-9"}
        )
        dest.manager.flush()
        from sqlalchemy import create_engine, text
        from sqlalchemy.engine import URL

        ca_file = Path(tempfile.mkdtemp()) / "ca.pem"
        ca_file.write_text(ca)
        reader = create_engine(
            URL.create(
                "postgresql+psycopg",
                "postgres",
                "log-db-secret-1",
                "localhost",
                port,
                "postgres",
            ),
            connect_args={"sslmode": "verify-full", "sslrootcert": str(ca_file)},
        )
        with reader.connect() as c:
            rows = c.execute(
                text(
                    "SELECT event_id,event,service,fields FROM stratum_events WHERE event_id=1201"
                )
            ).all()
        reader.dispose()
        assert rows and rows[0][1] == "auth.login.failed" and rows[0][2] == "api"
        assert (
            client.get("/settings/logging").json()["status"]["api"]["postgres"] == "ok"
        )
    finally:
        events.reset()
