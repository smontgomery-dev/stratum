"""Structured application logging: catalog, redaction, the System log and forwarding."""

import datetime
import json
import logging
import socket
import ssl
import threading

import pytest

import events
from test_app import login


def record(name="auth.login.failed", **fields):
    rec = logging.LogRecord(
        "stratum.event", logging.WARNING, __file__, 1, "Sign-in failed", (), None
    )
    rec.event = name
    rec.fields = events.redact(fields)
    return rec


def test_catalog_and_redaction():
    for name, event in events.CATALOG.items():
        assert name.count(".") >= 1 and event.category in events.CATEGORIES
        assert event.summary and len(event.summary) < 60
    with pytest.raises(KeyError):
        events.emit("no.such.event")
    data = events.describe(
        record(
            actor="bob",
            password="hunter2hunter2",
            Authorization="Bearer x",
            csr="---",
            note="a\x07b" + "x" * 600,
        )
    )
    assert data["actor"] == "bob" and data["event"] == "auth.login.failed"
    assert data["fields"]["password"] == data["fields"]["Authorization"] == "[redacted]"
    assert data["fields"]["csr"] == "[redacted]"
    assert (
        "\x07" not in data["fields"]["note"]
        and len(data["fields"]["note"]) == events.MAX_FIELD
    )
    line = events.JsonFormatter().format(record(ip="192.0.2.1"))
    assert json.loads(line)["fields"]["ip"] == "192.0.2.1"
    text = events.TextFormatter().format(record(ip="192.0.2.1"))
    assert "auth.login.failed" in text and "ip=192.0.2.1" in text


def test_audit_mapping(caplog):
    with caplog.at_level(logging.INFO, logger="stratum.event"):
        events.audited("bob", "login failed", "192.0.2.9", "default")
        events.audited("ann", "enroll", "device-1", "default", "lab")
    names = [r.event for r in caplog.records]
    assert names == ["auth.login.failed", "audit.change"]
    assert caplog.records[0].fields["ip"] == "192.0.2.9"


def test_system_log_and_request_ids(client, monkeypatch):
    monkeypatch.setenv("STRATUM_EVENT_STORE", "1")
    events.reset()
    events.setup("api")
    try:
        assert (
            client.post(
                "/login", json={"username": "admin", "password": "wrong-password-1"}
            ).status_code
            == 401
        )
        login(client)
        response = client.get("/syslog/summary")
        assert len(response.headers["x-request-id"]) == 16
        events.flush()
        data = client.get("/events?level=warning").json()
        failed = [e for e in data["events"] if e["event"] == "auth.login.failed"]
        assert failed and failed[0]["actor"] == "admin" and failed[0]["request_id"]
        assert "password" not in json.dumps(failed[0]["detail"])
        assert data["catalog"]["syslog.sender.unknown"]["category"] == "syslog"
        everything = client.get("/events?q=signed").json()["events"]
        assert any(e["event"] == "auth.login.succeeded" for e in everything)
        # Plain reads are not stored; the console polls them constantly.
        assert not any(e["event"] == "http.request" for e in everything)
    finally:
        events.reset()


def test_internal_error_reference(client, monkeypatch, caplog):
    import syslog_intake

    login(client)

    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(syslog_intake, "summary", broken)
    with caplog.at_level(logging.INFO, logger="stratum.event"):
        response = client.get("/syslog/summary")
    assert response.status_code == 500
    rid = response.headers["x-request-id"]
    assert rid in response.json()["detail"]
    errors = [r for r in caplog.records if getattr(r, "event", "") == "http.error"]
    assert (
        errors
        and errors[0].exc_info
        and events.describe(errors[0])["request_id"] == rid
    )


def tls_pair(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return tmp_path / "cert.pem", tmp_path / "key.pem"


def test_forward_over_tls(tmp_path, monkeypatch):
    cert, key = tls_pair(tmp_path)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    received = []

    def accept():
        conn, _ = listener.accept()
        with server.wrap_socket(conn, server_side=True) as tls:
            data = b""
            while b"auth.login.failed" not in data:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
            received.append(data)

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    monkeypatch.setenv("STRATUM_LOG_FORWARD_CA", str(cert))
    forwarder = events.Forwarder(f"tls://localhost:{port}")
    forwarder.emit(record(ip="192.0.2.1", password="never"))
    thread.join(10)
    listener.close()
    frame = received[0]
    size, _, body = frame.partition(b" ")
    assert int(size) == len(body)
    assert body.startswith(b"<132>1 ") and b" auth.login.failed - " in body
    payload = json.loads(body.split(b"\xef\xbb\xbf", 1)[1])
    assert payload["fields"] == {"ip": "192.0.2.1", "password": "[redacted]"}
    with pytest.raises(ValueError):
        events.Forwarder("http://example.invalid")


def test_values_the_database_cannot_hold(client):
    login(client)
    for q in ("9" * 20, "²", "a_b%"):
        assert client.get("/events", params={"q": q}).json()["events"] == []
    # SQLite cannot take the number, PostgreSQL cannot take the NUL character.
    for params in ({"before": 10**30}, {"q": "a\x00b"}):
        answer = client.get("/syslog/messages", params=params)
        assert answer.status_code == 200 or (
            answer.status_code == 422 and "too large" in answer.json()["detail"]
        )
