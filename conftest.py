import os
import shutil
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# The console loads api first, and several modules import each other through it. A test file
# run on its own that imports one of them first (suspicious, issues, netsearch) fails to load.
import api  # noqa: F401

# Windows ships a trap receiver service with the same name as the Net-SNMP sender.
NET_SNMP_TRAP = shutil.which("snmptrap")
if (
    os.name == "nt"
    and NET_SNMP_TRAP
    and Path(NET_SNMP_TRAP).parent.name.lower()
    in {
        "system32",
        "syswow64",
        "sysnative",
    }
):
    NET_SNMP_TRAP = None


@pytest.fixture(autouse=True)
def file_keys(monkeypatch):
    """Connector keys stay in files unless a test chooses a store: a test run
    must never put keys in the TPM or Windows key storage of the host it runs on."""
    import connector_keys

    monkeypatch.setenv("CONNECTOR_KEY_STORE", "file")
    connector_keys._best.clear()
    connector_keys._failed.clear()
    yield
    connector_keys._best.clear()
    connector_keys._failed.clear()


@pytest.fixture(autouse=True)
def site_packages(monkeypatch):
    """These tests play a site with the server's packages, which may be newer than the
    ones a site installs (requirements-connector.txt) and an update asks for."""
    import connector_release
    import connector_runtime

    found = connector_runtime.packages
    monkeypatch.setattr(
        connector_runtime, "packages", lambda: found() | connector_release.requires()
    )


@pytest.fixture
def client(monkeypatch, request):
    with tempfile.TemporaryDirectory() as folder:
        server = None
        monkeypatch.setenv("STATE", folder)
        monkeypatch.setenv("DATABASE_URL", "sqlite:///" + folder + "/test.db")
        # Routing is on by default; tests that read routing turn it on themselves.
        monkeypatch.setenv("STRATUM_ROUTING", "0")
        for name in (
            "STRATUM_CONSOLE_GRANTS",
            "STRATUM_CONSOLE_ORIGIN",
            "STRATUM_CHANGEGUARD",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv("STRATUM_KEY", raising=False)
        monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
        if os.getenv("STRATUM_TEST_POSTGRES") == "1":
            import pgserver
            from cryptography.fernet import Fernet

            server = pgserver.get_server(Path(folder) / "postgres", cleanup_mode="stop")
            monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
            monkeypatch.setenv(
                "DATABASE_URL",
                server.get_uri().replace("postgresql://", "postgresql+psycopg://", 1),
            )
        monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
        # The System log sink writes from a thread; test_events turns it on itself.
        monkeypatch.setenv("STRATUM_EVENT_STORE", "0")
        monkeypatch.setenv("COLLECTOR", "local")
        monkeypatch.delenv("DEVICE_CA", raising=False)
        monkeypatch.delenv("NX_CA", raising=False)
        import api
        import db
        import security

        security.reset_throttle()
        import drivers

        drivers._links_read.clear()
        drivers._fabric_read.clear()
        drivers._rules_read.clear()
        import cf_access

        cf_access.reset()
        original = db.engine
        from sqlalchemy import create_engine

        engine = create_engine(os.environ["DATABASE_URL"])
        import poll

        for module in (db, api, poll):
            monkeypatch.setattr(module, "engine", engine)
        monkeypatch.setattr(db, "root", Path(folder))
        try:
            if getattr(request, "param", None) in ("legacy", "multi_vendor"):
                from cryptography.fernet import Fernet

                monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
                with engine.begin() as conn:
                    db.run(conn, "CREATE TABLE migrations(version TEXT PRIMARY KEY)")
                    for statement in Path("001.sql").read_text().split(";"):
                        if statement.strip():
                            db.run(conn, statement)
                    db.run(conn, "INSERT INTO migrations VALUES('001.sql')")
                    db.run(
                        conn,
                        "INSERT INTO users VALUES('legacy',:d,'viewer')",
                        d=db.digest("only-for-testing"),
                    )
                    db.run(
                        conn,
                        "INSERT INTO devices(id,name,site,address,secret) VALUES('old','edge','Campus','192.0.2.110',:k)",
                        k=db.vault().encrypt(b"[]").decode(),
                    )
                    db.run(conn, "INSERT INTO samples VALUES('old',1,'{}')")
                    if request.param == "multi_vendor":
                        for statement in Path("002.sql").read_text().split(";"):
                            if statement.strip():
                                db.run(conn, statement)
                        db.run(conn, "INSERT INTO migrations VALUES('002.sql')")
                        db.run(
                            conn,
                            """UPDATE devices SET platform='eos', lease='existing',
                               due=42, until_at=71, latest='{}' WHERE id='old'""",
                        )
            with TestClient(
                api.app, base_url="https://test", headers={"x-stratum": "1"}
            ) as c:
                with engine.begin() as conn:
                    for role in ("admin", "viewer"):
                        db.run(
                            conn,
                            "INSERT INTO users(name,digest,role) VALUES(:r,:d,:r)",
                            r=role,
                            d=db.digest("only-for-testing"),
                        )
                    db.run(
                        conn,
                        "INSERT INTO memberships(username,tenant,role) VALUES('viewer','default','viewer')",
                    )
                yield c
        finally:
            engine.dispose()
            original.dispose()
            if server is not None:
                server.cleanup()


def site_exchange(identity, message):
    """One round with a site as a whole: the connector's exchange, and the work this
    server does itself over the connector's relay link (connector_hub.work)."""
    import connector_hub

    reply = connector_hub.exchange(identity, message)
    if reply.get("uninstalled"):
        return reply
    held = message.get("hold") or bool(reply.get("update"))
    done = connector_hub.work(identity["uid"], {**message, "hold": held})
    del done["networks"], done["trust"]  # always there, for the server's own use
    return {**done, **reply}
