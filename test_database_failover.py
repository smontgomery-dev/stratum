"""The external database: failover behind a virtual IP, the onboard fallback, and moving.

The unit tests always run. The lab tests build a real primary and streaming
standby with the PostgreSQL binaries that ship with pgserver, put a small TCP
proxy in front of them that behaves like a FortiGate virtual server whose health
check probes Patroni's /primary endpoint, and then kill and promote servers
while Stratum writes. Run them with STRATUM_DB_LAB=1 (about two minutes).
"""

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

import db
import dbfailover

LAB = os.getenv("STRATUM_DB_LAB") == "1"


# ------------------------------------------------------------------ unit tests


def test_connections_never_write_to_a_standby():
    args = db.tcp_args("postgresql+psycopg://u:p@10.20.0.50:5432/stratum")
    assert args["target_session_attrs"] == "read-write"
    assert args["keepalives"] == 1 and args["tcp_user_timeout"] > 0
    assert args["connect_timeout"] <= 5
    # The URL wins, and sockets or SQLite get nothing.
    assert "connect_timeout" not in db.tcp_args(
        "postgresql+psycopg://u:p@vip/d?connect_timeout=9"
    )
    assert db.tcp_args("postgresql+psycopg://u@/d?host=/run/postgresql") == {}
    assert db.tcp_args("sqlite:///x.db") == {}


def test_failover_errors_reset_the_pool():
    class Err(Exception):
        def __init__(self, state):
            self.sqlstate = state

    for state in ("25006", "57P01", "57P03", "08006"):
        assert db.failover_error(Err(state))
    assert not db.failover_error(Err("23505"))


def test_fallback_is_chosen_only_for_a_remote_server(monkeypatch):
    monkeypatch.delenv("STRATUM_FALLBACK", raising=False)
    monkeypatch.delenv("STRATUM_HA_NODE", raising=False)
    monkeypatch.delenv("STRATUM_FALLBACK_URL", raising=False)
    remote = "postgresql+psycopg://u:p@10.20.0.50:5432/stratum"
    assert db.fallback_url_for(remote).startswith("sqlite:///")
    assert db.fallback_url_for("postgresql+psycopg://u:p@db:5432/stratum") is None
    assert db.fallback_url_for("sqlite:///x") is None
    monkeypatch.setenv("STRATUM_FALLBACK", "off")
    assert db.fallback_url_for(remote) is None
    monkeypatch.setenv("STRATUM_FALLBACK", "auto")
    monkeypatch.setenv("STRATUM_HA_NODE", "a")
    assert db.fallback_url_for(remote) is None  # in a cluster only the chosen node
    monkeypatch.setenv("STRATUM_FALLBACK", "on")
    assert db.fallback_url_for(remote).startswith("sqlite:///")


def test_connection_form_builds_a_safe_url(monkeypatch, tmp_path):
    monkeypatch.setattr(dbfailover, "CA_FILE", tmp_path / "ca.pem")
    monkeypatch.delenv("STRATUM_DATABASE_PLAINTEXT", raising=False)
    form = dbfailover.Connection(
        host="10.20.0.50", database="stratum", user="stratum", password="p@ss/word"
    )
    url = dbfailover.build_url(form)
    assert "sslmode=verify-full" in url and "sslrootcert=system" in url
    assert db.make_engine(url).url.password == "p@ss/word"
    several = dbfailover.build_url(form.model_copy(update={"host": "db1, db2"}))
    assert "host=db1%2Cdb2" in several or "host=db1,db2" in several
    with pytest.raises(dbfailover.Problem):
        dbfailover.build_url(form.model_copy(update={"sslmode": "disable"}))
    with pytest.raises(dbfailover.Problem):
        dbfailover.build_url(form.model_copy(update={"host": "/run/postgresql"}))
    assert dbfailover.where(url) == "10.20.0.50:5432/stratum"
    assert "p@ss" not in dbfailover.reason(Exception(f"failed for {url}"))


def test_changes_are_paused_on_the_fallback(client, monkeypatch, tmp_path):
    assert (
        client.post(
            "/login", json={"username": "admin", "password": "only-for-testing"}
        ).status_code
        == 200
    )
    monkeypatch.setattr(dbfailover, "mode", lambda: "fallback")
    blocked = client.post("/sites", json={"name": "North"})
    assert blocked.status_code == 503
    assert "onboard" in blocked.json()["detail"]
    assert blocked.headers["retry-after"]
    # Reading still works, and so does signing in.
    assert client.get("/inventory").json()["database_mode"] == "fallback"
    assert client.post("/logout", json={}).status_code == 200


def test_database_page_is_for_platform_administrators(client):
    client.post("/login", json={"username": "viewer", "password": "only-for-testing"})
    assert client.get("/settings/database").status_code == 403
    client.post("/logout", json={})
    client.post("/login", json={"username": "admin", "password": "only-for-testing"})
    info = client.get("/settings/database").json()
    assert info["mode"] == "primary" and "status" in info


def test_ca_certificates_never_overwrite_each_other(tmp_path, monkeypatch):
    monkeypatch.setattr(dbfailover, "CA_FILE", tmp_path / "database-ca.pem")
    one = dbfailover.save_ca("-----BEGIN CERTIFICATE-----\none")
    two = dbfailover.save_ca("-----BEGIN CERTIFICATE-----\ntwo")
    assert one != two and one.read_text().endswith("one\n")
    assert dbfailover.save_ca("-----BEGIN CERTIFICATE-----\none\n") == one


def test_moving_between_external_servers_keeps_the_onboard_fallback(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("STRATUM_FALLBACK", raising=False)
    monkeypatch.delenv("STRATUM_FALLBACK_URL", raising=False)
    monkeypatch.setattr(
        db, "chosen_url", lambda: "postgresql+psycopg://u@new.example/s"
    )
    monkeypatch.setattr(db, "CHOSEN", tmp_path)
    router = db.Router("postgresql+psycopg://u@old.example/s")
    assert "new.example" in router.primary_url
    assert router.fallback_url.endswith("/fallback.db")
    router = db.Router("postgresql+psycopg://u@db:5432/stratum")
    assert "@db:" in router.fallback_url


# ------------------------------------------------------------------ the lab

BIN = None
if LAB:
    import pgserver

    BIN = Path(pgserver.__file__).parent / "pginstall" / "bin"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, folder: Path, port: int):
        self.folder, self.port = folder, port
        self.log = folder.parent / f"{folder.name}.log"

    def tool(self, name, *args, check=True):
        return subprocess.run(
            [str(BIN / name), *map(str, args)],
            check=check,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def initdb(self):
        self.tool(
            "initdb", "-D", self.folder, "-U", "postgres", "-A", "trust", "-E", "UTF8"
        )
        with open(self.folder / "postgresql.conf", "a") as conf:
            conf.write(f"\nport = {self.port}\nlisten_addresses = '127.0.0.1'\n")
            conf.write("wal_level = replica\nmax_wal_senders = 5\nhot_standby = on\n")
        return self

    def standby_of(self, primary: "Server"):
        self.tool(
            "pg_basebackup",
            "-D",
            self.folder,
            "-h",
            "127.0.0.1",
            "-p",
            primary.port,
            "-U",
            "postgres",
            "-R",
            "-X",
            "stream",
        )
        conf = (
            (self.folder / "postgresql.conf")
            .read_text()
            .replace(f"port = {primary.port}", f"port = {self.port}")
        )
        (self.folder / "postgresql.conf").write_text(conf)
        return self

    def start(self):
        # Not captured: the server inherits pg_ctl's handles, and a pipe it
        # holds open would keep subprocess.run waiting (Windows).
        subprocess.run(
            [
                str(BIN / "pg_ctl"),
                "-D",
                str(self.folder),
                "-l",
                str(self.log),
                "-w",
                "start",
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
        )
        return self

    def stop(self, how="immediate"):
        self.tool("pg_ctl", "-D", self.folder, "-m", how, "-w", "stop", check=False)

    def promote(self):
        self.tool("pg_ctl", "-D", self.folder, "-w", "promote")

    def url(self, database="stratum"):
        return f"postgresql+psycopg://postgres@127.0.0.1:{self.port}/{database}"


class VirtualServer:
    """A FortiGate virtual server in miniature: first-alive load balancing over
    real servers, with a health check that passes only on the primary (what
    Patroni's /primary endpoint answers). Sessions to a server that fails its
    health check are cut, as a firewall does when it marks a real server down."""

    def __init__(self, servers):
        self.servers = servers
        self.port = free_port()
        self.target = None
        self.sessions: list[tuple[socket.socket, socket.socket, Server]] = []
        self.lock = threading.Lock()
        self.running = True
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", self.port))
        self.listener.listen(64)
        threading.Thread(target=self.accept, daemon=True).start()
        threading.Thread(target=self.health, daemon=True).start()

    def primary(self, server) -> bool:
        import psycopg

        try:
            with psycopg.connect(
                f"host=127.0.0.1 port={server.port} user=postgres dbname=postgres connect_timeout=1"
            ) as c:
                return not c.execute("SELECT pg_is_in_recovery()").fetchone()[0]
        except Exception:  # noqa: BLE001
            return False

    def health(self):
        while self.running:
            found = next((s for s in self.servers if self.primary(s)), None)
            with self.lock:
                if found is not self.target:
                    for a, b, server in self.sessions:
                        if server is self.target:
                            for sock in (a, b):
                                try:
                                    sock.close()
                                except OSError:
                                    pass
                    self.target = found
            time.sleep(0.5)

    def accept(self):
        while self.running:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                server = self.target
            if server is None:
                client.close()
                continue
            try:
                upstream = socket.create_connection(
                    ("127.0.0.1", server.port), timeout=2
                )
                upstream.settimeout(None)
            except OSError:
                client.close()
                continue
            with self.lock:
                self.sessions.append((client, upstream, server))
            for a, b in ((client, upstream), (upstream, client)):
                threading.Thread(target=self.pump, args=(a, b), daemon=True).start()

    @staticmethod
    def pump(a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        for sock in (a, b):
            try:
                sock.close()
            except OSError:
                pass

    def close(self):
        self.running = False
        self.listener.close()

    def url(self, database="stratum"):
        return f"postgresql+psycopg://postgres@127.0.0.1:{self.port}/{database}?sslmode=disable"


@pytest.fixture
def lab(monkeypatch):
    if not LAB:
        pytest.skip("Set STRATUM_DB_LAB=1 to run the database failover lab")
    from cryptography.fernet import Fernet

    folder = Path(tempfile.mkdtemp(prefix="stratum-dblab-"))
    a = Server(folder / "a", free_port()).initdb().start()
    a.tool(
        "psql",
        "-h",
        "127.0.0.1",
        "-p",
        a.port,
        "-U",
        "postgres",
        "-c",
        "CREATE DATABASE stratum",
    )
    b = Server(folder / "b", free_port()).standby_of(a).start()
    vip = VirtualServer([a, b])
    state = folder / "state"
    state.mkdir()
    monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("STRATUM_DATABASE_PLAINTEXT", "1")
    for name, value in (
        ("CHOSEN", "database.json"),
        ("MODE", "database-mode.json"),
        ("MIRRORED", "database-mirror.json"),
    ):
        monkeypatch.setattr(db, name, state / value)
    monkeypatch.setattr(db, "root", state)
    monkeypatch.setattr(dbfailover, "STATUS", state / "database-status.json")
    monkeypatch.setattr(dbfailover, "JOB", state / "database-job.json")
    monkeypatch.setattr(dbfailover, "CA_FILE", state / "ca.pem")
    monkeypatch.setattr(dbfailover, "SWITCH_GRACE", 0.5)
    monkeypatch.setattr(dbfailover, "FALLBACK_AFTER", 4)
    monkeypatch.setattr(dbfailover, "RECOVER_AFTER", 3)
    monkeypatch.setattr(db.Router, "REFRESH", 0.2)
    monkeypatch.setenv("STRATUM_FALLBACK", "on")
    monkeypatch.setenv("STRATUM_FALLBACK_URL", f"sqlite:///{state}/fallback.db")
    original = db.engine
    yield {"a": a, "b": b, "vip": vip, "state": state}
    if isinstance(db.engine, db.Router):
        db.engine.dispose()
    db.engine = original
    dbfailover._meta.clear()
    vip.close()
    a.stop()
    b.stop()
    shutil.rmtree(folder, ignore_errors=True)


def seed_device(c):
    db.run(
        c,
        "INSERT INTO sites(tenant,name) VALUES('default','Lab') ON CONFLICT DO NOTHING",
    )
    db.run(
        c,
        """INSERT INTO devices(id,name,site,address,secret,tenant,platform,collector)
        VALUES('lab1','lab-sw','Lab','192.0.2.20','x','default','iosxe','local')
        ON CONFLICT(id) DO NOTHING""",
    )


class Writer:
    """Stands in for the poll worker: writes a sample every 100 ms through db.engine."""

    def __init__(self):
        self.ok: list[int] = []
        self.failed = 0
        self.running = True
        self.n = 0
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while self.running:
            self.n += 1
            try:
                with db.engine.begin() as c:
                    db.run(
                        c,
                        "INSERT INTO samples(device,stamp,payload,status) VALUES('lab1',:t,:p,'online')",
                        t=int(time.time()),
                        p=json.dumps({"n": self.n}),
                    )
                self.ok.append(self.n)
            except Exception:  # noqa: BLE001 - counted: the outage window
                self.failed += 1
            time.sleep(0.1)

    def stop(self):
        self.running = False
        self.thread.join(5)


def wait_for(check, seconds, step=0.25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(step)
    return False


def stamps_in(url):
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            return [
                json.loads(r[0]).get("n")
                for r in c.execute(
                    text("SELECT payload FROM samples WHERE device='lab1'")
                )
                if "n" in json.loads(r[0])
            ]
    finally:
        engine.dispose()


def test_lab_primary_killed_mid_run_then_both_down_then_back(lab):
    """Patroni-style failover through the virtual IP, then a full outage on the fallback."""
    vip, a, b = lab["vip"], lab["a"], lab["b"]
    assert wait_for(lambda: vip.target is a, 10)
    db.engine = db.Router(vip.url())
    db.init()
    with db.engine.begin() as c:
        seed_device(c)
    watcher = dbfailover.Watcher()
    watcher.turn()  # first turn mirrors the configuration into the fallback
    assert db.MIRRORED.exists()
    status = json.loads(dbfailover.STATUS.read_text())
    assert status["primary"]["ok"] and status["primary"]["node"].endswith(str(a.port))

    writer = Writer()
    time.sleep(1.5)
    # 1. The primary dies. Patroni promotes the standby; the firewall's health
    #    check moves the virtual IP to it.
    before_kill = len(writer.ok)
    a.stop("immediate")
    time.sleep(1)
    b.promote()
    assert wait_for(lambda: vip.target is b, 15)
    killed_at = time.monotonic()
    assert wait_for(lambda: len(writer.ok) > before_kill + 10, 30), (
        "writes did not resume"
    )
    resumed = time.monotonic() - killed_at
    watcher.turn()
    status = json.loads(dbfailover.STATUS.read_text())
    assert status["failovers"][-1]["to"].endswith(str(b.port))
    assert status["mode"] == "primary"
    on_b = set(stamps_in(b.url()))
    after_failover = [s for s in writer.ok[before_kill + 5 :]]
    assert set(after_failover) <= on_b, (
        "a write confirmed after the failover is missing"
    )

    # 2. Both servers are down. After FALLBACK_AFTER seconds this app server
    #    runs on its onboard copy and keeps collecting.
    b.stop("immediate")
    assert wait_for(
        lambda: (watcher.turn(), db.engine.mode == "fallback")[1], 20, step=1
    )
    during = len(writer.ok)
    assert wait_for(lambda: len(writer.ok) > during + 15, 20), (
        "no writes on the fallback"
    )
    assert dbfailover.paused()
    outage_rows = [s for s in writer.ok[during:]]

    # 3. The database comes back. Stratum switches back and copies the outage
    #    history in exactly once.
    b.start()
    assert wait_for(lambda: vip.target is b, 15)
    assert wait_for(
        lambda: (
            watcher.turn(),
            db.engine.mode == "primary"
            and not dbfailover.pending_history(db.engine.fallback),
        )[1],
        40,
        step=1,
    )
    writer.stop()
    on_b = stamps_in(b.url())
    assert set(outage_rows) <= set(on_b), "outage history was not copied back"
    assert len(on_b) == len(set(on_b)), "a sample was copied twice"
    # Running the restore again changes nothing.
    count = len(on_b)
    watcher._restore(db.engine, switch=False)
    assert len(stamps_in(b.url())) == count
    print(
        f"\nwrites resumed {resumed:.1f} s after the virtual IP moved; "
        f"{writer.failed} writes failed during the failover and outage switch; "
        f"{len(outage_rows)} rows collected on the fallback were copied back"
    )


def test_lab_move_from_onboard_to_an_empty_server(lab, monkeypatch):
    """Prepare an empty external database from the console and switch to it."""
    vip, a = lab["vip"], lab["a"]
    assert wait_for(lambda: vip.target is a, 10)
    onboard = f"sqlite:///{lab['state']}/stratum.db"
    monkeypatch.delenv("STRATUM_FALLBACK_URL")
    db.engine = db.Router(onboard)
    db.init()
    with db.engine.begin() as c:
        seed_device(c)
        db.run(
            c,
            "INSERT INTO users(name,digest,role) VALUES('admin',:d,'admin')",
            d=db.digest("only-for-testing"),
        )
        for i in range(2500):
            db.run(
                c,
                "INSERT INTO samples(device,stamp,payload,status) VALUES('lab1',:t,'{\"status\":\"online\"}','online')",
                t=1_000 + i,
            )
        db.run(
            c,
            "INSERT INTO audit(stamp,actor,action,subject) VALUES(1,'admin','test','lab')",
        )
        ours = db.run(c, "SELECT id FROM installation").scalar()
    form = dbfailover.Connection(
        host="127.0.0.1",
        port=vip.port,
        database="stratum",
        user="postgres",
        password="unused",
        sslmode="disable",
    )
    url = dbfailover.build_url(form)
    found = dbfailover.inspect_target(url)
    assert found["empty"], found
    dbfailover._write(
        dbfailover.JOB,
        {
            "id": "t",
            "state": "queued",
            "actor": "admin",
            "url": db.vault().encrypt(url.encode()).decode(),
            "steps": [],
        },
    )
    # Polling keeps writing while the history is copied.
    writer = Writer()
    dbfailover.prepare()
    writer.stop()
    job = json.loads(dbfailover.JOB.read_text())
    assert job["state"] == "succeeded", job
    assert [s["state"] for s in job["steps"]] == ["passed"] * len(job["steps"])
    db.engine._refresh(force=True)
    assert db.engine.primary.dialect.name == "postgresql"
    assert db.engine.fallback_url == onboard
    with db.engine.connect() as c:
        assert db.run(c, "SELECT id FROM installation").scalar() == ours
        assert db.run(c, "SELECT COUNT(*) FROM users WHERE name='admin'").scalar() == 1
        assert db.run(c, "SELECT COUNT(*) FROM audit WHERE action='test'").scalar() == 1
        on_primary = {r[0] for r in db.run(c, "SELECT stamp FROM samples")}
    assert set(range(1_000, 3_500)) <= on_primary
    written = stamps_in(vip.url())
    assert set(writer.ok) <= set(written), "a sample written during the move was lost"
    assert len(written) == len(set(written)), "a sample was copied twice"
    # The onboard database keeps only what a future outage leaves there.
    assert dbfailover.pending_history(db.engine.fallback) == 0
    # Asked again, it reconnects without copying.
    again = dbfailover.inspect_target(url)
    assert again["same"] and not again["empty"]

    # Later, another external server: written with `stratumctl move-database`
    # (dbfailover.main), while history keeps arriving on the first one.
    # The user may create databases, so the missing one is created.
    second = vip.url("second")
    monkeypatch.setenv("TARGET_DATABASE_URL", second)
    worker = threading.Thread(target=run_queued_move, daemon=True)
    writer = Writer()
    worker.start()
    assert dbfailover.main(["move"]) == 0
    writer.stop()
    worker.join(30)
    db.engine._refresh(force=True)
    assert db.engine.primary_url == second and db.engine.fallback_url == onboard
    moved = stamps_in(second)
    assert set(writer.ok) <= set(moved), "a sample written during the move was lost"
    # The server left behind was only read.
    with create_engine(url).connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM samples")).scalar() >= 2500


def run_queued_move():
    if wait_for(lambda: dbfailover._read(dbfailover.JOB).get("state") == "queued", 60):
        dbfailover.prepare()


@pytest.mark.skipif(not LAB, reason="needs STRATUM_DB_LAB=1")
def test_lab_install_check(lab, monkeypatch, capsys):
    """What install.sh runs before the first start on an external server."""
    vip, a = lab["vip"], lab["a"]
    assert wait_for(lambda: vip.target is a, 10)
    monkeypatch.setattr(db, "database_url", vip.url())
    assert dbfailover.main(["check"]) == 0
    assert "Empty. Stratum creates every table." in capsys.readouterr().out
    target = create_engine(vip.url())
    db.init(target)
    with target.begin() as c:
        seed_device(c)
    # Someone else's credentials: our key does not open them.
    assert dbfailover.main(["check"]) == 1
    assert "another Stratum" in capsys.readouterr().out
    with target.begin() as c:
        sealed = db.vault().encrypt(b"x").decode()
        c.execute(text("UPDATE devices SET secret=:s"), {"s": sealed})
    assert dbfailover.main(["check"]) == 0
    target.dispose()
    wrong = vip.url().replace(str(vip.port), str(free_port()))
    monkeypatch.setattr(db, "database_url", wrong)
    assert dbfailover.main(["check"]) == 1
    assert "FAIL  Connection" in capsys.readouterr().out


# ------------------------------------------- install-database.sh on a "Patroni" node

MEMBERS = [
    {"Member": "pg-a", "Host": "10.0.0.11", "Role": "Leader", "State": "running"},
    {
        "Member": "pg-b",
        "Host": "10.0.0.12",
        "Role": "Sync Standby",
        "State": "streaming",
    },
]


def stub(folder: Path, name: str, body: str):
    path = folder / name
    path.write_text("#!/bin/sh\n" + body, newline="\n")
    path.chmod(0o755)


def install_database(tmp_path, server, members, *extra):
    """Run install-database.sh with patronictl, curl and the REST API stubbed,
    against a real PostgreSQL standing in for the Patroni leader."""
    tools = tmp_path / "bin"
    tools.mkdir(exist_ok=True)
    (tmp_path / "patroni.yml").write_text("scope: lab\nrestapi:\n  listen: :8008\n")
    (tmp_path / "members.json").write_text(json.dumps(members))
    members_file = (tmp_path / "members.json").as_posix()
    stub(
        tools,
        "patronictl",
        f'case "$*" in *"list -f json"*) cat "{members_file}" ;;'
        ' *show-config*) printf "synchronous_mode: true\\n" ;; esac\n',
    )
    stub(
        tools,
        "curl",
        'for a; do url=$a; done\ncase "$url" in'
        ' *10.0.0.11*) printf \'{"role": "primary"}\\n200\' ;;'
        ' *) printf \'{"role": "replica"}\\n503\' ;; esac\n',
    )
    stub(tools, "id", '[ "$1" = "-un" ] && echo postgres || echo 999\n')
    python = Path(os.sys.executable).as_posix()
    stub(tools, "python3", f'exec "{python}" "$@"\n')
    env = {
        **os.environ,
        "PATH": os.pathsep.join([str(tools), str(BIN), os.environ["PATH"]]),
        "PGHOST": "127.0.0.1",
        "PGPORT": str(server.port),
        "PGUSER": "postgres",
    }
    return subprocess.run(
        [
            shutil.which("sh"),
            "install-database.sh",
            "--vip",
            "pg.example.net",
            "--app-networks",
            "10.20.0.0/24",
            "--patroni-config",
            (tmp_path / "patroni.yml").as_posix(),
            *extra,
        ],
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )


@pytest.mark.skipif(
    not LAB or not shutil.which("sh"), reason="needs STRATUM_DB_LAB=1 and sh"
)
def test_lab_install_database_prepares_a_patroni_leader(tmp_path, monkeypatch):
    server = Server(tmp_path / "pg", free_port()).initdb().start()
    try:
        done = install_database(tmp_path, server, MEMBERS)
        assert done.returncode == 0, done.stdout + done.stderr
        out = done.stdout
        password = next(
            line.split()[-1]
            for line in out.splitlines()
            if line.strip().startswith("Password")
        )
        assert len(password) == 32
        assert "Created role stratum" in out
        assert 'set http-get "/primary"' in out and "set ldb-method first-alive" in out
        assert "set ip 10.0.0.11" in out and "set ip 10.0.0.12" in out
        assert "hostssl stratum stratum 10.20.0.0/24 scram-sha-256" in out
        assert password not in server.log.read_text(errors="replace")

        # Stratum, as the new non-superuser role, builds its whole schema there.
        url = f"postgresql+psycopg://stratum:{password}@127.0.0.1:{server.port}/stratum"
        from cryptography.fernet import Fernet

        monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
        target = create_engine(url)
        try:
            db.init(target)
            with target.connect() as c:
                assert (
                    c.execute(text("SELECT count(*) FROM installation")).scalar() == 1
                )
                assert c.execute(text("SELECT count(*) FROM migrations")).scalar() > 70
        finally:
            target.dispose()

        # Running it again keeps the password.
        again = install_database(tmp_path, server, MEMBERS)
        assert again.returncode == 0, again.stdout + again.stderr
        assert "password is unchanged" in again.stdout and password not in again.stdout
        assert "tables already there" in again.stdout

        # Two leaders (a split brain) stop it before anything is changed.
        split = [dict(m, Role="Leader") for m in MEMBERS]
        refused = install_database(tmp_path, server, split, "--user", "other")
        assert (
            refused.returncode != 0 and "2 leaders" in refused.stdout + refused.stderr
        )
        probe = create_engine(server.url("postgres"))
        with probe.connect() as c:
            assert not c.execute(
                text("SELECT 1 FROM pg_roles WHERE rolname='other'")
            ).first()
        probe.dispose()
    finally:
        server.stop()
