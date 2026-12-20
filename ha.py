"""Single active Stratum stack on two hosts with one independent PostgreSQL writer."""

import asyncio
import json
import logging
import os
import secrets
import signal
import sys
import time
from pathlib import Path

import httpx

import cluster
import connector_pki
import connector_release
import db
import events
from db import run

LOG = logging.getLogger("stratum.ha")
TTL = 15
PERIOD = 2
WORKER_PULSE = Path("/tmp/stratum-poll-pulse")
IDENTITY_FILES = (
    "connector-pki/ca.key",
    "connector-pki/ca.pem",
    "connector-pki/hub/key.pem",
    "connector-pki/hub/cert.pem",
    "connector-pki/hub/ca.pem",
    "connector-release/signing.key",
)


def _snapshot(root):
    return {name: (root / name).read_text(encoding="ascii") for name in IDENTITY_FILES}


def _decode(saved, host):
    if not saved:
        raise RuntimeError("HA identity is not initialized")
    data = json.loads(db.vault().decrypt(saved.encode()))
    if data["host"] != host or set(data["files"]) != set(IDENTITY_FILES):
        raise RuntimeError("HA identity does not match this node")
    return data["files"]


def _identity(c, host, *, importing=False):
    """Called with the epoch exclusively locked, before starting any child."""
    saved = run(c, "SELECT identity_data FROM ha_epoch WHERE id=1").scalar_one()
    if saved:
        if importing:
            raise RuntimeError("An HA identity already exists")
        files = _decode(saved, host)
        for name in IDENTITY_FILES:
            connector_pki._write(db.root / name, files[name].encode(), private=True)
    else:
        if importing:
            original = Path("/original")
            if (original / "key").read_bytes().strip() != db.installation_key():
                raise RuntimeError("Use the existing installation key")
            for name, contents in _snapshot(original).items():
                connector_pki._write(db.root / name, contents.encode(), private=True)
        elif run(
            c, "SELECT 1 FROM devices UNION ALL SELECT 1 FROM site_connectors LIMIT 1"
        ).first():
            raise RuntimeError("Import the original fleet identity first")
    connector_pki.hub_folder(host)
    connector_release.signing_key()
    current = _snapshot(db.root)
    if not saved or files != current:
        blob = db.vault().encrypt(json.dumps({"host": host, "files": current}).encode())
        run(c, "UPDATE ha_epoch SET identity_data=:b WHERE id=1", b=blob.decode())


def _limit(c):
    run(c, "SET LOCAL lock_timeout='2s'")
    run(c, "SET LOCAL statement_timeout='3s'")


def _primary(c):
    # A read-only replica must never be mistaken for the shared writer. With a
    # multi-host DATABASE_URL use target_session_attrs=read-write as well.
    if run(c, "SELECT pg_is_in_recovery()").scalar_one():
        raise RuntimeError("DATABASE_URL points at a read-only PostgreSQL replica")


def acquire(node, token, host, *, importing=False, eligible=True, engine=None):
    # The UPDATE is a compare-and-swap on database time, independent of host clocks.
    with (engine or db.engine).begin() as c:
        _limit(c)
        _primary(c)
        previous = run(c, "SELECT node,holder FROM ha_lease WHERE id=1").one()
        won = (
            eligible
            and run(
                c,
                """UPDATE ha_lease SET holder=:k,node=:n,
                  expires=CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS BIGINT)+:ttl
                  WHERE id=1 AND expires<=EXTRACT(EPOCH FROM clock_timestamp())
                  RETURNING id""",
                k=token,
                n=node,
                ttl=TTL,
            ).first()
        )
        if not won:
            # Do not report a healthy standby that cannot restore this identity.
            _decode(
                run(c, "SELECT identity_data FROM ha_epoch WHERE id=1").scalar_one(),
                host,
            )
            return False
        # Drain transactions from the old leader before publishing a new epoch.
        run(c, "UPDATE ha_epoch SET holder=:k WHERE id=1", k=token)
        _identity(c, host, importing=importing)
        if not importing:
            # A different node held the lease before: this is a failover.
            kind = (
                "failover" if previous.holder and previous.node != node else "promoted"
            )
            cluster.record(c, node, kind, previous.node or "")
    if not importing and kind == "failover":
        events.emit("cluster.failover", node=node, previous=previous.node)
    return True


def renew(token, engine=None):
    with (engine or db.engine).begin() as c:
        _limit(c)
        return bool(
            run(
                c,
                """UPDATE ha_lease SET expires=
              CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS BIGINT)+:ttl
              WHERE id=1 AND holder=:k AND expires>EXTRACT(EPOCH FROM clock_timestamp())
              RETURNING id""",
                k=token,
                ttl=TTL,
            ).first()
        )


def release(token, engine=None):
    with (engine or db.engine).begin() as c:
        _limit(c)
        run(c, "UPDATE ha_lease SET expires=0 WHERE id=1 AND holder=:k", k=token)


def validate():
    if db.engine.dialect.name != "postgresql":
        raise RuntimeError("HA requires one shared PostgreSQL writer")
    if not connector_pki.host() or not os.getenv("STRATUM_KEY"):
        raise RuntimeError("Set CONNECTOR_HOST and STRATUM_KEY on both nodes")
    if os.getenv("CONNECTOR_SIGNING_KEY") or os.getenv("CONNECTOR_TUNNEL") == "1":
        raise RuntimeError("HA uses the shared built-in signing key and direct hub")


COMMANDS = (
    (
        "-m",
        "uvicorn",
        "api:app",
        "--host",
        "0.0.0.0",
        "--port",
        "8000",
        "--ws",
        "wsproto",
        "--ws-max-size",
        "16842752",
        "--no-server-header",
    ),
    ("poll.py",),
    ("connector_hub.py",),
)


class Supervisor:
    def __init__(self, node, engine=None):
        self.node = node
        self.engine = engine or db.engine
        self.role = "starting"
        self.since = 0
        self.standby_ok = True
        self.children = []
        self.deadline = 0.0
        self.available = 0.0
        self.ready = False
        self.stop = asyncio.Event()

    async def health(self, reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), 2)
            if len(line) > 256:
                return
            active = self.ready and time.monotonic() < self.deadline
            live = time.monotonic() < self.available
            ok = (live and line.startswith(b"GET /live ")) or (
                line.startswith(b"GET /ready ") and active
            )
            status = "200 OK" if ok else "503 Service Unavailable"
            body = json.dumps(
                {"node": self.node, "live": live, "ready": active}
            ).encode()
            writer.write(
                (
                    f"HTTP/1.1 {status}\r\nConnection: close\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
                ).encode()
                + body
            )
            await writer.drain()
        except (TimeoutError, OSError, ValueError):
            pass
        finally:
            writer.close()

    async def healthy(self, client):
        if any(child.returncode is not None for child in self.children):
            raise RuntimeError("Child exited")
        try:
            if time.time() - WORKER_PULSE.stat().st_mtime > 10:
                return False
            if (await client.get("http://127.0.0.1:8000/health")).status_code != 200:
                return False
            _, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", 8443), 1
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (OSError, TimeoutError, httpx.HTTPError):
            return False

    async def demote(self):
        self.ready = False
        self.deadline = 0.0
        for child in self.children:
            if child.returncode is None:
                try:
                    child.terminate()
                except ProcessLookupError:
                    pass
        try:
            async with asyncio.timeout(4):
                await asyncio.gather(*(child.wait() for child in self.children))
        except TimeoutError:
            for child in self.children:
                if child.returncode is None:
                    child.kill()
            await asyncio.gather(*(child.wait() for child in self.children))
        self.children.clear()

    async def beat(self, role):
        """Publish this node's role and host resources for the cluster page."""
        if role != self.role:
            self.role, self.since = role, int(time.time())
        try:
            await asyncio.wait_for(
                asyncio.to_thread(
                    cluster.heartbeat, self.engine, self.node, role, self.since
                ),
                3,
            )
        except Exception as exc:  # noqa: BLE001 - visibility only, never affects the lease
            LOG.debug("Heartbeat not written (%s)", type(exc).__name__)

    async def note(self, kind, detail=""):
        try:
            await asyncio.wait_for(
                asyncio.to_thread(cluster.event, self.engine, self.node, kind, detail),
                3,
            )
        except Exception as exc:  # noqa: BLE001 - the database may be the thing that failed
            LOG.debug("Role change not recorded (%s)", type(exc).__name__)

    async def serve(self, token):
        """Run the active stack until the lease or local health is lost.

        Returns the reason for stepping down. A renewal that fails or does not
        answer within four seconds ends leadership well inside the 15-second
        lease, and the local /ready deadline (eight seconds) lapses even sooner,
        so the load balancer drains this node before another can take over.
        """
        LOG.info("Lease acquired by %s", self.node)
        WORKER_PULSE.unlink(missing_ok=True)
        env = dict(
            os.environ,
            STRATUM_HA_TOKEN=token,
            STRATUM_API_URL="http://127.0.0.1:8000",
            STRATUM_CHANGEGUARD="0",
            STRATUM_REMOTE_CHANGEGUARD="0",
            CONNECTOR_TLS="/nonexistent",
        )
        for command in COMMANDS:
            self.children.append(
                await asyncio.create_subprocess_exec(sys.executable, *command, env=env)
            )
        started = time.monotonic()
        failures = 0
        async with httpx.AsyncClient(timeout=1.5, trust_env=False) as client:
            while not self.stop.is_set():
                before = time.monotonic()
                try:
                    renewed = await asyncio.wait_for(
                        asyncio.to_thread(renew, token, self.engine), 4
                    )
                except Exception as exc:  # noqa: BLE001 - fail closed
                    return f"database unreachable ({type(exc).__name__})"
                if not renewed:
                    return "lease lost"
                self.deadline = self.available = before + 8
                if await self.healthy(client):
                    self.ready = True
                    failures = 0
                else:
                    failures += 1
                    if (self.ready and failures >= 2) or (
                        not self.ready and before - started > 45
                    ):
                        return "local services unhealthy"
                await self.beat("active" if self.ready else "starting")
                await self.pause(PERIOD)
        return "stopping"

    async def pause(self, seconds):
        try:
            await asyncio.wait_for(self.stop.wait(), seconds)
        except TimeoutError:
            pass

    async def standby(self, ok, reason=""):
        if ok != self.standby_ok:
            self.standby_ok = ok
            if ok:
                events.emit("cluster.standby.recovered", node=self.node)
            else:
                events.emit(
                    "cluster.standby.unavailable", node=self.node, reason=reason
                )
            await self.note("standby ready" if ok else "standby unavailable", reason)
        await self.beat("standby" if ok else "unavailable")

    async def run(self):
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, self.stop.set)
        async with await asyncio.start_server(self.health, "0.0.0.0", 8090, limit=1024):
            eligible_at = 0.0
            while not self.stop.is_set():
                token = secrets.token_hex(32)
                won = False
                reason = "stopping"
                try:
                    won = await asyncio.wait_for(
                        asyncio.to_thread(
                            acquire,
                            self.node,
                            token,
                            connector_pki.host(),
                            eligible=time.monotonic() >= eligible_at,
                            engine=self.engine,
                        ),
                        8,
                    )
                    self.available = time.monotonic() + 8
                    if won:
                        reason = await self.serve(token)
                    else:
                        await self.standby(True)
                except Exception as exc:  # noqa: BLE001 - fail closed, log types only
                    self.available = 0.0
                    LOG.warning("HA node unavailable (%s)", type(exc).__name__)
                    if not won:
                        await self.standby(False, type(exc).__name__)
                    else:
                        reason = f"error ({type(exc).__name__})"
                finally:
                    if won:
                        await self.demote()
                        try:
                            await asyncio.wait_for(
                                asyncio.to_thread(release, token, self.engine), 4
                            )
                        except Exception:  # noqa: BLE001 - the lease has a bounded lifetime
                            LOG.warning("Lease will expire in PostgreSQL")
                        LOG.info("Demoted %s (%s)", self.node, reason)
                        events.emit("cluster.demoted", node=self.node, reason=reason)
                        await self.note("demoted", reason)
                        await self.beat("standby")
                        eligible_at = time.monotonic() + 20
                await self.pause(PERIOD)


def main():
    events.setup("ha")
    validate()
    db.init()
    node = os.environ["STRATUM_HA_NODE"]
    if sys.argv[1:] == ["--import-identity"]:
        token = secrets.token_hex(32)
        if not acquire(node, token, connector_pki.host(), importing=True):
            raise RuntimeError("Stop both application hosts first")
        release(token)
        return
    asyncio.run(Supervisor(node).run())


if __name__ == "__main__":
    main()
