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

import connector_pki
import connector_release
import db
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


def acquire(node, token, host, *, importing=False, eligible=True):
    # The UPDATE is a compare-and-swap on database time, independent of host clocks.
    with db.engine.begin() as c:
        _limit(c)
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
    return True


def renew(token):
    with db.engine.begin() as c:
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


def release(token):
    with db.engine.begin() as c:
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
    def __init__(self, node):
        self.node = node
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

    async def serve(self, token):
        LOG.info("Lease acquired by %s", self.node)
        WORKER_PULSE.unlink(missing_ok=True)
        env = dict(
            os.environ,
            STRATUM_HA_TOKEN=token,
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
                if not await asyncio.wait_for(asyncio.to_thread(renew, token), 4):
                    return
                self.deadline = self.available = before + 8
                if await self.healthy(client):
                    self.ready = True
                    failures = 0
                else:
                    failures += 1
                    if (self.ready and failures >= 2) or (
                        not self.ready and before - started > 45
                    ):
                        return
                await self.pause(PERIOD)

    async def pause(self, seconds):
        try:
            await asyncio.wait_for(self.stop.wait(), seconds)
        except TimeoutError:
            pass

    async def run(self):
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, self.stop.set)
        async with await asyncio.start_server(self.health, "0.0.0.0", 8090, limit=1024):
            eligible_at = 0.0
            while not self.stop.is_set():
                token = secrets.token_hex(32)
                won = False
                try:
                    won = await asyncio.wait_for(
                        asyncio.to_thread(
                            acquire,
                            self.node,
                            token,
                            connector_pki.host(),
                            eligible=time.monotonic() >= eligible_at,
                        ),
                        8,
                    )
                    self.available = time.monotonic() + 8
                    if won:
                        await self.serve(token)
                except Exception as exc:  # noqa: BLE001 - fail closed, log types only
                    self.available = 0.0
                    LOG.warning("HA node unavailable (%s)", type(exc).__name__)
                finally:
                    if won:
                        await self.demote()
                        try:
                            await asyncio.wait_for(asyncio.to_thread(release, token), 4)
                        except Exception:  # noqa: BLE001 - the lease has a bounded lifetime
                            LOG.warning("Lease will expire in PostgreSQL")
                        LOG.info("Demoted %s", self.node)
                        eligible_at = time.monotonic() + 20
                await self.pause(PERIOD)


def main():
    logging.basicConfig(level=logging.INFO)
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
