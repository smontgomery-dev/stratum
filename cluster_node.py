"""One instance of a Stratum cluster: up to three instances, one per host.

Every instance serves at the same time:

* the console and API on 8000, so a load balancer can spread users across
  all of them (sessions, sign-in flows and everything else live in the
  shared PostgreSQL database);
* the connector hub on 8443, so a site connector may land on any instance
  (its work is queued and leased in the database);
* device polling: each instance runs pollers that lease due devices with
  ``FOR UPDATE SKIP LOCKED``, so adding an instance adds polling capacity
  and no device is polled twice.

Work that must happen exactly once (alerts, automations, webhooks, schedules,
threat feeds, history pruning, cluster health) runs only in the instance
that holds the PostgreSQL lease from ha.py: the leader. That process is
fenced with STRATUM_HA_TOKEN, so even a leader cut off from its peers can
never write after another instance took over. When the leader stops,
another instance takes the lease within about 15 seconds and starts the
jobs; the console, hub and polling never stop on the others.

Instances find each other through ``cluster_members`` and talk over their
private addresses on one uncommon port (cluster_link.py): UDP heartbeats and
TCP joins. Health for the load balancer is on 8090:

* ``/live`` 200 while the supervisor runs and reaches the database.
* ``/ready`` 200 while this instance serves console, hub and polling. Every
  healthy instance is ready. The body ends in ``"ready":true}``.
* ``/leader`` 200 only on the instance holding the lease.
"""

from __future__ import annotations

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
import cluster_link
import connector_pki
import db
import events
import ha

LOG = logging.getLogger("stratum.cluster")
PERIOD = 2
DEVICE_PULSE = Path("/tmp/stratum-poll-pulse")
JOBS_PULSE = Path("/tmp/stratum-jobs-pulse")
CONSOLE_PORT = 8000
CONNECTOR_PORT = 8001  # connectors through Cloudflare (CONNECTOR_TUNNEL=1)


def uvicorn(port):
    return (
        "-m",
        "uvicorn",
        "api:app",
        "--host",
        "0.0.0.0",
        "--port",
        str(port),
        "--ws",
        "wsproto",
        "--ws-max-size",
        "16842752",
        "--no-server-header",
    )


ALWAYS = {
    "api": uvicorn(CONSOLE_PORT),
    "connector": uvicorn(CONNECTOR_PORT),
    "hub": ("connector_hub.py",),
    "poller": ("poll.py", "--devices"),
}
JOBS = ("poll.py", "--jobs")
# After stepping down, wait before campaigning again, so a failing host does
# not take the lease back over and over (as in ha.py).
HOLD_DOWN = 20


def tunnel() -> bool:
    """Connectors arrive through Cloudflare (CONNECTOR_TUNNEL=1) at every
    instance's API instead of the mutual-TLS hub on 8443."""
    return os.getenv("CONNECTOR_TUNNEL", "0").strip().lower() in ("1", "true", "yes")


def services() -> dict:
    """Through Cloudflare, connectors reach their own HTTP port (8001); without
    it, the mutual-TLS hub on 8443. The console is always on 8000."""
    skip = "hub" if tunnel() else "connector"
    return {k: v for k, v in ALWAYS.items() if k != skip}


def settings() -> tuple[str, str]:
    """This instance's name and private address. Raises RuntimeError."""
    if db.engine.dialect.name != "postgresql":
        raise RuntimeError("A cluster needs one shared PostgreSQL database")
    if not connector_pki.host() or not os.getenv("STRATUM_KEY"):
        raise RuntimeError("Set CONNECTOR_HOST and STRATUM_KEY on every instance")
    if os.getenv("CONNECTOR_SIGNING_KEY"):
        raise RuntimeError("A cluster shares the built-in connector signing key")
    try:
        node = cluster_link.node_name(os.getenv("STRATUM_HA_NODE", ""))
        address = cluster_link.private(os.getenv("HA_BIND", ""))
    except ValueError as exc:
        raise RuntimeError(f"Check STRATUM_HA_NODE and HA_BIND: {exc}") from exc
    return node, address


def restore_identity(host: str, engine=None) -> bool:
    """Write the shared connector CA, hub certificate and signing key into this
    container's memory-backed state. False while no leader has created them."""
    with (engine or db.engine).begin() as c:
        saved = db.run(c, "SELECT identity_data FROM ha_epoch WHERE id=1").scalar_one()
        if not saved:
            return False
        files = ha._decode(saved, host)
    for name in ha.IDENTITY_FILES:
        target = db.root / name
        # Each instance renews its own hub certificate from the shared CA:
        # keep a newer local one, restore everything that is missing.
        if not (name.startswith("connector-pki/hub/") and target.is_file()):
            connector_pki._write(target, files[name].encode(), private=True)
    return True


class Instance:
    def __init__(self, node: str, address: str, engine=None):
        self.node = node
        self.address = address
        self.engine = engine or db.engine
        self.children: dict[str, asyncio.subprocess.Process] = {}
        self.restarts: dict[str, list[float]] = {}
        self.jobs = None
        self.token = None
        self.leader = False
        self.since = int(time.time())
        self.role = "starting"
        self.ready = False
        self.db_ok = 0.0
        self.eligible_at = 0.0
        self.member_checked = 0.0
        self.link: cluster_link.Link | None = None
        self.stop = asyncio.Event()
        self.reason = ""
        # Per listener, for separate load balancer checks of each hostname.
        self.parts = {"console": False, "connectors": False}

    # ------------------------------------------------------------ processes

    def environment(self, jobs=False, service=None):
        env = dict(
            os.environ,
            STRATUM_API_URL="http://127.0.0.1:8000",
            STRATUM_CHANGEGUARD="0",
            STRATUM_REMOTE_CHANGEGUARD="0",
            CONNECTOR_TLS="/nonexistent",
        )
        env.pop("STRATUM_HA_TOKEN", None)
        if tunnel() and service in ("api", "connector"):
            env["STRATUM_LISTENER"] = "console" if service == "api" else "connector"
        if jobs:
            env["STRATUM_HA_TOKEN"] = self.token
        return env

    async def spawn(self, name):
        self.children[name] = await asyncio.create_subprocess_exec(
            sys.executable, *ALWAYS[name], env=self.environment(service=name)
        )

    async def keep_running(self):
        """Restart a crashed service, at most five times in ten minutes."""
        for name, child in list(self.children.items()):
            if child.returncode is None:
                continue
            recent = [
                t for t in self.restarts.get(name, []) if time.monotonic() - t < 600
            ]
            if len(recent) >= 5:
                raise RuntimeError(f"The {name} service keeps stopping")
            recent.append(time.monotonic())
            self.restarts[name] = recent
            LOG.warning("Restarting the %s service (exit %s)", name, child.returncode)
            await self.spawn(name)

    async def start_jobs(self):
        JOBS_PULSE.unlink(missing_ok=True)
        self.jobs = await asyncio.create_subprocess_exec(
            sys.executable, *JOBS, env=self.environment(jobs=True)
        )

    async def end(self, processes):
        for child in processes:
            if child.returncode is None:
                try:
                    child.terminate()
                except ProcessLookupError:
                    pass
        try:
            async with asyncio.timeout(8):
                await asyncio.gather(*(child.wait() for child in processes))
        except TimeoutError:
            for child in processes:
                if child.returncode is None:
                    child.kill()
            await asyncio.gather(*(child.wait() for child in processes))

    async def step_down(self, reason):
        """Stop the leader-only jobs first, then give the lease back."""
        if self.jobs:
            await self.end([self.jobs])
            self.jobs = None
        token, self.token, self.leader = self.token, None, False
        if token:
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(ha.release, token, self.engine), 4
                )
            except Exception:  # noqa: BLE001 - the lease expires by itself
                LOG.warning("Lease will expire in PostgreSQL")
            LOG.info("%s is no longer the leader (%s)", self.node, reason)
            events.emit("cluster.demoted", node=self.node, reason=reason)
            await self.note("demoted", reason)
            self.eligible_at = time.monotonic() + HOLD_DOWN

    # ------------------------------------------------------------ lease

    async def campaign(self):
        token = secrets.token_hex(32)
        try:
            won = await asyncio.wait_for(
                asyncio.to_thread(
                    ha.acquire,
                    self.node,
                    token,
                    connector_pki.host(),
                    eligible=time.monotonic() >= self.eligible_at,
                    engine=self.engine,
                ),
                8,
            )
        except RuntimeError as exc:
            if "not initialized" not in str(exc):
                raise
            won = False  # nobody has created the identity yet: try again
        self.db_ok = time.monotonic()
        if won:
            self.token, self.leader = token, True
            LOG.info("%s is now the leader", self.node)
            await self.start_jobs()

    async def hold(self):
        try:
            renewed = await asyncio.wait_for(
                asyncio.to_thread(ha.renew, self.token, self.engine), 4
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            await self.step_down(f"database unreachable ({type(exc).__name__})")
            return
        if not renewed:
            await self.step_down("lease lost")
            return
        self.db_ok = time.monotonic()
        if self.jobs and self.jobs.returncode is not None:
            await self.step_down("leader jobs stopped")

    # ------------------------------------------------------------ health

    async def answers(self, client, port) -> bool:
        try:
            return (
                await client.get(f"http://127.0.0.1:{port}/health")
            ).status_code == 200
        except httpx.HTTPError:
            return False

    async def hub_open(self) -> bool:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", 8443), 1
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (OSError, TimeoutError):
            return False

    async def healthy(self, client) -> bool:
        """Every service of this instance. Each listener is also kept on its
        own, so the dashboard and connector hostnames can be checked apart."""
        console = await self.answers(client, CONSOLE_PORT)
        if "connector" in self.children:
            connectors = await self.answers(client, CONNECTOR_PORT)
        else:
            connectors = "hub" in self.children and await self.hub_open()
        try:
            pulse = time.time() - DEVICE_PULSE.stat().st_mtime <= 10
        except OSError:
            pulse = False
        base = pulse and time.monotonic() - self.db_ok <= 8
        self.parts = {"console": base and console, "connectors": base and connectors}
        return base and console and connectors

    async def health(self, reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), 2)
            if len(line) > 256:
                return
            live = time.monotonic() - self.db_ok < 8 and not self.stop.is_set()
            ready = live and self.ready
            leader = ready and self.leader
            # /ready/console and /ready/connectors: the dashboard and connector
            # hostnames can each have their own load balancer check.
            path = line.split(b" ")[1] if line.count(b" ") >= 2 else b""
            ok = line.startswith(b"GET ") and (
                (path == b"/live" and live)
                or (path == b"/ready" and ready)
                or (path == b"/leader" and leader)
                or (path == b"/ready/console" and live and self.parts["console"])
                or (path == b"/ready/connectors" and live and self.parts["connectors"])
            )
            status = "200 OK" if ok else "503 Service Unavailable"
            # "ready" stays last: load balancer checks match the body's end.
            body = json.dumps(
                {"node": self.node, "leader": leader, "live": live, "ready": ready},
                separators=(",", ":"),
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

    # ------------------------------------------------------------ cluster view

    def refresh_members(self):
        with self.engine.connect() as c:
            rows = cluster_link.members(c)
        if not any(m["node"] == self.node for m in rows):
            raise cluster_link.JoinError("This instance was removed from the cluster")
        if self.link:
            self.link.members = {
                m["node"]: m["address"] for m in rows if m["node"] != self.node
            }

    async def note(self, kind, detail=""):
        try:
            await asyncio.wait_for(
                asyncio.to_thread(cluster.event, self.engine, self.node, kind, detail),
                3,
            )
        except Exception as exc:  # noqa: BLE001 - the database may be what failed
            LOG.debug("Role change not recorded (%s)", type(exc).__name__)

    async def publish(self):
        role = (
            "leader"
            if self.leader and self.ready
            else "member"
            if self.ready
            else "starting"
        )
        if role != self.role:
            self.role, self.since = role, int(time.time())
        peers = self.link.view() if self.link else {}
        if self.link:
            self.link.state.update(
                role=role,
                ready=self.ready,
                release=cluster.release(),
                leader=self.node if self.leader else "",
            )
            for kind, name in self.link.changes():
                events.emit(f"cluster.peer.{kind}", node=self.node, peer=name)
                await self.note(f"peer {kind}", name)
        try:
            await asyncio.wait_for(
                asyncio.to_thread(
                    cluster.heartbeat,
                    self.engine,
                    self.node,
                    role,
                    self.since,
                    {"address": self.address, "peers": peers, "mode": "cluster"},
                ),
                3,
            )
        except Exception as exc:  # noqa: BLE001 - visibility only
            LOG.debug("Heartbeat not written (%s)", type(exc).__name__)

    async def beats(self):
        while not self.stop.is_set():
            if self.link:
                self.link.beat()
            await self.pause(cluster_link.BEAT_SECONDS)

    async def pause(self, seconds):
        try:
            await asyncio.wait_for(self.stop.wait(), seconds)
        except TimeoutError:
            pass

    # ------------------------------------------------------------ main loop

    async def prepare(self):
        """Database, membership and the shared identity, before any service."""
        while not self.stop.is_set():
            try:
                await asyncio.to_thread(db.init)
                with self.engine.begin() as c:
                    founded = cluster_link.enroll_self(c, self.node, self.address)
                self.db_ok = time.monotonic()
                if founded == "founded":
                    events.emit("cluster.member.joined", node=self.node, founder=True)
                await self.campaign()
                if self.leader or await asyncio.to_thread(
                    restore_identity, connector_pki.host(), self.engine
                ):
                    return
                LOG.info("Waiting for the leader to create the connector identity")
            except cluster_link.JoinError:
                raise
            except Exception as exc:  # noqa: BLE001 - database not reachable yet
                LOG.warning("Waiting for the database (%s)", type(exc).__name__)
            await self.pause(5)

    async def run(self):
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, self.stop.set)
        health = await asyncio.start_server(self.health, "0.0.0.0", 8090, limit=1024)
        doorway = None
        beats = None
        try:
            await self.prepare()
            if self.stop.is_set():
                return
            self.link = await cluster_link.open_link(self.node)
            doorway = await cluster_link.open_doorway(engine=self.engine)
            beats = asyncio.create_task(self.beats())
            await asyncio.to_thread(self.refresh_members)
            DEVICE_PULSE.unlink(missing_ok=True)
            for name in services():
                await self.spawn(name)
            started = time.monotonic()
            async with httpx.AsyncClient(timeout=1.5, trust_env=False) as client:
                while not self.stop.is_set():
                    try:
                        if self.leader:
                            await self.hold()
                        else:
                            await self.campaign()
                    except Exception as exc:  # noqa: BLE001 - keep serving, retry
                        LOG.warning("Lease check failed (%s)", type(exc).__name__)
                    if time.monotonic() - self.member_checked > 10:
                        try:
                            await asyncio.to_thread(self.refresh_members)
                            self.member_checked = time.monotonic()
                        except cluster_link.JoinError:
                            raise
                        except Exception as exc:  # noqa: BLE001 - checked again soon
                            LOG.debug("Membership not read (%s)", type(exc).__name__)
                    await self.keep_running()
                    was = self.ready
                    self.ready = await self.healthy(client)
                    if was != self.ready and time.monotonic() - started > 45:
                        await self.note("ready" if self.ready else "not ready")
                    await self.publish()
                    await self.pause(PERIOD)
        except cluster_link.JoinError as exc:
            self.reason = str(exc)
            LOG.error("%s", exc)
        finally:
            self.ready = False
            self.stop.set()
            if self.leader:
                await self.step_down("stopping")
            await self.end(list(self.children.values()))
            if beats:
                beats.cancel()
            if doorway:
                doorway.close()
            if self.link and self.link.transport:
                self.link.transport.close()
            health.close()


def leave() -> None:
    """Run inside a stopping instance: take it out of the cluster for good."""
    node, _ = settings()
    with db.engine.begin() as c:
        cluster_link.remove(c, node, f"{node} left", force=True)
    events.emit("cluster.member.removed", node=node, actor="self")
    print(f"{node} left the cluster. Stop it with: docker compose down")


def status() -> None:
    """A short summary for ./stratumctl cluster status (no secrets)."""
    with db.engine.connect() as c:
        rows = cluster_link.members(c)
        lease = (
            db.run(c, "SELECT node,expires FROM ha_lease WHERE id=1").mappings().one()
        )
        seen = {
            r["node"]: r
            for r in db.run(c, "SELECT node,role,seen,detail FROM ha_nodes").mappings()
        }
    t = db.now()
    leader = lease["node"] if lease["expires"] > t else None
    print(
        f"{len(rows)} of {cluster_link.MAX_MEMBERS} instances. Leader: {leader or 'none'}"
    )
    for m in rows:
        beat = seen.get(m["node"])
        state = (
            "silent"
            if not beat or beat["seen"] < t - cluster.STALE_SECONDS
            else beat["role"]
        )
        peers = json.loads((beat or {}).get("detail") or "{}").get("peers", {})
        heard = ", ".join(
            f"{p} {'ok' if a is not None and a <= cluster_link.PEER_TIMEOUT else 'no heartbeat'}"
            for p, a in sorted(peers.items())
        )
        print(f"  {m['node']:<20} {m['address']:<16} {state:<10} {heard}")


def import_identity(original=Path("/original")) -> str:
    """Converting a standalone installation: store its connector CA, hub
    certificate and signing key (from its stopped state volume) as the
    cluster's shared identity, so its paired sites keep working."""
    settings()
    db.init()
    missing = [n for n in ha.IDENTITY_FILES if not (original / n).is_file()]
    if len(missing) == len(ha.IDENTITY_FILES):
        return "No connector identity to keep: the first instance creates one"
    if missing:
        raise RuntimeError(
            "The old state volume holds only part of the connector identity"
        )
    key = original / "key"
    if key.is_file() and key.read_bytes().strip() != db.installation_key():
        raise RuntimeError("STRATUM_KEY differs from the installation's own key")
    with db.engine.begin() as c:
        row = db.run(
            c,
            "SELECT e.identity_data,l.expires FROM ha_epoch e JOIN ha_lease l ON e.id=l.id "
            "WHERE e.id=1 FOR UPDATE OF e",
        ).one()
        if row.identity_data:
            return "The shared database already holds a connector identity"
        if row.expires > db.now():
            raise RuntimeError("Stop every cluster instance before importing")
        files = ha._snapshot(original)
        blob = db.vault().encrypt(
            json.dumps({"host": connector_pki.host(), "files": files}).encode()
        )
        db.run(c, "UPDATE ha_epoch SET identity_data=:b WHERE id=1", b=blob.decode())
    return "Kept the connector identity: paired sites reconnect without changes"


UPGRADE_SECONDS = 2700


def upgrade_turn(wait=True) -> None:
    """Rolling upgrades: one instance at a time. ./stratumctl upgrade takes the
    turn before stopping this instance and gives it back once the upgraded
    instance is ready again. A turn left behind by a failed upgrade lapses
    after 45 minutes."""
    node, _ = settings()
    told = None
    while True:
        with db.engine.begin() as c:
            t = db.now()
            got = db.run(
                c,
                """UPDATE cluster_upgrade SET node=:n,until=:u
                WHERE id=1 AND (node IS NULL OR node=:n OR until<:t)""",
                n=node,
                u=t + UPGRADE_SECONDS,
                t=t,
            ).rowcount
            holder = db.run(c, "SELECT node FROM cluster_upgrade WHERE id=1").scalar()
        if got:
            print(f"{node} may upgrade now. The other instances keep serving.")
            return
        if not wait:
            raise RuntimeError(f"{holder} is upgrading")
        if holder != told:
            print(
                f"Waiting for {holder} to finish its upgrade (one instance at a time)"
            )
            told = holder
        time.sleep(5)


def upgrade_done() -> None:
    node, _ = settings()
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE cluster_upgrade SET node=NULL,until=0 WHERE id=1 AND node=:n",
            n=node,
        )


def code() -> None:
    with db.engine.begin() as c:
        made = cluster_link.create_code(c, "stratumctl")
    events.emit("cluster.code.created", actor="stratumctl")
    print(made["code"])


def remove(node) -> None:
    with db.engine.begin() as c:
        cluster_link.remove(c, node, "stratumctl")
    events.emit("cluster.member.removed", node=node, actor="stratumctl")
    print(f"Removed {node}")


def main():
    events.setup("cluster")
    command = sys.argv[1:]
    try:
        if command == ["--leave"]:
            return leave()
        if command == ["--status"]:
            return status()
        if command == ["--upgrade-turn"]:
            return upgrade_turn()
        if command == ["--upgrade-done"]:
            return upgrade_done()
        if command == ["--code"]:
            return code()
        if len(command) == 2 and command[0] == "--remove":
            return remove(command[1])
        if command == ["--import-identity"]:
            return print(import_identity())
    except (cluster_link.JoinError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    node, address = settings()
    instance = Instance(node, address)
    asyncio.run(instance.run())
    if instance.reason:
        # Stay down instead of restarting in a loop; the reason is in the log.
        time.sleep(60)
        sys.exit(2)


if __name__ == "__main__":
    main()
