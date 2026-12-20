"""Private links between the instances of a Stratum cluster.

Every instance (cluster_node.py) listens on one uncommon port on its private
address, 47613 unless STRATUM_CLUSTER_PORT says otherwise:

* UDP: a signed heartbeat to every other member once a second. It shows on
  Settings > Cluster which instances can hear each other, raises
  ``cluster.peer.lost`` when one goes quiet, and never decides leadership:
  the PostgreSQL lease does (ha.py), so a broken private link cannot cause
  two leaders.
* TCP: joining. An administrator creates a one-time join code (Settings >
  Cluster or ``./stratumctl cluster add``). The new instance sends the code's
  id and a proof made with its secret; the member answers with the shared
  settings (database URL, installation key, connector name and so on)
  encrypted with a key derived from the same secret. Neither the secret nor
  the settings cross the network in the clear, and a code works once.

Heartbeats are HMAC-SHA256 signed with a key derived from STRATUM_KEY, which
every member already shares, carry a boot id and sequence number against
replay, and are dropped when their clock is more than 30 seconds off.
Nothing here carries tenant, site, device or credential data.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import time
from collections import deque

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import db
import events
from db import now, run

LOG = logging.getLogger("stratum.cluster")
PORT = 47613
MAX_MEMBERS = 5
CODE_SECONDS = 3600
BEAT_SECONDS = 1.0
PEER_TIMEOUT = 5.0
SKEW_SECONDS = 30
MAGIC = b"STRH1"
MAX_DATAGRAM = 1200
MAX_REQUEST = 2048
NODE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
# Settings every member must share. A joining instance copies them from the
# member that admits it; it adds only its own name and private address.
SHARED = (
    "DATABASE_URL",
    "STRATUM_KEY",
    "CONNECTOR_HOST",
    "CONNECTOR_ALIASES",
    "CONNECTOR_TUNNEL",
    "MANAGEMENT_CIDRS",
    "STRATUM_PUBLIC_URL",
    "STRATUM_TRUSTED_PROXIES",
    "STRATUM_SITE_POLLS",
    "STRATUM_POLL_CONCURRENCY",
    "STRATUM_ROUTING",
    "STRATUM_THREAT_INTEL",
    "STRATUM_NVD_API_KEY",
    "STRATUM_ALERT_ROUTES",
    "STRATUM_LOG_LEVEL",
    "STRATUM_DB_REPLICAS",
    "STRATUM_DB_LAG_SECONDS",
    "STRATUM_UPDATE_BRANCH",
    "STRATUM_CLUSTER_PORT",
    "STRATUM_PORT",
    "STRATUM_CONNECTOR_PORT",
    "INTERVAL",
    "STRATUM_SAMPLE_DAYS",
)
# Database settings added by the external PostgreSQL support travel too.
SHARED_PREFIXES = ("STRATUM_DB_", "STRATUM_DATABASE_", "DATABASE_")


class JoinError(Exception):
    """A refused join. The message is safe to show the joining operator."""


def port() -> int:
    try:
        value = int(os.getenv("STRATUM_CLUSTER_PORT") or PORT)
    except ValueError:
        return PORT
    return value if 1024 <= value <= 65535 else PORT


def private(address: str) -> str:
    """A private IPv4 address (RFC 1918), canonical. Raises ValueError."""
    ip = ipaddress.IPv4Address(address.strip())
    if not any(
        ip in ipaddress.ip_network(net)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("Use a private address (10.x, 172.16–31.x or 192.168.x)")
    return str(ip)


def node_name(value: str) -> str:
    value = (value or "").strip().lower()
    if not NODE.match(value):
        raise ValueError("Instance names use letters, digits and dashes (max 32)")
    return value


def _derive(secret: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(
        secret
    )


def beat_key() -> bytes:
    return _derive(db.installation_key(), b"stratum cluster heartbeat v1")


# ------------------------------------------------------------------ heartbeat


def pack(key: bytes, body: dict) -> bytes:
    data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    return MAGIC + data + hmac.new(key, MAGIC + data, hashlib.sha256).digest()


def unpack(key: bytes, datagram: bytes) -> dict | None:
    if len(datagram) > MAX_DATAGRAM or not datagram.startswith(MAGIC):
        return None
    signed, mac = datagram[:-32], datagram[-32:]
    if not hmac.compare_digest(hmac.new(key, signed, hashlib.sha256).digest(), mac):
        return None
    try:
        body = json.loads(signed[len(MAGIC) :])
    except ValueError:
        return None
    if not isinstance(body, dict) or not isinstance(body.get("n"), str):
        return None
    if not isinstance(body.get("s"), int) or not isinstance(body.get("t"), int):
        return None
    if abs(body["t"] / 1000 - time.time()) > SKEW_SECONDS:
        return None
    return body


class Link(asyncio.DatagramProtocol):
    """Heartbeats to and from the other members of this cluster."""

    def __init__(self, node: str, key: bytes | None = None):
        self.node = node
        self.key = key or beat_key()
        self.boot = secrets.token_hex(6)
        self.seq = 0
        self.state = {"role": "starting", "ready": False, "release": ""}
        self.members: dict[str, str] = {}  # node -> address, other members only
        self.peers: dict[str, dict] = {}
        self.lost: set[str] = set()
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        body = unpack(self.key, data)
        if not body or body["n"] == self.node:
            return
        name = body["n"]
        # Only members. The signature authenticates the sender; Docker's
        # outbound NAT can show another of the peer host's addresses.
        if name not in self.members:
            return
        last = self.peers.get(name)
        if last and last["boot"] == body.get("b"):
            if body["s"] <= last["seq"]:
                return  # replayed or reordered
        elif last and body["t"] <= last["sent"]:
            return  # an older boot
        self.peers[name] = {
            "boot": body.get("b"),
            "seq": body["s"],
            "sent": body["t"],
            "heard": time.monotonic(),
            "role": str(body.get("r", ""))[:16],
            "ready": body.get("ok") is True,
            "release": str(body.get("v", ""))[:32],
            "leader": str(body.get("l", ""))[:32],
        }

    def error_received(self, exc):  # ICMP unreachable from a stopped peer
        LOG.debug("Heartbeat send failed (%s)", type(exc).__name__)

    def beat(self) -> None:
        if not self.transport:
            return
        self.seq += 1
        datagram = pack(
            self.key,
            {
                "n": self.node,
                "b": self.boot,
                "s": self.seq,
                "t": int(time.time() * 1000),
                "r": self.state["role"],
                "ok": self.state["ready"],
                "v": self.state["release"],
                "l": self.state.get("leader", ""),
            },
        )
        for address in self.members.values():
            try:
                self.transport.sendto(datagram, (address, port()))
            except OSError as exc:
                LOG.debug("Heartbeat not sent (%s)", type(exc).__name__)

    def view(self) -> dict:
        """Seconds since each other member was last heard; None if never."""
        t = time.monotonic()
        result = {}
        for name in self.members:
            peer = self.peers.get(name)
            result[name] = round(t - peer["heard"], 1) if peer else None
        return result

    def changes(self) -> list[tuple[str, str]]:
        """Peers that went quiet or came back since the last call."""
        found = []
        for name, age in self.view().items():
            quiet = age is None or age > PEER_TIMEOUT
            if quiet and name not in self.lost and age is not None:
                self.lost.add(name)
                found.append(("lost", name))
            elif not quiet and name in self.lost:
                self.lost.discard(name)
                found.append(("recovered", name))
        for name in list(self.lost):
            if name not in self.members:
                self.lost.discard(name)
        return found

    def leaders(self) -> set[str]:
        """Who each live member believes holds the lease (for split-view alarms)."""
        t = time.monotonic()
        return {
            p["leader"]
            for p in self.peers.values()
            if p["leader"] and t - p["heard"] <= PEER_TIMEOUT
        }


async def open_link(node: str, bind: str = "0.0.0.0") -> Link:
    loop = asyncio.get_running_loop()
    _, protocol = await loop.create_datagram_endpoint(
        lambda: Link(node), local_addr=(bind, port()), family=socket.AF_INET
    )
    return protocol


# ------------------------------------------------------------------ membership


def lock(c) -> None:
    if c.dialect.name == "postgresql":
        run(c, "SELECT pg_advisory_xact_lock(712342)")


def members(c, include_removed=False) -> list[dict]:
    where = "" if include_removed else " WHERE removed IS NULL"
    return [
        dict(r)
        for r in run(
            c,
            "SELECT node,address,port,joined,removed,actor FROM cluster_members"
            + where
            + " ORDER BY joined,node",
        ).mappings()
    ]


def enroll_self(c, node: str, address: str) -> str:
    """Called by an instance at start. Returns 'member', 'founded' or raises.

    The first instance on an empty cluster founds it. Every other instance
    must have been admitted with a join code first."""
    lock(c)
    row = (
        run(
            c,
            "SELECT address,removed FROM cluster_members WHERE node=:n",
            n=node,
        )
        .mappings()
        .first()
    )
    if row and row["removed"] is None:
        if row["address"] != address:
            raise JoinError(
                f"Instance {node} is registered at {row['address']}, not {address}. "
                "Remove it in Settings > Cluster and join again."
            )
        return "member"
    if row:
        raise JoinError(
            f"Instance {node} was removed from the cluster. Join it again with a new code."
        )
    if run(c, "SELECT 1 FROM cluster_members WHERE removed IS NULL").first():
        raise JoinError(
            "This database already belongs to a cluster. Add this instance with a "
            "join code: ./stratumctl cluster join"
        )
    if run(c, "SELECT 1 FROM cluster_members WHERE address=:a", a=address).first():
        raise JoinError(f"Address {address} belonged to a removed instance")
    run(
        c,
        """INSERT INTO cluster_members(node,address,port,joined,actor)
        VALUES(:n,:a,:p,:t,'founder')""",
        n=node,
        a=address,
        p=port(),
        t=now(),
    )
    return "founded"


def active(c, node: str) -> bool:
    return bool(
        run(
            c,
            "SELECT 1 FROM cluster_members WHERE node=:n AND removed IS NULL",
            n=node,
        ).first()
    )


def remove(c, node: str, actor: str, *, force=False) -> None:
    """Take an instance out of the cluster. A live instance is refused unless it
    is leaving by itself (force): it would keep serving until stopped."""
    lock(c)
    row = (
        run(
            c,
            "SELECT node FROM cluster_members WHERE node=:n AND removed IS NULL",
            n=node,
        )
        .mappings()
        .first()
    )
    if not row:
        raise JoinError("No such instance in the cluster")
    seen = run(c, "SELECT seen FROM ha_nodes WHERE node=:n", n=node).scalar() or 0
    if not force and seen > now() - 30:
        raise JoinError(
            f"Instance {node} is still running. Stop it first, or run "
            "./stratumctl cluster leave on it."
        )
    run(
        c,
        "UPDATE cluster_members SET removed=:t,actor=:a WHERE node=:n",
        t=now(),
        a=actor[:64],
        n=node,
    )
    run(c, "DELETE FROM ha_nodes WHERE node=:n", n=node)


# ------------------------------------------------------------------ join codes


def _code_text(code_id: str, secret: str) -> str:
    raw = code_id + secret
    return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))


def _parse(code: str) -> tuple[str, str]:
    raw = re.sub(r"[\s-]", "", code or "").upper()
    if len(raw) != 32 or any(ch not in ALPHABET for ch in raw):
        raise JoinError("That is not a Stratum join code (8 groups of 4 characters)")
    return raw[:8], raw[8:]


def _random(n: int) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


def create_code(c, actor: str) -> dict:
    """One join code, valid for an hour and once. Only the hash-free secret's
    encrypted form is stored, so any member can answer the join."""
    lock(c)
    count = run(
        c, "SELECT count(*) FROM cluster_members WHERE removed IS NULL"
    ).scalar()
    if not count:
        raise JoinError("This installation is not a cluster yet")
    if count >= MAX_MEMBERS:
        raise JoinError(f"A cluster has at most {MAX_MEMBERS} instances")
    t = now()
    run(c, "DELETE FROM cluster_joins WHERE expires<:t", t=t - 86400)
    code_id, secret = _random(8), _random(24)
    run(
        c,
        """INSERT INTO cluster_joins(id,secret,created,expires,actor)
        VALUES(:i,:s,:t,:x,:a)""",
        i=code_id,
        s=db.vault().encrypt(secret.encode()).decode(),
        t=t,
        x=t + CODE_SECONDS,
        a=actor[:64],
    )
    return {"code": _code_text(code_id, secret), "expires": t + CODE_SECONDS}


def proof(secret: str, code_id: str, node: str, address: str) -> str:
    message = f"join|{code_id}|{node}|{address}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def bundle_key(secret: str) -> bytes:
    return base64.urlsafe_b64encode(
        _derive(secret.encode(), b"stratum cluster join bundle v1")
    )


def shared_settings(environ=None) -> dict:
    environ = os.environ if environ is None else environ
    return {
        k: v
        for k, v in environ.items()
        if (k in SHARED or k.startswith(SHARED_PREFIXES))
        and v
        and "\n" not in v
        and "'" not in v
    }


def redeem(c, request: dict, source: str, environ=None) -> str:
    """Admit an instance. Returns the encrypted settings for it."""
    code_id = request.get("id")
    node = request.get("node")
    address = request.get("address")
    if not all(isinstance(x, str) for x in (code_id, node, address)):
        raise JoinError("Malformed join request")
    try:
        node = node_name(node)
        address = private(address)
    except ValueError as exc:
        raise JoinError(str(exc)) from exc
    if address != source:
        raise JoinError(
            f"The request came from {source}, not {address}. Join over the private "
            "network without NAT, and give this instance's own private address."
        )
    lock(c)
    row = (
        run(
            c,
            "SELECT secret,expires,used FROM cluster_joins WHERE id=:i",
            i=code_id,
        )
        .mappings()
        .first()
    )
    if not row or row["used"] or row["expires"] < now():
        raise JoinError("The join code is unknown, used or expired. Create a new one")
    secret = db.vault().decrypt(row["secret"].encode()).decode()
    if not hmac.compare_digest(
        proof(secret, code_id, node, address), str(request.get("proof", ""))
    ):
        raise JoinError("The join code is not valid")
    current = members(c)
    existing = next((m for m in current if m["node"] == node), None)
    if existing:
        seen = run(c, "SELECT seen FROM ha_nodes WHERE node=:n", n=node).scalar() or 0
        if existing["address"] != address or seen > now() - 30:
            raise JoinError(f"An instance named {node} is already in the cluster")
    elif len(current) >= MAX_MEMBERS:
        raise JoinError(f"A cluster has at most {MAX_MEMBERS} instances")
    if any(m["address"] == address and m["node"] != node for m in current):
        raise JoinError(f"Address {address} is used by another instance")
    run(
        c,
        "UPDATE cluster_joins SET used=:t,used_by=:n WHERE id=:i",
        t=now(),
        n=node,
        i=code_id,
    )
    run(c, "DELETE FROM cluster_members WHERE node=:n", n=node)
    run(
        c,
        """INSERT INTO cluster_members(node,address,port,joined,actor)
        VALUES(:n,:a,:p,:t,:by)""",
        n=node,
        a=address,
        p=port(),
        t=now(),
        by=f"code {code_id}",
    )
    settings = shared_settings(environ)
    payload = json.dumps(
        {"settings": settings, "members": [m["address"] for m in current]}
    )
    return Fernet(bundle_key(secret)).encrypt(payload.encode()).decode()


class Doorway:
    """The TCP side of the cluster port: join requests, rate limited."""

    def __init__(self, engine=None):
        self.engine = engine or db.engine
        self.recent: dict[str, deque] = {}

    def limited(self, source: str) -> bool:
        t = time.monotonic()
        seen = self.recent.setdefault(source, deque())
        while seen and t - seen[0] > 300:
            seen.popleft()
        if len(self.recent) > 1000:
            self.recent = {source: seen}
        seen.append(t)
        return len(seen) > 10

    def admit(self, request: dict, source: str) -> str:
        with self.engine.begin() as c:
            return redeem(c, request, source)

    async def handle(self, reader, writer):
        source = (writer.get_extra_info("peername") or ("",))[0]
        try:
            line = await asyncio.wait_for(reader.readline(), 5)
            if self.limited(source):
                raise JoinError("Too many join attempts. Wait five minutes")
            if not line or len(line) > MAX_REQUEST:
                raise JoinError("Malformed join request")
            request = json.loads(line)
            if not isinstance(request, dict) or request.get("op") != "join":
                raise JoinError("Malformed join request")
            sealed = await asyncio.to_thread(self.admit, request, source)
            answer = {"ok": True, "bundle": sealed}
            events.emit(
                "cluster.member.joined",
                node=request.get("node"),
                address=request.get("address"),
            )
        except (JoinError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, JoinError) else "Malformed request"
            events.emit("cluster.join.refused", reason=reason, source=source)
            answer = {"ok": False, "error": reason}
        except (TimeoutError, OSError):
            writer.close()
            return
        except Exception as exc:  # noqa: BLE001 - never leak internals to a peer
            LOG.warning("Join failed (%s)", type(exc).__name__)
            answer = {
                "ok": False,
                "error": "This instance could not answer. Try another",
            }
        try:
            writer.write(json.dumps(answer).encode() + b"\n")
            await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()


async def open_doorway(bind: str = "0.0.0.0", engine=None):
    doorway = Doorway(engine)
    return await asyncio.start_server(doorway.handle, bind, port(), limit=MAX_REQUEST)


# ------------------------------------------------------------------ joining side


def join(member: str, code: str, node: str, address: str, timeout=10.0) -> dict:
    """Ask an existing member to admit this instance. Returns its settings."""
    code_id, secret = _parse(code)
    node = node_name(node)
    address = private(address)
    member = private(member)
    request = {
        "op": "join",
        "id": code_id,
        "node": node,
        "address": address,
        "proof": proof(secret, code_id, node, address),
    }
    try:
        with socket.create_connection(
            (member, port()), timeout=timeout, source_address=(address, 0)
        ) as s:
            s.sendall(json.dumps(request).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n") and len(data) < 1 << 20:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    except OSError as exc:
        raise JoinError(
            f"Cannot reach {member} on TCP {port()}. Check that Stratum runs there "
            "and that the firewall allows the cluster port between instances."
        ) from exc
    try:
        answer = json.loads(data)
    except ValueError as exc:
        raise JoinError(f"{member} did not answer as a Stratum instance") from exc
    if not answer.get("ok"):
        raise JoinError(str(answer.get("error") or "The join was refused"))
    try:
        payload = json.loads(Fernet(bundle_key(secret)).decrypt(answer["bundle"]))
    except (InvalidToken, KeyError, TypeError, ValueError) as exc:
        raise JoinError("The answer could not be decrypted with this code") from exc
    settings = payload.get("settings") or {}
    for name in ("DATABASE_URL", "STRATUM_KEY", "CONNECTOR_HOST"):
        if not settings.get(name):
            raise JoinError(f"The member did not send {name}")
    return settings


def env_text(settings: dict, node: str, address: str) -> str:
    """The joining instance's .env. Values are single-quoted for Compose."""
    lines = [
        "# Stratum cluster instance, written by ./stratumctl cluster join.",
        "# Keep this file private. It holds the database URL and STRATUM_KEY.",
        "COMPOSE_FILE=compose.cluster.yaml",
        "COMPOSE_PROJECT_NAME=stratum-cluster",
        f"STRATUM_HA_NODE={node}",
        f"HA_BIND={address}",
    ]
    for name in sorted(settings):
        if name in ("STRATUM_HA_NODE", "HA_BIND", "COMPOSE_FILE"):
            continue
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", name):
            continue
        value = settings[name]
        if not isinstance(value, str) or "'" in value or "\n" in value:
            continue
        lines.append(f"{name}='{value}'")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Join a Stratum cluster")
    sub = parser.add_subparsers(dest="command", required=True)
    j = sub.add_parser("join")
    j.add_argument("--member", required=True)
    j.add_argument("--node", required=True)
    j.add_argument("--address", required=True)
    j.add_argument(
        "--code-stdin", action="store_true", help="Read the join code from stdin"
    )
    j.add_argument("--code", default="")
    args = parser.parse_args(argv)
    code = sys.stdin.readline().strip() if args.code_stdin else args.code
    try:
        settings = join(args.member, code, args.node, args.address)
    except (JoinError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(env_text(settings, node_name(args.node), private(args.address)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
