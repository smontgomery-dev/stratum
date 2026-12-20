"""Remote console for switches at connector sites.

The Stratum server cannot reach a switch behind a site connector, so the connector
does the SSH and the server relays the terminal:

1. The API queues a request in ``console_relays`` (migration 046): ``key`` reads
   the switch's SSH host key for the administrator to confirm, ``session`` opens a
   terminal. The request (address, login, pinned host key, a one-time token) is
   encrypted with the Stratum key.
2. The site's connector receives it in its next exchange with the hub
   (``claim``), at most one at a time, only for an address inside its site's
   management networks.
3. ``key``: the connector reports the key line in a later exchange (``accept``).
   ``session``: the connector opens a second, authenticated connection to the hub
   and says ``console:<id>:<token>``. The hub checks that the connector holding
   that certificate claimed the request, and the token is used once (``verify``).
4. The browser's terminal WebSocket in the API waits for that connection
   (``expect``) and relays JSON frames: ``{"data"}``, ``{"resize"}``, ``{"ready"}``.
   Through Cloudflare Tunnel the connector's connection arrives in the API process
   itself (``arrive``). With a direct hub, the hub forwards it to the API over the
   internal network (``forward``), presenting the token.

The connector verifies the switch's SSH key against the pinned line before it
sends the login. No terminal contents are stored or logged.
"""

import asyncio
import hashlib
import json
import os
import secrets

import db
from db import now, run

LIFETIME = 20
# Set by api.py: connector connections that arrive in this process are relayed here.
LOCAL = False
_waiting: dict[str, asyncio.Future] = {}


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def request(c, tenant, site, kind, payload):
    """Queue work for the site's connector. Returns (id, token)."""
    rid = secrets.token_hex(12)
    token = secrets.token_urlsafe(32)
    t = now()
    run(c, "DELETE FROM console_relays WHERE expires<=:t", t=t)
    sealed = db.vault().encrypt(json.dumps({**payload, "token": token}).encode())
    run(
        c,
        """INSERT INTO console_relays(id,tenant,site,kind,request,token_hash,expires,origin)
        VALUES(:i,:tenant,:site,:k,:r,:h,:x,:o)""",
        i=rid,
        tenant=tenant,
        site=site,
        k=kind,
        r=sealed.decode(),
        h=digest(token),
        x=t + LIFETIME,
        # In a cluster the browser's terminal waits in this instance's API, and
        # the connector may reach the hub on any instance (cluster_node.py).
        o=os.getenv("STRATUM_HA_NODE") or None,
    )
    return rid, token


def claim(c, remote, allowed):
    """At most one console request for this connector's site."""
    row = (
        run(
            c,
            """SELECT id,kind,request FROM console_relays WHERE tenant=:tenant AND site=:site
            AND claimed_by IS NULL AND expires>:t ORDER BY expires LIMIT 1""",
            tenant=remote["tenant"],
            site=remote["site"],
            t=now(),
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    if not run(
        c,
        "UPDATE console_relays SET claimed_by=:r WHERE id=:i AND claimed_by IS NULL",
        r=remote["id"],
        i=row["id"],
    ).rowcount:
        return None
    payload = json.loads(db.vault().decrypt(row["request"].encode()))
    if not allowed(remote, payload.get("address", "")):
        run(
            c,
            "UPDATE console_relays SET result=:r WHERE id=:i",
            r=json.dumps({"error": "outside"}),
            i=row["id"],
        )
        return None
    job = {
        "id": row["id"],
        "kind": row["kind"],
        "address": payload["address"],
        # Whether the console may fall back to older SSH algorithms (drivers.py).
        "legacy": payload.get("legacy", True) is not False,
    }
    if row["kind"] == "session":
        job.update(
            username=payload["username"],
            password=payload["password"],
            host_key=payload["host_key"],
            token=payload["token"],
        )
        if isinstance(payload.get("limit"), int):
            # How long the session may stay open (gateway.time_limit).
            job["limit"] = payload["limit"]
    return job


def accept(c, remote, report):
    """A host key the connector read: {"id", "key"} or {"id", "error"}."""
    if not isinstance(report, dict) or not isinstance(report.get("id"), str):
        return
    key = report.get("key")
    result = (
        {"key": key[:16384]}
        if isinstance(key, str) and key
        else {"error": "unreadable"}
    )
    run(
        c,
        """UPDATE console_relays SET result=:r WHERE id=:i AND claimed_by=:by
        AND kind='key' AND result IS NULL""",
        r=json.dumps(result),
        i=report["id"],
        by=remote["id"],
    )


async def wait_result(rid, timeout=LIFETIME):
    """The connector's answer to a key request, or None after the timeout."""
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        with db.engine.connect() as c:
            row = run(
                c, "SELECT result,claimed_by FROM console_relays WHERE id=:i", i=rid
            ).first()
        if row and row.result:
            return json.loads(row.result)
        await asyncio.sleep(0.4)
    return None


def connector(c, certificate):
    """The paired, unrevoked connector holding this certificate fingerprint."""
    row = (
        run(
            c,
            """SELECT id,tenant,site FROM site_connectors WHERE certificate=:f
            AND revoked IS NULL""",
            f=certificate,
        )
        .mappings()
        .first()
    )
    if not row:
        raise PermissionError()
    return dict(row)


def verify(c, rid, token, remote_id=None, consume=True):
    """A session request this connector claimed, with its one-time token."""
    if not (isinstance(rid, str) and isinstance(token, str) and len(token) < 128):
        raise PermissionError()
    row = run(
        c,
        """SELECT claimed_by FROM console_relays WHERE id=:i AND kind='session'
        AND token_hash=:h AND claimed_by IS NOT NULL""",
        i=rid,
        h=digest(token),
    ).first()
    if not row or (remote_id is not None and row.claimed_by != remote_id):
        raise PermissionError()
    if consume:
        run(c, "UPDATE console_relays SET token_hash=NULL WHERE id=:i", i=rid)


# ------------------------------------------------------------- API process side


def expect(rid):
    future = asyncio.get_running_loop().create_future()
    _waiting[rid] = future
    return future


def forget(rid):
    future = _waiting.pop(rid, None)
    if future and not future.done():
        future.cancel()


async def arrive(rid, link):
    """Hand the connector's connection to the waiting browser terminal and keep it
    open until that terminal ends."""
    future = _waiting.pop(rid, None)
    if future is None or future.done():
        raise PermissionError()
    finished = asyncio.Event()
    future.set_result((link, finished))
    await finished.wait()


def elsewhere(rid):
    """True when another API process waits for this relay: another cluster
    instance's, or this instance's console when this is its connector port."""
    if os.getenv("STRATUM_LISTENER") == "connector":
        return True
    with db.engine.connect() as c:
        origin = run(c, "SELECT origin FROM console_relays WHERE id=:i", i=rid).scalar()
    return bool(origin) and origin != os.getenv("STRATUM_HA_NODE")


def api_base(rid):
    """The API that waits for this relay: this host's own, or in a cluster the
    instance whose API queued the request, over the cluster's private network."""
    local = os.getenv("STRATUM_API_URL", "http://api:8000").rstrip("/")
    with db.engine.connect() as c:
        origin = run(c, "SELECT origin FROM console_relays WHERE id=:i", i=rid).scalar()
        if not origin or origin == os.getenv("STRATUM_HA_NODE"):
            return local
        address = run(
            c,
            "SELECT address FROM cluster_members WHERE node=:n AND removed IS NULL",
            n=origin,
        ).scalar()
    if not address:
        raise PermissionError()
    return f"http://{address}:{os.getenv('STRATUM_PORT') or '8000'}"


async def forward(rid, token, link):
    """Hub process: pass the connector's connection to the API that waits for it."""
    from websockets.asyncio.client import connect

    base = await asyncio.to_thread(api_base, rid)
    url = base.replace("http", "ws", 1) + f"/stratum/console-relay/{rid}"
    async with connect(
        url,
        additional_headers={"X-Stratum-Relay": token},
        proxy=None,
        compression=None,
        open_timeout=8,
        close_timeout=3,
    ) as api:

        async def up():
            while True:
                await api.send(await link.recv())

        async def down():
            async for frame in api:
                await link.send(frame)

        tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


class RemoteProcess:
    """The parts of an asyncssh process that gateway.Live uses, over the relay."""

    def __init__(self, link):
        self.link = link
        self.stdin = self
        self.stdout = self
        self._buffer = []
        self._sends = set()

    def change_terminal_size(self, cols, rows):
        task = asyncio.ensure_future(
            self.link.send(json.dumps({"resize": [cols, rows]}))
        )
        self._sends.add(task)
        task.add_done_callback(self._sends.discard)

    def write(self, data):
        self._buffer.append(data)

    async def drain(self):
        data, self._buffer = "".join(self._buffer), []
        if data:
            await self.link.send(json.dumps({"data": data}))

    async def read(self, _size):
        while True:
            try:
                frame = json.loads(await self.link.recv())
            except (ValueError, TypeError):
                return ""
            if not isinstance(frame, dict) or frame.get("closed"):
                return ""
            data = frame.get("data")
            if isinstance(data, str):
                return data[:65536]
