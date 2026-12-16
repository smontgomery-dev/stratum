"""Optional mTLS listener beside the API. The database and vault stay here."""

import asyncio
import hashlib
import json
import logging
import os
import secrets
import ssl
from pathlib import Path

from fastapi import HTTPException
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

import backups
import connection_checks as checks
import connector_address
import connector_release
import connector_updates
import connectors
import db
import discovery_scans
import guard_remote
import poll
import remote_results
from connector_link import MAX_RESULT, PATH, WIRE_LOG, tls
from db import now, run
from drivers import permitted


def allowed(remote, address):
    return (
        permitted(address)
        and permitted(address, remote["networks"])
        and permitted(address, remote["parent"])
    )


def claim_poll(c, remote):
    row = (
        run(
            c,
            """UPDATE devices SET lease=:lease,until_at=:until,remote_owner=:owner
        WHERE id=(SELECT id FROM devices WHERE tenant=:t AND site=:s AND collector=:pool
             AND due<=:now AND until_at<=:now ORDER BY due,id LIMIT 1)
        AND tenant=:t AND site=:s AND collector=:pool AND until_at<=:now AND due<=:now
        AND NOT EXISTS (SELECT 1 FROM devices WHERE remote_owner=:owner AND until_at>:now)
        RETURNING id,address,secret,lease,platform""",
            t=remote["tenant"],
            s=remote["site"],
            pool=remote["collector"],
            owner=remote["id"],
            lease=secrets.token_hex(32),
            until=now() + 60,
            now=now(),
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    if not allowed(remote, row["address"]):
        poll.record(
            row, {"status": "error", "reason": "Outside permitted ranges"}, connection=c
        )
        return None
    username, password = json.loads(db.vault().decrypt(row["secret"].encode()))
    return {
        "id": row["lease"],
        "platform": row["platform"],
        "address": row["address"],
        "username": username,
        "password": password,
        "backup": backups.due(c, row["id"]),
        "routing": os.getenv("STRATUM_ROUTING") == "1",
    }


def claim_check(c, remote):
    row = checks.claim(c, remote)
    if not row:
        return None
    try:
        data = checks.unpack(row, c, remote)
        if not allowed(remote, data["address"]):
            raise PermissionError()
    except (HTTPException, PermissionError):
        run(
            c,
            "UPDATE connection_checks SET result=:r WHERE id=:id",
            id=row["id"],
            r=json.dumps(
                {
                    "status": "error",
                    "reason": "Site or access changed. Review the site and address.",
                }
            ),
        )
        return None
    # Never forward the Stratum account, session, tenant or vault key.
    return {
        "id": row["id"],
        "platform": data["platform"],
        "address": data["address"],
        "username": data["username"],
        "password": data["password"],
    }


def claim_scan(c, remote):
    return discovery_scans.claim(c, remote)


def accept(c, remote, kind, report):
    if kind == "scan":
        discovery_scans.accept(c, remote, report, allowed)
        return
    token = report["id"]
    if not isinstance(token, str) or len(token) > 64:
        raise ValueError()
    scope = {
        "t": remote["tenant"],
        "s": remote["site"],
        "owner": remote["id"],
        "token": token,
        "now": now(),
    }
    if kind == "check":
        identity = remote_results.Identity.model_validate(report["result"])
        run(
            c,
            """UPDATE connection_checks SET result=:r WHERE id=:token AND remote_owner=:owner
                AND tenant=:t AND site=:s AND expires>:now AND result IS NULL""",
            r=identity.model_dump_json(exclude_unset=True),
            **scope,
        )
        return
    device = (
        run(
            c,
            """SELECT id,lease,address,platform FROM devices WHERE lease=:token AND remote_owner=:owner
        AND tenant=:t AND site=:s AND until_at>:now""",
            **scope,
        )
        .mappings()
        .first()
    )
    if device and allowed(remote, device["address"]):
        payload = dict(report["result"])
        config = payload.pop("_config", None)
        result = remote_results.normalize(
            payload,
            device["platform"],
            routing_enabled=os.getenv("STRATUM_ROUTING") == "1",
        )
        if backups.due(c, device["id"]):
            result["_config"] = config
            device = dict(device, backup=True)
        poll.record(device, result, connection=c)
        connectors.delivered(c, remote["id"])


def exchange(identity, message):
    # Each response acknowledges only after commit. Replayed leases cannot write twice.
    with db.engine.begin() as c:
        remote = connectors.heartbeat(c, identity)
        info = connector_updates.record(c, remote, message.get("version"))
        remote["session"] = identity["session"]
        guarded = guard_remote.heartbeat(c, remote, message, info)
        update = None if guarded else connector_updates.offer(c, remote, info)
        # A standby still delivers results for leases it already holds, but claims
        # nothing new until the preferred connector is gone. A connector that is
        # about to restart on an update also claims nothing new.
        standby = remote["role"] == "standby" or bool(update) or message.get("hold")
        jobs = {}
        if guarded:
            job = guard_remote.dispatch(c, remote, message, info)
            if job:
                jobs["guard"] = job
            elif message.get("guard") == "busy" and guard_remote.renew(
                c, remote, message
            ):
                jobs["guard_lease"] = message["guard_ticket"]
        for kind, claim in (
            ("check", claim_check),
            ("poll", claim_poll),
            ("scan", claim_scan),
        ):
            # Site services older than discovery scans send no scan slot.
            slot = message[kind] if kind != "scan" else message.get(kind, "busy")
            if slot == "busy":
                continue
            if slot is not None:
                accept(c, remote, kind, slot)
            job = None if standby else claim(c, remote)
            if job:
                jobs[kind] = job
        # Switch setup aims syslog and SNMP at this address on the site network.
        connector_address.record(c, remote, message)
        if remote["role"] != "shared":
            # Older site services ignore this key and keep working.
            jobs["role"] = remote["role"]
        if update:
            jobs["update"] = update
        return jobs


async def handle(ws):
    identity = None
    try:
        if ws.request.path != PATH:
            raise PermissionError()
        peer = ws.transport.get_extra_info("ssl_object")
        fingerprint = hashlib.sha256(peer.getpeercert(binary_form=True)).hexdigest()
        expires = ssl.cert_time_to_seconds(peer.getpeercert()["notAfter"])
        hello = await asyncio.wait_for(ws.recv(), 5)
        if not isinstance(hello, str) or len(hello) > 128:
            raise PermissionError()
        if hello == "probe":
            # Mutual TLS already succeeded. No registration, lease or metadata.
            await ws.send("ready")
            return
        identity = await asyncio.to_thread(
            connectors.authenticate,
            fingerprint,
            hello if hello != "resume" else "",
            int(expires),
        )
        await ws.send("paired")
        while now() < expires:
            data = await asyncio.wait_for(ws.recv(), 12)
            jobs = await asyncio.to_thread(exchange, identity, json.loads(data))
            await ws.send(json.dumps(jobs))
            del jobs, data
            await asyncio.sleep(0.15)
    except (PermissionError, ValueError, TypeError, KeyError, IndexError):
        await ws.close(1008, "Registration or report rejected")
    except (ConnectionClosed, TimeoutError):
        pass
    except Exception:  # noqa: BLE001 - never log frame contents, database parameters or vendor errors
        logging.getLogger(__name__).warning(
            "Connector exchange failed. Check the hub and database."
        )
        await ws.close(1011, "Hub unavailable")
    finally:
        if identity:
            await asyncio.to_thread(connectors.disconnect, identity)


def listener(host, port, folder):
    return serve(
        handle,
        host,
        port,
        ssl=tls(folder, server=True),
        origins=[None],
        compression=None,
        max_size=MAX_RESULT,
        max_queue=2,
        open_timeout=7,
        close_timeout=3,
        logger=WIRE_LOG,
    )


def record_certificate(folder):
    """Store the hub's own server certificate expiry so the console can warn."""
    from cryptography import x509

    leaf = x509.load_pem_x509_certificate((Path(folder) / "cert.pem").read_bytes())
    expires = int(leaf.not_valid_after_utc.timestamp())
    with db.engine.begin() as c:
        run(c, "DELETE FROM hub_status WHERE name='hub'")
        run(
            c,
            "INSERT INTO hub_status(name,certificate_expires,updated) VALUES('hub',:x,:t)",
            x=expires,
            t=now(),
        )
    return expires


async def main():
    db.init()
    folder = os.getenv("CONNECTOR_TLS", "connector-secrets/hub")
    record_certificate(folder)
    if connector_release.enabled():
        connector_release.signing_key()  # create or load it before sites connect
    async with listener(
        os.getenv("HUB_BIND", "0.0.0.0"),
        int(os.getenv("HUB_PORT", "8443")),
        folder,
    ) as hub:
        await hub.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
