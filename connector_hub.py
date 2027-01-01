"""Optional mTLS listener beside the API. The database and vault stay here."""

import asyncio
import hashlib
import json
import logging
import os
import secrets
import ssl
from contextlib import suppress
from pathlib import Path

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.exc import DataError, IntegrityError
from websockets.asyncio.server import serve
from websockets.datastructures import Headers
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Response

import backups
import box_security
import config_save
import connection_checks as checks
import connector_address
import connector_health
import connector_pki
import connector_release
import connector_self
import connector_stock
import connector_updates
import connector_web
import connectors
import console_relay
import db
import decoys
import decrypted
import device_tests
import discovery_scans
import dns_blocking
import drivers
import events
import firewall_feeds
import firewall_logs
import flare_unifi
import flow_analysis
import guard_remote
import hub_traffic
import intrusion
import lan_box
import listeners
import outer_release
import packet_captures
import pings
import poll
import port_config
import radius_auth
import reboots
import receiver_ports
import remote_results
import routing
import sealed
import service_accounts
import site_install
import site_relay
import site_scans
import site_trust
import software_updates
import speedtests
import synthetics
import syslog_intake
import tenancy
import unifi_actions
import wan_quality
from connector_link import (
    MAX_RESULT,
    PATH,
    RELAY,
    WIRE_LOG,
    HubIdentity,
    fetch_certificate,
    file_proof,
    tls,
    tunnel_server,
)
from db import now, run
from drivers import permitted


def allowed(remote, address):
    return permitted(address, tenancy.reach(remote["networks"], remote["parent"]))


# Matches connector.LONG_POLL.
LONG_POLL = 150


def claim_poll(c, remote, capacity=1):
    # heartbeat holds this connector's row lock for the entire exchange.
    lock = " FOR UPDATE SKIP LOCKED" if c.dialect.name == "postgresql" else ""
    row = (
        run(
            c,
            f"""UPDATE devices SET lease=:lease,until_at=:until,remote_owner=:owner
        WHERE id=(SELECT id FROM devices WHERE tenant=:t AND site=:s AND collector=:pool
             AND due<=:now AND until_at<=:now AND offline_at IS NULL AND platform<>'meraki'
             AND NOT (platform='unifi' AND address LIKE '%/%') ORDER BY due,id LIMIT 1{lock})
        AND tenant=:t AND site=:s AND collector=:pool AND until_at<=:now AND due<=:now AND offline_at IS NULL
        AND (SELECT count(*) FROM devices WHERE remote_owner=:owner AND until_at>:now)<:capacity
        RETURNING id,address,secret,lease,platform""",
            t=remote["tenant"],
            s=remote["site"],
            pool=remote["collector"],
            owner=remote["id"],
            capacity=capacity,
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
    clock = reboots.clock_job(c, row["id"])
    order = reboots.claim(c, row["id"])
    backup = backups.claim(c, row["id"])
    listed = flare_unifi.claim(c, row["id"], row["platform"])
    if clock or order or backup or listed:
        # Room for the backup, clock read, a save and the restart after the poll itself.
        run(
            c,
            "UPDATE devices SET until_at=:u WHERE id=:i",
            u=now() + LONG_POLL,
            i=row["id"],
        )
    return {
        "id": row["lease"],
        "platform": row["platform"],
        "address": row["address"],
        "username": username,
        "password": password,
        "backup": backup,
        "save": config_save.claim(c, row["id"]),
        # A port read or change (port_config.py); older connectors ignore it and the
        # request is reported as needing a connector update.
        "port": port_config.claim(c, row["id"], row["platform"]),
        "routing": routing.enabled(),
        # The confirmed SSH host key for routing reads; older connectors ignore it.
        "host_key": drivers.ssh_key_line(routing.host_key(c, row["id"])),
        # A device clock check and a scheduled restart; older connectors ignore both and
        # the restart is reported as needing a connector update.
        "clock": clock,
        "restart": order,
        # The addresses for the list of Stratum Flare on a UniFi gateway.
        "flare": listed,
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
        "task": data.get("task"),
    }


def claim_scan(c, remote):
    return discovery_scans.claim(c, remote)


def claim_port(c, remote):
    """A port read or change for this site, run at once instead of on a poll."""
    row = port_config.next_job(c, remote["collector"], remote)
    if not row:
        return None
    if not allowed(remote, row["address"]):
        port_config.finish(c, row["id"], {"code": "outside", "config": None})
        return None
    username, password = json.loads(db.vault().decrypt(row["secret"].encode()))
    return {
        "id": row["port"]["id"],
        "platform": row["platform"],
        "address": row["address"],
        "username": username,
        "password": password,
        "port": row["port"],
    }


def accept_port(c, remote, report):
    """Only a job this site was given, and only a code and normalized settings
    (port_config.record validates the outcome)."""
    token = report["id"]
    if not isinstance(token, str) or len(token) > 64:
        raise ValueError()
    uid = run(
        c,
        """SELECT j.device FROM port_jobs j JOIN devices d ON d.id=j.device
        WHERE j.id=:id AND j.state='sending' AND d.tenant=:t AND d.site=:s""",
        id=token,
        t=remote["tenant"],
        s=remote["site"],
    ).scalar()
    if uid:
        outcome = report.get("result")
        port_config.finish(c, uid, outcome if isinstance(outcome, dict) else {})


def claim_test(c, remote):
    """A real device test for this site (device_tests.py)."""
    job = device_tests.next_job(c, remote["collector"], remote)
    if job and not allowed(remote, job["address"]):
        device_tests.finish(c, job["id"], {"code": "outside"}, owner=remote["id"])
        return None
    return job


def claim_capture(c, remote):
    """A packet capture on a switch at this site."""
    job = packet_captures.next_port(c, remote["collector"], remote)
    if job and not allowed(remote, job["address"]):
        packet_captures.finish(c, job["id"], {"code": "outside"}, owner=remote["id"])
        return None
    return job


def ran_from(remote):
    return {"connector": remote["name"], "address": remote.get("lan_address")}


def accept(c, remote, kind, report):
    if kind == "capture":
        if not isinstance(report["id"], str) or len(report["id"]) > 64:
            raise ValueError()
        # Only the connector that was given the capture; the file is read in full first.
        packet_captures.finish(
            c, report["id"], report.get("result"), owner=remote["id"]
        )
        return
    if kind == "test":
        if not isinstance(report["id"], str) or len(report["id"]) > 64:
            raise ValueError()
        # Only the connector that was given the test, and only a report in its shape.
        device_tests.finish(c, report["id"], report.get("result"), owner=remote["id"])
        return
    if kind == "port":
        accept_port(c, remote, report)
        return
    if kind == "action":
        unifi_actions.accept_remote(c, remote, report)
        return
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
        identity = remote_results.Check.model_validate(report["result"])
        run(
            c,
            """UPDATE connection_checks SET result=:r WHERE id=:token AND remote_owner=:owner
                AND tenant=:t AND site=:s AND expires>:now AND result IS NULL""",
            r=json.dumps(
                identity.model_dump(mode="json", exclude_unset=True)
                | {"polled_from": ran_from(remote)}
            ),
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
        config_error = payload.pop("_config_error", None)
        saved = payload.pop("_save", None)
        port_outcome = payload.pop("_port", None)
        clock = payload.pop("_clock", None)
        restarted = payload.pop("_restart", None)
        listed = payload.pop("_flare", None)
        try:
            result = remote_results.normalize(
                payload,
                device["platform"],
                routing_enabled=routing.enabled(),
            )
        except ValidationError as exc:
            # Drop this one result, not the session: rejecting the session
            # would also drop the connector update that brings the site's
            # code in line with the hub, and the site would retry forever.
            events.emit(
                "connector.result.rejected",
                device=device["id"],
                platform=device["platform"],
                **rejected(exc),
            )
            return
        if backups.asked(c, device["id"]):
            # Only when this poll was told to read it: a backup that became due since
            # is read by the next poll.
            result["_config"] = config
            result["_config_error"] = config_error
            device = dict(device, backup=True)
        if config_save.sending(c, device["id"]):
            # Only a fixed outcome code is accepted; older connectors send none.
            result["_save"] = saved if isinstance(saved, str) else None
            device = dict(device, save=True)
        if port_config.rides(c, device["id"]):
            # Validated again in port_config.record: a code and normalized settings.
            result["_port"] = port_outcome if isinstance(port_outcome, dict) else None
            device = dict(device, port=True)
        if reboots.clock_pending(c, device["id"]):
            result["_clock"] = clock if isinstance(clock, dict) else None
            device = dict(device, clock=True)
        if reboots.sending(c, device["id"]):
            result["_restart"] = restarted if isinstance(restarted, dict) else None
            device = dict(device, restart=True)
        if flare_unifi.asked(c, device["id"]):
            result["_flare"] = listed
            device = dict(device, flare=True)
        if poll.lacking(device["platform"], result):
            # Two connectors can share a site: say which one got no answer.
            result["polled_from"] = ran_from(remote)
        poll.record(device, result, connection=c)
        connectors.delivered(c, remote["id"])


def work(uid, message):
    """One step of the work this server does itself at a connector's site, over that
    connector's relay link (site_relay.py): take in results, hand out new jobs.

    The jobs hold device passwords. They stay in this process and are never sent."""
    with db.engine.begin() as c:
        remote = connectors.relay_heartbeat(c, uid)
        jobs = {}
        # A standby still delivers results for leases it already holds, but claims
        # nothing new until the preferred connector is gone. Neither does one whose
        # connector is about to restart or leave.
        idle = (
            remote["role"] == "standby"
            or bool(message.get("hold"))
            or bool(remote["uninstall_requested"])
        )
        for kind, claim in (
            ("check", claim_check),
            ("poll", claim_poll),
            ("scan", claim_scan),
            ("action", unifi_actions.claim_remote),
            ("port", claim_port),
            ("test", claim_test),
            ("capture", claim_capture),
        ):
            slot = message.get(kind, "busy")
            # One result and at most one new job per step.
            parallel = kind == "poll" and message.get("poll_ready") is True
            if slot == "busy" and not parallel:
                continue
            if slot is not None and slot != "busy":
                accept(c, remote, kind, slot)
            if idle:
                continue
            if parallel:
                limit = min(4, max(1, int(os.getenv("STRATUM_SITE_POLLS") or 1)))
                job = claim_poll(c, remote, limit)
            else:
                job = claim(c, remote)
            if job:
                jobs[kind] = job
        # Remote console: host keys read at the site, and one new request.
        for report in (message.get("console") or [])[:4]:
            console_relay.accept(c, remote, report)
        if not idle:
            console = console_relay.claim(c, remote, allowed)
            if console:
                jobs["console"] = console
        # Software updates: one long step at a time.
        software = message.get("software") or {}
        software_updates.accept_remote(c, remote, software.get("reports"))
        if not idle and software.get("busy") is False:
            step = software_updates.claim_remote(c, remote)
            if step and allowed(remote, step["address"]):
                jobs["software"] = step
            elif step:
                software_updates.finish(
                    c, step["id"], {"code": "unreachable"}, owner=remote["id"]
                )
        jobs["networks"] = [tenancy.reach(remote["networks"], remote["parent"])]
        jobs["trust"] = site_trust.held(c, remote["tenant"], remote["site"])
        # The site's RADIUS shared secret, to answer accounting and to ask its servers.
        radius = radius_auth.config(c, remote["tenant"], remote["site"])
        if "secret" in radius:
            jobs["radius_site"] = radius
        radius_auth.accept_checks(c, remote, message.get("radius"))
        # What the devices of the site sent and got meanwhile (hub_traffic.py).
        results = sum(
            message.get(kind) not in (None, "busy") for kind in hub_traffic.RESULT_KINDS
        )
        carried = message.get("carried")
        if results or carried:
            carried = carried or {"up": 0, "down": 0, "software": 0}
            hub_traffic.relayed(c, remote, carried, results)
        return jobs


def exchange(identity, message):
    # Each response acknowledges only after commit. Replayed leases cannot write twice.
    with db.engine.begin() as c:
        remote = connectors.heartbeat(c, identity)
        leaving = remote.get("uninstall_requested")
        if leaving and message.get("uninstall") == "done":
            # The connector finished its work and stopped. Its certificate ends here.
            connectors.uninstalled(c, remote)
            return {"uninstalled": True}
        info = connector_updates.record(c, remote, message.get("version"))
        remote["session"] = identity["session"]
        rotation = rotate(c, remote, identity, message)
        guarded = guard_remote.heartbeat(c, remote, message, info)
        update = None if guarded else connector_updates.offer(c, remote, info)
        # The install around the connector's code: one at a time, never together.
        outer = (
            None
            if guarded or update or leaving
            else outer_release.for_connector(c, remote, message.get("outer"))
        )
        # A standby still delivers results for leases it already holds, but claims
        # nothing new until the preferred connector is gone. A connector that is
        # about to restart on an update also claims nothing new.
        stopping = bool(update) or bool(message.get("hold")) or bool(leaving)
        standby = remote["role"] == "standby" or stopping
        jobs = {}
        if guarded:
            job = guard_remote.dispatch(c, remote, message, info)
            if job:
                jobs["guard"] = job
            elif message.get("guard") == "busy" and guard_remote.renew(
                c, remote, message
            ):
                jobs["guard_lease"] = message["guard_ticket"]

        # Nothing that needs a device's password goes to a connector, whatever it asks
        # for or says it can do: work() below runs all of that on this server. What is
        # left is a capture on the connector's own network card. A standby takes its
        # own too: nobody else can.
        #
        # Everything above keeps the connector itself alive: who it is, its version,
        # its certificate and its updates. Everything below is one feature's share
        # of the report. Each share is its own savepoint, so a report that one
        # feature cannot take costs that share only, and never the link or an update.
        def share(name, work, *args):
            return _share(c, remote, name, work, *args)

        def capture_slot():
            slot = message.get("capture", "busy")
            if slot == "busy":
                return None
            if slot is not None:
                accept(c, remote, "capture", slot)
            return None if stopping else packet_captures.next_card(c, remote)

        job = share("capture", capture_slot)
        if job:
            jobs["capture"] = job
        speed = share(
            "speed",
            speedtests.exchange,
            c,
            remote,
            message.get("speed"),
            not standby and not leaving,
        )
        if speed:
            jobs["speed"] = speed
        # A ping test names its connector, so a standby takes its own.
        ping = share(
            "ping", pings.exchange, c, remote, message.get("ping"), not stopping
        )
        if ping:
            jobs["ping"] = ping
        # A security scan names its connector too, or is told to stop.
        sweep = share(
            "site_scan",
            site_scans.exchange,
            c,
            remote,
            message.get("site_scan"),
            not stopping,
        )
        if sweep:
            jobs["site_scan"] = sweep

        def capture_sources():
            if packet_captures.report_sources(
                c, remote, message.get("capture_sources")
            ):
                # A copy of the traffic that a firewall sends there is compared with
                # the detection rules without anybody setting it up.
                intrusion.attach(c, {"t": remote["tenant"], "s": remote["site"]})

        share("capture_sources", capture_sources)
        # Switch setup aims syslog and SNMP at this address on the site network.
        share("lan", connector_address.record, c, remote, message)
        if remote["role"] != "standby":
            share(
                "probe", wan_quality.accept_from_site, c, remote, message.get("probe")
            )
            share(
                "synthetics",
                synthetics.accept_from_site,
                c,
                remote,
                message.get("synthetics"),
            )
        if remote["role"] != "shared":
            # Older site services ignore this key and keep working.
            jobs["role"] = remote["role"]
        if update:
            jobs["update"] = update
        if outer:
            jobs["outer"] = outer
        jobs.update(rotation)
        if "config" in message:
            # Connectors from 2026-12-19 on report the settings they run with.
            config = site_config(c, remote)
            if message["config"] != config["digest"]:
                jobs["config"] = config
        if leaving:
            # Older connectors ignore this key; the console then offers Forget.
            jobs["uninstall"] = True
        # Syslog and SNMP traps received at the site (site_receiver.py).
        jobs.update(_logs(c, remote, message))
        # Its own log, and an order to start again (site_box.py).
        own = share("self", connector_self.accept, c, remote, message.get("self"))
        if own:
            jobs["self"] = own
        # Its page on TCP 447: who signed in there, and who said yes here to a sign-in.
        page = share("web", connector_web.accept_from_site, c, remote, message.get("web"))
        if page:
            jobs["web"] = page
        # The computer it runs on, and logs it kept on disk while this server was away.
        share("box", connector_health.accept, c, remote, message.get("box"))
        if "spool" in message:
            spooled = share(
                "spool",
                connector_health.accept_spooled,
                c,
                remote,
                message["spool"],
                intake_allowed,
            )
            if spooled is not None:
                jobs["spooled"] = spooled
        # NetFlow and sFlow, added up at the site (flow_collector.py).
        share(
            "flows",
            flow_analysis.accept_from_site,
            c,
            remote,
            message.get("flows"),
            intake_allowed,
        )
        # A firewall's decrypted copy of traffic, added up at the site (packet_probe.py).
        share(
            "decrypted", decrypted.accept_from_site, c, remote, message.get("decrypted")
        )
        # What guards the box, and credentials left at the site (site_box.py).
        box = share(
            "box_security", box_security.accept_from_site, c, remote, message.get("box")
        )
        if box:
            jobs["box"] = box
        # What the connector's computer hears on its own network port (lan_watch.py).
        share("watch", lan_box.accept_from_site, c, remote, message.get("watch"))
        # Who touched a fake service there (decoy.py).
        share("decoys", decoys.accept_from_site, c, remote, message.get("decoys"))
        # Which threat lists its firewalls read there (feed_serve.py).
        share("feeds", firewall_feeds.accept_from_site, c, remote, message.get("feeds"))
        # How its DNS does, and which names it blocked for whom (dns_block.py).
        share("dns", dns_blocking.accept_from_site, c, remote, message.get("dns"))
        # What each listener at the site received and refused (site_receiver.Activity).
        share(
            "listeners", listeners.accept_from_site, c, remote, message.get("listeners")
        )
        # RADIUS accounting and server checks (radius_collector.py). The reply holds
        # the port to open, never the shared secret, when the connector runs with others.
        radius = share(
            "radius",
            radius_auth.accept_from_site,
            c,
            remote,
            message.get("radius"),
            intake_allowed,
        )
        if radius is not None:
            jobs["radius"] = radius
        # How much this exchange carried, both ways (hub_traffic.py).
        measured = remote.pop("traffic", None) or hub_traffic.counts(message)
        share("traffic", hub_traffic.record, c, remote, measured, jobs)
        return jobs


# A report that a feature cannot take: wrong in shape or content, or refused by the
# database for what it holds. Sending it again would fail in the same way, so the
# share is dropped and said once. A database that is away or busy is not in this
# list: that fails the whole exchange, and the connector sends everything again.
UNUSABLE = (
    HTTPException,
    PermissionError,
    ValueError,  # pydantic's ValidationError and json errors are ValueErrors
    TypeError,
    LookupError,
    AttributeError,
    ArithmeticError,
    IntegrityError,
    DataError,
)
# When each share of each connector was last reported as dropped.
DROPPED: dict = {}
DROPPED_EVERY = 600


# After this many lines of one batch that cannot be stored, the rest of it goes too.
UNUSABLE_LINES = 20


def _logs(c, remote, message) -> dict:
    """The logs of one exchange. When the batch cannot be stored as a whole, it is
    halved until the lines that cannot be stored stand alone, and only those go.
    A site may send its lines in batches of any size, so storing a batch in parts
    is the same as receiving it in parts."""

    def take(part):
        return _share(
            c,
            remote,
            "syslog",
            syslog_intake.accept_from_site,
            c,
            remote,
            part,
            intake_allowed,
        )

    replies = take(message)
    records = message.get("syslog")
    if replies is not None or not isinstance(records, list) or len(records) < 2:
        return replies or {}
    # Everything but the lines, once: listener status and the DHCP/DNS agents.
    replies = take({k: v for k, v in message.items() if k != "syslog"}) or {}
    total = remote.pop("traffic", None)
    pieces, dropped = [records], 0
    while pieces and dropped < UNUSABLE_LINES:
        piece = pieces.pop()
        if take({"syslog": piece}) is not None:
            total = _add(total, remote.pop("traffic", None))
        elif len(piece) == 1:
            dropped += 1
        else:
            half = len(piece) // 2
            pieces += [piece[half:], piece[:half]]  # the earlier half goes first
    dropped += sum(len(piece) for piece in pieces)
    if total is not None:
        remote["traffic"] = total
    key, t = (remote["id"], "syslog lines"), now()
    if dropped and t - DROPPED.get(key, 0) >= DROPPED_EVERY:
        DROPPED[key] = t
        events.emit(
            "connector.rejected",
            "Log lines from a Stratum Relay could not be stored and were set aside. "
            "The rest of their batch was stored.",
            connector=remote["id"],
            part="syslog",
            lines=dropped,
            of=len(records),
        )
    return replies


def _add(total, more):
    """Two counts of hub_traffic.counts as one."""
    if total is None or more is None:
        return total or more
    types = dict(total.get("types", {}))
    for name, size in more.get("types", {}).items():
        types[name] = types.get(name, 0) + size
    summed = {
        k: total.get(k, 0) + more.get(k, 0) for k in {*total, *more} if k != "types"
    }
    return {**summed, "types": types}


def _share(c, remote, name, work, *args):
    """One feature's share of an exchange, in a savepoint of its own."""
    try:
        with c.begin_nested():
            return work(*args)
    except UNUSABLE as exc:
        key, t = (remote["id"], name), now()
        if t - DROPPED.get(key, 0) >= DROPPED_EVERY:
            if len(DROPPED) > 4096:
                DROPPED.clear()
            DROPPED[key] = t
            # Never values: a report carries device data. See rejected().
            events.emit(
                "connector.rejected",
                "Part of a Stratum Relay's report was not usable and was set aside. "
                "The Stratum Relay stays connected.",
                connector=remote["id"],
                part=name,
                reason=type(exc).__name__,
                **rejected(exc),
            )
            logging.getLogger(__name__).debug("Share %s detail", name, exc_info=True)
        return None


def rotate(c, remote, identity, message):
    """Certificate rotation for this exchange: ask for a request, or sign one."""
    report = message.get("identity")
    if not identity.get("rotate") or not isinstance(report, dict):
        return {}
    if report.get("rotate") != 1:
        return {}
    connectors.report_rotation(c, remote, report)
    request = message.get("renew")
    if isinstance(request, str):
        if len(request) > 8192:
            raise ValueError()
        if remote.get("next_issued") and now() - remote["next_issued"] < 30:
            return {}  # one signature per request
        if not connectors.rotation_due(remote, now()):
            # Only when the hub asked: a copied key must not be able to rotate
            # itself a new certificate at will and lock the real site out.
            return {}
        return {"renewed": connectors.renew(c, remote, request)}
    if connectors.rotation_due(remote, now()):
        return {"rotate": True}
    return {}


def site_config(c, remote):
    """Settings the site applies without a restart. The digest lets a connector
    report what it runs, so the settings travel only when they change."""
    config = {
        "networks": remote["networks"],
        "firewalls": firewall_logs.addresses(c, remote["tenant"], remote["site"]),
        "probe": wan_quality.config(c, remote["tenant"], remote["site"]),
    }
    # What the connector seals captured data to before any of it touches its disk
    # (sealed.py). It names a public key: it opens nothing.
    config["seal"] = sealed.target(remote["id"])
    # Only when someone set a port here, so the connector's own setting stands.
    if ports := receiver_ports.requested(remote):
        config["ports"] = ports
    # Only where flow analysis is on: nothing listens for flow records otherwise.
    if flows := flow_analysis.config(c, remote["tenant"], remote["site"]):
        config["flows"] = flows
    if checks := synthetics.config(c, remote["tenant"], remote["site"]):
        config["synthetics"] = checks
    # Only for the connector whose card the firewall sends its decrypted copy to.
    if copied := decrypted.config(c, remote):
        config["decrypted"] = copied
    config["watch"] = lan_box.config(c, remote)
    # Fake services beside the connector (decoy.py), where they are turned on.
    if baits := decoys.config(c, remote["tenant"], remote["site"], remote["networks"]):
        config["decoys"] = baits
    # Threat lists the site's firewalls read from the connector, by checksum.
    if feeds := firewall_feeds.config(
        c, remote["tenant"], remote["site"], remote["id"]
    ):
        config["feeds"] = feeds
    # DNS without the names on the threat lists. Always said, also when it is off: a
    # connector that hears nothing about it goes on answering, because the site's
    # clients may depend on it.
    config["dns"] = dns_blocking.config(
        c, remote["tenant"], remote["site"], remote["networks"]
    )
    # The relay's own page on TCP 447: whether it is on, and fingerprints of the
    # passwords of its own sign-in. Never a password (connector_web.py).
    config["web"] = connector_web.config(c, remote)
    digest = hashlib.sha256(
        json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {**config, "digest": digest}


def intake_allowed(remote, address):
    try:
        return allowed(remote, address)
    except ValueError:  # not an IPv4 address
        return False


class Replay:
    """A link whose first message was already read."""

    def __init__(self, ws, first):
        self.ws, self.first = ws, first

    async def recv(self):
        if self.first is not None:
            first, self.first = self.first, None
            return first
        return await self.ws.recv()

    async def send(self, data):
        await self.ws.send(data)

    async def close(self, code=1000, reason=""):
        await self.ws.close(code, reason)


async def unproven(ws):
    """A direct connection without a TLS client certificate.

    Either a site that is pairing ("ca"), or a paired site whose key is in a TPM
    or Windows key storage. Such a key cannot be a TLS client certificate, so
    the site proves it inside the same signed channel the tunnel uses; TLS has
    already shown it this hub's certificate."""
    first = await asyncio.wait_for(ws.recv(), 5)
    if first == "ca":
        await ws.send(connector_pki.ca_pem())
        await grant(ws)
        return
    if not isinstance(first, str) or not first.startswith("{"):
        raise PermissionError()
    await channel_session(Replay(ws, first), enrollment=False)


async def grant(ws):
    """Read {code, csr} or {claim, csr} and answer with the issued certificate."""
    data = await asyncio.wait_for(ws.recv(), 15)
    if not isinstance(data, str) or len(data) > 16384:
        raise PermissionError()
    request = json.loads(data)
    if not isinstance(request, dict) or not isinstance(request.get("csr"), str):
        raise PermissionError()
    if request.get("claim") is True:
        # A box that nobody may have entered yet. Nothing is kept about it.
        claimed = await asyncio.to_thread(connector_pki.claim_code, request["csr"])
        granted = await asyncio.to_thread(
            connectors.claim,
            claimed,
            lambda name: connector_pki.sign(request["csr"], name),
        )
        # A box in stock learns its serial number. It has just proved whose it is.
        granted = granted or await asyncio.to_thread(connector_stock.waiting, claimed)
        await ws.send(json.dumps(granted))
        return
    if not isinstance(request.get("code"), str):
        raise PermissionError()
    granted = await asyncio.to_thread(
        connectors.enroll,
        request["code"],
        lambda name: connector_pki.sign(request["csr"], name),
    )
    await ws.send(json.dumps(granted))


def respond(status, body, kind="text/plain; charset=utf-8", extra=None):
    headers = Headers(
        [
            ("Content-Type", kind),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"),
            ("Connection", "close"),
            *(extra or {}).items(),
        ]
    )
    return Response(status, "OK" if status == 200 else "Refused", headers, body)


async def downloads(connection, request):
    """Site install files over the hub's TLS. Anything but the connector path.

    Only a pending pairing code (X-Stratum-Pair) or a paired client certificate
    may download them, except install.sh, which holds public values only and asks
    for the code itself. The site checks the bundle's SHA-256 before using it.
    """
    if request.path == PATH:
        return None
    name = site_install.served(request.path)
    if not name:
        return respond(404, b"Not found\n")
    peer = connection.transport.get_extra_info("ssl_object")
    certificate = peer.getpeercert(binary_form=True) if peer else None
    if not certificate and request.headers.get("X-Stratum-Cert"):
        # A site whose key is in a TPM or Windows key storage signs the request
        # instead of presenting a TLS client certificate, and gets a signed file.
        lowered = {k.lower(): v for k, v in request.headers.raw_items()}
        status, body, kind = await asyncio.to_thread(
            tunnel_download, request.path, lowered
        )
        proof = (
            await asyncio.to_thread(tunnel_proof, request.path, lowered, body)
            if status == 200
            else None
        )
        return respond(status, body, kind, proof)
    code = request.headers.get("X-Stratum-Pair", "")
    allowed = name in site_install.OPEN or await asyncio.to_thread(
        connectors.known if certificate else connectors.waiting,
        hashlib.sha256(certificate).hexdigest() if certificate else code,
    )
    if not allowed:
        return respond(403, b"Create a new install command in Sites, Stratum Relays.\n")
    body, kind = await asyncio.to_thread(site_install.file, name)
    return respond(200, body, kind)


class Closed(Exception):
    """The site went away (any WebSocket implementation)."""


FILE_BLOCK = 1024 * 1024


async def send_file(ws, path, offset, fingerprint):
    sent = 0
    try:
        with path.open("rb") as source:
            source.seek(offset)
            while block := await asyncio.to_thread(source.read, FILE_BLOCK):
                await ws.send(block)
                sent += len(block)
        await ws.send(json.dumps({"done": True}))
    finally:
        try:
            await asyncio.to_thread(hub_traffic.download, fingerprint, sent)
        except Exception:  # counting never breaks a download
            logging.getLogger(__name__).debug("Download not counted", exc_info=True)


async def outer_stream(ws, certificate: bytes, hello: str):
    """Send a file of the signed outer install, from an offset. Which computer may
    install it was decided in the exchange; the file itself is no secret."""
    _, sha, start = hello.split(":", 2)
    offset = int(start) if start.isdecimal() else 0
    fingerprint = hashlib.sha256(certificate).hexdigest()
    allowed = await asyncio.to_thread(connectors.known, fingerprint)
    found = await asyncio.to_thread(outer_release.file, sha) if allowed else None
    if not found or offset > found[1]:
        raise PermissionError()
    path, size = found
    await ws.send(json.dumps({"size": size, "sha256": sha, "offset": offset}))
    await send_file(ws, path, offset, fingerprint)


async def rules_stream(ws, certificate: bytes, hello: str):
    """Send the detection rules (intrusion.py). The site settings name their checksum."""
    await packed_stream(ws, certificate, hello, intrusion.file)


async def packed_stream(ws, certificate: bytes, hello: str, find):
    """Send the one packed file whose checksum the connector asks for."""
    sha = hello.partition(":")[2]
    fingerprint = hashlib.sha256(certificate).hexdigest()
    allowed = await asyncio.to_thread(connectors.known, fingerprint)
    data = await asyncio.to_thread(find, sha) if allowed else None
    if data is None:
        raise PermissionError()
    await ws.send(json.dumps({"size": len(data), "sha256": sha}))
    for start in range(0, len(data), FILE_BLOCK):
        await ws.send(data[start : start + FILE_BLOCK])
    await ws.send(json.dumps({"done": True}))
    await asyncio.to_thread(hub_traffic.download, fingerprint, len(data))


async def relay_stream(ws, certificate: bytes, until: int):
    """The connection over which this server signs in to the site's devices."""
    fingerprint = hashlib.sha256(certificate).hexdigest()

    def check():
        with db.engine.connect() as c:
            return console_relay.connector(c, fingerprint)["id"]

    uid = await asyncio.to_thread(check)
    await ws.send(RELAY)
    await site_relay.serve(uid, ws, work, site_trust.take_over, until - now())


# A session lasts at most this long, then the site reconnects at once. Each
# connection has fresh keys (TLS or the tunnel's X25519), checks the certificate
# and registration again, and picks up a rotated hub certificate.
SESSION_SECONDS = 12 * 3600
# How long a connected site may say nothing before its session ends here. A site
# sends every 1.5 seconds, but it waits up to REPLY_SECONDS (connector.py) for an
# answer and may write logs to disk in between, so a slow moment at either end is
# not a lost link. A path that is really dead ends sooner: neither end answers the
# other's WebSocket pings.
SILENCE_SECONDS = 45


async def converse(ws, certificate: bytes, expires: int, rotate: bool = False):
    """A paired site's session, after its certificate was proven (TLS or tunnel).

    rotate is True when the hub issued the site's certificate itself, so it can
    issue the next one."""
    identity = None
    try:
        hello = await asyncio.wait_for(ws.recv(), 5)
        if not isinstance(hello, str) or len(hello) > 128:
            raise PermissionError()
        # The first use of a rotated certificate makes it the only valid one.
        await asyncio.to_thread(
            connectors.promote, hashlib.sha256(certificate).hexdigest()
        )
        if hello == "probe":
            # Mutual authentication already succeeded. No registration, lease or metadata.
            await ws.send("ready")
            return
        until = min(int(expires), now() + SESSION_SECONDS)
        if hello == RELAY:
            await relay_stream(ws, certificate, until)
            return
        if hello.startswith("outer:"):
            # The install around the connector (outer_release.py).
            await outer_stream(ws, certificate, hello)
            return
        if hello.startswith("rules:"):
            # Detection rules for the engine beside the connector.
            await rules_stream(ws, certificate, hello)
            return
        if hello.startswith("feeds:"):
            # A threat list for the firewalls of the site (firewall_feeds.py).
            await packed_stream(ws, certificate, hello, firewall_feeds.file)
            return
        identity = await asyncio.to_thread(
            connectors.authenticate,
            hashlib.sha256(certificate).hexdigest(),
            hello if hello != "resume" else "",
            int(expires),
        )
        identity["rotate"] = rotate
        await ws.send("paired")
        events.emit(
            "connector.connected",
            connector=identity.get("uid"),
        )
        while now() < until:
            data = await asyncio.wait_for(ws.recv(), SILENCE_SECONDS)
            jobs = await asyncio.to_thread(exchange, identity, json.loads(data))
            await ws.send(json.dumps(jobs))
            del jobs, data
            await asyncio.sleep(0.15)
    finally:
        if identity:
            await asyncio.to_thread(connectors.disconnect, identity)
            events.emit(
                "connector.disconnected",
                connector=identity.get("uid"),
            )


def rejected(exc) -> dict:
    """Which report fields failed, by name and error type only. Never values:
    a report carries device data, and pydantic would otherwise echo it."""
    if not isinstance(exc, ValidationError):
        return {}
    where = []
    for error in exc.errors(include_input=False, include_url=False)[:6]:
        path = ".".join(str(part)[:40] for part in error.get("loc", ())[:6])
        where.append(f"{path}:{str(error.get('type', ''))[:40]}")
    return {"model": exc.title[:40], "where": ", ".join(where)[:400]}


async def guarded(ws, work):
    try:
        await work
    except (PermissionError, ValueError, TypeError, KeyError, IndexError) as exc:
        events.emit("connector.rejected", reason=type(exc).__name__, **rejected(exc))
        with suppress(Exception):
            await ws.close(1008, "Registration or report rejected")
    except (ConnectionClosed, Closed, TimeoutError):
        pass
    except Exception as exc:
        # Never log frame contents or vendor errors. The type is enough at the
        # default level; the traceback (no database parameters, see db.py) only
        # at STRATUM_LOG_LEVEL=debug.
        events.emit(
            "connector.exchange.failed",
            "Stratum Relay exchange failed. Check the hub and database.",
            error=type(exc).__name__,
        )
        logging.getLogger(__name__).debug("Exchange failure detail", exc_info=True)
        with suppress(Exception):
            await ws.close(1011, "Hub unavailable")


async def handle(ws):
    async def work():
        if ws.request.path != PATH:
            raise PermissionError()
        peer = ws.transport.get_extra_info("ssl_object")
        certificate = peer.getpeercert(binary_form=True)
        if not certificate:
            # Only a hub with its own CA accepts connections without a certificate.
            await unproven(ws)
            return
        expires = ssl.cert_time_to_seconds(peer.getpeercert()["notAfter"])
        await converse(ws, certificate, int(expires), BUILT_IN["ca"])

    await guarded(ws, work())


# ------------------------------------------------------------------ tunnel


def tunnel_enabled() -> bool:
    """Sites reach the hub through a TLS-terminating proxy such as Cloudflare Tunnel."""
    return os.getenv("CONNECTOR_TUNNEL", "0").strip().lower() in ("1", "true", "yes")


_identity: dict[str, tuple] = {}
# Unauthenticated tunnel handshakes in progress (each costs the hub a signature).
HANDSHAKES = asyncio.Semaphore(int(os.getenv("CONNECTOR_HANDSHAKES") or 64))
# Whether this hub issued its sites' certificates (and so can rotate them).
BUILT_IN = {"ca": False}


def tunnel_identity():
    """The built-in CA's hub key and certificate, renewed when needed."""
    folder = connector_pki.hub_folder()
    stamp = (folder / "cert.pem").stat().st_mtime_ns
    cached = _identity.get(str(folder))
    if cached and cached[0] == stamp:
        return cached[1]
    identity = HubIdentity(folder)
    if cached:
        # Renewed while running: the console shows the new expiry.
        with suppress(Exception):
            record_certificate(folder)
        events.emit("connector.hub.renewed", transport="tunnel")
    _identity[str(folder)] = (stamp, identity)
    return identity


async def tunnel(ws):
    """Serve one site over the tunnel transport. ws has send, recv and close."""

    await guarded(ws, channel_session(ws))


async def channel_session(ws, enrollment=True):
    """One site that proves its key inside the signed channel (connector_link)."""
    if HANDSHAKES.locked():
        # Too many unauthenticated handshakes at once: refuse before signing.
        await ws.close(1013, "Try again later")
        return
    async with HANDSHAKES:
        identity = await asyncio.to_thread(tunnel_identity)
        channel, mode, cert = await tunnel_server(ws, identity, enrollment=enrollment)
    if mode == "enroll":
        await grant(channel)
        return
    from cryptography.hazmat.primitives import serialization

    await converse(
        channel,
        cert.public_bytes(serialization.Encoding.DER),
        int(cert.not_valid_after_utc.timestamp()),
        True,
    )


def tunnel_download(path: str, headers):
    """Install files through the tunnel: (status, body, content type)."""
    name = site_install.served(path)
    if not name:
        return 404, b"Not found\n", "text/plain; charset=utf-8"
    code = headers.get("x-stratum-pair", "")
    if headers.get("x-stratum-cert"):
        cert = fetch_certificate(tunnel_identity(), path, headers, now())
        from cryptography.hazmat.primitives import serialization

        allowed = bool(cert) and connectors.known(
            hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        )
    else:
        allowed = name in site_install.OPEN or connectors.waiting(code)
    if not allowed:
        return (
            403,
            b"Create a new install command in Sites, Stratum Relays.\n",
            "text/plain; charset=utf-8",
        )
    body, kind = site_install.file(name)
    return 200, body, kind


def tunnel_proof(path: str, headers, body: bytes) -> dict:
    """Headers that let a paired site check a download came from this hub unchanged."""
    stamp = headers.get("x-stratum-time", "")
    if not headers.get("x-stratum-cert") or not stamp.isdigit():
        return {}
    return file_proof(tunnel_identity(), path, stamp, body)


def server_context(folder, enrollment=False):
    context = tls(folder, server=True)
    if enrollment:
        # A certificate is still required for everything except pairing and downloads.
        context.verify_mode = ssl.CERT_OPTIONAL
    return context


def listener(host, port, folder, enrollment=False, context=None):
    context = context or server_context(folder, enrollment)
    return serve(
        handle,
        host,
        port,
        ssl=context,
        process_request=downloads if enrollment else None,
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
    # This process hands out jobs as well (port_config.next_job).
    service_accounts.started()
    events.setup("hub")
    events.emit("system.started", transport="tunnel" if tunnel_enabled() else "mtls")
    folder = os.getenv("CONNECTOR_TLS", "connector-secrets/hub")
    enrollment = connector_pki.automatic(folder)
    BUILT_IN["ca"] = enrollment
    marker = connector_pki.root() / "enrollment"
    if enrollment:
        # No operator certificates: use the built-in CA and one-line site pairing.
        folder = str(connector_pki.hub_folder())
        marker.write_text(connector_pki.host() + "\n")
    else:
        marker.unlink(missing_ok=True)
    record_certificate(folder)
    if connector_release.enabled():
        connector_release.signing_key()  # create or load it before sites connect
    try:
        with db.engine.begin() as c:
            connector_updates.remember(c)  # name this release by its Stratum version
    except Exception:  # noqa: BLE001 - a naming record never stops the hub
        logging.getLogger(__name__).warning(
            "Could not record the Stratum Relay release name"
        )
    context = server_context(folder, enrollment)
    async with listener(
        os.getenv("HUB_BIND", "0.0.0.0"),
        int(os.getenv("HUB_PORT", "8443")),
        folder,
        enrollment,
        context,
    ) as hub:
        beat = asyncio.create_task(heartbeat())
        renew = asyncio.create_task(renewal(context, folder, enrollment))
        try:
            await hub.serve_forever()
        finally:
            beat.cancel()
            renew.cancel()


HEARTBEAT_SECONDS = 30
RENEWAL_SECONDS = 3600


def reload_certificate(context, folder, enrollment):
    """Renew the built-in hub certificate when due, and load a changed one.

    Returns True when the listener now serves a new certificate. New handshakes
    use it at once; connected sites keep their session until it is renewed."""
    if enrollment:
        folder = str(connector_pki.hub_folder())
    cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
    stamp = (cert.stat().st_mtime_ns, key.stat().st_mtime_ns)
    known = _loaded.get(id(context))
    _loaded[id(context)] = stamp
    if known is None or known == stamp:
        return False  # first look (the context was built from these files) or unchanged
    context.load_cert_chain(cert, key, password=lambda: b"")
    record_certificate(folder)
    events.emit("connector.hub.renewed", transport="mtls")
    return True


_loaded: dict[int, tuple] = {}


async def renewal(context, folder, enrollment):
    while True:
        try:
            await asyncio.to_thread(reload_certificate, context, folder, enrollment)
        except Exception as exc:  # noqa: BLE001 - keep serving the current certificate
            events.emit(
                "connector.hub.renewal_failed",
                "Hub certificate renewal failed. The current certificate stays in use.",
                error=type(exc).__name__,
            )
        await asyncio.sleep(RENEWAL_SECONDS)


def beat_once():
    with db.engine.begin() as c:
        run(c, "UPDATE hub_status SET updated=:t WHERE name='hub'", t=now())


async def heartbeat():
    """Let the console tell a running hub from one that stopped or never started."""
    while True:
        try:
            await asyncio.to_thread(beat_once)
        except Exception:  # a missed beat only shows the hub as down
            logging.getLogger(__name__).warning("Hub heartbeat failed", exc_info=True)
        await asyncio.sleep(HEARTBEAT_SECONDS)


if __name__ == "__main__":
    asyncio.run(main())
