import asyncio
import hmac
import json
import logging
import os
import secrets
from contextlib import nullcontext

from cryptography.fernet import InvalidToken
from sqlalchemy import text

import ai_review
import alerts
import auto_quarantine
import automations
import backups
import behavior
import call_quality
import capacity as capacity_forecast
import config_reader
import config_save
import connection_checks
import connector_removal
import credential_rotation
import dbfailover
import device_tests
import dns_lookups
import events
import fabric
import firewall_rules
import firmware_rollouts
import flare_guard
import flare_unifi
import fortinet
import history
import incidents
import intrusion
import ipam
import issues
import lan_threats
import link_health
import lookalikes
import meraki
import netsearch
import outages
import packet_captures
import pings
import platforms
import port_config
import quarantine
import read_api
import reboots
import replacement
import reports
import routing
import service_accounts
import site_scans
import software_updates
import speedtests
import talkers
import threat_feeds
import threat_intel
import timeline
import unifi_members
import virtual
import vpn_clients
import vpn_tunnels
import wan
import wan_quality
import wireless
from db import engine, init, installation_key, now, run, vault
from drivers import (
    DRIVERS as DRIVERS,  # noqa: PLC0414 - public registry shared with the site monitor
)
from drivers import Monitor, observe, port_run, read_clock, restart, save_startup


def concurrency():
    # Each slot can wait on device I/O without holding a database connection.
    postgres = engine.dialect.name == "postgresql"
    requested = int(os.getenv("STRATUM_POLL_CONCURRENCY") or (12 if postgres else 4))
    return min(64 if postgres else 4, max(1, requested))


def claim():
    with engine.begin() as c:
        t = now()
        token = secrets.token_hex()
        reboots.nudge(c)
        lock = " FOR UPDATE SKIP LOCKED" if c.dialect.name == "postgresql" else ""
        row = (
            run(
                c,
                f"""UPDATE devices SET remote_owner=NULL,lease=:k,until_at=:u WHERE id=(
 SELECT id FROM devices WHERE collector=:pool AND due<=:t AND until_at<=:t AND offline_at IS NULL
 AND (devices.platform='meraki' OR (devices.platform='unifi' AND devices.address LIKE '%/%') OR NOT EXISTS
   (SELECT 1 FROM remote_sites r WHERE r.tenant=devices.tenant AND r.site=devices.site))
 ORDER BY due,id LIMIT 1{lock})
 AND collector=:pool AND due<=:t AND until_at<=:t AND offline_at IS NULL RETURNING id,address,secret,lease,platform""",
                pool=os.getenv("COLLECTOR", "local"),
                k=token,
                u=t + 60,
                t=t,
            )
            .mappings()
            .first()
        )
        # A site can be switched to remote while a PostgreSQL worker waits for the row lock.
        # A Meraki organization is a cloud API, read by the hub wherever its site is.
        if (
            row
            and row["platform"] != "meraki"
            # So is a hosted UniFi controller (unifi_hosted.py).
            and not (row["platform"] == "unifi" and "/" in row["address"])
            and run(
                c,
                """SELECT 1 FROM devices d JOIN remote_sites r ON d.tenant=r.tenant AND d.site=r.site
            WHERE d.id=:id""",
                id=row["id"],
            ).first()
        ):
            run(
                c, "UPDATE devices SET lease=NULL,until_at=0 WHERE id=:id", id=row["id"]
            )
            return None
        if not row:
            return None
        backup = backups.claim(c, row["id"])
        listed = flare_unifi.claim(c, row["id"], row["platform"])
        clock = reboots.clock_job(c, row["id"])
        order = reboots.claim(c, row["id"])
        if clock or order or backup or listed:
            # Room for a large configuration, a clock read, a save and a restart after
            # the poll itself, as in connector_hub.claim_poll.
            run(
                c,
                "UPDATE devices SET until_at=:u WHERE id=:id",
                u=t + 150,
                id=row["id"],
            )
        return dict(
            row,
            backup=backup,
            save=config_save.claim(c, row["id"]),
            port=port_config.claim(c, row["id"], row["platform"]),
            host_key=routing.host_key(c, row["id"]),
            clock=clock,
            restart=order,
            flare=listed,
        )


PRUNE_STEP = (
    600  # Seconds of history removed per batch, about 15,000 rows at 3,000 devices.
)


def sample_retention():
    """Seconds of full poll results to keep: Settings > History, else
    STRATUM_SAMPLE_DAYS, 1 to 400 days, default 7."""
    return history.seconds("polls")


def store_sample(c, device, stamp, payload, status, links=None, measured=None):
    run(
        c,
        "INSERT INTO samples(device,stamp,payload,status) VALUES(:i,:t,:p,:s)",
        i=device,
        t=stamp,
        p=payload,
        # NULL marks rows written before migration 044 (see label_samples).
        s=status if isinstance(status, str) else "",
    )
    # The same poll in the 5-minute, hourly and daily history that is kept for years.
    history.poll(c, device, stamp, measured or payload, status)
    link_health.poll(c, device, stamp, payload, status, links)
    # Trim only this device's most recently expired hour inside the poll. Older
    # rows (a shortened retention, devices no longer polled) go in prune_samples.
    cut = stamp - sample_retention()
    run(
        c,
        "DELETE FROM samples WHERE device=:i AND stamp<:cut AND stamp>=:floor",
        i=device,
        cut=cut,
        floor=cut - 3600,
    )


def prune_samples(batches=200, step=PRUNE_STEP):
    """Delete expired history oldest first in short, separately committed batches.

    Each batch reads the oldest stamp from the samples_recent index and removes at
    most `step` seconds of rows, so no statement scans or locks the whole table.
    """
    cut = now() - sample_retention()
    removed = 0
    for _ in range(batches):
        with engine.begin() as c:
            oldest = run(c, "SELECT MIN(stamp) FROM samples").scalar()
            if oldest is None or oldest >= cut:
                break
            removed += run(
                c,
                "DELETE FROM samples WHERE stamp<:upper",
                upper=min(cut, oldest + step),
            ).rowcount
    return removed


def transition(c, d, result):
    """Log a device's poll state only when it changes (failed or recovered)."""
    row = run(
        c, "SELECT latest,tenant,site,name FROM devices WHERE id=:i", i=d["id"]
    ).first()
    if not row:
        return None
    try:
        before = json.loads(row[0] or "{}").get("status")
    except ValueError:
        before = None
    after = result.get("status")
    fields = {"device": row[3], "device_id": d["id"], "site": row[2], "tenant": row[1]}
    if after == "error" and before != "error":
        reason = str(result.get("reason") or "")[:200]
        return "poll.failed", dict(fields, reason=reason, platform=d.get("platform"))
    if after in ("online", "partial") and before == "error":
        return "poll.recovered", fields
    return None


# A reboot moves the boot moment forward by the old uptime. Allow this much
# drift between polls (poll latency, clock steps on boot_time platforms).
RESTART_SLACK = 120


def booted_at(sample):
    """Unix seconds when the device started, from one stored poll result."""
    if not isinstance(sample, dict):
        return None
    uptime, stamp = sample.get("uptime_seconds"), sample.get("stamp")
    if isinstance(uptime, bool) or not isinstance(uptime, int):
        return None
    if isinstance(stamp, bool) or not isinstance(stamp, (int, float)):
        return None
    return stamp - uptime


def restarted(c, d, prior, result):
    """Event fields when the device started again since the last poll that reported uptime.

    A reboot usually fails one or more polls, so look past error results to the
    newest sample with an uptime.
    """
    now_booted = booted_at(result)
    if now_booted is None:
        return None
    try:
        before = json.loads((prior or {}).get("latest") or "{}")
    except ValueError:
        before = {}
    then = booted_at(before)
    if then is None:
        row = run(
            c,
            """SELECT payload FROM samples WHERE device=:i AND status IN ('online','partial')
            ORDER BY stamp DESC LIMIT 1""",
            i=d["id"],
        ).first()
        try:
            then = booted_at(json.loads(row[0])) if row else None
        except ValueError:
            then = None
    if then is None or now_booted - then <= RESTART_SLACK:
        return None
    return {
        "device_id": d["id"],
        "uptime_seconds": result["uptime_seconds"],
        "booted": now_booted,
        "was": then,
    }


def last_success(latest):
    """When the device last answered a poll, from its stored snapshot."""
    try:
        before = json.loads(latest or "{}")
    except ValueError:
        return None
    if before.get("last_ok"):
        return before["last_ok"]
    # Snapshots written before last_ok existed.
    if before.get("status") in ("online", "partial"):
        return before.get("stamp")
    return None


def record(d, result, *, connection=None):
    t = now()
    due = t + max(30, int(os.getenv("INTERVAL", "120")))
    result = dict(result, stamp=t)
    config = result.pop("_config", None)
    config_error = result.pop("_config_error", None)
    saved = result.pop("_save", None)
    port_outcome = result.pop("_port", None)
    clock = result.pop("_clock", None)
    restart_outcome = result.pop("_restart", None)
    listed = result.pop("_flare", None)
    learned = result.pop("_learned", None)
    secure = result.pop("_secure", None)
    private = learned
    if secure is not None:
        # Only counts and confirmed lockouts may enter inventory and poll history.
        private = {"entries": learned or [], "secure": secure}
        counts: dict = {}
        for item in secure:
            counts.setdefault(item["port"], set()).add(item["mac"])
        result["ports"] = [
            dict(p, secure_count=len(counts.get(p["port"], ())))
            for p in result.get("ports") or []
        ]
    if learned is not None:
        result["learned_count"] = len({item["mac"] for item in learned})
        by_port: dict = {}
        for item in learned:
            by_port.setdefault(item["port"], set()).add(item["mac"])
        result["ports"] = [
            dict(port, mac_count=len(by_port.get(port["port"], ())))
            for port in result.get("ports") or []
        ]
    wlans = result.pop("_wlans", None)
    insight = result.pop("_rf", None)
    details = result.pop("_ap_reports", {})
    wired_clients = result.pop("_wired", None)
    security = result.pop("_security", None)
    routing_report = result.pop("_routing", None)
    vpn = result.pop("_vpn", None)
    remote_users = result.pop("_vpn_clients", None)
    policies = result.pop("_rules", None)
    standing = result.pop("_flare_rules", None)
    host = result.pop("_esxi", None)
    links = result.pop("_links", None)
    overlay = result.pop("_fabric", None)
    if host is not None:
        # Inventory and poll history keep counts. The report has its own table.
        result["esxi"] = virtual.summary(host)
    forti = result.pop("_forti", None)
    if forti is not None:
        result["fortinet"] = fortinet.summary(forti)
    snapshots = []
    observations = []
    if details:
        # A station cannot be correlated by token across controllers.
        key = hmac.digest(
            installation_key(), b"stratum.station.v1/" + d["id"].encode(), "sha256"
        )
        for ap, report in details.items():
            snapshot = dict(report)
            if report.get("clients"):
                clients = []
                for station in report["clients"]:
                    token = hmac.digest(key, station["mac"].encode(), "sha256").hex()[
                        :32
                    ]
                    clients.append(dict(station, id=token))
                    observations.append(
                        {
                            "d": d["id"],
                            "station": token,
                            "ap": ap,
                            "t": t,
                            "rssi": station["rssi"],
                        }
                    )
                snapshot["clients"] = clients
            snapshots.append((ap, snapshot))
    with nullcontext(connection) if connection is not None else engine.begin() as c:
        change = transition(c, d, result)
        prior = (
            run(c, "SELECT tenant,latest FROM devices WHERE id=:i", i=d["id"])
            .mappings()
            .first()
        )
        # The read API reports the last successful poll, which a failed poll keeps.
        if result.get("status") in ("online", "partial"):
            result["last_ok"] = t
        elif prior is not None:
            result["last_ok"] = last_success(prior["latest"])
        if host is not None:
            try:
                with c.begin_nested():
                    virtual.settle(c, d["id"], host, result)
            except Exception:  # noqa: BLE001 - VM views must not cost the poll result
                logging.getLogger(__name__).warning("Virtual host rates skipped")
        payload = json.dumps(result)
        if run(
            c,
            "UPDATE devices SET remote_owner=NULL,lease=NULL,until_at=0,due=:due,latest=:p WHERE id=:i AND lease=:k AND offline_at IS NULL",
            due=due,
            p=payload,
            i=d["id"],
            k=d["lease"],
        ).rowcount:
            if change:
                events.emit(change[0], **change[1])
            if result.get("ports"):
                port_config.settle(c, d["id"])
            if prior is not None:
                restart = restarted(c, d, prior, result)
                if restart:
                    timeline.restarted(
                        c, d["id"], restart["booted"], t, restart.pop("was")
                    )
                    named = run(
                        c, "SELECT name,site,tenant FROM devices WHERE id=:i", i=d["id"]
                    ).first()
                    if named:
                        restart.update(device=named[0], site=named[1], tenant=named[2])
                    events.emit("poll.restarted", **restart)
            if d.get("backup"):
                if result.get("status") == "error":
                    config_error = "offline"
                backups.record(
                    c, d["id"], result.get("release"), config, t, config_error
                )
            if d.get("save"):
                config_save.record(
                    c,
                    d["id"],
                    *config_save.outcome(
                        d["platform"],
                        "unreachable" if result.get("status") == "error" else saved,
                    ),
                )
            failed = result.get("status") == "error"
            if d.get("port"):
                port_config.record(c, d["id"], port_outcome, error=failed)
            if d.get("clock"):
                reboots.record_clock(c, d["id"], clock, error=failed)
            if d.get("flare"):
                flare_unifi.record(c, d["id"], listed, error=failed)
            if d.get("restart"):
                reboots.record(c, d["id"], restart_outcome, error=failed)
            else:
                reboots.after_poll(c, d["id"], not failed, booted_at(result))
            software_updates.after_poll(c, d["id"], result)
            station_rates = {}
            if prior is not None:
                station_rates = monitor(
                    c, d, prior, result, t, learned, details, routing_report
                )
            if not platforms.is_controller(d["platform"]):
                run(c, "DELETE FROM wired_reports WHERE device=:d", d=d["id"])
                if private is not None:
                    run(
                        c,
                        "INSERT INTO wired_reports(device,stamp,expires,encrypted) VALUES(:d,:t,:expires,:data)",
                        d=d["id"],
                        t=t,
                        expires=due + 60,
                        data=vault().encrypt(json.dumps(private).encode()).decode(),
                    )
            if d["platform"] in ("unifi", "meraki"):
                members = unifi_members if d["platform"] == "unifi" else meraki
                more = {"security": security} if security else {}
                notes = members.sync(c, d["id"], result, t, wired_clients, due, **more)
                if notes:
                    reason = "; ".join(filter(None, [result.get("reason"), *notes[:5]]))
                    payload = json.dumps(dict(result, reason=reason[:500]))
                    run(
                        c,
                        "UPDATE devices SET latest=:p WHERE id=:i",
                        p=payload,
                        i=d["id"],
                    )
            if forti is not None:
                try:
                    with c.begin_nested():
                        fortinet.sync(c, d["id"], forti, t)
                except Exception:  # the firewall's own poll stands
                    logging.getLogger(__name__).warning(
                        "FortiSwitch and FortiAP update skipped", exc_info=True
                    )
            try:
                with c.begin_nested():
                    wan.record(c, d["id"], result, t)
            except Exception:  # noqa: BLE001 - link history must not cost the poll result
                logging.getLogger(__name__).warning("WAN link tracking skipped")
            if host is not None:
                try:
                    with c.begin_nested():
                        virtual.record(c, d["id"], host, t)
                except Exception:  # noqa: BLE001 - VM views must not cost the poll result
                    logging.getLogger(__name__).warning("Virtual host report skipped")
            if insight and result.get("status") in ("online", "partial"):
                # The latest RF report with a day of trend points and a week of
                # derived events, kept in one encrypted record per controller.
                cipher = vault()
                held = run(
                    c,
                    "SELECT encrypted FROM wireless_insights WHERE device=:d",
                    d=d["id"],
                ).scalar()
                try:
                    previous = json.loads(cipher.decrypt(held.encode())) if held else {}
                except Exception:  # noqa: BLE001 - an unreadable record starts over
                    previous = {}
                record = wireless.roll(previous, insight, t)
                run(
                    c,
                    """INSERT INTO wireless_insights(device,stamp,encrypted) VALUES(:d,:t,:data)
                    ON CONFLICT(device) DO UPDATE SET stamp=excluded.stamp,encrypted=excluded.encrypted""",
                    d=d["id"],
                    t=t,
                    data=cipher.encrypt(json.dumps(record).encode()).decode(),
                )
            if platforms.is_controller(d["platform"]):
                run(c, "DELETE FROM wlan_reports WHERE device=:d", d=d["id"])
                if wlans is not None and result.get("status") in ("online", "partial"):
                    run(
                        c,
                        "INSERT INTO wlan_reports(device,stamp,expires,encrypted) VALUES(:d,:t,:expires,:data)",
                        d=d["id"],
                        t=t,
                        expires=due + 60,
                        data=vault().encrypt(json.dumps(wlans).encode()).decode(),
                    )
                # Replace the private snapshot inside the same lease-fenced transaction.
                run(c, "DELETE FROM ap_reports WHERE device=:d", d=d["id"])
                run(
                    c,
                    """DELETE FROM client_observations
                    WHERE device=:d AND (stamp<:cut OR stamp=:t)""",
                    d=d["id"],
                    cut=t - history.seconds("signal"),
                    t=t,
                )
                if observations:
                    c.execute(
                        text("""INSERT INTO client_observations
                        (device,station,stamp,ap_id,rssi) VALUES(:d,:station,:t,:ap,:rssi)"""),
                        observations,
                    )
                if snapshots:
                    cipher = vault()
                    for _, snapshot in snapshots:
                        for station in snapshot.get("clients") or []:
                            rx, tx = station_rates.get(station["mac"], (None, None))
                            station.update(rx_bps=rx, tx_bps=tx)
                    c.execute(
                        text(
                            "INSERT INTO ap_reports(device,ap_id,stamp,encrypted) VALUES(:d,:ap,:t,:data)"
                        ),
                        [
                            {
                                "d": d["id"],
                                "ap": ap,
                                "t": t,
                                "data": cipher.encrypt(
                                    json.dumps(snapshot).encode()
                                ).decode(),
                            }
                            for ap, snapshot in snapshots
                        ],
                    )
            if vpn is not None and result.get("status") in ("online", "partial"):
                try:
                    with c.begin_nested():
                        named = (
                            run(
                                c,
                                "SELECT id,tenant,site FROM devices WHERE id=:i",
                                i=d["id"],
                            )
                            .mappings()
                            .first()
                        )
                        if named:
                            vpn_tunnels.sync(c, dict(named), vpn, t)
                except Exception:  # noqa: BLE001 - tunnels must not cost the poll result
                    logging.getLogger(__name__).warning("VPN tunnel tracking skipped")
            if remote_users is not None:
                try:
                    with c.begin_nested():
                        named = (
                            run(
                                c,
                                "SELECT id,tenant,site,platform FROM devices WHERE id=:i",
                                i=d["id"],
                            )
                            .mappings()
                            .first()
                        )
                        if named:
                            vpn_clients.sync(c, dict(named), remote_users, t)
                except Exception:  # noqa: BLE001 - client VPN must not cost the poll result
                    logging.getLogger(__name__).warning("Client VPN tracking skipped")
            if policies is not None:
                try:
                    with c.begin_nested():
                        named = (
                            run(
                                c,
                                "SELECT id,tenant,site FROM devices WHERE id=:i",
                                i=d["id"],
                            )
                            .mappings()
                            .first()
                        )
                        if named:
                            firewall_rules.sync(c, dict(named), policies, result, t)
                except Exception:  # noqa: BLE001 - rules must not cost the poll result
                    logging.getLogger(__name__).warning("Firewall rules skipped")
            if standing is not None:
                try:
                    with c.begin_nested():
                        named = (
                            run(
                                c,
                                "SELECT id,tenant,site,name FROM devices WHERE id=:i",
                                i=d["id"],
                            )
                            .mappings()
                            .first()
                        )
                        if named:
                            flare_guard.note(c, dict(named), standing, t)
                except Exception:  # noqa: BLE001 - Flare must not cost the poll result
                    logging.getLogger(__name__).warning("Stratum Flare's rules skipped")
            if routing_report:
                run(
                    c,
                    """INSERT INTO routing_views(device,stamp,current_view) VALUES(:id,:t,:sample)
                    ON CONFLICT(device) DO UPDATE SET previous_view=routing_views.current_view,
                    previous_stamp=routing_views.stamp,current_view=excluded.current_view,stamp=excluded.stamp""",
                    id=d["id"],
                    t=t,
                    sample=json.dumps(routing_report),
                )
            # Keep AP inventory in the latest snapshot only. History needs counts.
            if "access_points" in result:
                payload = json.dumps(
                    {k: v for k, v in result.items() if k != "access_points"}
                )
            measured = None
            if isinstance(result.get("unifi"), dict):
                measured = json.dumps(unifi_members.measured(d["address"], result))
            store_sample(c, d["id"], t, payload, result.get("status"), links, measured)
            fabric.poll(c, d["id"], t, overlay)


def monitor(c, d, prior, result, t, learned, details, routing_report):
    """Raise issues and record client traffic. A failure here never loses the sample.

    Returns the current rate of each wireless client by MAC."""
    previous = json.loads(prior["latest"] or "{}")
    try:
        with c.begin_nested():
            previous_routing = None
            if routing_report:
                view = run(
                    c,
                    "SELECT current_view FROM routing_views WHERE device=:d",
                    d=d["id"],
                ).scalar()
                previous_routing = json.loads(view) if view else None
            issues.observe(
                c,
                d["id"],
                previous,
                result,
                t,
                routing=routing_report,
                previous_routing=previous_routing,
            )
            stamp = previous.get("stamp")
            limit = 3 * talkers.interval()
            seconds = (
                min(t - stamp, limit)
                if isinstance(stamp, int) and 0 < t - stamp
                else talkers.interval()
            )
            names = {
                p.get("id"): p.get("name") for p in result.get("access_points") or []
            }
            return talkers.store(
                c,
                d["id"],
                prior["tenant"],
                t,
                seconds,
                talkers.wired(result.get("ports"), result.get("neighbors"), learned),
                talkers.wireless(details, names),
            )
    except Exception:  # noqa: BLE001 - monitoring extras must not cost the poll result
        logging.getLogger(__name__).warning("Issue or traffic tracking skipped")
        return {}


async def once(driver: Monitor | None = None):
    d = await asyncio.to_thread(claim)
    if not d:
        return False
    try:
        credentials = json.loads(vault().decrypt(d["secret"].encode()))
    except (ValueError, TypeError, InvalidToken):
        result = {
            "status": "error",
            "reason": "Check credentials, platform and API support",
        }
    else:
        changed = None
        if d.get("port"):
            # Before the poll, so the poll shows the port as it now is.
            changed = await port_run(
                d["platform"],
                d["address"],
                credentials,
                d["port"],
                getattr(driver, "transport", None),
            )
        result = await observe(
            d["platform"],
            d["address"],
            credentials,
            routing.enabled(),
            driver,
            host_key=d.get("host_key"),
        )
        if changed:
            result["_port"] = changed
        if d.get("save") and result.get("status") != "error":
            # Saved before the backup read so a backup taken now matches startup.
            result["_save"] = await save_startup(
                d["platform"],
                d["address"],
                credentials,
                getattr(driver, "transport", None),
            )
        if d.get("flare") and result.get("status") != "error":
            result["_flare"] = await flare_unifi.renew(
                d["address"],
                credentials,
                d["flare"],
                getattr(driver, "transport", None),
            )
        if d.get("backup"):
            await config_reader.capture(
                d["platform"],
                d["address"],
                credentials,
                result,
                getattr(driver, "transport", None),
            )
        await clock_and_restart(
            d, credentials, result, getattr(driver, "transport", None)
        )
    if lacking(d["platform"], result):
        result = from_server(result)
    await asyncio.to_thread(record, d, result)
    return True


def lacking(platform, result):
    """A poll that got no answer, or a firewall's that got one only over its REST API."""
    return result.get("status") == "error" or (
        platform == "fortigate"
        and result.get("status") == "partial"
        and bool(result.get("reason"))
    )


def from_server(result):
    """A failed poll this server ran itself. The drivers' texts name a site connector."""
    reason = result.get("reason")
    if isinstance(reason, str):
        reason = reason.replace(
            "allowed from the Stratum Relay", "allowed from Stratum Core"
        )
    return dict(result, reason=reason, polled_from={"connector": None, "address": None})


async def clock_and_restart(d, credentials, result, transport=None):
    """A clock check and a scheduled restart ride on a successful poll, restart last."""
    if result.get("status") == "error":
        return
    if d.get("clock"):
        # The central worker shares the server's clock.
        job = dict(d["clock"], received=d["clock"]["server"])
        result["_clock"] = await read_clock(
            d["platform"], d["address"], credentials, job, transport
        )
    if d.get("restart"):
        job = dict(d["restart"], received=d["restart"]["server"])
        result["_restart"] = await restart(
            d["platform"], d["address"], credentials, job, transport
        )


async def port_once(transport=None):
    """Run one queued port read or change now, without waiting for the device's poll."""
    d = await asyncio.to_thread(port_config.take_local, os.getenv("COLLECTOR", "local"))
    if not d:
        return False
    outcome = None
    try:
        credentials = json.loads(vault().decrypt(d["secret"].encode()))
        outcome = await port_run(
            d["platform"], d["address"], credentials, d["port"], transport
        )
    except (ValueError, TypeError, InvalidToken):
        outcome = {"code": "unreadable", "config": None}
    finally:
        await asyncio.to_thread(port_config.finish_local, d["id"], outcome)
    return True


async def port_worker():
    while True:
        try:
            if dbfailover.mode() != "staging" and await port_once():
                continue
        except Exception:
            logging.getLogger(__name__).exception(
                "Port job failed. Check database and worker configuration.",
                extra={"event": "poll.worker.failed"},
            )
        await asyncio.sleep(0.5)


async def worker():
    while True:
        if dbfailover.mode() == "staging":
            # Moving to the external database: the last copy step needs quiet.
            await asyncio.sleep(2)
            continue
        try:
            if await once():
                continue
        except Exception:
            logging.getLogger(__name__).exception(
                "Polling failed. Check database and worker configuration.",
                extra={"event": "poll.worker.failed"},
            )
        await asyncio.sleep(3)


async def ai_worker():
    """Scheduled AI reviews (ai_review.py). Off unless a site enabled a schedule."""
    while True:
        try:
            await asyncio.to_thread(ai_review.run_due)
        except Exception:
            logging.getLogger(__name__).exception("Scheduled AI review failed.")
        await asyncio.sleep(60)


def prune_esxi():
    with engine.begin() as c:
        return virtual.prune(c, now() - sample_retention())


def label_samples(batches=200, step=PRUNE_STEP):
    """Copy each older sample's status into its own column, newest first.

    Rows from before migration 044 have no status column value, so the activity
    chart would parse their whole payload. The partial samples_unlabelled index
    holds only those rows and empties as this runs; it never grows again.
    """
    if engine.dialect.name == "postgresql":
        value = "COALESCE(CAST(payload AS json)->>'status','')"
    else:
        value = "COALESCE(json_extract(payload,'$.status'),'')"
    labelled = 0
    for _ in range(batches):
        with engine.begin() as c:
            newest = run(
                c, "SELECT MAX(stamp) FROM samples WHERE status IS NULL"
            ).scalar()
            if newest is None:
                break
            labelled += run(
                c,
                f"""UPDATE samples SET status={value}
                WHERE status IS NULL AND stamp>:low AND stamp<=:high""",
                low=newest - step,
                high=newest,
            ).rowcount
    return labelled


async def history_worker():
    """Remove full poll results past their time every five minutes."""
    while True:
        try:
            removed = await asyncio.to_thread(prune_samples)
            labelled = await asyncio.to_thread(label_samples)
            await asyncio.to_thread(prune_esxi)
            if removed or labelled:
                logging.getLogger(__name__).info(
                    "Pruned %d expired samples, labelled %d", removed, labelled
                )
        except Exception:
            logging.getLogger(__name__).exception("Poll history pruning failed.")
        await asyncio.sleep(300)


async def long_history_worker():
    """Add polls up per hour and day, and drop what is past its time (history.py)."""
    while True:
        try:
            await asyncio.to_thread(history.work)
        except Exception:
            logging.getLogger(__name__).exception("Adding up history failed.")
        await asyncio.sleep(300)


async def heartbeat():
    """Show the event loop is alive: the Compose health check and HA failover
    (ha.WORKER_PULSE) both read this file's age."""
    from pathlib import Path

    pulse = Path("/tmp/stratum-poll-pulse")
    while True:
        try:
            pulse.touch()
        except OSError:  # no writable /tmp outside the container: nothing reads it
            return
        await asyncio.sleep(2)


async def schedule_worker():
    """Expire restart answers that never came and devices that did not come back."""
    while True:
        try:
            with engine.begin() as c:
                reboots.expire(c)
                software_updates.expire(c)
            with engine.begin() as c:
                firmware_rollouts.advance(c)
            with engine.begin() as c:
                replacement.advance(c)
            with engine.begin() as c:
                connector_removal.overdue(c)
        except Exception:  # noqa: BLE001 - retried on the next turn
            logging.getLogger(__name__).warning("Scheduled task check skipped")
        await asyncio.sleep(20)


async def main():
    import cluster  # Failover, replication and degraded-service events.
    import unifi_actions  # Approved UniFi restarts and PoE power-cycles.

    init()
    events.setup("worker")
    events.emit("system.started")
    await asyncio.to_thread(history.chosen)  # before anything is pruned
    await asyncio.gather(
        heartbeat(),
        alerts.worker(),
        automations.worker(),
        read_api.worker(),
        connection_checks.worker(),
        ai_worker(),
        history_worker(),
        long_history_worker(),
        cluster.watch(),
        unifi_actions.worker(),
        schedule_worker(),
        software_updates.worker(),
        speedtests.worker(),
        reports.worker(),
        threat_intel.worker(),
        threat_feeds.worker(),
        lookalikes.worker(),
        outages.worker(),
        wan_quality.worker(),
        ipam.worker(),
        capacity_forecast.worker(),
        intrusion.worker(),
        dns_lookups.worker(),
        lan_threats.worker(),
        incidents.worker(),
        call_quality.worker(),
        behavior.worker(),
        quarantine.worker(),
        auto_quarantine.worker(),
        credential_rotation.worker(),
        service_accounts.worker(),
        netsearch.worker(),
        dbfailover.worker(),
        port_worker(),
        device_tests.worker(os.getenv("COLLECTOR", "local")),
        packet_captures.worker(os.getenv("COLLECTOR", "local")),
        pings.worker(os.getenv("COLLECTOR", "local")),
        site_scans.worker(os.getenv("COLLECTOR", "local")),
        *(worker() for _ in range(concurrency())),
    )


def capacity():
    """Host operator summary. No tenant, device, or connector identifiers."""
    from connectors import OFFLINE_SECONDS

    t = now()
    with engine.connect() as c:
        devices = (
            run(
                c,
                """SELECT count(*) AS devices,
            count(CASE WHEN until_at>:t THEN 1 END) AS in_flight,
            count(CASE WHEN until_at<=:t AND due<=:t THEN 1 END) AS queued,
            count(CASE WHEN until_at<=:t AND due=0 THEN 1 END) AS never_polled,
            min(CASE WHEN until_at<=:t AND due>0 AND due<=:t THEN due END) AS oldest
            FROM devices WHERE parent IS NULL AND offline_at IS NULL""",
                t=t,
            )
            .mappings()
            .one()
        )
        sites = (
            run(
                c,
                """SELECT count(*) AS remote_sites, count(CASE WHEN NOT EXISTS(
                SELECT 1 FROM site_connectors sc WHERE sc.tenant=r.tenant AND sc.site=r.site
                AND sc.revoked IS NULL AND sc.session_id IS NOT NULL AND sc.last_seen>:cut
                AND sc.uninstall_requested IS NULL) THEN 1 END) AS disconnected_sites
            FROM remote_sites r""",
                cut=t - OFFLINE_SECONDS,
            )
            .mappings()
            .one()
        )
    return {
        **sites,
        **{k: v for k, v in devices.items() if k != "oldest"},
        "oldest_overdue_seconds": t - (devices["oldest"] or t),
    }


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--capacity"]:
        print(json.dumps(capacity(), indent=2))
    else:
        asyncio.run(main())
