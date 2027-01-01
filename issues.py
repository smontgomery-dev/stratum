"""Issues that switches raise: port and route flaps, links and neighbors down, hardware faults.

Two sources feed one store. Every poll compares the new sample of a device with the
previous one (``poll``), and syslog_events.py turns messages that switches
send into the same changes (``syslog``). Only normalized fields are kept: an interface
name, a peer address, a state and a mnemonic. Raw messages and command output are not.

A change is recorded only when it differs from the last recorded state of the same
port or neighbor, so a syslog message and the next poll never count one change twice.
"""

import json
import os
import re
import secrets

import history
from db import now, run

# Four changes (two down/up cycles) inside 30 minutes is a flap. A flap ends after
# the same quiet period. Both can be tuned without a release.
WINDOW = max(300, int(os.getenv("STRATUM_FLAP_WINDOW", "1800")))
CHANGES = max(2, int(os.getenv("STRATUM_FLAP_CHANGES", "4")))
# Syslog-only faults have no reliable "cleared" message on every platform.
FAULT_QUIET = 86400

KINDS = {
    "device_down": ("critical", "Device unreachable"),
    "link_down": ("critical", "Link down"),
    "port_flap": ("warning", "Port flapping"),
    "err_disabled": ("critical", "Port error-disabled"),
    "neighbor_down": ("critical", "Routing neighbor down"),
    "route_flap": ("critical", "Routing neighbor flapping"),
    "hardware": ("critical", "Hardware fault"),
    "mac_flap": ("warning", "MAC address flapping"),
    # Rising errors, wrong speeds and weak light (link_health.py).
    "cable_errors": ("warning", "Damaged frames on a port"),
    "link_slow": ("warning", "Link slower than it should be"),
    "optic_weak": ("warning", "Fiber optic weakening"),
    # The VXLAN fabric of Nexus switches (fabric.py).
    "fabric_down": ("critical", "VXLAN fabric fault"),
    "fabric_mismatch": ("warning", "VXLAN settings differ between switches"),
    # Open alerts the Meraki dashboard reports for an MS, an MX or the organization.
    "meraki_alert": ("warning", "Meraki dashboard alert"),
    # UPS units read over SNMP (drivers.SnmpUps): Infrastructure › UPS.
    "ups_on_battery": ("critical", "UPS on battery"),
    "ups_battery": ("critical", "UPS battery problem"),
    "ups_bypass": ("warning", "UPS not protecting its load"),
    "ups_overload": ("warning", "UPS load high"),
}
# Output load at or above this percent raises UPS load high (critical at 100).
UPS_LOAD = min(100, max(50, int(os.getenv("STRATUM_UPS_LOAD", "90"))))
# Issues that end on their own after a quiet period, not on a recovery event.
QUIET = {"port_flap": WINDOW, "route_flap": WINDOW, "mac_flap": WINDOW}
UP_PORT = {"connected", "up"}
ADMIN_PORT = {
    "disabled",
    "admin-down",
    "admindown",
    "administratively-down",
    "shutdown",
}
UP_NEIGHBOR = {"established", "full", "2way", "2-way", "up", "present"}
SUBJECT = re.compile(r"[^\w./:@()\- ]+")


def clean(value, limit=80):
    return SUBJECT.sub("", str(value or ""))[:limit].strip()


def port_state(value):
    state = str(value or "").lower()
    if "err" in state:
        return "err"
    if state in ADMIN_PORT:
        return "admin"
    return "up" if state in UP_PORT else "down"


def infrastructure(port, neighbors):
    """A port that links to another switch, router, AP or aggregate, not to a desk."""
    if re.match(r"(?i)^(po|port-channel|bond|lag|ae)\d", port):
        return True
    for n in neighbors or []:
        if n.get("port") != port:
            continue
        roles = set(n.get("capabilities") or [])
        if not roles or roles - {"station", "telephone"}:
            return True
    return False


def open_issue(
    c, device, kind, subject, stamp, source, detail=None, changes=0, severity=None
):
    severity = severity or KINDS[kind][0]
    subject = clean(subject)
    detail = clean(detail, 160) or None
    updated = run(
        c,
        """UPDATE issues SET seen=:t, changes=CASE WHEN :n>changes THEN :n ELSE changes END,
        detail=COALESCE(:detail,detail), severity=:severity
        WHERE device=:d AND kind=:k AND subject=:s AND closed IS NULL""",
        t=stamp,
        n=changes,
        detail=detail,
        severity=severity,
        d=device,
        k=kind,
        s=subject,
    ).rowcount
    if (
        not updated
        # Marked offline (offline.py): ignored, whether a poll, syslog or a trap says it.
        and run(c, "SELECT offline_at FROM devices WHERE id=:d", d=device).scalar()
        is None
    ):
        run(
            c,
            """INSERT INTO issues(id,device,kind,subject,severity,detail,source,opened,seen,changes)
            VALUES(:id,:d,:k,:s,:severity,:detail,:source,:t,:t,:n)""",
            id=secrets.token_hex(12),
            d=device,
            k=kind,
            s=subject,
            severity=severity,
            detail=detail,
            source=source,
            t=stamp,
            n=changes,
        )


def close_issue(c, device, kind, subject, stamp):
    run(
        c,
        "UPDATE issues SET closed=:t WHERE device=:d AND kind=:k AND subject=:s AND closed IS NULL",
        t=stamp,
        d=device,
        k=kind,
        s=clean(subject),
    )


def change(c, device, topic, subject, state, stamp, source):
    """Record one up or down change. Return the number of changes in the flap window."""
    subject = clean(subject)
    last = run(
        c,
        """SELECT state FROM issue_changes WHERE device=:d AND topic=:topic AND subject=:s
        ORDER BY stamp DESC LIMIT 1""",
        d=device,
        topic=topic,
        s=subject,
    ).scalar()
    if last == state:
        return 0
    run(
        c,
        "INSERT INTO issue_changes VALUES(:d,:topic,:s,:state,:t,:source)",
        d=device,
        topic=topic,
        s=subject,
        state=state,
        t=stamp,
        source=source,
    )
    count = run(
        c,
        """SELECT COUNT(*) FROM issue_changes WHERE device=:d AND topic=:topic AND subject=:s
        AND stamp>:cut""",
        d=device,
        topic=topic,
        s=subject,
        cut=stamp - WINDOW,
    ).scalar()
    if count >= CHANGES:
        kind = "port_flap" if topic == "port" else "route_flap"
        open_issue(
            c,
            device,
            kind,
            subject,
            stamp,
            source,
            detail=f"{count} changes in {WINDOW // 60} minutes",
            changes=count,
        )
    return count


def answered(c, device, latest):
    """The device's last sample that listed its ports. The sample of a failed poll
    has none, so what changed during an outage is compared with the one before it."""
    if latest.get("status") != "error":
        return latest
    row = run(
        c,
        """SELECT payload FROM samples WHERE device=:d AND status IN ('online','partial')
        ORDER BY stamp DESC LIMIT 1""",
        d=device,
    ).first()
    try:
        return json.loads(row[0]) if row else latest
    except ValueError:
        return latest


def resolve(c, device, port):
    """The polled name of a port named in short form, and whether it is infrastructure."""
    from syslog_events import port_name

    latest = json.loads(
        run(c, "SELECT latest FROM devices WHERE id=:d", d=device).scalar() or "{}"
    )
    latest = answered(c, device, latest)
    name = port_name(port, latest.get("ports"))
    return name, infrastructure(name, latest.get("neighbors"))


def port_event(c, device, port, state, stamp, source, *, infra=None, reason=None):
    """A port went up, down, administratively down or error-disabled.

    With infra None (callers outside the poll), the port name is matched to the
    device's polled name and infrastructure is judged from its last neighbors.
    """
    if infra is None:
        port, infra = resolve(c, device, port)
    if state == "err":
        open_issue(c, device, "err_disabled", port, stamp, source, detail=reason)
        close_issue(c, device, "link_down", port, stamp)
        change(c, device, "port", port, "down", stamp, source)
        return
    close_issue(c, device, "err_disabled", port, stamp)
    if state == "admin":
        # Shut on purpose. Not a fault, and not a flap.
        close_issue(c, device, "link_down", port, stamp)
        return
    change(c, device, "port", port, state, stamp, source)
    if state == "up":
        close_issue(c, device, "link_down", port, stamp)
    elif infra:
        open_issue(c, device, "link_down", port, stamp, source, detail=reason)


def neighbor_name(protocol, peer, vrf=None):
    name = f"{protocol} {peer}"
    return name + (f" (VRF {vrf})" if vrf and vrf != "default" else "")


def neighbor_event(c, device, subject, up, stamp, source, detail=None):
    change(c, device, "route", subject, "up" if up else "down", stamp, source)
    if up:
        close_issue(c, device, "neighbor_down", subject, stamp)
    else:
        open_issue(c, device, "neighbor_down", subject, stamp, source, detail=detail)


def neighbors(report):
    """Map neighbor subjects to up/down for every protocol table that was read."""
    out: dict = {}
    for protocol, rows in (report or {}).items():
        if protocol in ("IPv4", "IPv6") or not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict) or not row.get("peer"):
                continue
            subject = neighbor_name(
                row.get("protocol") or protocol, row["peer"], row.get("vrf")
            )
            out[subject] = str(row.get("state") or "").lower() in UP_NEIGHBOR
    return out


def tables(report):
    return {
        k
        for k, v in (report or {}).items()
        if k not in ("IPv4", "IPv6") and isinstance(v, list)
    }


def settle(c, device, ports, stamp):
    """Close port issues of ports that are up, or shut on purpose, whatever the last
    sample said. An event newer than this poll's reading is left for the next poll."""
    states = {
        clean(p.get("port")): port_state(p.get("state"))
        for p in ports
        if isinstance(p, dict)
    }
    for row in run(
        c,
        """SELECT subject FROM issues WHERE device=:d AND closed IS NULL
        AND kind IN ('link_down','err_disabled') AND seen<:cut""",
        d=device,
        cut=stamp - 60,
    ).all():
        if states.get(row.subject) in ("up", "admin"):
            port_event(
                c, device, row.subject, states[row.subject], stamp, "poll", infra=False
            )


def observe(
    c, device, previous, current, stamp, *, routing=None, previous_routing=None
):
    """Compare two samples of one device and open or close issues."""
    previous = previous or {}
    status = current.get("status")
    if status == "error":
        open_issue(
            c, device, "device_down", "", stamp, "poll", detail=current.get("reason")
        )
    elif status in ("online", "partial"):
        close_issue(c, device, "device_down", "", stamp)
        if isinstance(current.get("ups"), dict):
            ups(c, device, current["ups"], stamp)
    after = current.get("ports")
    if isinstance(after, list):
        previous = answered(c, device, previous)
        settle(c, device, after, stamp)
    before = {
        p.get("port"): p for p in previous.get("ports") or [] if isinstance(p, dict)
    }
    if before and isinstance(after, list):
        links = previous.get("neighbors")
        # A physical adapter that carries a virtual switch (virtual.summary).
        carrying = (previous.get("esxi") or {}).get("uplinks") or []
        for p in after:
            if not isinstance(p, dict) or p.get("port") not in before:
                continue
            name = p["port"]
            was, now_ = (
                port_state(before[name].get("state")),
                port_state(p.get("state")),
            )
            if was == now_:
                continue
            port_event(
                c,
                device,
                name,
                now_,
                stamp,
                "poll",
                infra=was == "up" and (name in carrying or infrastructure(name, links)),
            )
    if routing is not None and previous_routing is not None:
        seen = tables(routing) & tables(previous_routing)
        old, new = neighbors(previous_routing), neighbors(routing)
        for subject in set(old) | set(new):
            if subject.split(" ")[0] not in seen:
                continue
            was, is_up = old.get(subject, False), new.get(subject, False)
            if was == is_up:
                continue
            neighbor_event(
                c,
                device,
                subject,
                is_up,
                stamp,
                "poll",
                detail=None if is_up else "No longer established",
            )
    sweep(c, stamp, device)


def minutes(seconds):
    return f"{round(seconds / 60)} min" if isinstance(seconds, int) else "unknown"


def ups(c, device, report, stamp):
    """Open and close UPS issues from one poll. An unread value changes nothing."""
    source, battery = report.get("source"), report.get("battery")
    charge, load = report.get("charge"), report.get("load")
    runtime = minutes(report.get("runtime"))

    def track(kind, subject, active, detail=None, severity=None):
        if active is None:
            return
        if active:
            open_issue(
                c, device, kind, subject, stamp, "poll", detail, severity=severity
            )
        else:
            close_issue(c, device, kind, subject, stamp)

    power = None if source is None else source == "battery"
    track(
        "ups_on_battery",
        "",
        power,
        f"Charge {charge if charge is not None else '?'}%, runtime left {runtime}",
    )
    track(
        "ups_bypass",
        "Output off" if source == "off" else "On bypass",
        None if source is None else source in ("bypass", "off"),
        "The connected equipment has no battery protection",
    )
    if source not in ("bypass", "off"):
        for subject in ("Output off", "On bypass"):
            close_issue(c, device, "ups_bypass", subject, stamp)
    for subject, active, severity in (
        ("Battery low", None if battery is None else battery == "low", "critical"),
        (
            "Battery depleted",
            None if battery is None else battery == "depleted",
            "critical",
        ),
        ("Battery fault", None if battery is None else battery == "fault", "critical"),
        ("Replace battery", report.get("replace"), "warning"),
        (
            "Self-test failed",
            None
            if report.get("test") in (None, "running")
            else report["test"] == "failed",
            "warning",
        ),
    ):
        track(
            "ups_battery",
            subject,
            active,
            f"Charge {charge if charge is not None else '?'}%, runtime left {runtime}",
            severity,
        )
    track(
        "ups_overload",
        "",
        None if load is None else load >= UPS_LOAD,
        f"Output load {load}%",
        "critical" if isinstance(load, int) and load >= 100 else "warning",
    )


def sweep(c, stamp=None, device=None):
    """End flaps that went quiet and syslog faults that were not repeated."""
    stamp = stamp or now()
    where = "" if device is None else " AND device=:d"
    for kind, quiet in (*QUIET.items(), ("hardware", FAULT_QUIET)):
        run(
            c,
            f"""UPDATE issues SET closed=seen+:quiet WHERE closed IS NULL AND kind=:k
            AND seen<:cut{where}""",
            quiet=quiet,
            k=kind,
            cut=stamp - quiet,
            d=device,
        )
    run(
        c,
        f"DELETE FROM issue_changes WHERE stamp<:cut{where}",
        cut=stamp - history.seconds("issues"),
        d=device,
    )
    run(
        c,
        f"DELETE FROM issues WHERE closed IS NOT NULL AND closed<:cut{where}",
        cut=stamp - history.seconds("issues"),
        d=device,
    )


def listing(c, user, *, site="", hours=24):
    """Open issues plus those closed within the window, newest first, for one scope."""
    sweep(c)
    cut = now() - hours * 3600
    rows = (
        run(
            c,
            """SELECT i.id,i.device,d.name AS device_name,d.site,d.platform,i.kind,i.subject,
            i.severity,i.detail,i.source,i.opened,i.seen,i.closed,i.changes
            FROM issues i JOIN devices d ON d.id=i.device
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
            AND (i.closed IS NULL OR i.closed>=:cut)
            ORDER BY CASE WHEN i.closed IS NULL THEN 0 ELSE 1 END,
            CASE i.severity WHEN 'critical' THEN 0 ELSE 1 END, i.seen DESC LIMIT 500""",
            tenant=user["tenant"],
            scope=user["scope"],
            site=site,
            cut=cut,
        )
        .mappings()
        .all()
    )
    out = []
    for r in rows:
        item = dict(r, title=KINDS.get(r["kind"], ("", r["kind"]))[1])
        out.append(item)
    syslog = run(
        c,
        """SELECT MAX(i.seen) FROM issues i JOIN devices d ON d.id=i.device
        WHERE i.source='syslog' AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)""",
        tenant=user["tenant"],
        scope=user["scope"],
    ).scalar()
    active = [i for i in out if i["closed"] is None]
    return {
        "issues": out,
        "summary": {
            "active": len(active),
            "critical": sum(i["severity"] == "critical" for i in active),
            "warning": sum(i["severity"] == "warning" for i in active),
            "kinds": {k: sum(i["kind"] == k for i in active) for k in KINDS},
            "devices": len({i["device"] for i in active}),
        },
        "syslog_seen": syslog,
        "hours": hours,
        "window": WINDOW,
        "changes": CHANGES,
    }


def timeline(c, user, uid):
    """What happened behind one issue: its state changes and what the device said, newest first."""
    row = (
        run(
            c,
            """SELECT i.device,i.kind,i.subject,i.opened,i.closed FROM issues i JOIN devices d ON d.id=i.device
            WHERE i.id=:id AND d.tenant=:tenant AND (:scope='' OR d.site=:scope)""",
            id=uid,
            tenant=user["tenant"],
            scope=user["scope"],
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    topic = "route" if row["kind"] in ("neighbor_down", "route_flap") else "port"
    changes = run(
        c,
        """SELECT state,stamp,source FROM issue_changes WHERE device=:d AND topic=:topic
        AND subject=:s ORDER BY stamp DESC LIMIT 50""",
        d=row["device"],
        topic=topic,
        s=row["subject"],
    ).mappings()
    return {"changes": [dict(r) for r in changes], "messages": said(c, user, row)}


# The kinds of syslog message and trap (syslog_intake.py) that tell about an issue.
SAID = {
    "link_down": ("link_down", "link_up"),
    "port_flap": ("link_down", "link_up", "err_disabled"),
    "err_disabled": ("err_disabled",),
    "neighbor_down": ("neighbor_down", "neighbor_up"),
    "route_flap": ("neighbor_down", "neighbor_up"),
    "hardware": ("hardware",),
    "mac_flap": ("mac_flap",),
}


def said(c, user, issue, limit=5):
    """The newest messages of the device about the subject of an issue."""
    import syslog_intake

    wanted = SAID.get(issue["kind"])
    if not wanted:
        return []
    # A message names the neighbor without its VRF. A poll can see a fault minutes late.
    subjects = {issue["subject"], issue["subject"].split(" (VRF ")[0]}
    rows = run(
        c,
        f"""SELECT stamp,tag,kind,subject,message FROM syslog_messages WHERE device=:d
        AND kind IN ({",".join(f"'{k}'" for k in wanted)}) AND stamp BETWEEN :a AND :b
        ORDER BY stamp DESC, id DESC LIMIT 500""",
        d=issue["device"],
        a=issue["opened"] - 600,
        b=(issue["closed"] or now()) + 60,
    ).mappings()
    full = user["role"] == "admin"
    return [
        {
            "stamp": r["stamp"],
            "tag": r["tag"],
            "message": r["message"] if full else syslog_intake.mask_users(r["message"]),
        }
        for r in rows
        if clean(r["subject"] or r["tag"] or r["kind"]) in subjects
    ][:limit]
