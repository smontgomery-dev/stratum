"""Network recommendations: a deterministic rules engine over what Stratum already holds.

Every finding comes from a documented rule (``RULES``, docs/recommendations.md) and
carries its severity, the evidence that triggered it and a recommended action. The
engine reads only stored, normalized data: the latest poll of each device, recent
poll samples, issues, classified syslog counts, connector state, backups, alert
rules, firmware targets and compliance outcomes. It never contacts a device and
never reads raw syslog text or configurations beyond the compliance outcome.

The same input always gives the same findings, so a finding can be trusted, tested
and compared over time. The optional AI review (ai_review.py) only sees a redacted
summary of these findings and facts.
"""

import datetime
import functools
import hashlib
import json
import os
import re

from fastapi import HTTPException

import assets
import backups
import capacity
import db
import issues as issue_store
import lifecycle
import platforms
import service_accounts
from db import now, run
from tenancy import scope

CRITERIA_VERSION = "1"
DAY = 86400
WINDOW_DAYS = 7
STALE = 900

SEVERITIES = ("critical", "high", "medium", "low")
# Points taken from a site's 100-point health score per finding.
WEIGHT = {"critical": 20, "high": 8, "medium": 3, "low": 1}

CATEGORIES = {
    "availability": "Availability",
    "redundancy": "Redundancy",
    "stability": "Stability",
    "capacity": "Capacity",
    "lifecycle": "Software lifecycle",
    "security": "Security posture",
    "configuration": "Configuration and drift",
    "visibility": "Monitoring coverage",
    "wireless": "Wireless",
}

# rule -> (category, title, criterion). The criterion is shown in the console and
# in docs/recommendations.md; keep them in step.
RULES = {
    "device_unreachable": (
        "availability",
        "Device not answering polls",
        "Last poll failed, or no poll for 15 minutes.",
    ),
    "connector_offline": (
        "availability",
        "Stratum Relay offline",
        "A remote site has no Stratum Relay connected now.",
    ),
    "link_down_open": (
        "availability",
        "Infrastructure link down",
        "An open link-down issue on a switch-to-switch, router or AP link.",
    ),
    "neighbor_down_open": (
        "availability",
        "Routing neighbor down",
        "An open routing-neighbor-down issue.",
    ),
    "single_uplink": (
        "redundancy",
        "Single uplink",
        "A switch with exactly one connected infrastructure link that is not an aggregate.",
    ),
    "single_upstream": (
        "redundancy",
        "All uplinks to one device",
        "Two or more infrastructure links, all to the same neighbor, none aggregated.",
    ),
    "single_connector": (
        "redundancy",
        "One Stratum Relay for a remote site",
        "A remote site with exactly one paired, unrevoked Stratum Relay.",
    ),
    "port_flapping": (
        "stability",
        "Recurring port flaps",
        "A port flap open now, or two or more flap episodes on one port in 7 days.",
    ),
    "route_flapping": (
        "stability",
        "Routing neighbor flapping",
        "A routing flap issue in the last 7 days.",
    ),
    "mac_flapping": (
        "stability",
        "MAC address flapping",
        "A MAC flap issue in the last 7 days (possible loop or dual-homed host).",
    ),
    "err_disabled": (
        "stability",
        "Ports error-disabled",
        "One or more ports error-disabled now.",
    ),
    "hardware_fault": (
        "stability",
        "Hardware fault reported",
        "A fan, power supply, temperature or module fault in the last 7 days.",
    ),
    "device_restarts": (
        "stability",
        "Unexpected restarts",
        "Restart or cold-start messages in the last 7 days.",
    ),
    "error_volume": (
        "stability",
        "High error log volume",
        "On average more than 100 syslog messages of severity error or worse per day over 7 days.",
    ),
    "duplex_mismatch": (
        "stability",
        "Duplex mismatch",
        "Duplex-mismatch messages in the last 7 days.",
    ),
    "uplink_utilization": (
        "capacity",
        "Uplink running hot",
        "An infrastructure link above 70% of its speed now and in at least 20% of samples over 24 hours (90% raises the severity).",
    ),
    "port_exhaustion": (
        "capacity",
        "Access ports nearly full",
        "90% or more of the access ports on a switch are connected.",
    ),
    "capacity_forecast": (
        "capacity",
        "Capacity runs out soon",
        "An uplink, PoE budget or DHCP range that is full now (high), or will be within 30 days (medium) or 90 days (low) if it keeps growing as measured.",
    ),
    "slow_access_ports": (
        "capacity",
        "Ports negotiated at 100 Mb/s or less",
        "Connected ports at 10 or 100 Mb/s (old devices or cabling).",
    ),
    "member_load": (
        "capacity",
        "Device CPU or memory high",
        "CPU or memory above 85% on the last poll.",
    ),
    "lifecycle_security_ended": (
        "lifecycle",
        "Release has no security support",
        "The running release train is past the vendor's end of security support.",
    ),
    "lifecycle_maintenance_ended": (
        "lifecycle",
        "Release has no bug-fix releases",
        "The running release train is past the vendor's end of software maintenance.",
    ),
    "lifecycle_ending": (
        "lifecycle",
        "Release support ends soon",
        "Security support for the running train ends within 180 days.",
    ),
    "lifecycle_older": (
        "lifecycle",
        "Release older than every tracked train",
        "The running train is older than the oldest train in Stratum's lifecycle table.",
    ),
    "hardware_ended": (
        "lifecycle",
        "Hardware has no vendor support",
        "The model is past the end of support date the vendor published or an administrator entered.",
    ),
    "hardware_security_ended": (
        "lifecycle",
        "Hardware gets no more security fixes",
        "The model is past the vendor's last date for security fixes.",
    ),
    "hardware_ending": (
        "lifecycle",
        "Hardware support ends within a year",
        "Vendor support or security fixes for the model end within 365 days.",
    ),
    "firmware_target": (
        "lifecycle",
        "Not on the organization's target release",
        "The running release differs from the firmware target set for the platform.",
    ),
    "firmware_mixed": (
        "lifecycle",
        "Mixed releases on the same model",
        "Devices of the same platform and model run different releases.",
    ),
    "firmware_update_available": (
        "lifecycle",
        "Firmware update available",
        "The controller (UniFi) reports an update for the device.",
    ),
    "compliance_fail": (
        "security",
        "Configuration check failing",
        "The latest backup does not meet a compliance baseline.",
    ),
    "auth_failures": (
        "security",
        "Repeated sign-in failures",
        "20 or more authentication-failure messages from a device in 7 days.",
    ),
    "legacy_ssh": (
        "security",
        "Legacy SSH algorithms allowed",
        "STRATUM_SSH_LEGACY=1 lets Stratum use SHA-1 key exchange and MACs.",
    ),
    "certificate_expiry": (
        "security",
        "Certificate expiring",
        "A Stratum Relay or hub certificate expires within 30 days (7 days raises the severity).",
    ),
    "unplanned_changes": (
        "configuration",
        "Configuration changed outside Stratum",
        "Configuration-change messages with no Stratum change plan for the site within an hour.",
    ),
    "no_backup": (
        "configuration",
        "No configuration backup schedule",
        "A managed switch without a backup schedule.",
    ),
    "typed_login": (
        "security",
        "Signs in with a typed login",
        "A device where Stratum could have an account of its own, and uses a login somebody typed.",
    ),
    "service_account_failing": (
        "security",
        "Stratum cannot change its password",
        "Two changes in a row of the password of Stratum's own account did not work.",
    ),
    "backup_stale": (
        "configuration",
        "Configuration backup failing or old",
        "Backups keep failing, or the last good one is older than twice the schedule.",
    ),
    "no_syslog": (
        "visibility",
        "Device not sending syslog",
        "The site has a syslog receiver but the device sent nothing in 7 days.",
    ),
    "no_alerts": (
        "visibility",
        "No alert rules",
        "A site with devices and no alert rule.",
    ),
    "wireless_retries": (
        "wireless",
        "High radio retries",
        "A radio with more than 15% retries.",
    ),
    "wireless_density": (
        "wireless",
        "Many clients per access point",
        "More than 50 clients per joined AP on average.",
    ),
    "ap_offline": (
        "wireless",
        "Access point offline",
        "An access point that the controller reports offline.",
    ),
}

ACCESS = re.compile(r"(?i)^(gi|gigabitethernet|fa|fastethernet|ge-|ethernet|eth|\d)")
AGGREGATE = re.compile(r"(?i)^(po|port-channel|bond|lag|ae)\d")
SPEED = re.compile(r"(?i)^\s*([\d.]+)\s*([kmgt])?")
SCALE = {None: 1e6, "k": 1e3, "m": 1e6, "g": 1e9, "t": 1e12}
CONTROLLERS = {"aos8", "c9800", "unifi", "meraki", "fortiap"}


def speed_bps(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value) * 1e6
    return _speed_text(str(value))


@functools.lru_cache(maxsize=512)
def _speed_text(value):
    # A fleet reports a handful of distinct speed strings across 100,000+ ports.
    m = SPEED.match(value)
    if not m:
        return None
    return float(m.group(1)) * SCALE[(m.group(2) or "").lower() or None]


def finding(
    rule, severity, *, site, device=None, subject="", evidence=(), action="", page=""
):
    category, title, criterion = RULES[rule]
    key = "|".join([rule, site or "", (device or {}).get("id", ""), subject])
    return {
        "id": hashlib.sha256(key.encode()).hexdigest()[:16],
        "rule": rule,
        "category": category,
        "severity": severity,
        "title": title,
        "criterion": criterion,
        "site": site,
        "device": (device or {}).get("id"),
        "device_name": (device or {}).get("name"),
        "platform": (device or {}).get("platform"),
        "subject": subject,
        "evidence": [{"label": k, "value": v} for k, v in evidence],
        "action": action,
        "page": page,
    }


# ---------------------------------------------------------------- facts


def gather(c, user, site=""):
    """Everything the rules read, for the user's scope (and one site if given)."""
    params = dict(scope(user), site=site)
    where = "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)"
    t = now()
    since = t - WINDOW_DAYS * DAY
    devices = []
    for r in run(
        c,
        f"SELECT id,name,site,platform,parent,due,latest FROM devices WHERE {where} AND offline_at IS NULL ORDER BY name",
        **params,
    ).mappings():
        d = dict(r)
        try:
            d["latest"] = json.loads(d["latest"] or "{}")
        except ValueError:
            d["latest"] = {}
        devices.append(d)
    ids = {d["id"] for d in devices}
    sites = [
        r.name
        for r in run(
            c,
            "SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope) AND (:site='' OR name=:site) ORDER BY name",
            **params,
        )
    ]
    found = [
        dict(r)
        for r in run(
            c,
            """SELECT i.device,i.kind,i.subject,i.severity,i.opened,i.seen,i.closed,i.changes,i.detail
            FROM issues i JOIN devices d ON d.id=i.device
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
            AND d.offline_at IS NULL AND (i.closed IS NULL OR i.seen>=:since)""",
            since=since,
            **params,
        ).mappings()
    ]
    syslog: dict[str, dict[str, tuple[int, int]]] = {}
    stamps: dict[str, list[int]] = {}
    try:
        for r in run(
            c,
            f"""SELECT device,kind,COUNT(*) AS n,SUM(CASE WHEN severity<=3 THEN 1 ELSE 0 END) AS errors
            FROM syslog_messages WHERE {where} AND stamp>=:since AND device IS NOT NULL GROUP BY device,kind""",
            since=since,
            **params,
        ).mappings():
            syslog.setdefault(r["device"], {})[r["kind"]] = (
                int(r["n"]),
                int(r["errors"] or 0),
            )
        for r in run(
            c,
            f"""SELECT device,site,stamp FROM syslog_messages WHERE {where} AND stamp>=:since
            AND kind='config_change' AND device IS NOT NULL ORDER BY stamp DESC LIMIT 500""",
            since=since,
            **params,
        ):
            stamps.setdefault(r.device, []).append(r.stamp)
        receivers = {
            r.site
            for r in run(
                c,
                "SELECT site FROM syslog_receivers WHERE tenant=:tenant AND (:scope='' OR site=:scope)",
                **params,
            )
        }
    except Exception:  # noqa: BLE001 - syslog tables absent on an older schema
        receivers = set()
    plans: dict[str, list[int]] = {}
    for r in run(
        c,
        f"SELECT site,stamp FROM change_plans WHERE {where} AND stamp>=:since",
        since=since - 3600,
        **params,
    ):
        plans.setdefault(r.site, []).append(r.stamp)
    remote = {
        r.site
        for r in run(
            c,
            "SELECT site FROM remote_sites WHERE tenant=:tenant AND (:scope='' OR site=:scope)",
            **params,
        )
    }
    connectors: dict[str, list[dict]] = {}
    for r in run(
        c,
        f"""SELECT site,name,session_id,last_seen,certificate_expires FROM site_connectors
        WHERE {where} AND revoked IS NULL AND certificate IS NOT NULL""",
        **params,
    ).mappings():
        connectors.setdefault(r["site"], []).append(dict(r))
    backups = {
        r.device: dict(r._mapping)
        for r in run(
            c,
            """SELECT j.device,j.hours,j.outcome,j.fails,j.reason,j.good AS newest
            FROM backup_jobs j JOIN devices d ON d.id=j.device
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
            AND d.offline_at IS NULL""",
            **params,
        )
    }
    alerting = {
        r.site
        for r in run(
            c, f"SELECT DISTINCT site FROM alert_rules WHERE {where}", **params
        )
    }
    targets = dict(
        run(
            c,
            "SELECT platform,version FROM firmware_targets WHERE tenant=:tenant",
            **params,
        ).all()
    )
    hub = None
    if user.get("platform_admin"):
        hub = run(
            c, "SELECT certificate_expires FROM hub_status WHERE name='hub'"
        ).scalar()
    return {
        "now": t,
        "since": since,
        "sites": sites,
        "devices": devices,
        "ids": ids,
        "issues": found,
        "syslog": syslog,
        "config_changes": stamps,
        "receivers": receivers,
        "plans": plans,
        "remote": remote,
        "connectors": connectors,
        "backups": backups,
        "accounts": service_accounts.findings(c, params),
        "alerting": alerting,
        "targets": targets,
        "hardware": assets.reader(c, params["tenant"]),
        "hub_expires": hub,
    }


def utilization_history(c, device, ports, since):
    """Share of 24 h samples where each port ran above 70% of its speed."""
    hits = {p: 0 for p in ports}
    total = 0
    for (payload,) in run(
        c,
        "SELECT payload FROM samples WHERE device=:d AND stamp>=:s ORDER BY stamp DESC LIMIT 720",
        d=device,
        s=since,
    ):
        try:
            sample = json.loads(payload)
        except ValueError:
            continue
        total += 1
        for p in sample.get("ports") or []:
            if p.get("port") in hits:
                cap = speed_bps(p.get("speed"))
                rate = max(p.get("rx_bps") or 0, p.get("tx_bps") or 0)
                if cap and rate / cap >= 0.7:
                    hits[p["port"]] += 1
    return {p: (n / total if total else 0.0) for p, n in hits.items()}, total


# ---------------------------------------------------------------- rules


def _online(d, t):
    latest = d["latest"]
    if not latest:
        return None
    if latest.get("status") == "error":
        return False
    return not (
        d.get("due") and t > d["due"] + 60 and t - (latest.get("stamp") or 0) > STALE
    )


def device_rules(c, f, d):
    t = f["now"]
    site = d["site"]
    latest = d["latest"]
    up = _online(d, t)
    if up is False:
        age = t - (latest.get("stamp") or t)
        yield finding(
            "device_unreachable",
            "critical",
            site=site,
            device=d,
            evidence=[
                ("Last poll", latest.get("status") or "none"),
                ("Reason", str(latest.get("reason") or "No answer")[:80]),
                ("Minutes since last sample", age // 60),
            ],
            action="Check power, the management path from the Stratum Relay, and the monitoring account.",
            page="devices",
        )
    if not up:
        return
    ports = latest.get("ports") or []
    neighbors = latest.get("neighbors") or []
    switch = (
        d["platform"] not in CONTROLLERS
        and not platforms.is_firewall(d["platform"])
        and not platforms.is_host(d["platform"])
        and bool(ports)
    )

    # Redundancy
    if switch:
        infra = [
            p
            for p in ports
            if str(p.get("state", "")).lower() in issue_store.UP_PORT
            and issue_store.infrastructure(p.get("port"), neighbors)
        ]
        aggregates = [p for p in infra if AGGREGATE.match(str(p.get("port")))]
        # AP-only neighbors are downstream; leave them out of uplink counting.
        uplinks = [
            p
            for p in infra
            if AGGREGATE.match(str(p.get("port")))
            or any(
                n.get("port") == p.get("port")
                and set(n.get("capabilities") or [])
                - {"access-point", "station", "telephone"}
                for n in neighbors
            )
        ]
        if len(uplinks) == 1 and not aggregates:
            peer = next(
                (
                    n.get("remote_name")
                    for n in neighbors
                    if n.get("port") == uplinks[0]["port"]
                ),
                None,
            )
            yield finding(
                "single_uplink",
                "high",
                site=site,
                device=d,
                subject=uplinks[0]["port"],
                evidence=[
                    ("Uplink", uplinks[0]["port"]),
                    ("Neighbor", peer or "unknown"),
                    ("Speed", uplinks[0].get("speed") or "unknown"),
                ],
                action="Add a second uplink, ideally to a second upstream switch, and bundle the links (LACP or MLAG/vPC).",
                page="wizards",
            )
        elif len(uplinks) >= 2 and not aggregates:
            peers = {
                n.get("remote_name")
                for n in neighbors
                if n.get("port") in {p["port"] for p in uplinks}
                and set(n.get("capabilities") or [])
                - {"access-point", "station", "telephone"}
            }
            if len(peers) == 1:
                yield finding(
                    "single_upstream",
                    "low",
                    site=site,
                    device=d,
                    evidence=[
                        ("Links", len(uplinks)),
                        ("Neighbor", next(iter(peers)) or "unknown"),
                    ],
                    action="If the neighbor is a single chassis, home the links to two upstream switches; bundle parallel links so none sits blocked by spanning tree.",
                    page="wizards",
                )

        # Capacity
        hot = []
        for p in infra:
            cap = speed_bps(p.get("speed"))
            rate = max(p.get("rx_bps") or 0, p.get("tx_bps") or 0)
            if cap and rate / cap >= 0.7:
                hot.append((p["port"], rate / cap, p.get("speed")))
        if hot:
            share, total = utilization_history(c, d["id"], [h[0] for h in hot], t - DAY)
            for port, ratio, speed in hot:
                if total and share[port] < 0.2:
                    continue
                yield finding(
                    "uplink_utilization",
                    "high" if ratio >= 0.9 else "medium",
                    site=site,
                    device=d,
                    subject=port,
                    evidence=[
                        ("Port", port),
                        ("Speed", speed),
                        ("Utilization now", f"{ratio:.0%}"),
                        ("Samples above 70% (24 h)", f"{share[port]:.0%} of {total}"),
                    ],
                    action="Add capacity: another member in the bundle, a faster optic, or move heavy hosts closer to their servers.",
                    page="interfaces",
                )
        access = [
            p
            for p in ports
            if ACCESS.match(str(p.get("port")))
            and not issue_store.infrastructure(p.get("port"), neighbors)
            and (speed_bps(p.get("speed")) or 0) < 10e9
        ]
        if len(access) >= 12:
            used = sum(
                1
                for p in access
                if str(p.get("state", "")).lower() in issue_store.UP_PORT
            )
            if used / len(access) >= 0.9:
                yield finding(
                    "port_exhaustion",
                    "low",
                    site=site,
                    device=d,
                    evidence=[("Access ports", len(access)), ("Connected", used)],
                    action="Plan another access switch or reclaim unused ports before the next move.",
                    page="interfaces",
                )
        slow = [
            p["port"]
            for p in ports
            if str(p.get("state", "")).lower() in issue_store.UP_PORT
            and (speed_bps(p.get("speed")) or 1e12) <= 100e6
        ]
        if slow:
            yield finding(
                "slow_access_ports",
                "low",
                site=site,
                device=d,
                evidence=[("Ports", len(slow)), ("Examples", ", ".join(slow[:5]))],
                action="Check cabling and the attached devices; replace or re-terminate where gigabit is expected.",
                page="interfaces",
            )
        errd = [p["port"] for p in ports if "err" in str(p.get("state", "")).lower()]
        if errd:
            yield finding(
                "err_disabled",
                "medium",
                site=site,
                device=d,
                evidence=[("Ports", len(errd)), ("Examples", ", ".join(errd[:5]))],
                action="Find the cause (BPDU guard, port security, storm control), fix it, then bounce the port. Consider errdisable recovery with an interval.",
                page="interfaces",
            )

    member = latest.get("unifi_member") or {}
    for label, key in (("CPU", "cpu_pct"), ("Memory", "memory_pct")):
        value = member.get(key)
        if isinstance(value, (int, float)) and value > 85:
            yield finding(
                "member_load",
                "medium",
                site=site,
                device=d,
                subject=label,
                evidence=[(label, f"{value:.0f}%")],
                action="Check for loops or broadcast storms, then consider a larger model.",
                page="devices",
            )
    if member.get("updatable"):
        yield finding(
            "firmware_update_available",
            "low",
            site=site,
            device=d,
            evidence=[("Release", latest.get("release") or "unknown")],
            action="Schedule the controller's firmware update in a maintenance window.",
            page="firmware",
        )

    # Lifecycle
    life = lifecycle.status(d["platform"], latest.get("release"))
    if life and life["state"] != "supported":
        rule, severity = {
            "security_ended": ("lifecycle_security_ended", "high"),
            "maintenance_ended": ("lifecycle_maintenance_ended", "medium"),
            "ending": ("lifecycle_ending", "low"),
            "older": ("lifecycle_older", "medium"),
        }[life["state"]]
        evidence = [("Release", latest.get("release")), ("Train", life["train"])]
        if life["state"] == "older":
            evidence.append(("Oldest tracked train", life["oldest_listed"]))
        else:
            evidence += [
                ("End of maintenance", life["maintenance"]),
                ("End of security support", life["security"]),
            ]
        evidence.append(("Source", life["source"]))
        yield finding(
            rule,
            severity,
            site=site,
            device=d,
            evidence=evidence,
            action="Move to a supported recommended release for the model and set it as the organization's firmware target.",
            page="firmware",
        )
    dates = f["hardware"](latest.get("model"))
    state = lifecycle.hardware_state(
        dates, datetime.datetime.fromtimestamp(f["now"], datetime.UTC).date()
    )
    if state in ("ended", "security_ended", "ending"):
        evidence = [("Model", latest.get("model"))]
        if dates["security"]:
            evidence.append(("Last security fixes", dates["security"]))
        if dates["support"]:
            evidence.append(("End of support", dates["support"]))
        if dates["source"]:
            evidence.append(("Source", dates["source"]))
        yield finding(
            "hardware_" + state,
            {"ended": "high", "security_ended": "high", "ending": "medium"}[state],
            site=site,
            device=d,
            evidence=evidence,
            action="Plan a replacement and check that a warranty or contract covers the device until then.",
            page="lifecycle",
        )
    target = f["targets"].get(d["platform"])
    if target and latest.get("release") and latest["release"] != target:
        yield finding(
            "firmware_target",
            "medium",
            site=site,
            device=d,
            evidence=[("Running", latest["release"]), ("Target", target)],
            action="Upgrade to the target release in a maintenance window.",
            page="firmware",
        )

    # Wireless
    joined = latest.get("joined_aps")
    clients = latest.get("clients")
    if (
        isinstance(joined, int)
        and joined
        and isinstance(clients, int)
        and clients / joined > 50
    ):
        yield finding(
            "wireless_density",
            "medium",
            site=site,
            device=d,
            evidence=[
                ("Clients", clients),
                ("Joined APs", joined),
                ("Clients per AP", round(clients / joined)),
            ],
            action="Add access points where clients cluster, or narrow channel widths and raise minimum data rates to spread load.",
            page="wireless",
        )
    for m in (latest.get("unifi") or {}).get("devices") or []:
        if m.get("role") == "ap" and m.get("state") not in (None, "online"):
            yield finding(
                "ap_offline",
                "medium",
                site=site,
                device=d,
                subject=str(m.get("id") or m.get("name")),
                evidence=[("Access point", m.get("name")), ("Model", m.get("model"))],
                action="Check the AP's switch port and PoE budget, then re-adopt it.",
                page="aps",
            )
        for radio in m.get("radios") or []:
            retries = radio.get("retries_pct")
            if isinstance(retries, (int, float)) and retries > 15:
                yield finding(
                    "wireless_retries",
                    "medium",
                    site=site,
                    device=d,
                    subject=f"{m.get('id')}/{radio.get('band_ghz')}",
                    evidence=[
                        ("Access point", m.get("name")),
                        ("Band", f"{radio.get('band_ghz')} GHz"),
                        ("Channel", radio.get("channel")),
                        ("Retries", f"{retries:.1f}%"),
                    ],
                    action="Look for co-channel interference; change channel or reduce width and transmit power.",
                    page="aps",
                )


def issue_rules(f, by_id):
    flaps: dict[tuple, dict] = {}
    for i in f["issues"]:
        d = by_id.get(i["device"])
        if not d:
            continue
        site = d["site"]
        current = i["closed"] is None
        kind = i["kind"]
        if kind == "link_down" and current:
            yield finding(
                "link_down_open",
                "critical",
                site=site,
                device=d,
                subject=i["subject"],
                evidence=[
                    ("Port", i["subject"]),
                    ("Down for (minutes)", (f["now"] - i["opened"]) // 60),
                ],
                action="Restore the link: check optics, cabling and the far end. Until then the path has no redundancy.",
                page="monitoring",
            )
        elif kind == "neighbor_down" and current:
            yield finding(
                "neighbor_down_open",
                "critical",
                site=site,
                device=d,
                subject=i["subject"],
                evidence=[
                    ("Neighbor", i["subject"]),
                    ("Down for (minutes)", (f["now"] - i["opened"]) // 60),
                ],
                action="Check the peer, the link under it and any recent policy or authentication change.",
                page="routing",
            )
        elif kind in ("port_flap", "route_flap", "mac_flap"):
            key = (kind, i["device"], i["subject"])
            entry = flaps.setdefault(
                key, {"episodes": 0, "changes": 0, "open": False, "device": d}
            )
            entry["episodes"] += 1
            entry["changes"] += i["changes"] or 0
            entry["open"] |= current
        elif kind == "hardware":
            yield finding(
                "hardware_fault",
                "high",
                site=site,
                device=d,
                subject=i["subject"],
                evidence=[
                    ("Component", i["subject"]),
                    ("Detail", (i["detail"] or "")[:80]),
                    ("Still active", "yes" if current else "no"),
                ],
                action="Open a hardware case with the vendor; check the spare and the support contract.",
                page="monitoring",
            )
    rule = {
        "port_flap": "port_flapping",
        "route_flap": "route_flapping",
        "mac_flap": "mac_flapping",
    }
    for (kind, _device, subject), e in flaps.items():
        if kind == "port_flap" and not e["open"] and e["episodes"] < 2:
            continue
        yield finding(
            rule[kind],
            "medium" if kind == "mac_flap" else "high",
            site=e["device"]["site"],
            device=e["device"],
            subject=subject,
            evidence=[
                ("Subject", subject),
                ("Episodes (7 days)", e["episodes"]),
                ("State changes", e["changes"]),
                ("Active now", "yes" if e["open"] else "no"),
            ],
            action={
                "port_flap": "Replace the cable or optic, check the far-end NIC, and look for power-saving features on the host.",
                "route_flap": "Check the underlying link for errors, timers and MTU on both peers; consider BFD to fail fast and cleanly.",
                "mac_flap": "Look for a loop or a host teamed across two switches without a bundle; confirm spanning tree and edge-port protection.",
            }[kind],
            page="monitoring",
        )


def syslog_rules(f, by_id):
    for device, kinds in f["syslog"].items():
        d = by_id.get(device)
        if not d:
            continue
        site = d["site"]
        errors = sum(e for _n, e in kinds.values())
        if errors > 100 * WINDOW_DAYS:
            top = sorted(kinds.items(), key=lambda kv: -kv[1][1])[:3]
            yield finding(
                "error_volume",
                "medium",
                site=site,
                device=d,
                evidence=[
                    ("Errors (7 days)", errors),
                    ("Per day", errors // WINDOW_DAYS),
                    ("Top kinds", ", ".join(k for k, _ in top)),
                ],
                action="Review the top message kinds in Syslog and fix the cause; noisy logs hide real faults.",
                page="syslog",
            )
        count = kinds.get("auth_failure", (0, 0))[0]
        if count >= 20:
            yield finding(
                "auth_failures",
                "high",
                site=site,
                device=d,
                evidence=[("Failures (7 days)", count)],
                action="Restrict management access to the management networks (ACL or VTY access-class), and check for a stale saved password.",
                page="syslog",
            )
        count = kinds.get("device_restart", (0, 0))[0]
        if count:
            yield finding(
                "device_restarts",
                "medium",
                site=site,
                device=d,
                evidence=[("Restart messages (7 days)", count)],
                action="Check for crash files, power events and known defects for the release.",
                page="syslog",
            )
        count = kinds.get("duplex_mismatch", (0, 0))[0]
        if count:
            yield finding(
                "duplex_mismatch",
                "medium",
                site=site,
                device=d,
                evidence=[("Messages (7 days)", count)],
                action="Set both ends to auto-negotiate (or both fixed to the same speed and duplex).",
                page="interfaces",
            )
    for device, stamps in f["config_changes"].items():
        d = by_id.get(device)
        if not d:
            continue
        planned = f["plans"].get(d["site"], [])
        loose = [s for s in stamps if not any(abs(s - p) <= 3600 for p in planned)]
        if loose:
            yield finding(
                "unplanned_changes",
                "medium",
                site=d["site"],
                device=d,
                evidence=[
                    ("Changes without a plan (7 days)", len(loose)),
                    ("Most recent (minutes ago)", (f["now"] - max(loose)) // 60),
                ],
                action="Confirm who made the change, take a fresh backup and compare it with the previous version; route future changes through a wizard or change plan.",
                page="backups",
            )


def site_rules(f, by_id, user):
    t = f["now"]
    per_site: dict[str, list[dict]] = {}
    for d in f["devices"]:
        per_site.setdefault(d["site"], []).append(d)
    for site in f["sites"]:
        members = per_site.get(site, [])
        if site in f["remote"]:
            paired = f["connectors"].get(site, [])
            live = [
                x for x in paired if x["session_id"] and (x["last_seen"] or 0) > t - 120
            ]
            if paired and not live:
                yield finding(
                    "connector_offline",
                    "critical",
                    site=site,
                    evidence=[
                        ("Paired Stratum Relays", len(paired)),
                        ("Connected", 0),
                    ],
                    action="Check the Stratum Relay host, its network path to the hub and its certificate.",
                    page="locations",
                )
            if len(paired) == 1:
                yield finding(
                    "single_connector",
                    "medium",
                    site=site,
                    evidence=[("Paired Stratum Relays", 1)],
                    action="Pair a second Stratum Relay on another host so polling and syslog survive one failure.",
                    page="locations",
                )
            for x in paired:
                left = (x["certificate_expires"] or 0) - t
                if x["certificate_expires"] and left < 30 * DAY:
                    yield finding(
                        "certificate_expiry",
                        "critical" if left < 7 * DAY else "high",
                        site=site,
                        subject="connector:" + x["name"],
                        evidence=[
                            ("Stratum Relay", x["name"]),
                            ("Days left", max(0, left // DAY)),
                        ],
                        action="Renew the Stratum Relay certificate (re-pair if renewal fails).",
                        page="locations",
                    )
        if members and site not in f["alerting"] and user["role"] == "admin":
            yield finding(
                "no_alerts",
                "low",
                site=site,
                evidence=[("Devices", len(members))],
                action="Add alert rules so device-down and critical issues reach email or Teams.",
                page="alerts",
            )
        for d in members:
            if (
                d["platform"] in CONTROLLERS
                or d["platform"] == "unifi-device"
                or d.get("parent")
            ):
                continue
            if _online(d, t) is not True:
                continue
            if site in f["receivers"] and d["id"] not in f["syslog"]:
                yield finding(
                    "no_syslog",
                    "low",
                    site=site,
                    device=d,
                    evidence=[("Messages (7 days)", 0)],
                    action="Run the switch setup wizard to point syslog and SNMPv3 traps at the Stratum Relay.",
                    page="wizards",
                )
            if user["role"] == "admin":
                account = f["accounts"].get(d["id"])
                if account == "typed":
                    yield finding(
                        "typed_login",
                        "low",
                        site=site,
                        device=d,
                        action="Let Stratum make its own account there. It then changes the password by itself.",
                        page="switch-passwords",
                    )
                elif account:
                    yield finding(
                        "service_account_failing",
                        "medium",
                        site=site,
                        device=d,
                        evidence=[("Last try", account)],
                        action="Fix what the last try says, then choose Change now or Try again.",
                        page="switch-passwords",
                    )
                job = f["backups"].get(d["id"])
                if not platforms.has(d["platform"], platforms.BACKUP):
                    pass
                elif not job or not job["hours"]:
                    yield finding(
                        "no_backup",
                        "low",
                        site=site,
                        device=d,
                        action="Schedule configuration backups so drift and compliance can be checked.",
                        page="backups",
                    )
                # The last good read, not the last change: a configuration nobody
                # touches stays the newest version for months.
                elif job["fails"] >= 2 or (
                    job["newest"] and t - job["newest"] > 2 * job["hours"] * 3600
                ):
                    yield finding(
                        "backup_stale",
                        "medium",
                        site=site,
                        device=d,
                        evidence=[
                            (
                                "Last outcome",
                                backups.WHY.get(
                                    job["reason"] or "", job["outcome"] or "none"
                                ),
                            ),
                            (
                                "Last good backup (hours ago)",
                                (t - job["newest"]) // 3600
                                if job["newest"]
                                else "none",
                            ),
                        ],
                        action="Fix the backup (account rights, reachability) and confirm a fresh copy.",
                        page="backups",
                    )
    if f["hub_expires"] and f["hub_expires"] - t < 30 * DAY:
        left = f["hub_expires"] - t
        yield finding(
            "certificate_expiry",
            "critical" if left < 7 * DAY else "high",
            site="",
            subject="hub",
            evidence=[
                ("Certificate", "Stratum Relay hub"),
                ("Days left", max(0, left // DAY)),
            ],
            action="Renew the hub certificate before Stratum Relays are refused.",
            page="settings",
        )
    if os.getenv("STRATUM_SSH_LEGACY") == "1" and user.get("platform_admin"):
        yield finding(
            "legacy_ssh",
            "medium",
            site="",
            evidence=[("Setting", "STRATUM_SSH_LEGACY=1")],
            action="Upgrade the switches that need SHA-1 and turn the setting off.",
            page="settings",
        )


def fleet_rules(f):
    groups: dict[tuple[str, str], dict[str, list[dict]]] = {}
    for d in f["devices"]:
        release = d["latest"].get("release")
        model = d["latest"].get("model")
        if release and model:
            groups.setdefault((d["platform"], model), {}).setdefault(
                release, []
            ).append(d)
    for (platform, model), releases in groups.items():
        if len(releases) < 2:
            continue
        counts = sorted(((len(v), k) for k, v in releases.items()), reverse=True)
        yield finding(
            "firmware_mixed",
            "low",
            site="",
            subject=f"{platform}/{model}",
            evidence=[
                ("Model", model),
                ("Releases", ", ".join(f"{k} ({n})" for n, k in counts)),
            ],
            action="Standardize on one release per model and set it as the firmware target.",
            page="firmware",
        )


GROW = {
    "uplink": "Add capacity: another member in the bundle or a faster optic, or move heavy hosts closer to their servers.",
    "poe": "Add a power supply or move powered devices to another switch before the next one is connected.",
    "dhcp": "Widen the range, shorten the lease time, or split the subnet.",
}


def capacity_rules(c, f, by_id, user):
    found = capacity.listing(
        c,
        user["tenant"],
        user["scope"],
        f["site"],
        clients=not user.get("monitor_only"),
    )
    for x in found:
        days = capacity.left(x, f["now"])
        if days is None or days > 90:
            continue
        evidence = [
            ("In use on a busy day", f"{x['used'] / x['size']:.0%}"),
            ("Counts as full at", f"{x['full_level'] / x['size']:.0%}"),
        ]
        if days:
            evidence.append(("Full in about", capacity.about(days)))
        yield finding(
            "capacity_forecast",
            "high" if not days else "medium" if days <= capacity.SOON else "low",
            site=x["site"],
            device=by_id.get(x["source"]),
            subject=f"{capacity.TITLES[x['kind']]} {x['subject'] if x['kind'] != 'dhcp' else x['label']}",
            evidence=evidence,
            action=GROW[x["kind"]],
            page="capacity",
        )


def compliance_rules(user, by_id):
    if user["role"] != "admin":
        return
    import compliance
    from compliance_checks import SERIOUS, shorten

    try:
        report = compliance.report(user)
    except HTTPException:
        return
    for row in report["devices"]:
        if not row["failing"]:
            continue
        failed = [x["key"] for x in row["failing"]]
        d = by_id.get(row["id"])
        yield finding(
            "compliance_fail",
            "high" if set(failed) & set(SERIOUS) else "medium",
            site=row["site"],
            device=d,
            evidence=[
                ("Failing checks", shorten([x["name"] for x in row["failing"]], 8))
            ],
            action="Open the device on the Compliance page: it shows what differs and, where Stratum knows them, the lines that fix it.",
            page="compliance",
        )


# ---------------------------------------------------------------- report


def score(findings):
    lost = sum(WEIGHT[x["severity"]] for x in findings)
    value = max(0, 100 - lost)
    grade = "A" if value >= 90 else "B" if value >= 75 else "C" if value >= 50 else "D"
    return {"score": value, "grade": grade}


def evaluate(user, site=""):
    with db.engine.connect() as c:
        if (
            site
            and not run(
                c,
                "SELECT 1 FROM sites WHERE tenant=:tenant AND name=:s AND (:scope='' OR name=:scope)",
                s=site,
                **scope(user),
            ).first()
        ):
            raise HTTPException(404, "Site unavailable")
        f = gather(c, user, site)
        by_id = {d["id"]: d for d in f["devices"]}
        found = []
        for d in f["devices"]:
            found.extend(device_rules(c, f, d))
        found.extend(issue_rules(f, by_id))
        found.extend(syslog_rules(f, by_id))
        found.extend(site_rules(f, by_id, user))
        found.extend(fleet_rules(f))
        found.extend(capacity_rules(c, dict(f, site=site), by_id, user))
    found.extend(compliance_rules(user, by_id))
    if site:
        found = [x for x in found if x["site"] in (site, "")]
    unique: dict[str, dict] = {}
    for x in found:
        unique.setdefault(x["id"], x)
    found = sorted(
        unique.values(),
        key=lambda x: (
            SEVERITIES.index(x["severity"]),
            x["category"],
            x["site"] or "",
            x["device_name"] or "",
            x["subject"],
        ),
    )
    sites = {}
    for name in f["sites"]:
        mine = [x for x in found if x["site"] == name]
        sites[name] = dict(
            score(mine),
            devices=sum(1 for d in f["devices"] if d["site"] == name),
            counts={s: sum(1 for x in mine if x["severity"] == s) for s in SEVERITIES},
        )
    return {
        "generated": f["now"],
        "criteria_version": CRITERIA_VERSION,
        "lifecycle_reviewed": lifecycle.REVIEWED,
        "window_days": WINDOW_DAYS,
        "site": site,
        "overall": dict(
            score(found),
            devices=len(f["devices"]),
            counts={s: sum(1 for x in found if x["severity"] == s) for s in SEVERITIES},
        ),
        "sites": sites,
        "categories": CATEGORIES,
        "findings": found,
    }


def criteria():
    return {
        "version": CRITERIA_VERSION,
        "window_days": WINDOW_DAYS,
        "weights": WEIGHT,
        "categories": CATEGORIES,
        "lifecycle_reviewed": lifecycle.REVIEWED,
        "rules": [
            {"rule": k, "category": v[0], "title": v[1], "criterion": v[2]}
            for k, v in RULES.items()
        ],
    }
