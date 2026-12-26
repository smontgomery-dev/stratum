"""The UDP ports site connectors receive syslog and SNMP traps on.

Set per connector, because the reason to move a port is another program on that
one computer, and because each connector reports its own listeners. The setting
is empty until someone sets it here. Order of precedence at the connector:

1. the port set in the console (this module, migration 090);
2. the connector's own setting: the CONNECTOR_INTAKE_PORTS environment value,
   then the Windows app or the installer option;
3. 514 for syslog and 162 for SNMP traps.

So a connector installed on 5514 stays there until somebody chooses otherwise,
and an upgrade or reconnect never moves it. The setting travels in the site
settings of the encrypted connector channel (connector_hub.site_config), the
connector rebinds without a restart (site_receiver.Intake.request_ports) and
reports what it really listens on. A Docker connector cannot change the port its
host publishes: the console shows the command to run there instead.
"""

import json

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
from db import now, run

STANDARD = {"udp": 514, "snmp": 162}
FIELDS = {"udp": "syslog", "snmp": "traps"}
LABELS = {"udp": "Syslog", "snmp": "SNMP traps"}
# Already used by the connector: syslog over TLS and the DHCP/DNS agents.
RESERVED = (6514, 6516)
# Always allowed in Windows Firewall by the connector's installer, so a move to
# one of them needs nobody at that computer (windows/site_firewall.py ALTERNATES).
OPENED = (5140, 5162, 5514, 10162, 10514)
RULE = "Stratum Site Connector (syslog and traps over UDP)"
SENDER_DAYS = 7


class Ports(BaseModel):
    """A left-out port is not changed. null returns it to the connector's own."""

    model_config = ConfigDict(extra="forbid")
    syslog: int | None = Field(default=None, ge=1, le=65535, strict=True)
    traps: int | None = Field(default=None, ge=1, le=65535, strict=True)


def requested(row) -> dict[str, int]:
    """What the console asks this connector for. Empty when nobody set a port."""
    found = {"udp": row.get("syslog_port"), "snmp": row.get("trap_port")}
    return {kind: port for kind, port in found.items() if port}


def _number(value):
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536:
        return value
    return None


def _table(status, name):
    value = status.get(name)
    return value if isinstance(value, dict) else {}


def _text(value, limit=200):
    return value[:limit] if isinstance(value, str) else ""


def actual(status, kind, docker=False):
    """The port devices reach, as the connector reports it, or None."""
    if "ports" in status:
        return _number(_table(status, "ports").get(kind))
    # Connectors before 0.9.0 report only what listens. In Docker that is the
    # number inside the container, published as the standard port.
    port = _number(_table(status, "listening").get(kind))
    return STANDARD[kind] if docker and port in (5514, 5162) else port


def _state(kind, port, wanted, status, online, fresh, docker):
    """(state, sentence) for one listener. States: own, applied, pending, failed,
    offline, unsupported, host, blocked, off."""
    label = LABELS[kind]
    listening = kind in _table(status, "listening")
    down = _text(_table(status, "failed").get(kind))
    closed = _table(status, "windows_firewall").get(kind) is False
    missed = _table(status, "missed").get(kind)
    missed = missed if isinstance(missed, dict) else {}
    if wanted is None and missed and listening:
        return (
            "failed",
            f"{_text(missed.get('text'))}. It still listens on UDP {port}.",
        )
    if wanted in (None, port) and listening:
        if closed:
            return (
                "blocked",
                f"The Stratum Sensor listens on UDP {port}, but Windows Firewall on its "
                + "computer does not let devices reach it yet.",
            )
        return ("applied" if wanted else "own"), f"Listening on UDP {port}."
    if not online:
        if wanted is None:
            return "offline", "The Stratum Sensor is offline."
        return (
            "offline",
            f"The Stratum Sensor is offline. It moves to UDP {wanted} when it connects.",
        )
    if wanted is None:
        if down:
            return "failed", down + "."
        return "off", f"The Stratum Sensor has not reported a listener for {label}."
    if docker:
        if down and port == wanted:
            return "failed", f"{down} on the Stratum Sensor's host."
        return (
            "host",
            "This Stratum Sensor runs in Docker, where only its host can change the "
            + "port. Run the command below there.",
        )
    if fresh and "wanted" not in status:
        return (
            "unsupported",
            "This Stratum Sensor's version cannot change its port from the console. "
            + "Update the Stratum Sensor first.",
        )
    if _table(status, "wanted").get(kind) != wanted:
        return "pending", f"Waiting for the Stratum Sensor to move to UDP {wanted}."
    if missed or down:
        text = _text(missed.get("text")) or down
        kept = f" It still listens on UDP {port}." if listening and port else ""
        return "failed", f"{text or 'The port could not be opened'}.{kept}"
    return "pending", f"The Stratum Sensor is moving to UDP {wanted}."


def describe(row, t=None):
    """One connector's ports for the console and the command generators."""
    from connectors import OFFLINE_SECONDS

    t = t or now()
    try:
        status = json.loads(row.get("status") or "{}")
    except ValueError:
        status = {}
    if not isinstance(status, dict):
        status = {}
    online = bool(row["session_id"] and (row["last_seen"] or 0) > t - OFFLINE_SECONDS)
    # A report from before this session says nothing about what runs now.
    fresh = bool(row.get("updated")) and row["updated"] >= (row["connected_at"] or 0)
    docker = row["runtime_kind"] == "docker" or status.get("fixed") is True
    wanted = requested(row)
    out = {}
    for kind, name in FIELDS.items():
        port = actual(status, kind, docker)
        state, text = _state(
            kind, port, wanted.get(kind), status, online, fresh, docker
        )
        settled = state in ("own", "applied", "blocked")
        out[name] = {
            # What a device has to send to: what is open, else what was asked for.
            "port": port or wanted.get(kind) or STANDARD[kind],
            "actual": port,
            "requested": wanted.get(kind),
            "own": _number(_table(status, "local").get(kind)),
            "standard": STANDARD[kind],
            "before": row.get("syslog_before" if kind == "udp" else "trap_before"),
            "state": state,
            "ready": state in ("own", "applied"),
            "settled": settled,
            "text": text,
        }
    aim = {
        name: item["requested"] or item["actual"] or item["standard"]
        for name, item in out.items()
    }
    return {
        "id": row["id"],
        "name": row["name"],
        "site": row["site"],
        "address": row["lan_address"],
        "runtime": row["runtime_kind"],
        "online": online,
        "changed": row.get("ports_changed"),
        **out,
        "step": _step(out, aim, docker),
    }


def _step(out, aim, docker):
    """The one thing left to do at the connector's computer, or None. The text is
    written here: nothing a connector reports becomes a command."""
    states = {item["state"] for item in out.values()}
    if docker and "host" in states:
        return {
            "where": "On the Stratum Sensor's Linux host",
            "command": f"sudo STRATUM_SYSLOG_PORT={aim['syslog']}"
            f" STRATUM_TRAP_PORT={aim['traps']} sh /opt/stratum-site/install.sh",
        }
    if "blocked" in states:
        return {
            "where": "On the Stratum Sensor's computer, open Stratum Site Connector settings"
            " and choose Save, or run this as administrator",
            "command": f'netsh advfirewall firewall set rule name="{RULE}"'
            f" new localport={aim['syslog']},{aim['traps']}",
        }
    return None


COLUMNS = """k.id,k.name,k.site,k.lan_address,k.runtime_kind,k.session_id,k.last_seen,
    k.connected_at,k.syslog_port,k.trap_port,k.syslog_before,k.trap_before,
    k.ports_changed,r.status,r.updated"""


def receivers(c, tenant, site="", scope=""):
    """Paired connectors with their ports, preferred first at each site."""
    return [
        describe(dict(row))
        for row in run(
            c,
            f"""SELECT {COLUMNS} FROM site_connectors k
            LEFT JOIN syslog_receivers r ON r.name=k.id
            WHERE k.tenant=:t AND (:s='' OR k.site=:s) AND (:scope='' OR k.site=:scope)
            AND k.revoked IS NULL AND k.certificate IS NOT NULL
            ORDER BY k.site,k.priority,k.expires,k.id""",
            t=tenant,
            s=site or "",
            scope=scope or "",
        ).mappings()
    ]


def by_address(c, tenant, site):
    """{LAN address: {"syslog": port, "traps": port}} for generated commands."""
    return {
        r["address"]: {"syslog": r["syslog"]["port"], "traps": r["traps"]["port"]}
        for r in receivers(c, tenant, site)
        if r["address"]
    }


def senders(c, tenant, site="", scope=""):
    """Who sent to each connector lately: {connector: {"syslog": [...], "traps": [...]}}.

    Firewalls are kept per site, so they count for every connector of the site."""
    found: dict[str, dict[str, list]] = {}
    for r in run(
        c,
        """SELECT m.via,m.transport,COALESCE(d.name,m.source) AS name,MAX(m.stamp) AS last
        FROM syslog_messages m LEFT JOIN devices d ON d.id=m.device
        WHERE m.tenant=:t AND (:s='' OR m.site=:s) AND (:scope='' OR m.site=:scope)
        AND m.stamp>:cut AND m.transport IN ('udp','snmp')
        GROUP BY m.via,m.transport,COALESCE(d.name,m.source)
        ORDER BY COALESCE(d.name,m.source)""",
        t=tenant,
        s=site or "",
        scope=scope or "",
        cut=now() - SENDER_DAYS * 86400,
    ):
        names = found.setdefault(r.via, {"syslog": [], "traps": []})
        names[FIELDS[r.transport]].append({"name": r.name, "last": r.last})
    firewalls: dict[str, list] = {}
    for r in run(
        c,
        """SELECT site,name,last_seen FROM firewalls WHERE tenant=:t
        AND (:s='' OR site=:s) AND (:scope='' OR site=:scope) AND last_seen>:cut
        ORDER BY name""",
        t=tenant,
        s=site or "",
        scope=scope or "",
        cut=now() - SENDER_DAYS * 86400,
    ):
        firewalls.setdefault(r.site, []).append({"name": r.name, "last": r.last_seen})
    return found, firewalls


def view(user, site=""):
    """Ports of every connector the administrator can see. Read only for those who
    may not change connector settings (connectors.py: organization administrators)."""
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    with db.engine.connect() as c:
        listed = receivers(c, user["tenant"], site, user["scope"])
        sent, firewalls = senders(c, user["tenant"], site, user["scope"])
    for item in listed:
        mine = sent.get(item["id"], {"syslog": [], "traps": []})
        logs = {s["name"]: s for s in firewalls.get(item["site"], []) + mine["syslog"]}
        everyone = {"syslog": list(logs.values()), "traps": mine["traps"]}
        for name, people in everyone.items():
            changed = item["changed"] or 0
            item[name]["senders"] = [p["name"] for p in people][:50]
            item[name]["sender_count"] = len(people)
            # Sent before the change and not since: probably still on the old port.
            moved = item[name]["before"] not in (None, item[name]["port"])
            item[name]["behind"] = (
                [p["name"] for p in people if p["last"] < changed][:50]
                if moved and item[name]["settled"]
                else []
            )
    return {
        "can_change": bool(user["role"] == "admin" and not user["scope"]),
        "opened": OPENED,
        "connectors": listed,
    }


def save(user, uid, data: Ports):
    from tenancy import audit, require_admin

    # The same right as every other connector setting (connectors.py).
    require_admin(user, organization=True)
    given = data.model_fields_set
    if not given:
        raise HTTPException(422, "Give a syslog or a trap port.")
    with db.engine.begin() as c:
        run(c, "UPDATE organizations SET name=name WHERE id=:t", t=user["tenant"])
        row = (
            run(
                c,
                f"""SELECT {COLUMNS} FROM site_connectors k
                LEFT JOIN syslog_receivers r ON r.name=k.id
                WHERE k.id=:i AND k.tenant=:t AND (:scope='' OR k.site=:scope)
                AND k.revoked IS NULL AND k.certificate IS NOT NULL""",
                i=uid,
                t=user["tenant"],
                scope=user["scope"] or "",
            )
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Stratum Sensor unavailable.")
        current = describe(dict(row))
        saved = {name: current[name]["requested"] for name in FIELDS.values()}
        chosen = {**saved, **{name: getattr(data, name) for name in given}}
        # An unset port is whatever the connector's own setting gives.
        final = {
            name: chosen[name]
            or current[name]["own"]
            or (None if saved[name] else current[name]["actual"])
            or current[name]["standard"]
            for name in chosen
        }
        for port in chosen.values():
            if port in RESERVED:
                raise HTTPException(
                    422, f"The Stratum Sensor already uses port {port}."
                )
        if final["syslog"] == final["traps"]:
            raise HTTPException(
                422,
                f"Syslog and SNMP traps need different ports, and both would use"
                f" {final['syslog']}.",
            )
        if chosen == saved:
            return current
        run(
            c,
            """UPDATE site_connectors SET syslog_port=:syslog,trap_port=:traps,syslog_before=:pb,
            trap_before=:qb,ports_changed=:now WHERE id=:i""",
            syslog=chosen["syslog"],
            traps=chosen["traps"],
            pb=current["syslog"]["actual"],
            qb=current["traps"]["actual"],
            now=now(),
            i=uid,
        )
        words = ", ".join(
            f"{name} {chosen[name] or 'set at the Stratum Sensor'}" for name in chosen
        )
        audit(c, user, "connector ports: " + words, row["name"], row["site"])
        return next(
            r for r in receivers(c, user["tenant"], row["site"]) if r["id"] == uid
        )
