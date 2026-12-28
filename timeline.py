"""Overview › Timeline: what changed, restarted, went down and raised an alert at a site,
in one list, and what changed shortly before each problem.

Nothing is recorded for this page except device restarts (``restarted``). The rest is
read from where it is kept already: the audit log, configuration versions, syslog,
firewall logs, issues, internet outages and alerts. "Shortly before" means only that:
the page never says that one thing caused another.

Who sees what: outages, faults, restarts and configuration changes that devices report
by themselves are open to everyone who may see the site, like Monitoring and Syslog.
What people did in Stratum, configuration versions and alerts are for administrators,
like the pages they come from. See docs/timeline.md.
"""

from __future__ import annotations

import json
import re

from fastapi import HTTPException

import db
import history
import issues
from db import now, run

HOURS = (24, 168, 720, 2160, 8760)
PAGE = 200  # entries in one answer
READ = 400  # rows read from each source for one answer
BEFORE = 3600  # a change this long before a problem is shown with it
NAMED = 3  # changes named with a problem; the rest are counted
TOGETHER = 300  # the same thing this soon after is one entry
MANY = 4  # from this many on
ANSWER = 3600  # a request and its result are one entry within this time
KINDS = {
    "change": "Changes",
    "restart": "Restarts",
    "outage": "Outages",
    "fault": "Faults",
    "alert": "Alerts",
}

# --------------------------------------------------------------- the audit log

# Results of a job on a switch (port_config.MESSAGES, credential_rotation.py).
DONE = {"applied"}
DOUBTFUL = {
    "partial": "only partly applied",
    "unconfirmed": "sent, but not confirmed",
    "undoing": "cut Stratum off, the switch is undoing it",
    "undone": "undone",
    "undo_unknown": "cut Stratum off, result unknown",
    "reverted": "undone",
    "lost": "result unknown",
}
JOB = re.compile(
    r"^(Port change|Port bounce|VLAN change|VRF change|Switch change) (\w+)$"
)
ASKED = {
    "Port change requested": "Port change",
    "Port bounce requested": "Port bounce",
    "VLAN requested": "VLAN change",
    "VRF requested": "VRF change",
    "Switch change requested": "Switch change",
}
# Everything else in the audit log that changed the network, what watches it or what a
# site consists of. Settings, sign-ins, reads and plans for later stay in the audit log.
OTHER = re.compile(
    r"^Scheduled restart (sent|failed|not back)$"
    r"|^Software update (activated|finished|failed|rolled back|not back)$"
    r"|^Firmware (rollout (paused|resumed|finished)|rollback started)$"
    r"|^Port restore (started|paused|finished)$|^Replacement finished$"
    r"|^Client (quarantined|quarantine unconfirmed|released|ban set again|ban moved)$"
    r"|^Switch (password|SNMP user) (changed|change failed)$"
    r"|^UniFi \w+ (done|failed)$"
    r"|^(vPC \w+|ChangeGuard) (pending|confirmed|rolled_back|uncertain)$"
    r"|^console opened configure$"
    r"|^(enroll|adopt|edit device|move device)$|^offboard device |^replace device hardware"
    r"|^rotate site SNMP user$|^mark device (offline|in use)$"
    r"|^(pair|revoke|forget|prefer) connector$|^connector (uninstalled|ports: |failover )"
)
WORDS = {
    "enroll": "Device added",
    "adopt": "Device added from discovery",
    "edit device": "Device settings in Stratum changed",
    "move device": "Device moved to this site",
    "mark device offline": "Device marked offline",
    "mark device in use": "Device in use again",
    "console opened configure": "Configure-mode console opened",
    "rotate site SNMP user": "SNMP user of the site changed",
    "pair connector": "Stratum Sensor paired",
    "revoke connector": "Stratum Sensor revoked",
    "forget connector": "Stratum Sensor removed",
    "prefer connector": "Preferred Stratum Sensor changed",
    "connector uninstalled": "Stratum Sensor uninstalled",
    "Client quarantine unconfirmed": "Client quarantine not confirmed",
}
# The end of a vPC or ChangeGuard action: how far the guarded change got.
GUARDED = {
    " pending": " applied, waiting for confirmation",
    " rolled_back": " rolled back",
    " uncertain": ": result unknown",
}
BAD = re.compile(r"failed|not back|unconfirmed|uncertain|rolled")


def _relevant(action):
    return bool(action in ASKED or JOB.match(action) or OTHER.match(action))


def _titled(action):
    """What to show for an action, or None when nothing reached the network."""
    if action in ASKED:
        return action, False
    job = JOB.match(action)
    if job:
        what, code = job.groups()
        if code in DONE:
            return what, False
        return (f"{what} {DOUBTFUL[code]}", True) if code in DOUBTFUL else None
    text = WORDS.get(action, action if action[:3] == "vPC" else action[:1].upper() + action[1:])  # fmt: skip
    for end, words in GUARDED.items():
        text = text.removesuffix(end) + words if text.endswith(end) else text
    return text, bool(BAD.search(action))


def _audit(c, q):
    """What was done from Stratum. Administrators only, with the audit log's rows for a site."""
    where = """a.tenant=:tenant AND (:scope='' OR a.site=:scope) AND (:site='' OR a.site=:site)
        AND a.site IS NOT NULL AND a.stamp>=:since AND a.stamp<:until"""
    known = run(c, f"SELECT DISTINCT a.action FROM audit a WHERE {where}", **q.where)
    wanted = {f"k{i}": a for i, a in enumerate(x for x in known.scalars() if _relevant(x))}  # fmt: skip
    if not wanted:
        return []
    params = q.where | wanted
    if q.device:
        # A row names a device by its id, its id and a port, or its name.
        where += """ AND (a.subject=:device OR a.subject=:name
            OR substr(a.subject,1,:size)=:start)"""
        params |= {
            "name": q.names[q.device][0],
            "size": len(q.device) + 1,
            "start": q.device + " ",
        }
    rows = run(
        c,
        f"""SELECT a.stamp,a.site,a.actor,a.action,a.subject,a.detail FROM audit a
        WHERE {where} AND a.action IN ({",".join(f":{k}" for k in wanted)})
        ORDER BY a.stamp DESC,a.subject,a.action LIMIT :rows""",
        rows=q.limit,
        **params,
    ).mappings()
    return q.read(rows, "stamp")


def _changes(q, rows):
    """Audit rows as entries. A request and its result become one, in the name of
    whoever asked for it."""
    out, results = [], {}
    for r in rows:  # newest first: a result comes before its request
        found = _titled(r["action"])
        first, _, rest = r["subject"].partition(" ")
        if first in q.names:
            device, about = first, rest
        else:
            device, about = q.by_name.get((r["site"], r["subject"])), r["subject"]
        what = ASKED.get(r["action"])
        if what:
            waiting = results.get((what, r["subject"]))
            if waiting and waiting[0]["stamp"] - r["stamp"] <= ANSWER:
                answer = waiting.pop(0)
                if not waiting:
                    del results[(what, r["subject"])]
                if answer["entry"]:
                    answer["entry"]["actor"] = r["actor"]
                continue
        entry = None
        if found:
            title, bad = found
            port = about if what or JOB.match(r["action"]) else ""
            entry = q.entry(
                "change",
                r["stamp"],
                r["site"],
                title,
                device=device,
                port=port,
                text="" if port or device else _about(r["action"], about),
                actor="" if r["actor"] in ("stratum", "connector") else r["actor"],
                tone="bad" if bad else "",
                source="Stratum",
            )
            if r["action"].startswith("Client "):
                entry["text"] = r["subject"]
            out.append(entry)
        job = JOB.match(r["action"])
        if job and r["actor"] == "stratum":
            results.setdefault((job[1], r["subject"]), []).append(
                {"stamp": r["stamp"], "entry": entry}
            )
    return out


def _about(action, subject):
    """The subject, unless it is only a reference of a plan."""
    if action.startswith(("vPC ", "ChangeGuard ", "UniFi ")):
        words = subject.split(" ")
        if re.fullmatch(r"[0-9a-f-]{16,}", words[-1]):
            words = words[:-1]
        return " ".join(words).replace("_", " ")
    return subject


# ------------------------------------------------------------- the other sources


def _versions(c, q):
    rows = run(
        c,
        f"""SELECT v.id,v.stamp,v.device,v.site,x.added,x.removed,x.note FROM site_versions v
        LEFT JOIN version_details x ON x.version=v.id
        WHERE v.tenant=:tenant AND (:scope='' OR v.site=:scope) AND (:site='' OR v.site=:site)
        AND v.sequence_no>1 AND v.stamp>=:since AND v.stamp<:until {q.only("v.device")}
        ORDER BY v.stamp DESC,v.id LIMIT :rows""",
        rows=q.limit,
        **q.params,
    ).mappings()
    out = []
    for r in q.read(rows, "stamp"):
        counted = [
            f"{n} {'line' if n == 1 else 'lines'} {word}"
            for n, word in ((r["added"], "added"), (r["removed"], "removed"))
            if n
        ]
        out.append(
            q.entry(
                "change",
                r["stamp"],
                r["site"],
                "Configuration change found by a backup",
                device=r["device"],
                text=", ".join(counted) + (f". {r['note']}" if r["note"] else ""),
                source="Config backup",
                version=r["id"],
            )
        )
    return out


def _syslog(c, q):
    rows = run(
        c,
        f"""SELECT m.stamp,m.site,m.device,m.host,m.source,m.message FROM syslog_messages m
        WHERE m.tenant=:tenant AND (:scope='' OR m.site=:scope) AND (:site='' OR m.site=:site)
        AND m.kind='config_change' AND m.stamp>=:since AND m.stamp<:until {q.only("m.device")}
        ORDER BY m.stamp DESC,m.id LIMIT :rows""",
        rows=q.limit,
        **q.params,
    ).mappings()
    return [
        q.entry(
            "change",
            r["stamp"],
            r["site"],
            "Configuration changed on the device",
            device=r["device"],
            device_name=r["host"] or r["source"],
            # Who did it and from where is in the message.
            text=r["message"][:300] if q.admin else "",
            source="Syslog",
        )
        for r in q.read(rows, "stamp")
    ]


def _firewall(c, q):
    if q.device:
        return []  # these rows belong to a log source, not to a device
    rows = run(
        c,
        """SELECT e.stamp,e.site,e.message,e.account,f.name FROM firewall_events e
        JOIN firewalls f ON f.id=e.firewall
        WHERE e.tenant=:tenant AND (:scope='' OR e.site=:scope) AND (:site='' OR e.site=:site)
        AND e.category='admin' AND e.type='config' AND e.stamp>=:since AND e.stamp<:until
        ORDER BY e.stamp DESC,e.id LIMIT :rows""",
        rows=q.limit,
        **q.where,
    ).mappings()
    return [
        q.entry(
            "change",
            r["stamp"],
            r["site"],
            "Configuration changed on the firewall",
            device=q.by_name.get((r["site"], r["name"])),
            device_name=r["name"],
            text=r["message"][:300] if q.admin else "",
            actor=(r["account"] or "") if q.admin else "",
            source="Firewall log",
        )
        for r in q.read(rows, "stamp")
    ]


def _restarts(c, q):
    rows = run(
        c,
        f"""SELECT r.device,r.booted,r.was,d.site FROM device_restarts r
        JOIN devices d ON d.id=r.device
        WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
        AND r.booted>=:since AND r.booted<:until {q.only("r.device")}
        ORDER BY r.booted DESC,r.device LIMIT :rows""",
        rows=q.limit,
        **q.params,
    ).mappings()
    return [
        q.entry(
            "restart",
            r["booted"],
            r["site"],
            "Device restarted",
            device=r["device"],
            ran=r["booted"] - r["was"] if r["was"] else None,
            source="Seen by polling",
        )
        for r in q.read(rows, "booted")
    ]


OUTAGES = ("device_down", "ups_on_battery")


def _issues(c, q):
    """Outages and faults. One that was already going on when the period began is part of it."""
    kinds = [
        k
        for k in issues.KINDS
        if ("outage" if k in OUTAGES else "fault") in q.kinds
    ]  # fmt: skip
    marks = {f"i{n}": k for n, k in enumerate(kinds)}
    rows = run(
        c,
        f"""SELECT i.device,d.site,i.kind,i.subject,i.severity,i.detail,i.source,i.opened,i.closed
        FROM issues i JOIN devices d ON d.id=i.device
        WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)
        AND i.kind IN ({",".join(f":{k}" for k in marks)})
        AND i.opened<:until AND (i.closed IS NULL OR i.closed>=:since) {q.only("i.device")}
        ORDER BY i.opened DESC,i.id LIMIT :rows""",
        rows=q.limit,
        **q.params,
        **marks,
    ).mappings()
    return [
        q.entry(
            "outage" if r["kind"] in OUTAGES else "fault",
            r["opened"],
            r["site"],
            issues.KINDS[r["kind"]][1],
            device=r["device"],
            port=r["subject"] if r["kind"] in PORTS else "",
            text=". ".join(
                x
                for x in (r["subject"] if r["kind"] not in PORTS else "", r["detail"])
                if x
            ),
            end=r["closed"],
            tone="bad" if r["severity"] == "critical" else "warn",
            source="Syslog" if r["source"] == "syslog" else "Seen by polling",
        )
        for r in q.read(rows, "opened")
    ]


PORTS = {
    "link_down",
    "port_flap",
    "err_disabled",
    "cable_errors",
    "link_slow",
    "optic_weak",
}


def _internet(c, q):
    if q.device:
        return []
    rows = run(
        c,
        """SELECT o.site,o.started,o.ended,o.gateway FROM site_outages o
        WHERE o.tenant=:tenant AND (:scope='' OR o.site=:scope) AND (:site='' OR o.site=:site)
        AND o.started<:until AND o.ended>=:since ORDER BY o.started DESC,o.site LIMIT :rows""",
        rows=q.limit,
        **q.where,
    ).mappings()
    said = {
        "answered": "The provider's gateway still answered.",
        "silent": "The provider's gateway did not answer either.",
    }
    return [
        q.entry(
            "outage",
            r["started"],
            r["site"],
            "Internet down",
            text=said.get(r["gateway"], ""),
            # The row grows with every block that was down.
            end=None if r["ended"] >= now() - 300 else r["ended"],
            tone="bad",
            source="Internet monitoring",
        )
        for r in q.read(rows, "started")
    ]


# Already here from its own source, with more detail.
COVERED = ("config", "quarantine")
LOST = {"connector": "Stratum Sensor offline", "device": "Device not reporting"}


def _alerts(c, q):
    if q.device:
        only = " AND (a.ref=:ref OR substr(a.ref,1,:size)=:start OR a.ref IN (:r1,:r2))"
        extra = {
            "ref": f"device/{q.device}",
            "start": f"port/{q.device}/",
            "size": len(q.device) + 6,
            "r1": f"backup/{q.device}",
            "r2": f"compliance/{q.device}",
        }
    else:
        only, extra = "", {}
    # One row per destination: the same alert is one entry.
    rows = run(
        c,
        f"""SELECT a.stamp,a.site,a.kind,a.message,a.ref,a.state,
        MIN(CASE WHEN a.outcome='muted' THEN 1 ELSE 0 END) AS muted FROM alert_events a
        WHERE a.tenant=:tenant AND (:scope='' OR a.site=:scope) AND (:site='' OR a.site=:site)
        AND a.kind NOT IN ({",".join(f"'{k}'" for k in COVERED)})
        AND a.stamp>=:since AND a.stamp<:until {only}
        GROUP BY a.stamp,a.site,a.kind,a.message,a.ref,a.state
        ORDER BY a.stamp DESC,a.site,a.kind,a.message LIMIT :rows""",
        rows=q.limit,
        **q.where,
        **extra,
    ).mappings()
    rows = q.read(rows, "stamp")
    seen = _known(c, rows)
    out, ended = [], {}
    for r in rows:  # newest first: a recovery comes before what it ends
        key = (r["site"], r["ref"])
        device, port = _alerted(q, r["ref"])
        if any(
            opened - 600 <= r["stamp"]
            and (closed is None or closed + 600 >= r["stamp"])
            for opened, closed in seen.get((r["kind"], device, port), ())
        ):
            continue
        if r["ref"] and r["state"] == "up":
            entry = q.entry(
                "alert", r["stamp"], r["site"], r["message"], device=device, port=port,
                tone="good", source="Alert",
            )  # fmt: skip
            out.append(entry)
            ended[key] = entry
            continue
        end = None
        if r["state"] == "down" and r["ref"]:
            again = ended.pop(key, None)
            if again:
                out.remove(again)
                end = again["at"]
            else:
                end = _recovery(c, q, r)
        # A site connector or a device that stopped reporting is an outage.
        lost = r["kind"] in LOST and "/certificate" not in (r["ref"] or "")
        name = r["message"].removesuffix(" · down")
        out.append(
            q.entry(
                "outage" if lost else "alert",
                r["stamp"],
                r["site"],
                LOST[r["kind"]] if lost else r["message"],
                device=device,
                device_name=name if lost else "",
                port=port,
                text="Kept quiet by a maintenance window." if r["muted"] else "",
                end=end,
                ongoing=False,
                tone="bad" if lost else "warn" if r["state"] == "down" else "",
                source="Alert",
            )
        )
    return [e for e in out if e["kind"] in q.kinds]


def _recovery(c, q, row):
    """When an alert recovered, if that is on a page that was shown before."""
    return run(
        c,
        """SELECT MIN(stamp) FROM alert_events WHERE tenant=:t AND site=:s AND ref=:r
        AND state='up' AND stamp>=:at""",
        t=q.where["tenant"],
        s=row["site"],
        r=row["ref"],
        at=row["stamp"],
    ).scalar()


def _alerted(q, ref):
    """The device and port an alert is about, when it is about one."""
    kind, _, rest = (ref or "").partition("/")
    device, _, port = rest.partition("/")
    if kind not in ("device", "port", "backup", "compliance") or device not in q.names:
        return None, ""
    return device, port


def _known(c, rows):
    """Issues behind device and port alerts, so that one outage is not listed twice."""
    ids = sorted(
        {
            r["ref"].split("/")[1]
            for r in rows
            if r["kind"] in ("device", "port") and "/" in (r["ref"] or "")
        }
    )
    found: dict = {}
    if not ids:
        return found
    for r in run(
        c,
        f"""SELECT device,kind,subject,opened,closed FROM issues
        WHERE device IN ({",".join(f":d{i}" for i in range(len(ids)))})
        AND kind IN ('device_down','link_down','err_disabled')
        AND opened<=:newest AND (closed IS NULL OR closed>=:oldest)""",
        newest=rows[0]["stamp"] + 600,
        oldest=rows[-1]["stamp"] - 600,
        **{f"d{i}": v for i, v in enumerate(ids)},
    ):
        kind = "device" if r.kind == "device_down" else "port"
        found.setdefault((kind, r.device, r.subject), []).append((r.opened, r.closed))
    return found


# --------------------------------------------------------------------- one answer


class Query:
    """One period for one user. Every source filters by tenant, scope and site itself."""

    def __init__(self, c, user, site, device, kinds, since, until, limit=READ):
        self.admin = user["role"] == "admin"
        self.kinds, self.device, self.limit = kinds, device, limit
        self.since, self.until = since, until
        self.where = {
            "tenant": user["tenant"],
            "scope": user["scope"] or "",
            "site": site,
            "since": since,
            "until": until,
        }
        self.params = self.where | ({"device": device} if device else {})
        if device:
            self.where["device"] = device
        # Names only of what this user may see: a device elsewhere stays unnamed.
        self.names = {
            r.id: (r.name, r.site)
            for r in run(
                c,
                """SELECT id,name,site FROM devices WHERE tenant=:t
                AND (:scope='' OR site=:scope)""",
                t=user["tenant"],
                scope=user["scope"] or "",
            )
        }
        self.by_name = {(s, name): uid for uid, (name, s) in self.names.items()}

    def only(self, column):
        return f"AND {column}=:device" if self.device else ""

    more = False
    cut = 0

    def read(self, rows, column):
        """The rows of one source. When there are more, nothing older than the last one
        is complete, so the answer ends there and the next page goes on."""
        rows = [dict(r) for r in rows]
        if len(rows) == self.limit:
            self.more = True
            self.cut = max(self.cut, rows[-1][column])
        return rows

    def entry(self, kind, at, site, title, *, device=None, device_name="", port="",
              text="", actor="", end=None, ongoing=None, tone="", source="", ran=None,
              version=None):  # fmt: skip
        if device not in self.names:
            device = None
        lasting = kind in ("outage", "fault")
        return {
            "kind": kind,
            "at": at,
            "end": end,
            "ongoing": lasting and end is None if ongoing is None else ongoing,
            "site": site,
            "title": title,
            "text": text,
            "device": device,
            "device_name": self.names[device][0] if device else device_name or "",
            "port": port or "",
            "actor": actor,
            "tone": tone,
            "source": source,
            "ran": ran,
            "version": version,
        }


def _collect(c, q):
    out = []
    if "change" in q.kinds:
        if q.admin:
            out += _changes(q, _audit(c, q))
            out += _versions(c, q)
        out += _syslog(c, q) + _firewall(c, q)
    if "restart" in q.kinds:
        out += _restarts(c, q)
    if {"outage", "fault"} & q.kinds:
        out += _issues(c, q)
    if "outage" in q.kinds:
        out += _internet(c, q)
    if q.admin and {"outage", "alert"} & q.kinds:
        out += _alerts(c, q)
    out.sort(key=lambda e: (-e["at"], e["kind"], e["title"], e["device_name"], e["port"]))  # fmt: skip
    return out


def _grouped(entries):
    """Many times the same within minutes, such as a change to 24 ports, as one entry."""
    groups, latest = [], {}
    for e in entries:
        key = (e["kind"], e["title"], e["site"], e["actor"], e["source"], e["tone"])
        held = latest.get(key)
        if held and held[-1]["at"] - e["at"] <= TOGETHER:
            held.append(e)
        else:
            latest[key] = held = [e]
            groups.append(held)
    out = []
    for group in groups:
        if len(group) < MANY:
            out += [dict(e, items=[]) for e in group]
            continue
        first = group[-1]  # when it began
        ongoing = any(e["ongoing"] for e in group)
        ends = [e["end"] for e in group if e["end"]]
        same = len({e["device_name"] for e in group}) == 1
        out.append(
            first
            | {
                "device": first["device"] if same else None,
                "device_name": first["device_name"] if same else "",
                "port": "",
                "text": "",
                "version": None,
                "ran": None,
                "ongoing": ongoing,
                "end": None if ongoing or not ends else max(ends),
                "items": [
                    {k: e[k] for k in ("at", "end", "ongoing", "text", "device",
                                       "device_name", "port", "version")}
                    for e in reversed(group)
                ],
            }
        )  # fmt: skip
    out.sort(key=lambda e: -e["at"])
    return out


def _devices(entry):
    return {x["device"] for x in (entry, *entry["items"]) if x["device"]}


def _explain(c, user, site, entries):
    """Add to every outage, fault and restart what changed at its site shortly before:
    changes on the same device first, then the nearest in time."""
    problems = [e for e in entries if e["kind"] in ("outage", "fault", "restart")]
    if not problems:
        return
    # In spans, so that one old outage does not make this read everything since.
    spans: list = []
    for at in sorted({e["at"] for e in problems}):
        if spans and at - BEFORE <= spans[-1][1]:
            spans[-1][1] = at
        else:
            spans.append([at - BEFORE, at])
    found = []
    for start, end in spans[-20:]:
        q = Query(c, user, site, "", {"change"}, start, end + 1, READ * 5)
        found += _collect(c, q)
    for e in problems:
        near = [
            x
            for x in found
            if x["site"] == e["site"] and e["at"] - BEFORE <= x["at"] <= e["at"]
        ]
        if not near:
            continue
        own = _devices(e)
        near = _grouped(sorted(near, key=lambda x: -x["at"]))
        near.sort(key=lambda x: (not own & _devices(x), e["at"] - x["at"]))
        e["before"] = {
            "count": len(near),
            "changes": [
                {k: x[k] for k in ("at", "title", "actor", "device", "device_name",
                                   "port", "version", "source")}
                | {"count": len(x["items"]) or 1, "same_device": bool(own & _devices(x))}
                for x in near[:NAMED]
            ],
        }  # fmt: skip


def view(user, *, site="", device="", kinds="", hours=24, until=0, before=0):
    """One page, newest first. ``next`` is the ``before`` of the following page."""
    if hours not in HOURS:
        raise HTTPException(422, f"Choose {', '.join(map(str, HOURS))} hours")
    for value in (until, before):
        # A stamp past 64 bits would fail in the database driver, not here.
        if not 0 <= value < 2**62:
            raise HTTPException(422, "Invalid time")
    wanted = set(filter(None, kinds.split(","))) or set(KINDS)
    if wanted - set(KINDS):
        raise HTTPException(422, "Unknown kind of event")
    if site and user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    end = min(until or now(), now())
    start = end - hours * 3600
    with db.engine.connect() as c:
        upper = min(before, end + 1) if before else end + 1
        q = Query(c, user, site, device, wanted, start, upper)
        if device and device not in q.names:
            raise HTTPException(404, "Device unavailable")
        entries = _collect(c, q)
        following = None
        if q.more:
            # Only what is newer than the cut is complete. A second that alone holds
            # more than was read is shown as far as it was read.
            following = q.cut + 1 if q.cut + 1 < upper else q.cut
            entries = [e for e in entries if e["at"] >= following]
        page = _grouped(entries)
        if len(page) > PAGE:
            # A page ends on a whole second, so the next neither skips nor repeats.
            following = page[PAGE - 1]["at"]
            page = _grouped([e for e in entries if e["at"] >= following])
        _explain(c, user, site, page)
    return {
        "entries": page,
        "since": start,
        "until": end,
        "next": following,
        # Viewers are told that a part of the picture is for administrators.
        "complete": q.admin,
        "kept": {k: history.days(k) for k in ("issues", "syslog", "configs", "audit")},
    }


# ---------------------------------------------------------------- device restarts


def restarted(c, device, booted, seen, was=None):
    """From poll.record, when the uptime of a device went back."""
    run(
        c,
        """INSERT INTO device_restarts(device,booted,seen,was) VALUES(:d,:b,:s,:w)
        ON CONFLICT(device,booted) DO NOTHING""",
        d=device,
        b=int(booted),
        s=int(seen),
        w=int(was) if was else None,
    )


def fill():
    """Once: the restarts the System log still holds from before this version."""
    with db.engine.begin() as c:
        if history.progress(c, "restarts"):
            return 0
        known = set(run(c, "SELECT id FROM devices").scalars())
        n = 0
        for row in run(
            c, "SELECT stamp,detail FROM app_events WHERE event='poll.restarted'"
        ).all():
            try:
                about = json.loads(row.detail)["fields"]
                device, booted = about["device_id"], int(about["booted"])
            except (ValueError, KeyError, TypeError):
                continue
            if device in known:
                restarted(c, device, booted, row.stamp // 1000)
                n += 1
        history.note(c, "restarts", "done")
    return n


def prune(c, cut):
    return run(c, "DELETE FROM device_restarts WHERE seen<:cut", cut=cut).rowcount
