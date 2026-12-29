"""Stratum Flare watches over its own protection: a firewall that stops reading the list, or
whose block rules are turned off or deleted, is an incident of its site.

Only what was once seen working is watched (table ``flare_guard``), so a site that never
finished the setup gets no alarm:

- a reader: a firewall that reads the list from the Stratum Relay, or from the secret
  address, ``READS`` times over at least an hour. It is missing after ``SILENT``, or three
  times its usual pause when that is longer. Not while the Stratum Relay it reads from is
  away, which is an incident of its own, and time without it does not count;
- a rule on a FortiGate or Palo Alto that denies the list in one direction. From the rules
  Stratum reads every half hour (firewall_rules.py, and ``standing`` of flare_paloalto.py).
  Any name will do, as long as the rule uses the list ``stratum-flare``. A Palo Alto is only
  asked for the two rules by name. An answer that is missing or incomplete says nothing;
- the rules on a Meraki MX or a UniFi gateway, when Stratum had to stop renewing them, or could not for a day.

It is over by itself when the firewall reads again or the rule is back. What somebody took
away on purpose is forgotten: with Remove Flare in Stratum, by turning the plugin off at the
site, or with "This is intended" on the page.
"""

import json

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import flare
import flare_fortigate
import plugins
from db import run

EVERY = 300
READS = 6
SETTLED = 3600
SILENT = 3600
RELAY = 300  # a relay reports once a minute
RULES = 6 * 3600  # rules read longer ago than this say nothing
KEPT = flare.DAY
UNIFI = "%:%:kept"  # the console, the UniFi site
WAYS = {"inbound": "src", "outbound": "dst"}
_last: dict = {}


# ------------------------------------------------------------------ what is there


def _readers(c, tenant, site, now):
    """{thing: (name, last read, its relay, whether Stratum would know of a new read)}"""
    out: dict[str, tuple] = {}
    for r in run(
        c,
        """SELECT k.id,f.status,f.updated FROM site_connectors k
        JOIN feed_status f ON f.connector=k.id
        WHERE k.tenant=:t AND k.site=:s AND k.revoked IS NULL""",
        t=tenant,
        s=site,
    ):
        fresh = r.updated > now - RELAY
        for x in json.loads(r.status).get("readers") or []:
            at = (x.get("lists") or {}).get("flare")
            if not at:
                continue
            thing = f"read:{x['address']}"
            if thing not in out or at > out[thing][1]:
                out[thing] = (x["address"], at, r.id, fresh)
    link = run(
        c,
        "SELECT read_at,reader FROM flare_links WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).first()
    if link and link.read_at:
        out["link"] = (link.reader or "", link.read_at, None, True)
    return out


def _rows(c, tenant, site):
    return {
        r["thing"]: dict(r)
        for r in run(
            c,
            "SELECT * FROM flare_guard WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        ).mappings()
    }


def _drop(c, tenant, site, thing=None):
    run(
        c,
        "DELETE FROM flare_guard WHERE tenant=:t AND site=:s"
        + (" AND thing=:x" if thing else ""),
        t=tenant,
        s=site,
        **({"x": thing} if thing else {}),
    )


def _put(c, row, was=None):
    if row == was:
        return
    run(
        c,
        """INSERT INTO flare_guard(tenant,site,thing,device,name,relay,first,last,gap,reads,
        since,missing,why) VALUES(:tenant,:site,:thing,:device,:name,:relay,:first,:last,
        :gap,:reads,:since,:missing,:why) ON CONFLICT(tenant,site,thing) DO UPDATE SET
        device=excluded.device,name=excluded.name,relay=excluded.relay,last=excluded.last,
        gap=excluded.gap,reads=excluded.reads,since=excluded.since,missing=excluded.missing,
        why=excluded.why""",
        **row,
    )


def _new(tenant, site, thing, name, now, **more):
    return {"tenant": tenant, "site": site, "thing": thing, "device": None, "name": name,
            "relay": None, "first": now, "last": now, "gap": 0, "reads": 1, "since": now,
            "missing": None, "why": "", **more}  # fmt: skip


def _reads(c, tenant, site, now):
    rows, there = _rows(c, tenant, site), _readers(c, tenant, site, now)
    boxes = {
        r.connector: r.updated > now - RELAY
        for r in run(
            c,
            """SELECT f.connector,f.updated FROM feed_status f JOIN site_connectors k
            ON k.id=f.connector WHERE k.tenant=:t AND k.site=:s AND k.revoked IS NULL""",
            t=tenant,
            s=site,
        )
    }
    linked = run(
        c, "SELECT 1 FROM flare_links WHERE tenant=:t AND site=:s", t=tenant, s=site
    ).first()
    for thing, (name, at, relay, _) in there.items():
        was = rows.get(thing)
        if was is None:
            if now - at < SILENT:  # not what a relay remembers from before
                _put(c, _new(tenant, site, thing, name, at, relay=relay))
            continue
        row = dict(was)
        if at > row["last"]:
            pause = at - row["last"]
            if not row["missing"]:
                # The longest pause of late: it fades slowly, so that one short pause does
                # not make the next usual one look like silence.
                row["gap"] = max(pause, int(row["gap"] * 0.98))
            row |= {"last": at, "reads": row["reads"] + 1, "missing": None}
            row |= {"name": name, "relay": relay}
            _put(c, row, was)
            rows[thing] = row
    for thing, was in rows.items():
        if was["device"]:
            continue
        if thing == "link" and not linked:  # its address was taken away in Stratum
            _drop(c, tenant, site, thing)
            continue
        row = dict(was)
        # A relay that was deleted counts as gone, not as away.
        if row["relay"] and not boxes.get(row["relay"], True):
            row["since"] = now
        quiet = now - max(row["last"], row["since"])
        settled = row["reads"] >= READS and row["last"] - row["first"] >= SETTLED
        if settled and not row["missing"] and quiet > max(SILENT, 3 * row["gap"]):
            row["missing"] = now
        elif not settled and quiet > flare.DAY * 3:
            _drop(c, tenant, site, thing)  # somebody opened it once
            continue
        _put(c, row, was)


def _forti(data):
    """{way: "" for a rule that denies the list, else why not}, from stored policies."""
    out = {}
    for way, side in WAYS.items():
        uses = [r for r in data["rules"] if flare_fortigate.NAME in (r.get(side) or ()) and r["action"] == "deny"]  # fmt: skip
        good = [
            r for r in uses if r["enabled"] and side not in (r.get("negated") or ())
        ]
        out[way] = "" if good else "off" if uses else "gone"
    return out


def note(c, device, said, now=None):
    """The rules on one firewall as they are now: {way: "", "off" or "gone"}."""
    now = now or db.now()
    tenant, site, uid = device["tenant"], device["site"], device["id"]
    if not plugins.on(c, tenant, flare.PLUGIN, site):
        return
    rows = _rows(c, tenant, site)
    for way in WAYS:
        why = said.get(way)
        if why is None:
            continue
        thing = f"{uid}:{way}"
        was = rows.get(thing)
        if was is None:
            if not why:
                _put(c, _new(tenant, site, thing, device["name"], now, device=uid))
            continue
        row = was | {"name": device["name"], "why": why}
        row["missing"] = (was["missing"] or now) if why else None
        if not why:
            row["last"] = now
        _put(c, row, was)


def _rules(c, tenant, now):
    for r in run(
        c,
        """SELECT d.id,d.tenant,d.site,d.name,f.rules,f.stamp FROM firewall_rules f
        JOIN devices d ON d.id=f.device WHERE d.tenant=:t AND d.platform='fortigate'
        AND f.state='ok' AND f.stamp>=:n""",
        t=tenant,
        n=now - RULES,
    ).mappings():
        data = json.loads(r["rules"] or "{}")
        if data.get("complete"):
            note(c, r, _forti(data), now)


def _kept(c, tenant, now):
    """Where Stratum itself renews: a Meraki MX, and each UniFi site of a console. A UniFi
    site can belong to another Stratum site than its console, so the row says which."""
    ours = [
        (r, f"{r.device}:kept", r.name)
        for r in run(
            c,
            """SELECT m.device,m.error,m.stopped,m.written,m.tried,d.site,d.name
            FROM flare_meraki m JOIN devices d ON d.id=m.device WHERE m.tenant=:t""",
            t=tenant,
        )
    ] + [
        (r, f"{r.device}:{r.place}:kept", f"{r.name} (UniFi site {r.label})")
        for r in run(
            c,
            """SELECT u.device,u.place,u.label,u.error,u.stopped,u.written,u.tried,u.site,
            d.name FROM flare_unifi u JOIN devices d ON d.id=u.device WHERE u.tenant=:t""",
            t=tenant,
        )
    ]
    for r, thing, name in ours:
        if not plugins.on(c, tenant, flare.PLUGIN, r.site):
            continue
        was = _rows(c, tenant, r.site).get(thing)
        late = r.error and r.tried - max(r.written, was["last"] if was else 0) > KEPT
        why = r.error or "" if r.stopped or late else ""
        row = dict(was) if was else _new(tenant, r.site, thing, name, now, device=r.device)  # fmt: skip
        row |= {"name": name, "why": why, "missing": (row["missing"] or now) if why else None}  # fmt: skip
        if not r.error:
            # Written an hour ago is as good as now: nothing had to change since.
            row["last"] = max(row["last"], now - now % 3600)
        _put(c, row, was)


def look(c, now=None):
    """Bring the table up to date."""
    now = now or db.now()
    here = flare.places(c)
    # The plugin was turned off there, or the firewall moved to another site.
    for r in run(
        c,
        """SELECT DISTINCT g.tenant,g.site,g.device,
        CASE WHEN g.thing LIKE :unifi THEN g.site ELSE d.site END AS at
        FROM flare_guard g LEFT JOIN devices d ON d.id=g.device""",
        unifi=UNIFI,
    ).all():
        if r.site not in here.get(r.tenant, ()):
            _drop(c, r.tenant, r.site)
        elif r.device and r.at != r.site:
            forget(c, r.tenant, r.device, r.site)
    for tenant, sites in here.items():
        for site in sorted(sites):
            _reads(c, tenant, site, now)
        _rules(c, tenant, now)
        _kept(c, tenant, now)
    run(
        c,
        """DELETE FROM flare_guard WHERE thing LIKE :kept AND NOT EXISTS
        (SELECT 1 FROM flare_meraki m WHERE m.device=flare_guard.device)
        AND NOT EXISTS (SELECT 1 FROM flare_unifi u WHERE u.device=flare_guard.device
        AND u.site=flare_guard.site AND flare_guard.thing LIKE :a || u.place || :b)""",
        kept="%:kept",
        a="%:",
        b=":kept",
    )


def run_due(now=None):
    """Called by the worker every minute (threat_feeds.worker)."""
    now = now or db.now()
    if now - _last.get(id(db.engine), 0) < EVERY:
        return
    _last[id(db.engine)] = now
    with db.engine.begin() as c:
        look(c, now)


def forget(c, tenant, device, site):
    """Somebody took Flare off this firewall in Stratum. Which of the readers it was is not
    known, so the site's readers are learned again: who still reads is back in an hour."""
    run(
        c,
        """DELETE FROM flare_guard WHERE tenant=:t AND site=:s
        AND (device=:d OR device IS NULL)""",
        t=tenant,
        s=site,
        d=device,
    )


# ------------------------------------------------------------------ telling


def _said(r):
    """(title, text)"""
    if r["thing"].endswith(":kept"):
        return (
            f"Stratum Flare no longer renews the rules on {r['name']}",
            (
                f"{r['why']} The addresses it wrote last may still be blocked. "
                "Set the firewall up again under Security, Flare."
            ),
        )
    if r["device"]:
        way = r["thing"].rpartition(":")[2]
        what = "turned off" if r["why"] == "off" else "gone"
        return (
            f"{r['name']} no longer blocks Stratum Flare's addresses {way}",
            (
                f"The {way} rule that denies the list stratum-flare is {what}. "
                "Set the firewall up again under Security, Flare, or turn the rule on."
            ),
        )
    who = f"The firewall at {r['name']}" if r["name"] else "The firewall"
    return (
        f"{who} stopped reading Stratum Flare's list",
        "It read the list "
        + (f"about every {_pause(r['gap'])}" if r["gap"] else "regularly")
        + ". Without it the firewall blocks only the addresses it read last, or nobody. "
        "Look at the threat feed or external dynamic list stratum-flare on the firewall, "
        "and whether it still reaches "
        + ("the Stratum Relay." if r["relay"] else "Stratum."),
    )


def _pause(seconds):
    n, unit = (seconds // 3600, "hour") if seconds >= 5400 else (max(1, round(seconds / 60)), "minute")  # fmt: skip
    return f"{n} {unit}s" if n > 1 else unit


def missing(c, tenant, site=""):
    """What does not protect any more, for Security › Flare."""
    return [
        {
            "site": r["site"],
            "thing": r["thing"],
            "since": r["last"],
            "found": r["missing"],
            "title": _said(r)[0],
            "text": _said(r)[1],
        }
        for r in run(
            c,
            """SELECT * FROM flare_guard WHERE tenant=:t AND (:s='' OR site=:s)
            AND missing IS NOT NULL ORDER BY site,missing,thing""",
            t=tenant,
            s=site,
        ).mappings()
        if plugins.on(c, tenant, flare.PLUGIN, r["site"])
    ]


def incident_events(c, tenant, since, until):
    """For incidents.py. It lasts until the row is no longer missing."""
    for x in missing(c, tenant):
        yield {
            "site": x["site"],
            "key": x["thing"],
            "at": x["found"],
            "last": until,
            "ended": None,
            "severity": "medium" if x["thing"].endswith(":kept") else "high",
            "title": x["title"],
            "text": x["text"],
            "device": x["thing"].partition(":")[0] if ":" in x["thing"] and not x["thing"].startswith("read:") else None,
            "page": "flare",
        }  # fmt: skip


class Intended(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    thing: str = Field(min_length=1, max_length=120)


def intended(user, data: Intended):
    """Somebody took it away on purpose. It is watched again once it works again."""
    from tenancy import audit, require_admin

    require_admin(user)
    if user["scope"] and data.site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    with db.engine.begin() as c:
        plugins.require(c, user, flare.PLUGIN, data.site)
        row = _rows(c, user["tenant"], data.site).get(data.thing)
        if not row or not row["missing"]:
            raise HTTPException(404, "It works again, or somebody was faster.")
        _drop(c, user["tenant"], data.site, data.thing)
        audit(c, user, "Stratum Flare need not watch this any more", _said(row)[0], data.site)  # fmt: skip
    return {"ok": True}
