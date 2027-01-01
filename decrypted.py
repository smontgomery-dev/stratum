"""Security › Decrypted traffic: what a firewall's decrypted copy of traffic shows.

FortiGate ("decrypted traffic mirror") and Palo Alto ("decryption port mirroring") can
send a decrypted copy of inspected TLS out of a port. A site connector reads it on a
network card of its own (packet_probe.Observer) and reports sums per client and site
name, and findings. This module turns that on per site, stores the reports and answers
the page. Nothing here contacts a firewall: the administrator sets up the mirror.

Contents never get here. The connector drops page addresses, headers, cookies,
passwords and bodies while it reads, and _usage() and _finding() take nothing but an
address, a host name, a word from a fixed list and numbers. Who used which site is still
personal, so all of it is for administrators, off until one confirms that it may be used,
and kept for a short time (Settings › History).
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import flow_analysis
import history
import intake
import packet_captures
import packet_probe
import threat_feeds
from db import now, run
from talkers import run_many

BUCKET = 600
OLDEST = 6 * 3600  # a report held back by an outage may be this old
FRESH = 90  # the connector says something every 15 seconds
SILENT = 900
ROWS = packet_probe.ROWS + 8
FINDINGS = 5000  # per site; the oldest go first
UPLOAD = 100 * 1024 * 1024
LIMIT = 50
SPANS = (1, 24, 168, 720)
HOST = re.compile(r"[a-z0-9_:](?:[a-z0-9_.:-]{0,251}[a-z0-9_:])?")
WORD = re.compile(r"[A-Za-z0-9_-]{0,40}")
KINDS = ("web", "other")
CAPTURE = "sudo STRATUM_CAPTURE=1 sh /opt/stratum-site/install.sh"

# (severity, title, what it means). The first six come from the connector.
MEANING = {
    "threat": (
        "high",
        "Site on a threat list",
        "A threat feed lists this site. Check the client for malware.",
    ),
    "password_url": (
        "high",
        "Password or key in a web address",
        "Addresses end up in logs and browser histories. Whoever runs the application should send this another way.",
    ),
    "program": (
        "medium",
        "Program downloaded",
        "The client downloaded a program or installer. Check that it was expected.",
    ),
    "upload": (
        "medium",
        "Large upload",
        "The client sent more than 100 MB to this site in the period shown.",
    ),
    "dns": (
        "medium",
        "DNS inside web traffic",
        "The client looks up names over HTTPS, past your DNS filter.",
    ),
    "basic": (
        "low",
        "Password sent with every request",
        "The site uses Basic sign-in, which repeats the password in each request.",
    ),
    "script": (
        "low",
        "Script or command line tool",
        "Not a browser. Normal for administrators and servers, unusual for other people.",
    ),
    "address": (
        "low",
        "Site opened by IP address",
        "Normal sites have a name. Malware often uses a bare address.",
    ),
}
SEVERITY = {"high": 0, "medium": 1, "low": 2}


# ------------------------------------------------------------------ settings


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    connector: str = Field(default="", max_length=64)
    interface: str = Field(default="", max_length=15)
    # The person has the right to inspect this traffic, and the people were told.
    agreed: bool = False


class Clear(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)


def _site(c, user, site):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    if not run(
        c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site
    ).first():
        raise HTTPException(404, "Site unavailable")
    return {"t": user["tenant"], "s": site}


def attach(c, where, wanted):
    """Read what a mirror sends to a connector of this site for intrusion detection and
    call quality alone, or stop that. A card that an administrator chose here goes first:
    both then read that one."""
    import call_quality

    if not intake.on(c, where["t"], where["s"]):
        return  # intake.plugin_changed() comes back here
    wanted = wanted or call_quality.wanted(c, where["t"], where["s"])
    row = run(
        c,
        """SELECT enabled,sites_too,connector FROM decrypted_sites
        WHERE tenant=:t AND site=:s""",
        **where,
    ).first()
    if row and row.enabled and row.sites_too:
        return
    held = row.connector if row and row.enabled else None
    able = [k for k in _connectors(c, where) if k["sources"].get("wide")]
    if not wanted or not able:
        if held and not wanted:
            run(
                c,
                """UPDATE decrypted_sites SET enabled=0,status=NULL,changed=:n
                WHERE tenant=:t AND site=:s""",
                n=now(),
                **where,
            )
        return
    if any(k["id"] == held for k in able):
        return
    run(
        c,
        """INSERT INTO decrypted_sites(tenant,site,enabled,connector,interface,changed,actor,sites_too)
        VALUES(:t,:s,1,:k,:i,:n,'',0) ON CONFLICT(tenant,site) DO UPDATE SET enabled=1,
        connector=excluded.connector,interface=excluded.interface,changed=excluded.changed,
        actor=excluded.actor,sites_too=0,status=NULL,updated=NULL,heard=NULL""",
        k=able[0]["id"],
        i=packet_probe.ALL,
        n=now(),
        **where,
    )


def config(c, remote):
    """What this connector is told (connector_hub.site_config), or None."""
    if not intake.on(c, remote["tenant"], remote["site"]):
        return None
    name = run(
        c,
        """SELECT interface FROM decrypted_sites WHERE tenant=:t AND site=:s
        AND enabled=1 AND connector=:i""",
        t=remote["tenant"],
        s=remote["site"],
        i=remote.get("id"),
    ).scalar()
    if not name:
        return None
    import call_quality
    import intrusion

    out = {"interface": name}
    if rules := intrusion.config(c, remote["tenant"], remote["site"]):
        out["intrusion"] = rules
    if call_quality.wanted(c, remote["tenant"], remote["site"]):
        out["calls"] = True
    return out


def _connectors(c, where):
    return [
        {**dict(r), "sources": packet_captures._sources(r["capture"])}
        for r in run(
            c,
            """SELECT id,name,lan_address,runtime_kind,capture,session_id,last_seen,connected_at
            FROM site_connectors WHERE tenant=:t AND site=:s AND revoked IS NULL
            AND certificate IS NOT NULL ORDER BY priority,name,id""",
            **where,
        ).mappings()
    ]


def save(user, data: Setup):
    from tenancy import audit

    with db.engine.begin() as c:
        where = _site(c, user, data.site)
        import intrusion

        if not data.enabled:
            run(
                c,
                """UPDATE decrypted_sites SET enabled=0,changed=:n,actor=:a,status=NULL
                WHERE tenant=:t AND site=:s AND sites_too=1""",
                n=now(),
                a=user["name"],
                **where,
            )
            intrusion.attach(c, where)
            audit(c, user, "turn off decrypted traffic", data.site, data.site)
            return {"ok": True}
        intake.require(c, user, data.site)
        if not data.agreed:
            raise HTTPException(
                422, "Confirm that you may inspect this traffic and that people know."
            )
        chosen = next(
            (k for k in _connectors(c, where) if k["id"] == data.connector), None
        )
        if chosen is None:
            raise HTTPException(422, "Choose a Stratum Relay of this site.")
        card = next(
            (i for i in chosen["sources"]["interfaces"] if i["name"] == data.interface),
            None,
        )
        if card is None:
            raise HTTPException(
                422, "Choose a network card that the Stratum Relay reported."
            )
        if card["address"] and card["address"] == chosen["lan_address"]:
            raise HTTPException(
                422,
                "The Stratum Relay uses this card for its own connection. "
                "The decrypted copy needs a card of its own.",
            )
        run(
            c,
            """INSERT INTO decrypted_sites(tenant,site,enabled,connector,interface,changed,actor)
            VALUES(:t,:s,1,:k,:i,:n,:a) ON CONFLICT(tenant,site) DO UPDATE SET enabled=1,
            connector=excluded.connector,interface=excluded.interface,changed=excluded.changed,
            actor=excluded.actor,sites_too=1,status=NULL,updated=NULL,heard=NULL""",
            k=chosen["id"],
            i=card["name"],
            n=now(),
            a=user["name"],
            **where,
        )
        audit(
            c,
            user,
            "turn on decrypted traffic",
            f"{chosen['name']} {card['name']}, right to inspect confirmed",
            data.site,
        )
    return {"ok": True}


def clear(user, data: Clear):
    """Delete what was stored for a site. The setting stays."""
    from tenancy import audit

    with db.engine.begin() as c:
        where = _site(c, user, data.site)
        run(c, "DELETE FROM decrypted_usage WHERE tenant=:t AND site=:s", **where)
        run(c, "DELETE FROM decrypted_findings WHERE tenant=:t AND site=:s", **where)
        import intrusion

        intrusion.clear(c, where)
        audit(c, user, "delete decrypted traffic history", data.site, data.site)
    return {"ok": True}


# ------------------------------------------------------------------ intake

MIRRORED = 200  # packets between two reports
COUNTERS = ("frames", "bytes", "connections", "requests", "encrypted", "gaps", "dropped")  # fmt: skip


def accept_from_site(c, remote, payload):
    """A report and the reader's state from a connector's exchange. What does not fit
    is dropped, because a refusal would make the connector send it again."""
    if not isinstance(payload, dict):
        return
    where = {"t": remote["tenant"], "s": remote["site"]}
    held = run(
        c,
        """SELECT interface,status,heard,last_batch,sites_too FROM decrypted_sites WHERE tenant=:t
        AND site=:s AND enabled=1 AND connector=:i""",
        i=remote["id"],
        **where,
    ).first()
    if held is None or not intake.on(c, where["t"], where["s"]):
        return  # turned off, or moved to another connector
    status = payload.get("status")
    if isinstance(status, dict) and status.get("interface") == held.interface:
        _state(c, where, held, status)
    batch = payload.get("batch")
    if isinstance(batch, dict):
        clock = payload.get("clock")
        skew = now() - clock if type(clock) is int else 0
        store(c, where, held.last_batch, batch, skew if abs(skew) >= 30 else 0)
        if secrets.randbelow(100) == 0:
            prune(c)


def _state(c, where, held, status):
    code = status.get("code")
    if not isinstance(code, str) or not re.fullmatch(r"[a-z_]{1,20}", code):
        return
    shown = {"code": code} | {
        k: status[k]
        for k in COUNTERS
        if type(status.get(k)) is int and 0 <= status[k] < 2**63
    }
    import call_quality
    import intrusion

    if calls := call_quality.reported(status.get("calls")):
        shown["calls"] = calls
    if engine := intrusion._engine(status.get("engine")):
        shown["engine"] = engine
    intrusion.report(c, where, engine if code == "reading" else None)
    old = json.loads(held.status or "{}")
    # Counted from when the reader started, so any other number is news.
    moved = shown.get("connections", 0) not in (0, old.get("connections", 0))
    if engine and engine["code"] == "running":
        moved |= intrusion.counted(c, where, engine, old.get("engine") or {})
    elif not held.sites_too:
        # Switches send a few packets for others to every port. That is no mirror.
        moved = shown.get("frames", 0) - old.get("frames", 0) >= MIRRORED
    run(
        c,
        """UPDATE decrypted_sites SET status=:v,updated=:n,heard=:h
        WHERE tenant=:t AND site=:s""",
        v=json.dumps(shown),
        n=now(),
        h=now() if moved else held.heard,
        **where,
    )


def _address(value):
    if value == "":
        return True
    try:
        return isinstance(value, str) and str(ipaddress.ip_address(value)) == value
    except ValueError:
        return False


def _host(value):
    return isinstance(value, str) and (not value or bool(HOST.fullmatch(value)))


def _count(value):
    return min(value, 2**53) if type(value) is int and value > 0 else 0


def _usage(raw):
    """(key, counts) of a row, or None."""
    if not isinstance(raw, list) or len(raw) != 8:
        return None
    client, host, port, kind, *counts = raw
    if not _address(client) or not _host(host) or kind not in KINDS:
        return None
    if type(port) is not int or not 0 <= port < 65536:
        return None
    return (client, host, port, kind), [_count(n) for n in counts]


def _finding(raw):
    """(key, hits, last seen) of a finding, or None."""
    if not isinstance(raw, list) or len(raw) != 6:
        return None
    kind, client, host, detail, hits, last = raw
    if kind not in packet_probe.FINDINGS or not client or not _address(client):
        return None
    if not _host(host) or not isinstance(detail, str) or not WORD.fullmatch(detail):
        return None
    return (kind, client, host, detail), max(1, _count(hits)), _count(last)


def store(c, where, before, batch, skew=0):
    """Add one report. False when it was seen before or does not fit."""
    uid, at, rows, found = (batch.get(k) for k in ("id", "at", "rows", "found"))
    if not isinstance(uid, str) or not 0 < len(uid) <= 32 or uid == before:
        return False
    if type(at) is not int or not isinstance(rows, list) or not isinstance(found, list):
        return False
    t = now()
    at = min(at + skew, t)
    if at < t - OLDEST or len(rows) > ROWS or len(found) > packet_probe.FOUND:
        return False
    merged: dict = {}
    for raw in rows:
        if row := _usage(raw):
            held = merged.setdefault(row[0], [0, 0, 0, 0])
            for i, n in enumerate(row[1]):
                held[i] += n
    run_many(
        c,
        """INSERT INTO decrypted_usage(tenant,site,bucket,client,host,port,kind,requests,sent,received,errors)
        VALUES(:t,:s,:b,:client,:host,:port,:kind,:requests,:sent,:received,:errors)
        ON CONFLICT(tenant,site,bucket,client,host,port,kind) DO UPDATE SET
        requests=decrypted_usage.requests+excluded.requests,sent=decrypted_usage.sent+excluded.sent,
        received=decrypted_usage.received+excluded.received,errors=decrypted_usage.errors+excluded.errors""",
        [
            {
                **where,
                "b": at - at % BUCKET,
                **dict(zip(("client", "host", "port", "kind"), key, strict=True)),
                **dict(zip(("requests", "sent", "received", "errors"), counts, strict=True)),
            }
            for key, counts in sorted(merged.items())
        ],
    )  # fmt: skip
    kept: dict = {}
    for raw in found:
        if row := _finding(raw):
            hits, last = kept.get(row[0], (0, 0))
            kept[row[0]] = hits + row[1], max(last, row[2])
    run_many(
        c,
        """INSERT INTO decrypted_findings(tenant,site,kind,client,host,detail,first_seen,last_seen,hits)
        VALUES(:t,:s,:kind,:client,:host,:detail,:seen,:seen,:hits)
        ON CONFLICT(tenant,site,kind,client,host,detail) DO UPDATE SET
        last_seen=CASE WHEN decrypted_findings.last_seen>excluded.last_seen
        THEN decrypted_findings.last_seen ELSE excluded.last_seen END,
        hits=decrypted_findings.hits+excluded.hits""",
        [
            {
                **where,
                **dict(zip(("kind", "client", "host", "detail"), key, strict=True)),
                "hits": hits,
                "seen": max(t - OLDEST, min(last + skew, t)),
            }
            for key, (hits, last) in sorted(kept.items())
        ],
    )
    if "calls" in batch:
        import call_quality

        call_quality.store(c, where, batch["calls"], skew)
    if "matches" in batch:
        import intrusion

        intrusion.store(c, where, batch["matches"], skew)
    run(
        c,
        "UPDATE decrypted_sites SET last_batch=:b WHERE tenant=:t AND site=:s",
        b=uid,
        **where,
    )
    return True


def prune(c):
    import intrusion

    intrusion.prune(c)
    cut = now() - history.seconds("decrypted")
    run(c, "DELETE FROM decrypted_usage WHERE bucket<:cut", cut=cut)
    run(c, "DELETE FROM decrypted_findings WHERE last_seen<:cut", cut=cut)
    for r in run(
        c,
        """SELECT tenant,site FROM decrypted_findings GROUP BY tenant,site
        HAVING COUNT(*)>:n""",
        n=FINDINGS,
    ).all():
        where = {"t": r.tenant, "s": r.site}
        oldest = run(
            c,
            """SELECT last_seen FROM decrypted_findings WHERE tenant=:t AND site=:s
            ORDER BY last_seen DESC LIMIT 1 OFFSET :n""",
            n=FINDINGS,
            **where,
        ).scalar()
        run(
            c,
            "DELETE FROM decrypted_findings WHERE tenant=:t AND site=:s AND last_seen<=:o",
            o=oldest,
            **where,
        )


# ------------------------------------------------------------------ console


def _reader(row, chosen):
    """(state, sentence) of a site that is turned on."""
    from connectors import OFFLINE_SECONDS

    if chosen is None:
        return (
            "gone",
            "The Stratum Relay that read the copy was removed. Choose another.",
        )
    if not chosen["session_id"] or (chosen["last_seen"] or 0) <= now() - OFFLINE_SECONDS:  # fmt: skip
        return "offline", "The Stratum Relay is offline."
    since = max(row["changed"], chosen["connected_at"] or 0)
    if not row["status"] or (row["updated"] or 0) < now() - FRESH:
        if now() - since < 120:
            return "starting", "Waiting for the Stratum Relay to open the card."
        return (
            "update",
            "The Stratum Relay has not reported on decrypted traffic. It needs the current version.",
        )
    status, card = json.loads(row["status"]), row["interface"]
    wide = not row["sites_too"]
    if wide:
        card = "the network cards"
    code = status["code"]
    words = {
        "starting": ("starting", f"The Stratum Relay is opening {card}."),
        "permission": (
            "command",
            "The Stratum Relay may not read network traffic yet. Run the command below on its computer.",
        ),
        "old": (
            "command",
            "The capture service on the Stratum Relay's computer is from an older version. Run the command below there.",
        ),
        "windows": (
            "failed",
            "A Stratum Relay on Windows cannot read network cards. Use one on Linux.",
        ),
        "interface": ("failed", f"{card} is not there or went down."),
        "running": ("failed", "Another reader already uses the capture service."),
    }
    if code != "reading":
        return words.get(code, ("failed", f"{card} could not be read. Trying again."))
    if wide:
        if not row["heard"]:
            return "waiting", "No copy of the traffic arrives yet."
        if row["heard"] < now() - SILENT:
            return "silent", "No copy of the traffic has arrived for a while."
        return "reading", "Reading the copy of the traffic."
    if not status.get("connections"):
        if status.get("frames"):
            return (
                "waiting",
                f"{card} receives packets, but no mirrored connections yet. Check that the firewall policy with the mirror is in use.",
            )
        return (
            "waiting",
            f"Listening on {card}. Nothing arrives yet: set up the mirror on the firewall.",
        )
    if not status.get("requests") and status.get("encrypted"):
        return (
            "encrypted",
            "Traffic arrives, but it is still encrypted. This card sees an ordinary port mirror, or the policy does not decrypt.",
        )
    if (row["heard"] or 0) < now() - SILENT:
        return "silent", f"Nothing new has arrived on {card} for a while."
    return "reading", f"Reading decrypted traffic on {card}."


def listing(user, site=""):
    """What the page shows: a reader for intrusion detection alone counts as off."""
    out = readers(user, site)
    out["sites"] = [s for s in out["sites"] if s.pop("intake")]
    for item in out["sites"]:
        del item["changed"]
        if item.pop("rules_only"):
            item.update(
                enabled=False, connector="", connector_name="", interface="",
                state="off", text="", command="", heard=None,
                counts=dict.fromkeys(COUNTERS, 0),
            )  # fmt: skip
    return out


def readers(user, site=""):
    """Every site in scope with its connectors, their cards and the reader's state."""
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    out = []
    with db.engine.connect() as c:
        used = intake.sites(c, user["tenant"])
        names = (
            run(
                c,
                """SELECT name FROM sites WHERE tenant=:t AND (:scope='' OR name=:scope)
            AND (:site='' OR name=:site) ORDER BY name""",
                t=user["tenant"],
                scope=user["scope"] or "",
                site=site or "",
            )
            .scalars()
            .all()
        )
        for name in names:
            where = {"t": user["tenant"], "s": name}
            found = _connectors(c, where)
            row = (
                run(
                    c,
                    "SELECT * FROM decrypted_sites WHERE tenant=:t AND site=:s",
                    **where,
                )
                .mappings()
                .first()
            )
            on = bool(name in used and row and row["enabled"])
            chosen = next(
                (k for k in found if row and k["id"] == row["connector"]), None
            )
            state, text = _reader(row, chosen) if on else ("off", "")
            stored = run(
                c,
                "SELECT 1 FROM decrypted_usage WHERE tenant=:t AND site=:s LIMIT 1",
                **where,
            ).first()
            status = json.loads(row["status"] or "{}") if on else {}
            out.append(
                {
                    "site": name,
                    "intake": name in used,
                    "enabled": on,
                    "rules_only": on and not row["sites_too"],
                    "stored": bool(stored),
                    "connector": row["connector"] if row else "",
                    "connector_name": chosen["name"] if chosen else "",
                    "interface": row["interface"] if row else "",
                    "state": state,
                    "text": text,
                    "command": CAPTURE if state == "command" else "",
                    "heard": row["heard"] if on else None,
                    "changed": row["changed"] if on else 0,
                    "counts": {k: status.get(k, 0) for k in COUNTERS},
                    "connectors": [
                        {
                            "id": k["id"],
                            "name": k["name"],
                            "ready": k["sources"]["ready"],
                            "wide": bool(k["sources"].get("wide")),
                            "reason": k["sources"]["reason"],
                            "cards": [
                                {
                                    **i,
                                    "own": bool(i["address"])
                                    and i["address"] == k["lan_address"],
                                }
                                for i in k["sources"]["interfaces"]
                            ],
                        }
                        for k in found
                    ],
                }
            )
    return {"sites": out, "days": int(history.days("decrypted")), "command": CAPTURE}


def summary(user, site, hours=24, client="", host=""):
    """Sites, clients and findings of one site, or of one client or site name."""
    hours = next((s for s in SPANS if s >= hours), SPANS[-1])
    if not _address(client) or not _host(host):
        raise HTTPException(422, "Unknown client or site name")
    t = now()
    width = max(BUCKET, {1: 600, 24: 1800, 168: 4 * 3600, 720: 12 * 3600}[hours])
    since = t - hours * 3600
    since -= since % width
    with db.engine.connect() as c:
        where = _site(c, user, site)
        intake.require(c, user, site)
        base = "tenant=:t AND site=:s AND bucket>=:since"
        params = {**where, "since": since}
        if client:
            base += " AND client=:client"
            params["client"] = client
        if host:
            base += " AND host=:host"
            params["host"] = host

        def rows(sql, **more):
            return [dict(r) for r in run(c, sql, **params, **more).mappings()]

        sums = """SUM(requests) AS requests,SUM(sent) AS sent,SUM(received) AS received,
            SUM(errors) AS errors"""
        timeline = rows(
            f"""SELECT bucket-bucket%{width} AS at,{sums} FROM decrypted_usage
            WHERE {base} GROUP BY 1 ORDER BY 1"""
        )
        ranked = "ORDER BY SUM(sent)+SUM(received) DESC"
        hosts = rows(
            f"""SELECT host,kind,MIN(port) AS port,{sums},COUNT(DISTINCT client) AS clients
            FROM decrypted_usage WHERE {base} AND client<>'' GROUP BY host,kind
            {ranked},host LIMIT :n""",
            n=LIMIT,
        )
        clients = rows(
            f"""SELECT client,{sums},COUNT(DISTINCT host) AS hosts FROM decrypted_usage
            WHERE {base} AND client<>'' GROUP BY client {ranked},client LIMIT :n""",
            n=LIMIT,
        )
        found = rows(
            f"""SELECT kind,client,host,detail,first_seen,last_seen,hits FROM decrypted_findings
            WHERE {base.replace("bucket", "last_seen")} ORDER BY last_seen DESC,client,host LIMIT 1000"""
        )
        found += [
            {**r, "kind": "upload", "detail": "", "hits": int(r["sent"])}
            for r in rows(
                f"""SELECT client,host,SUM(sent) AS sent,MIN(bucket) AS first_seen,
                MAX(bucket) AS last_seen FROM decrypted_usage WHERE {base} AND client<>''
                GROUP BY client,host HAVING SUM(sent)>=:least ORDER BY SUM(sent) DESC LIMIT 50""",
                least=UPLOAD,
            )
        ]
        found += _threats(c, rows, base)
        named = {r["client"] for r in clients} | {r["client"] for r in found}
        names = flow_analysis.host_names(c, where["t"], where["s"], named | {client})
    for group in (timeline, hosts, clients):
        for r in group:
            r.update({k: int(r[k] or 0) for k in ("requests", "sent", "received", "errors")})  # fmt: skip
    for r in found:
        r["severity"], r["title"], r["advice"] = MEANING[r["kind"]]
        r["hits"] = int(r["hits"])
    # The worst of the newest: kinds do not push each other out by number.
    found.sort(key=lambda r: (SEVERITY[r["severity"]], r["title"], -r["last_seen"]))
    counts: dict = {}
    for r in found:
        counts[r["kind"]] = counts.get(r["kind"], 0) + 1
    seen: dict = {}
    listed = []
    for r in found:
        seen[r["kind"]] = seen.get(r["kind"], 0) + 1
        if seen[r["kind"]] <= 50:
            listed.append(r)
    return {
        "site": site,
        "hours": hours,
        "since": since,
        "until": t,
        "width": width,
        "client": client,
        "host": host,
        "total": {
            k: sum(r[k] for r in timeline)
            for k in ("requests", "sent", "received", "errors")
        },
        "timeline": timeline,
        "hosts": hosts,
        "clients": clients,
        "findings": listed,
        "counts": counts,
        "names": names,
        "feeds": threat_feeds.enabled(),
    }


def _threats(c, rows, base):
    """Clients that used a site on a threat list (threat_feeds.py)."""
    if not threat_feeds.enabled():
        return []
    index = threat_feeds.load(c)
    if not index.size:
        return []
    out: list[dict] = []
    for r in rows(f"SELECT DISTINCT host FROM decrypted_usage WHERE {base}"):
        hits = index.domain(r["host"]) or index.ip(r["host"])
        if not hits or not threat_feeds.alerting(hits):
            continue  # one wide list, or only lists of attackers: not a finding
        lists = ", ".join(dict.fromkeys(h["name"] for h in threat_feeds.describe(hits)))
        out += [
            {**u, "kind": "threat", "host": r["host"], "detail": lists}
            for u in rows(
                f"""SELECT client,SUM(requests) AS hits,MIN(bucket) AS first_seen,
                MAX(bucket) AS last_seen FROM decrypted_usage WHERE {base} AND client<>''
                AND host=:listed GROUP BY client ORDER BY client LIMIT 50""",
                listed=r["host"],
            )
        ]
        if len(out) > 500:
            break
    return out
