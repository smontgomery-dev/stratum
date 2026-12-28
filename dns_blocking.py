"""Security › DNS lookups, "DNS blocking": a site's connector answers DNS and leaves out
the names on the threat lists.

dns_block.py is the site's half and says what happens to a question. This module keeps
the settings of each site, names the list by its checksum in the site settings (config;
firewall_feeds.py makes it, with the same allowlist and the same care as the lists for
firewalls), and takes back what was blocked (accept_from_site).

It is off until an administrator turns it on, and turning it on changes nothing for the
clients: they use it once the site's DHCP or DNS servers send them there. Every connector
of the site answers, so a second one keeps names working while the first is away.

Who looked up what is personal. Only blocked names are kept with the client, only
administrators see them, and they go when Settings › History says.
"""

import ipaddress
import json
from collections import Counter

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

import db
import dns_block
import dns_lookups
import firewall_feeds
import threat_feeds
import threat_sources
from connectors import OFFLINE_SECONDS
from db import now, run

LIST = ("domains", 1_000_000)  # which of firewall_feeds' files, and its size
HOUR, DAY = 3600, 86400
FRESH = 300  # a connector says once a minute how it does
SILENT = 600  # not answering for this long raises an alert
SKEW = 5  # seconds a site's clock may be off before its times are corrected
OLDEST = 2 * DAY
SHOWN = 200
SPAN = 7 * DAY
MANY = 20  # clients of one site with an alert of their own
KEPT = 200_000  # rows per site at most
RANK = {"high": 3, "medium": 2, "low": 1}
COMMAND = "sudo STRATUM_DNS=1 sh /opt/stratum-site/install.sh"
# Who can answer the names that are not blocked. The first two leave out names they know
# to be bad, too.
PRESETS = {
    "quad9": ["9.9.9.9", "149.112.112.112"],
    "cloudflare": ["1.1.1.2", "1.0.0.2"],
    "google": ["8.8.8.8", "8.8.4.4"],
}


# ------------------------------------------------------------------ to the site


def _on(c, tenant, site):
    return run(
        c,
        "SELECT forward,zones,changed FROM dns_sites WHERE tenant=:t AND site=:s AND enabled=1",
        t=tenant,
        s=site,
    ).first()


def wanted(c):
    """Whether any site needs the list (firewall_feeds._wanted)."""
    return bool(run(c, "SELECT 1 FROM dns_sites WHERE enabled=1").first())


def _file(c):
    return run(
        c,
        "SELECT sha256,size,items,total,changed FROM feed_files WHERE name=:n AND room=:r",
        n=LIST[0],
        r=LIST[1],
    ).first()


def config(c, tenant, site, networks):
    """What the connectors of this site answer, or None for off. While there is no list,
    a connector goes on with the one it has."""
    row = _on(c, tenant, site)
    if row is None:
        return None
    held = _file(c)
    return {
        "forward": json.loads(row.forward),
        "zones": json.loads(row.zones),
        "networks": networks or "",
        "list": {"sha256": held.sha256, "size": held.size, "items": held.items}
        if held
        else None,
    }


# ------------------------------------------------------------------ from the site


class Held(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    items: int = Field(ge=0, le=10**9)
    at: int = Field(ge=0, le=2**40)


class Hit(BaseModel):
    model_config = ConfigDict(extra="ignore")
    client: ipaddress.IPv4Address
    name: str = Field(max_length=253)
    listed: str = Field(max_length=253)
    via: str = Field("", max_length=253)
    count: int = Field(ge=1, le=10**9)
    first: int = Field(ge=0, le=2**40)
    last: int = Field(ge=0, le=2**40)

    @field_validator("name", "listed", "via")
    @classmethod
    def _name(cls, value):
        if value and not dns_block.NAME.fullmatch(value):
            raise ValueError("name")
        return value


class Batch(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(pattern=r"^[0-9a-f]{16}$")
    counts: dict[str, int] = Field(max_length=10)
    hits: list[Hit] = Field(max_length=dns_block.HITS)


class Report(BaseModel):
    """What a connector says. It is untrusted."""

    model_config = ConfigDict(extra="ignore")
    now: int = Field(ge=0, le=2**40)
    state: str = Field(pattern=r"^(ready|absent|old|failed)$")
    listening: list[ipaddress.IPv4Address] | None = Field(None, max_length=20)
    failed: str | None = Field(None, max_length=20, pattern=r"^[a-z-]+$")
    list: Held | None = None
    servers: dict[ipaddress.IPv4Address, str] | None = Field(None, max_length=500)
    clients: int | None = Field(None, ge=0, le=10**6)
    outside: int | None = Field(None, ge=0, le=2**60)
    trouble: str | None = Field(None, max_length=60, pattern=r"^\w+$")
    batch: Batch | None = None


def accept_from_site(c, remote, raw):
    """Store a connector's report. One that is not valid is left out: the site would
    send it again forever."""
    if not isinstance(raw, dict):
        return
    where = {"t": remote["tenant"], "s": remote["site"]}
    if not run(c, "SELECT 1 FROM dns_sites WHERE tenant=:t AND site=:s", **where).first():  # fmt: skip
        return
    try:
        report = Report.model_validate(raw)
    except ValidationError:
        return
    t = now()
    before = run(
        c, "SELECT batch FROM dns_status WHERE connector=:i", i=remote["id"]
    ).first()
    skew = t - report.now
    status = report.model_dump(mode="json", exclude={"batch", "now"})
    if status["list"]:
        status["list"]["at"] = min(t, status["list"]["at"] + skew)
    batch = report.batch.id if report.batch else None
    run(
        c,
        """INSERT INTO dns_status(connector,status,batch,worked,updated)
        VALUES(:i,:j,:b,:w,:n) ON CONFLICT(connector) DO UPDATE SET
        status=excluded.status,batch=COALESCE(excluded.batch,dns_status.batch),
        worked=COALESCE(excluded.worked,dns_status.worked),updated=excluded.updated""",
        i=remote["id"],
        j=json.dumps(status),
        b=batch,
        w=t if report.state == "ready" and report.listening else None,
        n=t,
    )
    if report.batch and not (before and before.batch == batch):
        store(c, where, report.batch, skew if abs(skew) > SKEW else 0)


def store(c, where, batch, skew=0):
    t = now()
    counts = {k: max(0, min(batch.counts.get(k, 0), 10**9)) for k in ("queries", "blocked", "failed")}  # fmt: skip
    run(
        c,
        """INSERT INTO dns_counts(tenant,site,bucket,queries,blocked,failed)
        VALUES(:t,:s,:u,:queries,:blocked,:failed) ON CONFLICT(tenant,site,bucket)
        DO UPDATE SET queries=dns_counts.queries+excluded.queries,
        blocked=dns_counts.blocked+excluded.blocked,failed=dns_counts.failed+excluded.failed""",
        u=t - t % HOUR,
        **counts,
        **where,
    )
    hits = [
        h
        for h in batch.hits
        if dns_block.private(str(h.client)) and h.last + skew > t - OLDEST
    ]
    if not hits:
        return
    macs = dns_lookups._macs(c, where["t"], where["s"], {str(h.client) for h in hits})
    found = dns_lookups.match_domains(c, {h.listed for h in hits})
    # Two sensors, or a corrected clock, can put two hits into one row.
    rows: dict[tuple, dict] = {}
    for h in hits:
        last = min(t, h.last + skew)
        first = min(last, h.first + skew)
        lists = found.get(h.listed, [])
        key = (last - last % HOUR, str(h.client), h.name)
        row = rows.get(key)
        if row:
            row["hits"] += h.count
            row["first"], row["last"] = min(row["first"], first), max(row["last"], last)
            continue
        rows[key] = {
            **where,
            "u": key[0],
            "c": key[1],
            "n": h.name,
            "mac": macs.get(key[1]),
            "listed": h.listed,
            "via": h.via,
            # A list may have dropped the name since the sensor got its copy.
            "severity": dns_lookups._severity(lists),
            "lists": json.dumps([list(x) for x in lists][:20]),
            "hits": h.count,
            "first": first,
            "last": last,
        }
    dns_lookups.run_many(
        c,
        """INSERT INTO dns_blocked(tenant,site,bucket,client,name,mac,listed,via,severity,
        lists,hits,first_seen,last_seen)
        VALUES(:t,:s,:u,:c,:n,:mac,:listed,:via,:severity,:lists,:hits,:first,:last)
        ON CONFLICT(tenant,site,bucket,client,name) DO UPDATE SET
        hits=dns_blocked.hits+excluded.hits,mac=COALESCE(excluded.mac,dns_blocked.mac),
        listed=excluded.listed,via=excluded.via,severity=excluded.severity,lists=excluded.lists,
        first_seen=CASE WHEN excluded.first_seen<dns_blocked.first_seen
          THEN excluded.first_seen ELSE dns_blocked.first_seen END,
        last_seen=CASE WHEN excluded.last_seen>dns_blocked.last_seen
          THEN excluded.last_seen ELSE dns_blocked.last_seen END""",
        [rows[k] for k in sorted(rows)],
    )


def prune(c, cut):
    gone = run(c, "DELETE FROM dns_blocked WHERE last_seen<:cut", cut=cut).rowcount
    gone += run(c, "DELETE FROM dns_counts WHERE bucket<:cut", cut=cut).rowcount
    # A machine that asks for new names all day must not fill the database.
    for r in run(
        c,
        "SELECT tenant,site,COUNT(*) AS n FROM dns_blocked GROUP BY tenant,site HAVING COUNT(*)>:n",
        n=KEPT,
    ).all():
        where = {"t": r.tenant, "s": r.site}
        until = run(
            c,
            """SELECT last_seen FROM dns_blocked WHERE tenant=:t AND site=:s
            ORDER BY last_seen LIMIT 1 OFFSET :n""",
            n=r.n - KEPT - 1,
            **where,
        ).scalar()
        gone += run(
            c,
            "DELETE FROM dns_blocked WHERE tenant=:t AND site=:s AND last_seen<=:u",
            u=until,
            **where,
        ).rowcount
    return gone


# ------------------------------------------------------------------ reading


def _blocked(c, tenant, site="", since=0, until=2**40):
    """Blocked lookups added up per site, client and name, the latest first."""
    found: dict[tuple, dict] = {}
    for r in run(
        c,
        """SELECT site,client,name,mac,listed,via,severity,lists,hits,first_seen,last_seen
        FROM dns_blocked WHERE tenant=:t AND (:s='' OR site=:s) AND last_seen>=:since
        AND last_seen<=:until ORDER BY last_seen""",
        t=tenant,
        s=site,
        since=since,
        until=until,
    ).mappings():
        key = (r["site"], r["client"], r["name"])
        old = found.pop(key, None)
        row = found[key] = dict(r)
        if old:
            row["hits"] += old["hits"]
            row["first_seen"] = min(row["first_seen"], old["first_seen"])
            row["mac"] = row["mac"] or old["mac"]
    return list(found.values())[::-1]


def incident_events(c, tenant, since, until):
    """Clients that asked for a blocked name, for the timeline of incidents.py."""
    servers = dns_lookups.resolvers(c, tenant)
    for r in _blocked(c, tenant, "", since, until):
        if (r["site"], r["client"]) in servers or r["name"] == dns_block.TEST:
            continue
        lists = ", ".join(x["name"] for x in dns_lookups._lists(r["lists"]))
        times = "once" if r["hits"] == 1 else f"{r['hits']} times"
        yield {
            "site": r["site"],
            "key": f"{r['client']}/{r['name']}",
            "at": r["first_seen"],
            "last": r["last_seen"],
            # The client got no address, so it is one step less than a lookup that did.
            "severity": dns_lookups.WEAKER[r["severity"]],
            "title": "Looked up a name on a threat list, and was blocked",
            "text": f"{r['name']}{' is on ' + lists if lists else ' was on a threat list'}. Asked {times}.",
            "ip": r["client"],
            "mac": r["mac"],
            "page": "dnslookups",
        }


def _boxes(c, tenant, site=""):
    """The connectors of sites that have it turned on, and what each last reported."""
    t = now()
    for r in run(
        c,
        """SELECT k.id,k.name,k.site,k.lan_address,k.runtime_kind,k.session_id,k.last_seen,
        d.status,d.worked,d.updated,s.changed
        FROM site_connectors k JOIN dns_sites s ON s.tenant=k.tenant AND s.site=k.site
        LEFT JOIN dns_status d ON d.connector=k.id
        WHERE s.enabled=1 AND k.tenant=:t AND (:s='' OR k.site=:s) AND k.revoked IS NULL
        AND k.certificate IS NOT NULL ORDER BY k.site,k.priority,k.name""",
        t=tenant,
        s=site,
    ):
        yield {
            "name": r.name,
            "site": r.site,
            "windows": r.runtime_kind == "windows",
            "online": bool(r.session_id and (r.last_seen or 0) > t - OFFLINE_SECONDS),
            "status": json.loads(r.status) if r.updated and r.updated > t - FRESH else {},
            "last": json.loads(r.status) if r.status else {},
            "worked": r.worked,
            "since": max(r.changed, r.worked or 0),
        }  # fmt: skip


TROUBLE = {
    "in-use": "Another program on its computer already answers DNS (port 53).",
    "not-allowed": "Its computer does not allow it to open port 53.",
    "no-address": "Its computer has no private address in this site's networks.",
    "failed": "It could not open port 53.",
}
SERVER = {
    "silent": "does not answer. Check that the firewall lets the Stratum Sensor reach it on port 53, UDP and TCP",
    "refused": "refuses to answer the Stratum Sensor",
    "lacks": "says that it does not know the domain you gave it for",
}


def _box(box, current, zones):
    """(state, sentences) for one connector."""
    status = box["status"]
    state = status.get("state")
    if box["windows"]:
        return "unsupported", ["DNS blocking needs a Stratum Sensor on Linux, such as the mini PC."]  # fmt: skip
    if not box["online"]:
        where = ", ".join(box["last"].get("listening") or [])
        return "offline", [
            "Not connected to Stratum."
            + (f" If it is running, it still answers at {where} with the last list." if where else "")
        ]  # fmt: skip
    if state is None:
        return "waiting", ["It has not said yet whether it answers DNS. A Stratum Sensor from before this feature updates itself first."]  # fmt: skip
    if state == "absent":
        return "command", ["DNS runs apart from the Stratum Sensor, so its computer has to allow it once. Run the command below there."]  # fmt: skip
    if state != "ready":
        return "command", ["The DNS service on its computer does not answer or is from another version. Run the command below there."]  # fmt: skip
    listening = status.get("listening") or []
    if not listening:
        code = status.get("failed")
        return ("failed", [TROUBLE.get(code, TROUBLE["failed"])]) if code else ("starting", ["Starting."])  # fmt: skip
    said, bad = [f"Answers at {', '.join(listening)}."], False
    if clients := status.get("clients"):
        said.append(f"{clients:,} {'device' if clients == 1 else 'devices'} used it in the last hour.")  # fmt: skip
    held = status.get("list")
    if held is None:
        said.append(
            f"It blocks nothing yet: the download of the list failed ({status['trouble']}). It tries again every minute."
            if status.get("trouble")
            else "It blocks nothing yet: the list is on its way."
        )
    elif current and held["sha256"] != current:
        said.append("A newer list is on its way.")
    for server, how in (status.get("servers") or {}).items():
        if how in SERVER:
            what = ", ".join(z for z, s in zones.items() if server in s)
            said.append(f"{server}{f' ({what})' if what else ''} {SERVER[how]}.")
            bad = True
    if held is None:
        return "unarmed", said
    return ("partial" if bad else "running"), said


ORDER = ("running", "partial", "unarmed", "starting", "command", "failed", "waiting", "offline", "unsupported")  # fmt: skip


def _suggest(c, tenant):
    """{site: {domain: [its DNS servers]}} from the DHCP/DNS agents: the endings of the
    names each Windows DNS server holds."""
    out: dict[str, dict[str, list]] = {}
    for d in run(
        c,
        """SELECT id,site,address FROM dhcp_servers WHERE tenant=:t AND paired IS NOT NULL
        AND dns_role IS NOT NULL AND address IS NOT NULL ORDER BY site,address""",
        t=tenant,
    ).all():
        endings: Counter = Counter()
        for r in run(
            c, "SELECT name FROM client_dns_names WHERE server=:i LIMIT 5000", i=d.id
        ):
            ending = str(r.name).lower().rstrip(".").partition(".")[2]
            if dns_block.NAME.fullmatch(ending) and _zone_problem(ending) is None:
                endings[ending] += 1
        for ending in sorted(endings):
            # A domain below another one of the list is covered by it.
            if any(p in endings for p in list(dns_block.parents(ending))[1:]):
                continue
            servers = out.setdefault(d.site, {}).setdefault(ending, [])
            if len(servers) < dns_block.SERVERS and _address(d.address):
                servers.append(d.address)
    return {s: {z: a for z, a in found.items() if a} for s, found in out.items()}


def _address(value):
    try:
        dns_block._servers([value])
    except (ValueError, TypeError):
        return False
    return True


def _zone_problem(name):
    """Why this cannot be a site's own domain, or None."""
    if "." in name and threat_sources.registry(name):
        return f"{name} belongs to everybody, not to one site. Write the whole domain."
    if "." not in name and name in {s for s in threat_sources.suffixes()[0] if "." not in s}:  # fmt: skip
        return f"{name} is an ending of the internet. Write the whole domain."
    return None


def _reader(user, site):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return user["scope"] or site


def listing(user, site=""):
    """Sites with their settings, how each connector does, and what was blocked."""
    site, tenant, t = _reader(user, site), user["tenant"], now()
    with db.engine.connect() as c:
        held = _file(c)
        boxes: dict[str, list] = {}
        for box in _boxes(c, tenant, site):
            boxes.setdefault(box["site"], []).append(box)
        suggested = _suggest(c, tenant)
        totals = {
            r.site: r
            for r in run(
                c,
                """SELECT site,SUM(queries) AS queries,SUM(blocked) AS blocked,
                SUM(failed) AS failed FROM dns_counts
                WHERE tenant=:t AND bucket>=:since GROUP BY site""",
                t=tenant,
                since=t - DAY,
            )
        }
        sites = []
        for r in run(
            c,
            """SELECT s.name AS site,d.enabled,d.forward,d.zones,EXISTS(
              SELECT 1 FROM site_connectors k WHERE k.tenant=s.tenant AND k.site=s.name
              AND k.revoked IS NULL AND k.certificate IS NOT NULL) AS remote
            FROM sites s LEFT JOIN dns_sites d ON d.tenant=s.tenant AND d.site=s.name
            WHERE s.tenant=:t AND (:s='' OR s.name=:s) ORDER BY s.name""",
            t=tenant,
            s=site,
        ).all():
            zones = json.loads(r.zones) if r.zones else {}
            here = []
            for box in boxes.get(r.site, []):
                state, text = _box(box, held.sha256 if held else None, zones)
                here.append(
                    {
                        "name": box["name"],
                        "state": state,
                        "text": text,
                        "addresses": box["last"].get("listening") or [],
                    }
                )
            best = min((b["state"] for b in here), key=ORDER.index, default="waiting")
            total = totals.get(r.site)
            sites.append(
                {
                    "site": r.site,
                    "enabled": bool(r.enabled),
                    "connector": bool(r.remote),
                    "forward": json.loads(r.forward) if r.forward else PRESETS["quad9"],
                    "zones": zones,
                    "suggested": {z: a for z, a in suggested.get(r.site, {}).items() if z not in zones},
                    "agents": bool(suggested.get(r.site)),
                    "state": best if r.enabled else "off",
                    "boxes": here,
                    "command": COMMAND if any(b["state"] == "command" for b in here) else "",
                    "queries": int(total.queries) if total else 0,
                    "blocked": int(total.blocked) if total else 0,
                    "failed": int(total.failed) if total else 0,
                }
            )  # fmt: skip
        rows = _blocked(c, tenant, site, t - SPAN)
        servers = dns_lookups.resolvers(c, tenant)
        names = dns_lookups._named(c, tenant, site)
        hold = firewall_feeds._hold(c, LIST[0]) if threat_feeds.enabled() else None
    return {
        "generated": t,
        "enabled": threat_feeds.enabled(),
        "sites": sites,
        "list": {"items": held.items, "total": held.total, "changed": held.changed}
        if held
        else None,
        "hold": hold,
        "rows": [
            {
                **{k: x[k] for k in ("site", "client", "mac", "name", "listed", "via", "severity", "hits", "last_seen")},
                "lists": dns_lookups._lists(x["lists"]),
                "called": names.get((x["site"], x["client"])),
                "relay": (x["site"], x["client"]) in servers,
                "test": x["name"] == dns_block.TEST,
            }
            for x in rows[:SHOWN]
        ],
        "total": len(rows),
        "days": SPAN // DAY,
        "presets": PRESETS,
        "test": dns_block.TEST,
    }  # fmt: skip


def alerts(c, tenant, site, old=None):
    """key, label, down, words for the alert rule "dns": the site's DNS does not answer,
    and one alert per client that asked for blocked names, over after a quiet day."""
    t, gone = now(), {k for k, down in (old or {}).items() if down}
    boxes = [b for b in _boxes(c, tenant, site) if b["worked"]]
    if boxes:  # it worked once, so clients may depend on it
        works = any(b["status"].get("listening") for b in boxes)
        gone.discard("blocking")
        yield (
            "blocking",
            "DNS on the Stratum Sensor",
            not works and max(b["since"] for b in boxes) < t - SILENT,
            (
                " · no Stratum Sensor of this site says that it answers. Names may not resolve there. More in Security › DNS lookups.",
                " · answering again",
            ),
        )
    servers = dns_lookups.resolvers(c, tenant)
    clients: dict[str, list] = {}
    for r in _blocked(c, tenant, site, t - SPAN)[::-1]:
        if (
            r["severity"] != "low"
            and r["name"] != dns_block.TEST
            and (site, r["client"]) not in servers
        ):
            clients.setdefault(r["client"], []).append(r)
    names = dns_lookups._named(c, tenant, site) if clients else {}
    for client, rows in list(clients.items())[-MANY:]:
        key = "blocked/" + client
        gone.discard(key)
        more = f" and {len(rows) - 1} more" if len(rows) > 1 else ""
        yield (
            key,
            f"{names.get((site, client)) or client} asked for a blocked name",
            rows[-1]["last_seen"] >= t - DAY,
            (
                f" · {rows[-1]['name']}{more}. It got no address. More in Security › DNS lookups",
                " · not seen for a day",
            ),
        )
    for key in sorted(gone):
        yield key, key.removeprefix("blocked/"), False, ("", " · no longer watched")


def ours(key):
    """Whether an alert of the rule "dns" is from here and not from dns_lookups."""
    return key == "blocking" or key.startswith("blocked/")


# ------------------------------------------------------------------ settings


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    # None keeps what is saved.
    forward: list[str] | None = Field(None, min_length=1, max_length=dns_block.SERVERS)
    zones: dict[str, list[str]] | None = Field(None, max_length=dns_block.ZONES)

    @field_validator("forward")
    @classmethod
    def _forward(cls, value):
        return None if value is None else _checked(value)

    @field_validator("zones")
    @classmethod
    def _zones(cls, value):
        if value is None:
            return None
        out = {}
        for name, servers in value.items():
            try:
                name = dns_block.tidy(name.strip().removeprefix("*."))
            except ValueError:
                raise ValueError(f"Not a domain name: {name[:80]}") from None
            if problem := _zone_problem(name):
                raise ValueError(problem)
            out[name] = _checked(servers)
        return out


def _checked(servers):
    if not 0 < len(servers) <= dns_block.SERVERS:
        raise ValueError(f"Write one to {dns_block.SERVERS} DNS servers")
    for server in servers:
        if not _address(server.strip()):
            raise ValueError(f"Write the IPv4 address of a DNS server, not {server[:60]}")  # fmt: skip
    return dns_block._servers([s.strip() for s in servers])


def save(user, data: Setup):
    from tenancy import audit

    _reader(user, data.site)
    where = {"t": user["tenant"], "s": data.site}
    with db.engine.begin() as c:
        if not run(c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", **where).first():  # fmt: skip
            raise HTTPException(404, "Site unavailable")
        own = {
            r.lan_address: r.runtime_kind
            for r in run(
                c,
                """SELECT id,lan_address,runtime_kind FROM site_connectors WHERE tenant=:t
                AND site=:s AND revoked IS NULL AND certificate IS NOT NULL""",
                **where,
            )
        }
        if data.enabled and not own:
            raise HTTPException(409, "A Stratum Sensor answers DNS here. Add one to this site first.")  # fmt: skip
        if data.enabled and not threat_feeds.enabled():
            raise HTTPException(409, "Threat intelligence is turned off on this server, so there is no list to block with.")  # fmt: skip
        old = run(
            c, "SELECT forward,zones FROM dns_sites WHERE tenant=:t AND site=:s", **where
        ).first()  # fmt: skip
        forward = data.forward or (json.loads(old.forward) if old else PRESETS["quad9"])
        zones = data.zones if data.zones is not None else json.loads(old.zones) if old else {}  # fmt: skip
        if circle := {*forward, *(s for z in zones.values() for s in z)} & {a for a in own if a}:  # fmt: skip
            raise HTTPException(422, f"{min(circle)} is the Stratum Sensor itself. It cannot ask itself.")  # fmt: skip
        run(
            c,
            """INSERT INTO dns_sites(tenant,site,enabled,forward,zones,changed,actor)
            VALUES(:t,:s,:e,:f,:z,:n,:a) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,forward=excluded.forward,zones=excluded.zones,
            changed=excluded.changed,actor=excluded.actor""",
            e=int(data.enabled),
            f=json.dumps(forward),
            z=json.dumps(zones),
            n=now(),
            a=user["name"],
            **where,
        )
        inside = "; ".join(f"{z} at {', '.join(s)}" for z, s in zones.items())
        audit(
            c,
            user,
            "turn on DNS blocking" if data.enabled else "turn off DNS blocking",
            f"Forwarders {', '.join(forward)}" + (f". Own domains: {inside}" if inside else "")
            if data.enabled
            else data.site,
            data.site,
        )  # fmt: skip
    return {"ok": True}


class Allow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=253)


def allow(user, data: Allow):
    """Never block this name again, anywhere: it goes on the allowlist of Threat
    intelligence, which is for platform administrators."""
    from tenancy import require_admin

    require_admin(user, platform=True)
    with db.engine.connect() as c:
        have = threat_feeds.allowlist(c)["domains"]
    threat_feeds.save_settings(
        user, threat_feeds.Settings(allow_domains=[*have, data.name])
    )
    return {"ok": True}
