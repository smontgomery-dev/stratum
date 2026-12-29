"""Security › Decoys: fake services at a site that nobody has a reason to touch.

They run on the connector's computer (decoy.py), apart from everything else on it: a
file share, a sign-in page and Telnet that lead nowhere. A connection to one is a strong
sign that somebody looks around inside the network. This module keeps the settings per
site, takes what the connector noticed, and tells people: on the page, as an alert
(alerts.py) and as part of an incident (incident_events).

What raises nothing: the connectors' own addresses, from which Stratum scans the network,
and scanners that an administrator approved. The latter are matched when the hits are
read, so approving one also settles what it did before.

Passwords typed into a decoy are dropped at the site and never get here.
"""

import itertools
import json
import secrets
import time
from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

import db
import decoy
import flow_analysis
import history
import plugins
from connectors import OFFLINE_SECONDS
from db import now, run

Service = Literal["share", "web", "telnet"]
LABELS = {"share": "File share", "web": "Sign-in page", "telnet": "Telnet"}
DAY = 86400
FRESH = 600  # a connector's report counts for this long; it repeats it each minute
SILENT = 3600  # decoys that do not listen for this long raise an alert
SKEW = 5  # seconds a site's clock may be off before its times are corrected
PLUGIN = "deception"  # in plugins.py
NAME = "FILES01"
KEPT = 5000  # rows per site at most
KEPT_VISITS = 20000  # the same for single visits
A_DAY = 500  # visits described per address, decoy and day. The others are counted
SHOWN = 200
WIDEST = 24  # an approved scanner is an address or a small network, not a whole site
COMMAND = "sudo STRATUM_DECOYS=1 sh /opt/stratum-site/install.sh"


# ------------------------------------------------------------------ from the site


class Visit(BaseModel):
    """One visit, in words from fixed lists. What was typed or asked for is not in it."""

    model_config = ConfigDict(extra="ignore")
    at: int = Field(ge=0, le=2**40)
    seconds: int = Field(ge=0, le=3600)
    answered: bool
    silent: bool
    signins: int = Field(ge=0, le=1000)
    account: str | None = Field(
        None, max_length=64, pattern=f"^{decoy.ACCOUNT.pattern}$"
    )
    did: list[Literal[decoy.DID]] = Field(default_factory=list, max_length=8)  # type: ignore[valid-type]
    tool: Literal[tuple(set(decoy.TOOLS.values()))] | None = None  # type: ignore[valid-type]
    computer: str | None = Field(None, pattern=f"^{decoy.COMPUTER.pattern}$")
    system: str | None = Field(None, pattern=f"^{decoy.SYSTEM.pattern}$")


class Hit(BaseModel):
    """What the door on the connector's computer noticed. It is untrusted."""

    model_config = ConfigDict(extra="ignore")
    source: IPv4Address
    service: Service
    port: int = Field(ge=1, le=65535)
    listed: bool
    count: int = Field(ge=0, le=10**9)
    signins: int = Field(ge=0, le=10**9)
    accounts: list[Annotated[str, Field(max_length=64)]] = Field(max_length=5)
    first: int = Field(ge=0, le=2**40)
    last: int = Field(ge=0, le=2**40)
    # Not from a door of before 2026-12-28, which only counts.
    visits: list[Visit] = Field(default_factory=list, max_length=decoy.VISITS)

    @field_validator("accounts")
    @classmethod
    def _plain(cls, value):
        if not all(decoy.ACCOUNT.fullmatch(a) for a in value):
            raise ValueError("account")
        return value


class Batch(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(pattern=r"^[0-9a-f]{16}$")
    hits: list[Hit] = Field(max_length=2 * decoy.HITS)


class Outside(BaseModel):
    model_config = ConfigDict(extra="ignore")
    count: int = Field(0, ge=0, le=10**12)
    last: int | None = Field(None, ge=0, le=2**40)


class Report(BaseModel):
    model_config = ConfigDict(extra="ignore")
    now: int = Field(ge=0, le=2**40)
    state: Literal["ready", "no-player", "old", "absent", "failed"]
    listening: dict[Service, list[IPv4Address]] = Field(default_factory=dict)
    failed: dict[Service, Literal["in-use", "not-allowed", "no-address", "failed"]] = (
        Field(default_factory=dict)
    )
    outside: Outside = Outside(count=0, last=None)
    lost: int = Field(0, ge=0, le=10**12)
    visits: bool = False
    batch: Batch | None = None


def _setups(c, tenant, site=""):
    """{site: its settings} where the plugin is on. A site without settings of its own
    runs all decoys under the usual name, so adding the plugin is enough."""
    found = plugins.sites(c, tenant, PLUGIN)
    if site:
        found &= {site}
    if not found:
        return {}
    where = {"t": tenant, "s": site}
    own = {
        r.site: r
        for r in run(
            c,
            """SELECT site,enabled,services,name,networks,changed FROM decoy_sites
            WHERE tenant=:t AND (:s='' OR site=:s)""",
            **where,
        )
    }
    added = {
        r.site: r.changed
        for r in run(
            c,
            """SELECT s.name AS site,COALESCE((SELECT x.changed FROM plugin_sites x
            WHERE x.tenant=s.tenant AND x.site=s.name AND x.plugin=:p),
            (SELECT p.changed FROM plugins p WHERE p.tenant=s.tenant AND p.plugin=:p),0)
            AS changed FROM sites s WHERE s.tenant=:t AND (:s='' OR s.name=:s)""",
            p=PLUGIN,
            **where,
        )
    }
    return {
        name: {
            "enabled": bool(own[name].enabled) if name in own else True,
            "services": json.loads(own[name].services) if name in own else list(LABELS),
            "name": own[name].name if name in own else NAME,
            "networks": own[name].networks if name in own else "",
            "changed": max(own[name].changed if name in own else 0, added[name]),
        }
        for name in found
    }


def config(c, tenant, site, networks):
    """What a connector of this site opens, or None. Every connector of the site has
    decoys, each at its own address."""
    setup = _setups(c, tenant, site).get(site)
    if setup is None or not setup["enabled"]:
        return None
    return {
        "services": setup["services"],
        "networks": ",".join(n for n in (networks, setup["networks"]) if n),
        "name": setup["name"],
    }


def accept_from_site(c, remote, raw):
    """Store a connector's report. One that is not valid is left out: the site would
    send it again forever."""
    if not isinstance(raw, dict):
        return
    where = {"t": remote["tenant"], "s": remote["site"]}
    before = run(
        c, "SELECT batch FROM decoy_status WHERE connector=:i", i=remote["id"]
    ).first()
    # What it noticed until the plugin was removed still counts.
    if before is None and not plugins.on(c, remote["tenant"], PLUGIN, remote["site"]):
        return
    try:
        report = Report.model_validate(raw)
    except ValidationError:
        return
    t = now()
    status = report.model_dump(mode="json", exclude={"batch", "now"})
    batch = report.batch.id if report.batch else None
    run(
        c,
        """INSERT INTO decoy_status(connector,status,batch,worked,updated)
        VALUES(:i,:j,:b,:w,:n) ON CONFLICT(connector) DO UPDATE SET
        status=excluded.status,batch=COALESCE(excluded.batch,decoy_status.batch),
        worked=COALESCE(excluded.worked,decoy_status.worked),updated=excluded.updated""",
        i=remote["id"],
        j=json.dumps(status),
        b=batch,
        w=t if report.state == "ready" and report.listening else None,
        n=t,
    )
    if report.batch and not (before and before.batch == batch):
        skew = t - report.now
        store(
            c, where, remote["id"], report.batch.hits, skew if abs(skew) > SKEW else 0
        )


def _connectors(c, where):
    """Addresses of this site's connectors, from which Stratum scans the network."""
    return {
        r.lan_address
        for r in run(
            c,
            """SELECT lan_address FROM site_connectors WHERE tenant=:t AND site=:s
            AND revoked IS NULL AND lan_address IS NOT NULL""",
            **where,
        )
    }


def store(c, where, connector, hits, skew=0):
    own, t = _connectors(c, where), now()
    for hit in hits:
        source = str(hit.source)
        if source in own or not decoy.private(source):
            continue
        last = min(t, hit.last + skew)
        first = min(last, hit.first + skew)
        key = {**where, "d": last - last % DAY, "a": source, "v": hit.service}
        known = run(
            c,
            """SELECT accounts FROM decoy_hits WHERE tenant=:t AND site=:s AND day=:d
            AND source=:a AND service=:v""",
            **key,
        ).first()
        accounts = json.loads(known.accounts) if known else []
        accounts += [a for a in hit.accounts if a not in accounts]
        run(
            c,
            """INSERT INTO decoy_hits(tenant,site,day,source,service,port,connector,hits,
            signins,accounts,listed,first_seen,last_seen)
            VALUES(:t,:s,:d,:a,:v,:p,:k,:h,:g,:j,:l,:f,:e)
            ON CONFLICT(tenant,site,day,source,service) DO UPDATE SET
            hits=decoy_hits.hits+excluded.hits,signins=decoy_hits.signins+excluded.signins,
            accounts=excluded.accounts,listed=excluded.listed,port=excluded.port,
            connector=excluded.connector,
            first_seen=CASE WHEN excluded.first_seen<decoy_hits.first_seen
              THEN excluded.first_seen ELSE decoy_hits.first_seen END,
            last_seen=CASE WHEN excluded.last_seen>decoy_hits.last_seen
              THEN excluded.last_seen ELSE decoy_hits.last_seen END""",
            p=hit.port,
            k=connector,
            h=hit.count,
            g=hit.signins,
            j=json.dumps(accounts[: decoy.ACCOUNTS]),
            l=int(hit.listed),
            f=first,
            e=last,
            **key,
        )
        _describe(c, where, connector, hit, skew)


def _describe(c, where, connector, hit, skew):
    """Keep the single visits of a hit."""
    t = now()
    if not hit.visits:
        return
    known = run(
        c,
        """SELECT COUNT(*) FROM decoy_visits WHERE tenant=:t AND site=:s AND source=:a
        AND service=:v AND at>=:d""",
        a=str(hit.source),
        v=hit.service,
        d=t - DAY,
        **where,
    ).scalar()
    for visit in hit.visits[: max(0, A_DAY - known)]:
        run(
            c,
            """INSERT INTO decoy_visits(id,tenant,site,source,service,connector,at,
            seconds,answered,silent,signins,account,did,tool,computer,system)
            VALUES(:i,:t,:s,:a,:v,:k,:n,:d,:w,:z,:g,:u,:j,:o,:m,:y)""",
            i=secrets.token_hex(12),
            a=str(hit.source),
            v=hit.service,
            k=connector,
            n=min(t, visit.at + skew),
            d=visit.seconds,
            w=int(visit.answered),
            z=int(visit.silent),
            g=visit.signins,
            u=visit.account,
            j=json.dumps(visit.did),
            o=visit.tool,
            m=visit.computer,
            y=visit.system,
            **where,
        )


def prune(c, t):
    return sum(
        _prune(c, t, *kind)
        for kind in (
            ("decoy_hits", "last_seen", KEPT),
            ("decoy_visits", "at", KEPT_VISITS),
        )
    )


def _prune(c, t, table, column, most):
    gone = run(
        c,
        f"DELETE FROM {table} WHERE {column}<:cut",
        cut=t - history.seconds("decoys"),
    ).rowcount
    for r in run(
        c,
        f"""SELECT tenant,site,COUNT(*) AS n FROM {table} GROUP BY tenant,site
        HAVING COUNT(*)>:n""",
        n=most,
    ).all():
        where = {"t": r.tenant, "s": r.site}
        until = run(
            c,
            f"""SELECT {column} FROM {table} WHERE tenant=:t AND site=:s
            ORDER BY {column} LIMIT 1 OFFSET :n""",
            n=r.n - most - 1,
            **where,
        ).scalar()
        gone += run(
            c,
            f"DELETE FROM {table} WHERE tenant=:t AND site=:s AND {column}<=:u",
            u=until,
            **where,
        ).rowcount
    return gone


# ------------------------------------------------------------------ reading


def _scanners(c, tenant, site=""):
    """{site: [network, ...]} of the approved scanners."""
    out: dict[str, list] = {}
    for r in run(
        c,
        "SELECT site,network FROM decoy_scanners WHERE tenant=:t AND (:s='' OR site=:s)",
        t=tenant,
        s=site,
    ):
        out.setdefault(r.site, []).append(IPv4Network(r.network))
    return out


def _sources(c, tenant, site="", since=0, until=2**40, by_day=False):
    """One entry per address (and day) that touched a decoy, newest first."""
    approved = _scanners(c, tenant, site)
    found: dict[tuple, dict] = {}
    for r in run(
        c,
        """SELECT * FROM decoy_hits WHERE tenant=:t AND (:s='' OR site=:s)
        AND last_seen>=:a AND last_seen<=:b ORDER BY last_seen DESC,source,service""",
        t=tenant,
        s=site,
        a=since,
        b=until,
    ).mappings():
        key = (r["site"], r["source"], r["day"] if by_day else 0)
        x = found.get(key)
        if x is None:
            ip = IPv4Address(r["source"])
            x = found[key] = {
                "site": r["site"],
                "source": r["source"],
                "day": r["day"],
                "services": [],
                "hits": 0,
                "signins": 0,
                "accounts": [],
                "listed": bool(r["listed"]),
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
                "approved": any(ip in n for n in approved.get(r["site"], ())),
                "open": False,
            }
        if r["service"] not in x["services"]:
            x["services"].append(r["service"])
        x["accounts"] += [
            a for a in json.loads(r["accounts"]) if a not in x["accounts"]
        ]
        x["hits"] += int(r["hits"])
        x["signins"] += int(r["signins"])
        x["first_seen"] = min(x["first_seen"], r["first_seen"])
        x["open"] |= r["last_seen"] > r["handled"]
    for x in found.values():
        x["severity"] = "high" if x["signins"] else "medium"
    return list(found.values())


def _identities(c, rows, tenant):
    """Adds the name and MAC address that Stratum knows for each address."""
    for site in {x["site"] for x in rows}:
        here = [x for x in rows if x["site"] == site]
        wanted = sorted({x["source"] for x in here})[:SHOWN]
        names = flow_analysis.host_names(c, tenant, site, wanted)
        macs: dict[str, str] = {}
        listed = ",".join(f":a{i}" for i in range(len(wanted)))
        for r in run(
            c,
            f"""SELECT ip,mac FROM client_identities WHERE tenant=:t AND site=:s
            AND ip IN ({listed}) ORDER BY last_seen DESC""",
            t=tenant,
            s=site,
            **{f"a{i}": a for i, a in enumerate(wanted)},
        ):
            macs.setdefault(r.ip, r.mac)
        for x in here:
            x["name"], x["mac"] = names.get(x["source"], ""), macs.get(x["source"])
    return rows


def _what(x):
    """Which decoys, in words."""
    names = [LABELS[s].lower() if s != "telnet" else "Telnet" for s in x["services"]]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _title(x):
    return "Tried to sign in to a decoy" if x["signins"] else "Connected to a decoy"


def incident_events(c, tenant, since, until):
    """What incidents.py groups with other alarms: one event per address and day."""
    rows = [
        x
        for x in _sources(c, tenant, "", since, until, by_day=True)
        if not x["approved"]
    ]
    for x in _identities(c, rows, tenant):
        who = f"{x['name']} ({x['source']})" if x["name"] else x["source"]
        account = f" Account: {', '.join(x['accounts'])}." if x["accounts"] else ""
        yield {
            "site": x["site"],
            "key": f"{x['source']}|{x['day']}",
            "at": x["first_seen"],
            "last": x["last_seen"],
            "severity": x["severity"],
            "title": _title(x),
            "text": f"{who} reached the decoy {_what(x)}.{account}",
            "ip": x["source"],
            "mac": x["mac"],
            "page": "decoys",
        }


def _boxes(c, tenant, site=""):
    """The connectors of sites with decoys, and what each last reported."""
    t, have = now(), plugins.sites(c, tenant, PLUGIN)
    for r in run(
        c,
        """SELECT k.id,k.name,k.site,k.runtime_kind,k.session_id,k.last_seen,
        k.certificate,d.status,d.worked,d.updated
        FROM site_connectors k LEFT JOIN decoy_status d ON d.connector=k.id
        WHERE k.tenant=:t AND (:s='' OR k.site=:s) AND k.revoked IS NULL
        AND k.certificate IS NOT NULL ORDER BY k.site,k.priority,k.name""",
        t=tenant,
        s=site,
    ):
        if r.site not in have:
            continue
        fresh = bool(r.updated and r.updated > t - FRESH)
        yield {
            "id": r.id,
            "name": r.name,
            "site": r.site,
            "windows": r.runtime_kind == "windows",
            "online": bool(r.session_id and (r.last_seen or 0) > t - OFFLINE_SECONDS),
            "status": json.loads(r.status) if fresh else {},
            "worked": r.worked,
            "updated": r.updated,
        }


def open_ports(c, tenant, site):
    """{address: {TCP port, ...}} of the decoys that listen now, so that Stratum's own
    scan of the site does not report them as open services."""
    out: dict[str, set] = {}
    for box in _boxes(c, tenant, site):
        for service, addresses in box["status"].get("listening", {}).items():
            for address in addresses:
                out.setdefault(address, set()).add(decoy.SERVICES[service])
    return out


TROUBLE = {
    "in-use": "another program on that computer uses TCP {port}",
    "not-allowed": "the computer does not allow it to open TCP {port}",
    "no-address": "the computer has no private address in this site's networks",
    "failed": "TCP {port} could not be opened",
}


def _box(box):
    """(state, sentence) for one connector."""
    status = box["status"]
    state = status.get("state")
    if box["windows"]:
        return "unsupported", "Decoys need a Stratum Relay on Linux."
    if not box["online"]:
        return "offline", "The Stratum Relay is not connected."
    if state is None:
        return (
            "waiting",
            "The Stratum Relay has not said yet whether decoys run. One from before this feature updates itself first.",
        )
    if state in ("absent", "old"):
        return (
            "command",
            "Decoys run apart from the Stratum Relay, so its computer has to allow them once. Run the command below there."
            if state == "absent"
            else "The decoys on the Stratum Relay's computer are from another version. Run the command below there.",
        )
    listening, failed = status.get("listening", {}), status.get("failed", {})
    why = [
        f"{LABELS[s]}: {TROUBLE[code].format(port=decoy.SERVICES[s])}."
        for s, code in failed.items()
    ]
    if state == "ready" and listening:
        where = sorted({a for held in listening.values() for a in held})
        text = f"Listening at {', '.join(where)}."
        return ("partial" if why else "running"), " ".join([text, *why])
    if state == "no-player":
        return (
            "failed",
            "A connection is noticed, but the program that answers it does not run. Run the command below again.",
        )
    if why:
        return "failed", "No decoy listens. " + " ".join(why)
    return "starting" if state == "ready" else "failed", (
        "The decoys are starting."
        if state == "ready"
        else "The Stratum Relay cannot reach the decoys on its computer. Run the command below again."
    )


def plugin_state(c, tenant, site=""):
    """For Relays › Plugins (plugins.py)."""
    setups = _setups(c, tenant, site)
    out = []
    for box in _boxes(c, tenant, site):
        state, text = _box(box)
        if not setups[box["site"]]["enabled"]:
            state, text = "off", "Turned off for this site on the Deception page."
        out.append({k: box[k] for k in ("id", "name", "site")} | {"state": state, "text": text})  # fmt: skip
    return out


ORDER = ("running", "partial", "starting", "command", "failed", "waiting", "offline", "unsupported")  # fmt: skip


def _decoys(c, tenant, box, services):
    """Each decoy of one connector: whether it listens, where, and its last visitor."""
    status = box["status"] if box["online"] else {}
    seen = {
        r.service: r.at
        for r in run(
            c,
            """SELECT service,MAX(last_seen) AS at FROM decoy_hits WHERE tenant=:t
            AND site=:s AND connector=:k GROUP BY service""",
            t=tenant,
            s=box["site"],
            k=box["id"],
        )
    }
    out = []
    for service in LABELS:
        port = decoy.SERVICES[service]
        where = status.get("listening", {}).get(service, [])
        code = status.get("failed", {}).get(service)
        out.append(
            {
                "service": service,
                "port": port,
                "chosen": service in services,
                "addresses": where,
                "trouble": TROUBLE[code].format(port=port) if code else "",
                "last": seen.get(service),
            }
        )
    return out


# ------------------------------------------------------------------ what it means

SCANNERS = {
    "nmap": "Nmap", "masscan": "masscan", "zgrab": "ZGrab", "nikto": "Nikto",
    "sqlmap": "sqlmap", "nuclei": "Nuclei", "gobuster": "Gobuster",
    "feroxbuster": "feroxbuster", "ffuf": "ffuf", "hydra": "Hydra",
    "nessus": "Nessus", "openvas": "OpenVAS", "qualys": "Qualys",
}  # fmt: skip
TOOLS = SCANNERS | {
    "powershell": "PowerShell", "python": "a Python program", "go": "a Go program",
    "curl": "curl", "wget": "Wget", "browser": "a web browser",
}  # fmt: skip
DID = {
    "page": "opened the page",
    "secrets": "asked for files that hold passwords or backups",
    "apps": "asked for the pages of well-known programs",
    "devices": "asked for pages of routers and cameras with known holes",
    "other": "asked for a page that does not exist",
    "old-share": "speaks only the old file sharing, SMB 1",
    "anonymous": "asked for the shares without an account",
    "fast": "typed faster than a person can",
}
# Names that exist everywhere say nothing about two visitors being the same.
COMMON = {"administrator", "admin", "guest", "user", "root", "test", "workstation", "localhost"}  # fmt: skip


def _system(text):
    """The Windows version that a build number belongs to."""
    if not text:
        return ""
    major, minor, build = map(int, text.split("."))
    if build == 0:
        return "Not Windows, most likely Linux or a tool"
    if major == 10:
        for least, name in (
            (26100, "Windows 11 24H2 or Server 2025"),
            (22000, "Windows 11"),
            (20348, "Windows Server 2022"),
            (18362, "Windows 10"),
            (17763, "Windows 10 or Server 2019"),
            (14393, "Windows 10 or Server 2016"),
        ):
            if build >= least:
                return name
        return "Windows 10"
    old = {(6, 1): "Windows 7 or Server 2008 R2", (6, 2): "Windows 8 or Server 2012", (6, 3): "Windows 8.1 or Server 2012 R2"}  # fmt: skip
    return old.get((major, minor), "An old Windows version")


def _signs(x, visits):
    """What the visits of one address look like, the most telling first."""
    did = {d for v in visits for d in v["did"]}
    tools = [t for t in dict.fromkeys(v["tool"] for v in visits) if t]
    out = []
    if x["signins"] >= 10 or len(x["accounts"]) >= 4:
        out.append("It tries one sign-in after another: somebody is guessing passwords.")  # fmt: skip
    elif "fast" in did:
        out.append("A program signs in, not a person at a keyboard.")
    if found := [SCANNERS[t] for t in tools if t in SCANNERS]:
        out.append(f"It says it is {' and '.join(found[:3])}, a program that looks for ways in.")  # fmt: skip
    if "secrets" in did or "devices" in did:
        out.append("It looks for known weak spots: " + " and ".join(DID[d].removeprefix("asked for ") for d in ("secrets", "devices") if d in did) + ".")  # fmt: skip
    times = sorted((v["at"], v["service"]) for v in visits)
    swept = any(
        b[1] != a[1] and b[0] - a[0] <= 10 for a, b in itertools.pairwise(times)
    )  # fmt: skip
    # A scanner tries the old protocol too: then it says nothing about the device.
    if "old-share" in did and not found and not swept:
        out.append("It speaks only the old file sharing (SMB 1). That is a very old device, or malware that spreads this way.")  # fmt: skip
    if swept or (visits and all(v["silent"] for v in visits)):
        out.append("It checks which ports are open, as a network scan does.")
    return out


def _visits(c, tenant, site="", source="", since=0, limit=KEPT_VISITS):
    """Single visits, newest first."""
    return [
        dict(r)
        | {k: bool(r[k]) for k in ("answered", "silent")}
        | {"did": json.loads(r["did"])}
        for r in run(
            c,
            """SELECT site,source,service,connector,at,seconds,answered,silent,signins,
            account,did,tool,computer,system FROM decoy_visits WHERE tenant=:t
            AND (:s='' OR site=:s) AND (:a='' OR source=:a) AND at>=:n
            ORDER BY at DESC,id LIMIT :l""",
            t=tenant,
            s=site,
            a=source,
            n=since,
            l=limit,
        ).mappings()
    ]


def _marks(c, tenant, since):
    """{("account" or "computer", name): {(site, source), ...}} of the whole
    organization, to see the same visitor at another site."""
    out: dict[tuple, set] = {}
    for r in run(
        c,
        "SELECT site,source,accounts FROM decoy_hits WHERE tenant=:t AND last_seen>=:n AND accounts<>'[]'",
        t=tenant,
        n=since,
    ):
        for account in json.loads(r.accounts):
            if account.rpartition("\\")[2].lower() not in COMMON:
                out.setdefault(("account", account.lower()), set()).add((r.site, r.source))  # fmt: skip
    for r in run(
        c,
        """SELECT DISTINCT site,source,computer FROM decoy_visits WHERE tenant=:t
        AND at>=:n AND computer IS NOT NULL""",
        t=tenant,
        n=since,
    ):
        if r.computer.lower() not in COMMON:
            out.setdefault(("computer", r.computer.lower()), set()).add((r.site, r.source))  # fmt: skip
    return out


def _elsewhere(x, marks, computers):
    """Where else the accounts and the computer's name of this visitor showed up."""
    me, out = (x["site"], x["source"]), []
    for kind, names in (("account", x["accounts"]), ("computer", computers)):
        for name in names:
            for site, source in sorted(marks.get((kind, name.lower()), set()) - {me}):
                out.append({"kind": kind, "name": name, "site": site, "source": source})
    return out[:20]


def _timeline(c, tenant, site, since):
    """Connections and sign-ins per day, without approved scanners."""
    approved = _scanners(c, tenant, site)
    days: dict[int, dict] = {}
    for r in run(
        c,
        """SELECT day,site,source,SUM(hits) AS hits,SUM(signins) AS signins
        FROM decoy_hits WHERE tenant=:t AND (:s='' OR site=:s) AND day>=:d
        GROUP BY day,site,source""",
        t=tenant,
        s=site,
        d=since - since % DAY,
    ):
        ip = IPv4Address(r.source)
        if any(ip in n for n in approved.get(r.site, ())):
            continue
        x = days.setdefault(r.day, {"at": r.day, "hits": 0, "signins": 0, "sources": 0})
        x["hits"] += int(r.hits)
        x["signins"] += int(r.signins)
        x["sources"] += 1
    return [days[d] for d in sorted(days)]


def _accounts(sources):
    """The Windows accounts that were tried, and by whom."""
    out: dict[str, dict] = {}
    for x in sources:
        for account in x["accounts"]:
            a = out.setdefault(account.lower(), {"account": account, "last": 0, "by": []})  # fmt: skip
            a["last"] = max(a["last"], x["last_seen"])
            a["by"].append({"site": x["site"], "source": x["source"]})
    return sorted(out.values(), key=lambda a: (-len(a["by"]), -a["last"]))[:SHOWN]


def _place(c, tenant, site, mac):
    """Where the device is plugged in or connected, as last seen."""
    if not mac:
        return None
    r = run(
        c,
        """SELECT p.port,p.kind,p.vlan,p.last_seen,d.name AS device FROM client_places p
        JOIN devices d ON d.id=p.device WHERE p.tenant=:t AND p.site=:s AND p.mac=:m
        ORDER BY p.last_seen DESC LIMIT 1""",
        t=tenant,
        s=site,
        m=mac,
    ).first()
    return dict(r._mapping) if r else None


def visitor(user, site, source, days=90):
    """One address: every visit that is kept, what it means, and where else it was."""
    site, tenant, t = _reader(user, site), user["tenant"], now()
    since = t - days * DAY
    with db.engine.connect() as c:
        found = [x for x in _sources(c, tenant, site, since) if x["source"] == source]
        if not site or not found:
            raise HTTPException(404, "Entry unavailable")
        x = _identities(c, found[:1], tenant)[0]
        visits = _visits(c, tenant, site, source, since, 1000)
        computers = list(dict.fromkeys(v["computer"] for v in visits if v["computer"]))
        x["elsewhere"] = []
        if not user["scope"]:
            x["elsewhere"] = _elsewhere(x, _marks(c, tenant, since), computers)
            # The same network card with an address at another site.
            seen = {(e["site"], e["source"]) for e in x["elsewhere"]}
            for r in run(
                c,
                """SELECT DISTINCT i.site,h.source FROM client_identities i
                JOIN decoy_hits h ON h.tenant=i.tenant AND h.site=i.site AND h.source=i.ip
                WHERE i.tenant=:t AND i.mac=:m AND i.site<>:s AND h.last_seen>=:n""",
                t=tenant,
                m=x["mac"] or "",
                s=site,
                n=since,
            ):
                if (r.site, r.source) not in seen:
                    x["elsewhere"].append(
                        {"kind": "device", "name": x["mac"], "site": r.site, "source": r.source}
                    )  # fmt: skip
        incident = run(
            c,
            """SELECT i.id,i.title,i.status FROM incident_events e JOIN incidents i
            ON i.id=e.incident WHERE e.tenant=:t AND e.site=:s AND e.source='decoys'
            AND e.ip=:a ORDER BY e.last DESC LIMIT 1""",
            t=tenant,
            s=site,
            a=source,
        ).first()
        names = {
            r.id: r.name
            for r in run(
                c,
                "SELECT id,name FROM site_connectors WHERE tenant=:t AND site=:s",
                t=tenant,
                s=site,
            )
        }
        place = _place(c, tenant, site, x["mac"])
    signs = _signs(x, visits)
    for v in visits:
        v["connector"] = names.get(v["connector"], "")
        v["did"] = [DID[d] for d in v["did"]]
        v["tool"] = TOOLS.get(v["tool"] or "", "")
    return {
        **x,
        "signs": signs,
        "visits": visits[:200],
        "described": len(visits),
        "tools": [v for v in dict.fromkeys(v["tool"] for v in visits) if v],
        "computers": computers,
        "systems": [
            s for s in dict.fromkeys(_system(v["system"]) for v in visits) if s
        ],
        "place": place,
        "incident": dict(incident._mapping) if incident else None,
        "days": days,
    }


def _ways(c, tenant, site, kind="decoy"):
    """Where this site's alerts of one kind go ("on"), and where they could go because
    its other alerts already do ("ready")."""
    import alert_channels

    on, used = [], set()
    for r in run(
        c, "SELECT kind,channels FROM alert_rules WHERE tenant=:t AND site=:s", t=tenant, s=site
    ):  # fmt: skip
        if r.kind == kind:
            on = json.loads(r.channels)
        else:
            used.update(json.loads(r.channels))
    ready = sorted(x for x in used if alert_channels.usable(c, tenant, site, x))
    return {"on": sorted(on), "ready": ready}


def _reader(user, site):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return user["scope"] or site


def listing(user, site="", days=30):
    """Sites with their decoys, who touched them, and the approved scanners."""
    site, tenant, t = _reader(user, site), user["tenant"], now()
    with db.engine.connect() as c:
        boxes: dict[str, list] = {}
        setups = _setups(c, tenant, site)
        for box in _boxes(c, tenant, site):
            state, text = _box(box)
            boxes.setdefault(box["site"], []).append(
                {
                    "name": box["name"],
                    "state": state,
                    "text": text,
                    "outside": box["status"].get("outside", {}),
                    "decoys": _decoys(c, tenant, box, setups[box["site"]]["services"]),
                    # An install from before single visits were described.
                    "counts": bool(box["status"].get("listening"))
                    and not box["status"].get("visits"),
                }
            )
        sites = []
        for r in run(
            c,
            """SELECT s.name AS site,s.networks AS base,EXISTS(SELECT 1
              FROM site_connectors k WHERE k.tenant=s.tenant AND k.site=s.name
              AND k.revoked IS NULL AND k.certificate IS NOT NULL) AS remote
            FROM sites s WHERE s.tenant=:t AND (:s='' OR s.name=:s) ORDER BY s.name""",
            t=tenant,
            s=site,
        ).all():
            setup = setups.get(r.site)
            if setup is None:
                continue
            here = boxes.get(r.site, [])
            best = min((b["state"] for b in here), key=ORDER.index, default="waiting")
            sites.append(
                {
                    "site": r.site,
                    "enabled": setup["enabled"],
                    "connector": bool(r.remote),
                    "services": setup["services"],
                    "name": setup["name"],
                    "networks": setup["networks"],
                    "base": r.base or "",
                    "state": best if setup["enabled"] else "off",
                    "boxes": here if setup["enabled"] else [],
                    "command": COMMAND
                    if setup["enabled"]
                    and any(b["state"] in ("command", "failed") for b in here)
                    else "",
                    "alerts": _ways(c, tenant, r.site),
                }
            )
        sources = _sources(c, tenant, site, t - days * DAY)
        # Sign-in attempts nobody looked at come first, then the other open ones.
        sources.sort(
            key=lambda x: (not x["open"] or x["approved"], x["severity"] != "high")
        )
        shown = _identities(c, sources[:SHOWN], tenant)
        single: dict[tuple, list] = {}
        for v in _visits(c, tenant, site, since=t - days * DAY):
            single.setdefault((v["site"], v["source"]), []).append(v)
        marks = {} if user["scope"] else _marks(c, tenant, t - days * DAY)
        for x in shown:
            mine = single.get((x["site"], x["source"]), [])
            computers = list(dict.fromkeys(v["computer"] for v in mine if v["computer"]))  # fmt: skip
            x["signs"] = _signs(x, mine)
            x["computer"] = computers[0] if computers else ""
            other = {e["site"] for e in _elsewhere(x, marks, computers)} - {x["site"]}
            x["elsewhere"] = sorted(other)
        timeline = _timeline(c, tenant, site, t - days * DAY)
        scanners = [
            dict(r)
            for r in run(
                c,
                """SELECT id,site,network,note,actor,created FROM decoy_scanners
                WHERE tenant=:t AND (:s='' OR site=:s) ORDER BY site,network""",
                t=tenant,
                s=site,
            ).mappings()
        ]
    waiting = [x for x in sources if x["open"] and not x["approved"]]
    return {
        "generated": t,
        "sites": sites,
        "sources": shown,
        "total": len(sources),
        "timeline": timeline,
        "accounts": _accounts([x for x in sources if not x["approved"]]),
        "scanners": scanners,
        "open": len(waiting),
        "high": sum(x["severity"] == "high" for x in waiting),
        "ports": decoy.SERVICES,
        "days": days,
    }


def summary(user, site=""):
    """A cheap line for the Security overview. Counts of the last 24 hours."""
    site, tenant = _reader(user, site), user["tenant"]
    with db.engine.connect() as c:
        boxes = list(_boxes(c, tenant, site))
        on = {k for k, v in _setups(c, tenant, site).items() if v["enabled"]}
        on &= {b["site"] for b in boxes}
        listening = {
            b["site"] for b in boxes if b["online"] and b["status"].get("listening")
        }
        rows = [
            x
            for x in _sources(c, tenant, site, now() - DAY)
            if x["open"] and not x["approved"]
        ]
    return {
        "sites": len(on),
        "listening": len(on & listening),
        "hits": len(rows),
        "high": sum(x["severity"] == "high" for x in rows),
        "last": max((x["last_seen"] for x in rows), default=None),
        "alerts": [
            {
                "site": x["site"],
                "source": x["source"],
                "severity": x["severity"],
                "title": _title(x),
            }
            for x in rows
        ],
    }


def alerts(c, tenant, site, old=None):
    """key, label, down, words: one alert per address that touched a decoy, over after a
    quiet day or when somebody dealt with it, and one for decoys that do not work."""
    t = now()
    setup = _setups(c, tenant, site).get(site)
    gone = {k for k, down in (old or {}).items() if down and k[0] != "~"}
    # A site without a connector that can run decoys has nothing to go wrong.
    boxes = [b for b in _boxes(c, tenant, site) if not b["windows"]]
    if setup and setup["enabled"] and boxes:
        works = any(b["status"].get("listening") for b in boxes)
        since = max([setup["changed"], *(b["worked"] or 0 for b in boxes)])
        gone.discard("decoys")
        yield (
            "decoys",
            "Decoys",
            not works and since < t - SILENT,
            (
                " · none listens, so nobody is noticed. More in Security › Decoys.",
                " · listening again",
            ),
        )
    rows = [x for x in _sources(c, tenant, site, t - 7 * DAY) if not x["approved"]]
    for x in _identities(c, rows[:SHOWN], tenant):
        who = f"{x['name']} ({x['source']})" if x["name"] else x["source"]
        did = "tried to sign in to" if x["signins"] else "connected to"
        account = f" as {x['accounts'][0]}" if x["accounts"] else ""
        gone.discard(x["source"])
        yield (
            x["source"],
            f"{who} {did} a decoy{account}",
            x["open"] and x["last_seen"] >= t - DAY,
            (
                f" · {_what(x)}. Nobody has a reason to go there: find out who uses this device. More in Security › Decoys.",
                " · dealt with, or quiet for a day",
            ),
        )
    # An approved scanner, or decoys that were turned off: over as well.
    for key in gone:
        yield key, key, False, ("", " · no longer watched")


# ------------------------------------------------------------------ settings


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    services: list[Service] | None = Field(None, min_length=1, max_length=3)
    name: str | None = Field(None, max_length=15)
    networks: str | None = Field(None, max_length=1000)
    # Also send alerts, the way this site sends its other ones.
    alert: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, value):
        if value is not None and not decoy.NAME.fullmatch(value):
            raise ValueError("Use up to 15 letters, digits and hyphens for the name")
        return value

    @field_validator("networks")
    @classmethod
    def _networks(cls, value):
        if value is None:
            return None
        found = []
        for item in filter(None, (n.strip() for n in value.split(","))):
            try:
                network = IPv4Network(item)
            except ValueError:
                raise ValueError(f"Write {item} like 10.20.0.0/16") from None
            if not any(network.subnet_of(p) for p in decoy.PRIVATE):
                raise ValueError("Decoys answer private networks only")
            found.append(str(network))
        if len(found) > 50:
            raise ValueError("At most 50 networks")
        return ",".join(dict.fromkeys(found))


class Scanner(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    network: str = Field(min_length=7, max_length=18)
    note: str = Field("", max_length=200)

    @field_validator("network")
    @classmethod
    def _network(cls, value):
        try:
            network = IPv4Network(value.strip())
        except ValueError:
            raise ValueError("Write the scanner's address like 10.1.2.3") from None
        if network.prefixlen < WIDEST:
            raise ValueError("Approve single addresses, or a network up to /24")
        return str(network)


class Handled(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    source: IPv4Address
    # False opens it again.
    handled: bool = True


def _site(c, user, site):
    _reader(user, site)
    if not run(
        c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site
    ).first():
        raise HTTPException(404, "Site unavailable")
    return {"t": user["tenant"], "s": site}


def save(user, data: Setup):
    from tenancy import audit

    with db.engine.begin() as c:
        where = _site(c, user, data.site)
        plugins.require(c, user, PLUGIN, data.site)
        if (
            data.enabled
            and not run(
                c,
                """SELECT 1 FROM site_connectors WHERE tenant=:t AND site=:s
            AND revoked IS NULL AND certificate IS NOT NULL""",
                **where,
            ).first()
        ):
            raise HTTPException(
                409, "Decoys run beside a Stratum Relay. Add one to this site first."
            )
        old = run(
            c,
            "SELECT services,name,networks FROM decoy_sites WHERE tenant=:t AND site=:s",
            **where,
        ).first()
        services = (
            [s for s in LABELS if s in data.services]
            if data.services
            else json.loads(old.services)
            if old
            else list(LABELS)
        )
        run(
            c,
            """INSERT INTO decoy_sites(tenant,site,enabled,services,name,networks,changed,actor)
            VALUES(:t,:s,:e,:v,:m,:w,:n,:a) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,services=excluded.services,name=excluded.name,
            networks=excluded.networks,changed=excluded.changed,actor=excluded.actor""",
            e=int(data.enabled),
            v=json.dumps(services),
            m=data.name or (old.name if old else NAME),
            w=data.networks
            if data.networks is not None
            else old.networks
            if old
            else "",
            n=now(),
            a=user["name"],
            **where,
        )
        audit(
            c,
            user,
            "turn on decoys" if data.enabled else "turn off decoys",
            ", ".join(LABELS[s] for s in services) if data.enabled else data.site,
            data.site,
        )
        ways = _ways(c, user["tenant"], data.site)
    if data.alert and data.enabled and ways["ready"] and not ways["on"]:
        import alerts

        alerts.save(
            user, alerts.Rule(site=data.site, kind="decoy", channels=set(ways["ready"]))
        )
    return {"ok": True}


def approve(user, data: Scanner):
    from tenancy import audit

    with db.engine.begin() as c:
        where = _site(c, user, data.site)
        run(
            c,
            """INSERT INTO decoy_scanners(id,tenant,site,network,note,actor,created)
            VALUES(:i,:t,:s,:w,:x,:a,:n) ON CONFLICT(tenant,site,network)
            DO UPDATE SET note=excluded.note,actor=excluded.actor""",
            i=secrets.token_hex(12),
            w=data.network,
            x=" ".join(data.note.split()),
            a=user["name"],
            n=int(time.time()),
            **where,
        )
        audit(c, user, "approve scanner for decoys", data.network, data.site)
    return {"ok": True}


def withdraw(user, uid):
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT site,network FROM decoy_scanners WHERE id=:i AND tenant=:t
            AND (:scope='' OR site=:scope)""",
            i=uid,
            t=user["tenant"],
            scope=user["scope"] or "",
        ).first()
        if row is None:
            raise HTTPException(404, "Entry unavailable")
        run(c, "DELETE FROM decoy_scanners WHERE id=:i", i=uid)
        audit(c, user, "stop approving scanner for decoys", row.network, row.site)
    return {"ok": True}


def handle(user, data: Handled):
    """An administrator dealt with an address. It comes back when it does it again."""
    from tenancy import audit

    with db.engine.begin() as c:
        where = _site(c, user, data.site)
        done = run(
            c,
            """UPDATE decoy_hits SET handled=CASE WHEN :h=1 THEN last_seen ELSE 0 END
            WHERE tenant=:t AND site=:s AND source=:a""",
            h=int(data.handled),
            a=str(data.source),
            **where,
        ).rowcount
        if not done:
            raise HTTPException(404, "Entry unavailable")
        audit(
            c,
            user,
            "mark decoy contact as handled" if data.handled else "open decoy contact again",
            str(data.source),
            data.site,
        )  # fmt: skip
    return {"ok": True}
