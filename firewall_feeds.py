"""Security › Threat intelligence, "Lists for your firewalls": the lists Stratum reads,
made into plain files that a site's firewalls fetch from the site's connector.

FortiGate calls this an external threat feed, Palo Alto an external dynamic list. The
firewall downloads a text file with one entry per line and blocks what is on it. This
module decides what is in the files, the worker makes them (run_due), the site settings
name them by checksum (config), a connector downloads them (file) and serves them
(feed_serve.py).

What goes in. Only lists that raise a finding by themselves (weight high or medium):
blocking takes more certainty than a hint does. Addresses that merely scan or guess
passwords, and Tor exits, are a list of their own, meant for traffic from the internet.
The rest of what Stratum knows about false alarms counts here as well: the allowlist,
the names of big providers and the guard list of well-known sites. The sites' own
internet addresses and this server's name never go in.

A firewall takes only so many entries (SIZES). The strongest come first: high weight,
then on the most lists. A network counts once and replaces the addresses inside it.

A list that cannot be made well is not made: the one from before stays in use.

The list ``flare`` is another matter: it is Stratum Flare's (flare.py), a plugin. A site
that has the plugin offers it, whether its administrator turned on other lists or not.
"""

import base64
import gzip
import hashlib
import ipaddress
import json
import logging
import re
from typing import Literal
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import db
import feed_serve
import flare
import plugins
import security
import threat_feeds
import threat_sources
from connectors import OFFLINE_SECONDS
from db import now, run
from threat_sources import ATTACKER, SCANNER, TOR

log = logging.getLogger(__name__)

List = Literal["ips", "domains", "urls", "hashes", "scanners"]  # what somebody chooses
Served = Literal["ips", "domains", "urls", "hashes", "scanners", "flare"]
Firewall = Literal["fortigate", "fortigate-large", "paloalto", "other"]
# Entries a firewall takes per list.
#   fortigate        every FortiGate and FortiOS version: 131,072
#   fortigate-large  FortiOS 7.4.4 and later, by its smallest models
#   paloalto         50,000 addresses in all lists together on the smaller models, so the
#                    three address lists share them. The firewall skips what is too much.
SIZES: dict[str, dict[str, int]] = {
    "fortigate": dict.fromkeys(feed_serve.LISTS, 131_000),
    "fortigate-large": {
        "ips": 300_000,
        "domains": 1_000_000,
        "urls": 150_000,
        "hashes": 150_000,
        "scanners": 300_000,
    },
    "paloalto": {"ips": 25_000, "domains": 50_000, "urls": 50_000, "scanners": 15_000},
    "other": dict.fromkeys(feed_serve.LISTS, 50_000),
}
for _sizes in SIZES.values():
    _sizes["flare"] = threat_sources.FLARE_ROOM
DEFAULT = ("ips", "domains")
LABELS = {
    "ips": "Bad addresses",
    "domains": "Bad domains",
    "urls": "Bad web addresses",
    "hashes": "Malware files",
    "scanners": "Scanners and password guessers",
    "flare": "Stratum Flare",
}
KINDS = {
    "ips": ("cidr", "ip"),
    "scanners": ("cidr", "ip"),
    "domains": ("domain",),
    "urls": ("url",),
    "hashes": ("sha256", "sha1", "md5"),
}
NOISE = {ATTACKER, SCANNER, TOR}
FRESH = 300  # a connector says once a minute what it serves
STALE = 3 * 86400  # a list this old means that something is wrong
# Characters that mean something else to a firewall than to a web address: Palo Alto
# reads * and ^ as wildcards, and FortiGate a leading # as a comment.
_URL_BAD = re.compile(r"[^!-~]|[*^#\"<>\\]")
_URL_MAX = 255


# ------------------------------------------------------------------ making the lists


def _own(c):
    """Internet addresses of every site here. Blocking one would cut a site off."""
    out = set()
    for r in run(c, "SELECT public_ip,ip FROM wan_links"):
        for value in (r.public_ip, r.ip):
            if value and (ip := threat_sources.public_ip(value.split("/")[0])):
                out.add(ipaddress.ip_network(ip))
    for (value,) in run(c, "SELECT address FROM site_scan_owned"):
        if ip := threat_sources.public_ip(value):
            out.add(ipaddress.ip_network(ip))
    return out


def _own_name():
    host = (urlsplit(security.public_url() or "").hostname or "").lower()
    return host if "." in host else ""


def _feeds(name, use):
    """The lists that ``name`` is made of, as {id: 1 for high weight, else 0}."""
    feeds = [threat_sources.FEEDS[f] for f in use if not threat_feeds._guard(f)]
    if name == "scanners":
        return {f.id: 0 for f in feeds if f.category in NOISE}
    return {f.id: int(f.severity == "high") for f in feeds if f.severity != "low"}


def _rows(c, kind, feeds):
    """Values of one kind, the strongest first, read as a stream."""
    marks = ",".join(f":f{i}" for i in range(len(feeds)))
    high = [f":f{i}" for i, f in enumerate(feeds) if feeds[f]]
    strong = f"MAX(CASE WHEN i.feed IN ({','.join(high)}) THEN 1 ELSE 0 END)"
    guard = ""
    params = {f"f{i}": f for i, f in enumerate(feeds)}
    if kind == "domain":
        # Whole sites that half the world uses are on lists by mistake.
        guard = """AND NOT EXISTS (SELECT 1 FROM threat_indicators g
            WHERE g.kind=:good AND g.value=i.value)"""
        params["good"] = threat_sources.GOOD
    statement = db.text(
        f"""SELECT i.value AS value,{strong if high else "0"} AS strong,COUNT(*) AS n
        FROM threat_indicators i WHERE i.kind=:kind AND i.feed IN ({marks}) {guard}
        GROUP BY i.value ORDER BY 2 DESC,3 DESC,1"""
    )
    return c.execution_options(stream_results=True, yield_per=5000).execute(
        statement, {"kind": kind, **params}
    )


def _without(network, holes):
    """A network without the parts that must stay reachable."""
    parts = [network]
    for hole in holes:
        if hole.version != network.version or not hole.overlaps(network):
            continue
        left = []
        for part in parts:
            if part.subnet_of(hole):
                continue
            left += list(part.address_exclude(hole)) if hole.subnet_of(part) else [part]
        parts = left
    return parts


def _addresses(c, feeds, room, spare):
    """(lines, how many there would be without a limit)."""
    networks = []
    for r in _rows(c, "cidr", feeds):
        try:
            networks += _without(ipaddress.ip_network(r.value), spare)
        except ValueError:
            continue
    # One entry for networks that lie in or beside each other.
    held = [
        n
        for version in (4, 6)
        for n in ipaddress.collapse_addresses(
            [n for n in networks if n.version == version]
        )
    ]
    inside = threat_feeds._Ranges([("", str(n), "") for n in held])
    lines = [str(n) for n in held]
    total = len(lines)
    spared = threat_feeds._Allow({"ips": [str(n) for n in spare]})
    for r in _rows(c, "ip", feeds):
        ip = ipaddress.ip_address(r.value)
        if inside.find(ip) or spared.ip(ip):
            continue
        total += 1
        if len(lines) < room:
            lines.append(str(ip))
    return lines[:room], total


def _names(c, feeds, room, allow):
    kept = {threat_sources.tidy(d) for d in allow["domains"]}
    if own := _own_name():
        kept.add(own)
    # A listed name covers the names under it, so one that holds an allowed name
    # cannot be blocked either.
    above = {p for d in kept for p in threat_feeds._parents(d)}
    lines: list[str] = []
    total = 0
    for r in _rows(c, "domain", feeds):
        name = r.value
        if name in above or not _usable(name) or threat_sources.shared(name):
            continue
        parts = name.split(".")
        if any(".".join(parts[i:]) in kept for i in range(len(parts))):
            continue
        total += 1
        if len(lines) < room:
            lines.append(name)
    return lines, total


def _usable(name):
    return threat_sources._DOMAIN.match(name) and not threat_sources.registry(name)


def _pages(c, feeds, room, allow, spare):
    kept = {threat_sources.tidy(d) for d in allow["domains"]}
    if own := _own_name():
        kept.add(own)
    spared = threat_feeds._Allow({"ips": [str(n) for n in spare]})
    lines: list[str] = []
    total = 0
    for r in _rows(c, "url", feeds):
        url = r.value
        if len(url) > _URL_MAX or _URL_BAD.search(url):
            continue
        host = url.split("/", 1)[0].rsplit(":", 1)[0]
        parts = host.split(".")
        if any(".".join(parts[i:]) in kept for i in range(len(parts))):
            continue
        try:
            if spared.ip(ipaddress.ip_address(host)):
                continue
        except ValueError:
            pass  # a name
        total += 1
        if len(lines) < room:
            lines.append(url)
    return lines, total


def _files(c, feeds, room):
    lines: list[str] = []
    total = 0
    for kind in KINDS["hashes"]:
        for r in _rows(c, kind, feeds):
            total += 1
            if len(lines) < room:
                lines.append(r.value)
    return lines, total


def make(c, name, room):
    """(lines, total) of one list."""
    if name.startswith("flare"):
        return flare.lines(c, name, room)
    s, _ = threat_feeds.state(c)
    use = threat_feeds.active(s, threat_feeds.keys(c))
    feeds = _feeds(name, use)
    if not feeds:
        return [], 0
    allow = threat_feeds.allowlist(c)
    spare = {ipaddress.ip_network(n, strict=False) for n in allow["ips"]} | _own(c)
    if name in ("ips", "scanners"):
        return _addresses(c, feeds, room, spare)
    if name == "domains":
        return _names(c, feeds, room, allow)
    if name == "urls":
        return _pages(c, feeds, room, allow, spare)
    return _files(c, feeds, room)


def _wanted(c):
    """{(list, entries)} of every site that serves lists or blocks names itself."""
    out = set()
    for r in run(c, "SELECT firewall,lists FROM feed_sites WHERE enabled=1"):
        sizes = SIZES.get(r.firewall, SIZES["other"])
        out |= {(n, sizes[n]) for n in json.loads(r.lists) if n in sizes}
    out |= {(n, flare.ROOM) for n in flare.files(c)}
    import dns_blocking  # it reads this module

    # The connectors that answer DNS block with the longest list of names.
    return out | {dns_blocking.LIST} if dns_blocking.wanted(c) else out


def _basis(c):
    """What the files depend on: every list, switch and allowed entry (revision) and the
    addresses that must stay reachable."""
    own = ",".join(sorted(map(str, _own(c)))) + _own_name()
    return f"{threat_feeds.revision(c)}:{hashlib.sha256(own.encode()).hexdigest()[:16]}"


def _hold(c, name):
    """Why this list cannot be made well now, or None."""
    if name == flare.OFF:
        return None
    if name.startswith("flare"):
        return flare.hold(c)
    s, _ = threat_feeds.state(c)
    use = threat_feeds.active(s, threat_feeds.keys(c))
    rows = threat_feeds.sources(c)
    feeds = _feeds(name, use)
    if any(f not in rows for f in feeds):
        return "The first download of the lists is under way."
    if feeds and not any(rows[f]["items"] for f in feeds):
        return "None of the lists it is made of could be read yet."
    guards = [f for f in use if threat_feeds._guard(f)]
    if name == "domains" and any(not rows.get(f, {}).get("items") for f in guards):
        return "The list of well-known sites, which must not be blocked, could not be read yet."
    return None


def run_due():
    """Make the files that sites want and that are out of date. Returns their names."""
    if not threat_feeds.enabled():
        return []
    with db.engine.connect() as c:
        wanted = _wanted(c)
        have = {
            (r.name, r.room): r
            for r in run(c, "SELECT name,room,sha256,made_from FROM feed_files")
        }
        basis = _basis(c) if wanted else ""
        bases = flare.bases(c, {n for n, _ in wanted if n.startswith("flare")})
        s, _ = threat_feeds.state(c)
        # While lists are being read, each one moves the revision: wait for the last.
        busy = s.get("running") and now() - s.get("started", 0) < 3600
        todo = [
            key
            for key in sorted(wanted)
            if (key not in have or have[key].made_from != bases.get(key[0], basis))
            and not (busy and key in have and not key[0].startswith("flare"))
            and not _hold(c, key[0])
        ]
    made = []
    for name, room in todo:
        with db.engine.connect() as c:
            lines, total = make(c, name, room)
        # What a firewall makes of an empty list in a rule is up to the firewall. An
        # address that nobody has (RFC 5737) keeps an empty one from ever meaning "any".
        rows = lines or (["192.0.2.1"] if name.startswith("flare") else [])
        text = "".join(line + "\n" for line in rows).encode("ascii")
        # Without a time in it, so that the same entries give the same checksum.
        data = gzip.compress(text, 6, mtime=0)
        sha, t = hashlib.sha256(data).hexdigest(), now()
        old = have.get((name, room))
        with db.engine.begin() as c:
            if old and old.sha256 == sha:
                run(
                    c,
                    "UPDATE feed_files SET made_from=:m,built=:t,total=:a WHERE name=:n AND room=:r",
                    m=bases.get(name, basis),
                    t=t,
                    a=total,
                    n=name,
                    r=room,
                )
                continue
            run(
                c,
                """INSERT INTO feed_files(name,room,sha256,size,items,total,body,made_from,built,changed)
                VALUES(:n,:r,:s,:z,:i,:a,:b,:m,:t,:t) ON CONFLICT(name,room) DO UPDATE SET
                sha256=excluded.sha256,size=excluded.size,items=excluded.items,
                total=excluded.total,body=excluded.body,made_from=excluded.made_from,
                built=excluded.built,changed=excluded.changed""",
                n=name,
                r=room,
                s=sha,
                z=len(data),
                i=len(lines),
                a=total,
                b=base64.b64encode(data).decode(),
                m=bases.get(name, basis),
                t=t,
            )
        made.append(name)
    gone = set(have) - wanted
    if gone:
        with db.engine.begin() as c:
            for name, room in gone:
                run(
                    c,
                    "DELETE FROM feed_files WHERE name=:n AND room=:r",
                    n=name,
                    r=room,
                )
    return made


# ------------------------------------------------------------------ for the connectors


def file(sha):
    """The packed list with this checksum, or None (connector_hub.packed_stream)."""
    with db.engine.connect() as c:
        body = run(c, "SELECT body FROM feed_files WHERE sha256=:s", s=sha).scalar()
    return base64.b64decode(body) if body else None


def _names_of(enabled, lists, sizes, has_flare):
    """The lists a site offers: what was chosen there, and Stratum Flare's."""
    chosen = [n for n in json.loads(lists) if n in sizes] if enabled and lists else []
    return [*chosen, "flare"] if has_flare else chosen


def config(c, tenant, site, connector=None):
    """What a connector of this site serves, or None."""
    row = run(
        c,
        "SELECT firewall,lists FROM feed_sites WHERE tenant=:t AND site=:s AND enabled=1",
        t=tenant,
        s=site,
    ).first()
    kept = flare.file_of(c, tenant, site)
    if row is None and kept is None:
        return None
    sizes = SIZES.get(row.firewall if row else "other", SIZES["other"])
    names = _names_of(bool(row), row and row.lists, sizes, kept is not None)
    if kept and connector:
        # A connector from before Flare would refuse all lists because of this one. It
        # says which lists it knows as soon as it serves any, even none (feed_serve.py).
        said = run(
            c, "SELECT status FROM feed_status WHERE connector=:i", i=connector
        ).scalar()
        if not said or "flare" not in (json.loads(said).get("knows") or ()):
            names.remove("flare")
    ready = {
        n: {"sha256": r.sha256, "size": r.size, "items": r.items}
        for r in run(c, "SELECT name,room,sha256,size,items FROM feed_files")
        for n in names
        if r.name == (kept if n == "flare" else n) and r.room == sizes[n]
    }
    return {"lists": ready, "waiting": [n for n in names if n not in ready]}


class Held(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    items: int = Field(ge=0, le=10**9)
    at: int = Field(ge=0, le=2**40)


class Reader(BaseModel):
    model_config = ConfigDict(extra="ignore")
    address: str = Field(max_length=45, pattern=r"^[0-9a-fA-F.:]+$")
    lists: dict[Served, int]
    count: int = Field(ge=0, le=10**12)
    at: int = Field(ge=0, le=2**40)
    code: int = Field(ge=0, le=599)


class Report(BaseModel):
    """What a connector says it serves. It is untrusted."""

    model_config = ConfigDict(extra="ignore")
    now: int = Field(ge=0, le=2**40)
    port: int | None = Field(None, ge=1, le=65535)
    mutual: bool = False
    knows: list[str] = Field(default_factory=list, max_length=20)
    held: dict[Served, Held]
    trouble: str | None = Field(None, max_length=60)
    readers: list[Reader] = Field(max_length=feed_serve.READERS)


def accept_from_site(c, remote, raw):
    if not isinstance(raw, dict):
        return
    try:
        report = Report.model_validate(raw)
    except ValidationError:
        return
    t = now()
    # Times are kept by this server's clock.
    skew = t - report.now
    status = report.model_dump(mode="json", exclude={"now"})
    for item in (*status["held"].values(), *status["readers"]):
        item["at"] = min(t, item["at"] + skew)
    for reader in status["readers"]:
        reader["lists"] = {n: min(t, a + skew) for n, a in reader["lists"].items()}
    run(
        c,
        """INSERT INTO feed_status(connector,status,updated) VALUES(:i,:j,:n)
        ON CONFLICT(connector) DO UPDATE SET status=excluded.status,updated=excluded.updated""",
        i=remote["id"],
        j=json.dumps(status),
        n=t,
    )


# ------------------------------------------------------------------ the page


def _reader(user, site):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return user["scope"] or site


def _box(r, names, ready, t):
    """One connector: (state, sentence, what it holds and who reads it)."""
    status = json.loads(r.status) if r.status and r.updated > t - FRESH else None
    online = bool(r.session_id and (r.last_seen or 0) > t - OFFLINE_SECONDS)
    held = status["held"] if status else {}
    old = bool(status) and "flare" in names and "flare" not in status.get("knows", ())
    current = [n for n in names if n in ready and held.get(n, {}).get("sha256") == ready[n]]  # fmt: skip
    readers = status["readers"] if status else []
    if not online:
        state = "offline"
        text = "Not connected to Stratum. Firewalls can still read the last lists from it if it is running."
    elif status is None:
        state = "waiting"
        text = "It has not said yet that it serves the lists. A Stratum Relay from before this feature updates itself first."
    elif status["port"] is None:
        state = "failed"
        text = "It could not open TCP 6516, which this and the DHCP/DNS agents use. Another program on its computer may hold it."
    elif not r.lan_address:
        state = "failed"
        text = "Its address on the site's network is not known yet."
    elif old and names == ["flare"]:
        state = "waiting"
        text = "It offers Stratum Flare after its next update, which it gets by itself."
    elif not held:
        state = "waiting"
        text = (
            f"The download of the lists failed ({status['trouble']}). It tries again every minute."
            if status["trouble"]
            else "It is waiting for the first lists."
        )
    elif len(current) < len(names):
        state = "updating"
        text = f"{len(current)} of {len(names)} lists are current. Until the others arrive it serves the copy from before."
        if old:
            text += " Stratum Flare comes with its next update."
    else:
        state, text = "ready", "Serves the current lists."
    if status and status["mutual"]:
        text += " Its own TLS settings demand a client certificate, so a firewall without one is refused."
    return {
        "id": r.id,
        "name": r.name,
        "address": r.lan_address,
        "state": state,
        "text": text,
        "held": {n: {"items": x["items"], "at": x["at"]} for n, x in held.items()},
        "readers": sorted(readers, key=lambda x: -x["at"]),
        "url": f"https://{r.lan_address}:{(status or {}).get('port') or 6516}/feeds/"
        if r.lan_address
        else "",
    }


def listing(user, site=""):
    """The panel: sites with their lists, connectors and the firewalls that read them."""
    site = _reader(user, site)
    with db.engine.connect() as c:
        sites = places(c, user["tenant"], site)
    return {
        "enabled": threat_feeds.enabled(),
        "sites": sites,
        "labels": LABELS,
        "sizes": SIZES,
        "stale": STALE,
    }


def places(c, tenant, site=""):
    """Every site, or one, with what it offers and who reads it."""
    t = now()
    files = {
        (r.name, r.room): r
        for r in run(
            c, "SELECT name,room,sha256,items,total,built,changed FROM feed_files"
        )
    }
    boxes: dict[str, list] = {}
    for r in run(
        c,
        """SELECT k.id,k.name,k.site,k.lan_address,k.session_id,k.last_seen,f.status,f.updated
        FROM site_connectors k LEFT JOIN feed_status f ON f.connector=k.id
        WHERE k.tenant=:t AND (:s='' OR k.site=:s) AND k.revoked IS NULL
        AND k.certificate IS NOT NULL ORDER BY k.site,k.priority,k.name""",
        t=tenant,
        s=site,
    ):
        boxes.setdefault(r.site, []).append(r)
    vendors: dict[str, set] = {}
    for r in run(c, "SELECT site,vendor FROM firewalls WHERE tenant=:t", t=tenant):
        vendors.setdefault(r.site, set()).add(r.vendor)
    for r in run(c, "SELECT site,platform FROM devices WHERE tenant=:t", t=tenant):
        vendors.setdefault(r.site, set()).add(r.platform)
    holds = {n: _hold(c, n) for n in feed_serve.LISTS}
    shines = plugins.sites(c, tenant, flare.PLUGIN)
    sites = []
    for r in run(
        c,
        """SELECT s.name AS site,s.networks AS base,d.enabled,d.firewall,d.lists
        FROM sites s LEFT JOIN feed_sites d ON d.tenant=s.tenant AND d.site=s.name
        WHERE s.tenant=:t AND (:s='' OR s.name=:s) ORDER BY s.name""",
        t=tenant,
        s=site,
    ):
        firewall = r.firewall or _guess(vendors.get(r.site, set()))
        sizes = SIZES.get(firewall, SIZES["other"])
        chosen = [n for n in json.loads(r.lists) if n in sizes] if r.lists else list(DEFAULT)  # fmt: skip
        names = _names_of(r.enabled, r.lists, sizes, r.site in shines)
        lists = []
        # Which file each of them is: Flare's follows the choice of the site.
        which = {
            n: files.get((flare.file_of(c, tenant, r.site) if n == "flare" else n, sizes[n]))
            for n in names
        }
        for n in names:
            f = which[n]
            lists.append(
                {
                    "name": n,
                    "items": f.items if f else None,
                    "total": f.total if f else None,
                    "built": f.built if f else None,
                    "changed": f.changed if f else None,
                    "hold": holds[n],
                }
            )
        ready = {n: f.sha256 for n, f in which.items() if f}
        here = boxes.get(r.site, [])
        sites.append(
            {
                "site": r.site,
                "enabled": bool(r.enabled),
                "flare": r.site in shines,
                "connector": bool(here),
                "networks": r.base or "",
                "firewall": firewall,
                "lists": lists,
                "chosen": chosen,
                "boxes": [_box(b, names, ready, t) for b in here] if names else [],
            }
        )
    return sites


def _guess(vendors):
    if vendors & {"fortinet", "fortigate", "fortios"}:
        return "fortigate"
    return "paloalto" if vendors & {"paloalto", "panos"} else "other"


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    firewall: Firewall | None = None
    lists: list[List] | None = Field(None, min_length=1, max_length=5)


def save(user, data: Setup):
    from tenancy import audit

    _reader(user, data.site)
    with db.engine.begin() as c:
        where = {"t": user["tenant"], "s": data.site}
        if not run(c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", **where).first():  # fmt: skip
            raise HTTPException(404, "Site unavailable")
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
                409,
                "Firewalls read the lists from a Stratum Relay. Add one to this site first.",
            )
        old = run(
            c,
            "SELECT firewall,lists FROM feed_sites WHERE tenant=:t AND site=:s",
            **where,
        ).first()
        firewall = data.firewall or (old.firewall if old else "other")
        chosen = data.lists or (json.loads(old.lists) if old else DEFAULT)
        lists = [n for n in LABELS if n in chosen and n in SIZES[firewall]]
        if not lists:
            raise HTTPException(422, "This firewall cannot use the lists you chose.")
        run(
            c,
            """INSERT INTO feed_sites(tenant,site,enabled,firewall,lists,changed,actor)
            VALUES(:t,:s,:e,:f,:l,:n,:a) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,firewall=excluded.firewall,lists=excluded.lists,
            changed=excluded.changed,actor=excluded.actor""",
            e=int(data.enabled),
            f=firewall,
            l=json.dumps(lists),
            n=now(),
            a=user["name"],
            **where,
        )
        audit(
            c,
            user,
            "serve threat lists to firewalls"
            if data.enabled
            else "stop serving threat lists to firewalls",
            ", ".join(LABELS[n] for n in lists) if data.enabled else data.site,
            data.site,
        )
    return {"ok": True}
