"""Threat feeds: open-source lists of bad addresses and domains, matched against the
traffic and DNS lookups that firewalls send to Stratum (firewall_logs.py).

Sources (read-only downloads; nothing about a site, client or device is sent):

- Spamhaus DROP and DROPv6: networks hijacked or run by criminals ("do not route or
  peer"). Free for any use with credit to The Spamhaus Project.
- abuse.ch Feodo Tracker: botnet command-and-control servers (recommended list).
- Proofpoint Emerging Threats: compromised hosts seen attacking.
- abuse.ch URLhaus (recent malware download sites) and ThreatFox (malware
  infrastructure, last 7 days). Both need a free abuse.ch Auth-Key.
- VirusTotal, only with an API key and only when a platform administrator turns it
  on. Unlike the lists above it is a lookup: the public destination addresses and
  domains clients reached most are sent to VirusTotal, never client or site data.

The worker refreshes every ``STRATUM_THREAT_FEED_HOURS`` (12 by default; Spamhaus asks
for no more than once an hour). ``STRATUM_THREAT_INTEL=0`` or ``STRATUM_THREAT_FEEDS=0``
turns every outbound call off. Each feed URL can point at an internal mirror with
``STRATUM_FEED_<ID>_URL``. Lists are stored in ``threat_intel`` rows named ``feed:<id>``
(normalized indicators only, never raw downloads).

Matching (``scan``) looks at the last 7 days of firewall flows and DNS lookups in the
caller's scope. Only public addresses are checked. suspicious.py turns matches into
findings, and raises them when the internal address is a device Stratum manages.
"""

from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import logging
import os
import re
import time
import zipfile
from bisect import bisect_right
from dataclasses import dataclass

import httpx
from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import threat_intel
from db import run
from tenancy import audit, require_admin, scope

log = logging.getLogger(__name__)

STATE = "_feeds_state"
ABUSE_KEY = "_abuse_key"
VT_KEY = "_vt_key"
VT_CACHE = "vt"
MAX_BYTES = 40 * 1024 * 1024  # one download, at most
MAX_ITEMS = 300_000  # indicators kept per feed
WINDOW = 7 * 86400  # traffic looked at
SEVERITY = {"high": 3, "medium": 2, "low": 1}

# Hosting and file-sharing services that malware lists name because one file there was
# bad. A lookup of the service itself says nothing, so these never match a domain feed.
SHARED = {
    "github.com",
    "githubusercontent.com",
    "github.io",
    "gitlab.com",
    "bitbucket.org",
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "dropbox.com",
    "dropboxusercontent.com",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "onedrive.live.com",
    "live.com",
    "1drv.ms",
    "sharepoint.com",
    "microsoft.com",
    "windows.net",
    "azureedge.net",
    "amazonaws.com",
    "cloudfront.net",
    "mediafire.com",
    "mega.nz",
    "pastebin.com",
    "telegram.org",
    "t.me",
    "archive.org",
    "cloudflare.com",
    "workers.dev",
    "pages.dev",
    "r2.dev",
    "ngrok.io",
    "ngrok-free.app",
    "duckdns.org",
    "000webhostapp.com",
    "weebly.com",
    "wixsite.com",
    "blogspot.com",
    "sourceforge.net",
    "apple.com",
    "icloud.com",
}


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    url: str
    category: str
    severity: str  # severity of an allowed connection to a listed address
    info: str
    needs: str = ""  # "abuse" when an abuse.ch Auth-Key is required


FEEDS = {
    f.id: f
    for f in (
        Feed(
            "spamhaus_drop",
            "Spamhaus DROP",
            "https://www.spamhaus.org/drop/drop_v4.json",
            "Hijacked or criminal network",
            "high",
            "https://www.spamhaus.org/drop/",
        ),
        Feed(
            "spamhaus_drop6",
            "Spamhaus DROPv6",
            "https://www.spamhaus.org/drop/drop_v6.json",
            "Hijacked or criminal network",
            "high",
            "https://www.spamhaus.org/drop/",
        ),
        Feed(
            "feodo",
            "abuse.ch Feodo Tracker",
            "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
            "Botnet command and control",
            "high",
            "https://feodotracker.abuse.ch/blocklist/",
        ),
        Feed(
            "et_compromised",
            "Emerging Threats compromised hosts",
            "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            "Compromised host",
            "medium",
            "https://rules.emergingthreats.net/",
        ),
        Feed(
            "urlhaus",
            "abuse.ch URLhaus",
            "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
            "Malware download site",
            "high",
            "https://urlhaus.abuse.ch/",
            "abuse",
        ),
        Feed(
            "threatfox",
            "abuse.ch ThreatFox",
            "https://threatfox-api.abuse.ch/api/v1/",
            "Malware infrastructure",
            "high",
            "https://threatfox.abuse.ch/",
            "abuse",
        ),
    )
}
VT_URL = "https://www.virustotal.com/api/v3"
# Categories that mean a host is infected when it keeps trying, even if blocked.
BEACON = {"Botnet command and control", "Malware infrastructure"}


def enabled():
    return threat_intel.enabled() and os.getenv("STRATUM_THREAT_FEEDS", "1") != "0"


def refresh_hours():
    try:
        return max(2, int(os.getenv("STRATUM_THREAT_FEED_HOURS", "12")))
    except ValueError:
        return 12


def vt_minimum():
    """VirusTotal engines that must call an address malicious before it counts."""
    try:
        return max(1, int(os.getenv("STRATUM_VT_MALICIOUS", "3")))
    except ValueError:
        return 3


def vt_budget():
    """VirusTotal lookups per refresh. The free API allows 4 a minute, 500 a day."""
    try:
        return max(0, min(500, int(os.getenv("STRATUM_VT_LOOKUPS", "100"))))
    except ValueError:
        return 100


def feed_url(feed: Feed) -> str:
    return os.getenv(f"STRATUM_FEED_{feed.id.upper()}_URL") or feed.url


# ---- Storage --------------------------------------------------------------------


def _get(c, name):
    return threat_intel._get(c, name)


def _put(c, name, body, stamp=None):
    threat_intel._put(c, name, body, stamp)


def _secret(c, name, env):
    if os.getenv(env):
        return os.environ[env]
    body, _ = _get(c, name)
    if not body:
        return ""
    try:
        return db.vault().decrypt(body["secret"].encode()).decode()
    except (InvalidToken, KeyError, ValueError):  # A replaced installation key.
        return ""


def abuse_key(c=None):
    if c is not None:
        return _secret(c, ABUSE_KEY, "STRATUM_ABUSECH_KEY")
    with db.engine.connect() as conn:
        return _secret(conn, ABUSE_KEY, "STRATUM_ABUSECH_KEY")


def vt_key(c=None):
    if c is not None:
        return _secret(c, VT_KEY, "STRATUM_VIRUSTOTAL_KEY")
    with db.engine.connect() as conn:
        return _secret(conn, VT_KEY, "STRATUM_VIRUSTOTAL_KEY")


def state(c):
    body, version = _get(c, STATE)
    body = body or {}
    body.setdefault("disabled", [])
    body.setdefault("vt", False)
    return body, version


# ---- Parsing (one function per feed format) ----------------------------------------


def _public_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def _public_net(value):
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    if not net.is_global or net.prefixlen < (8 if net.version == 4 else 19):
        return None  # Never a whole /0-/7: a broken line must not flag the Internet.
    return str(net)


_DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def _domain(value):
    name = str(value or "").strip().strip(".").lower()
    if not _DOMAIN.match(name):
        return None
    if any(name == s or name.endswith("." + s) for s in SHARED):
        return None
    return name


def _host(url):
    try:
        host = httpx.URL(str(url).strip()).host
    except (httpx.InvalidURL, ValueError, TypeError):
        return None
    return host or None


def _label(value, limit=60):
    return re.sub(r"[^\w .:/()+-]", "", str(value or ""))[:limit].strip()


def parse_spamhaus(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        net = _public_net(row.get("cidr"))
        if net:
            out.append({"cidr": net, "label": _label(row.get("sblid"))})
    return out


def parse_feodo(text):
    out = []
    for row in json.loads(text) or []:
        if not isinstance(row, dict):
            continue
        ip = _public_ip(row.get("ip_address"))
        if ip:
            out.append({"ip": ip, "label": _label(row.get("malware"))})
    return out


def parse_lines(text):
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if "/" in line:
            net = _public_net(line)
            if net:
                out.append({"cidr": net, "label": ""})
        else:
            ip = _public_ip(line)
            if ip:
                out.append({"ip": ip, "label": ""})
    return out


def parse_urlhaus(text):
    out, seen = [], set()
    rows = csv.reader(
        line for line in text.splitlines() if line and not line.startswith("#")
    )
    for row in rows:
        if len(row) < 3:
            continue
        host = _host(row[2])
        threat = _label(row[5] if len(row) > 5 else "")
        if not host or host in seen:
            continue
        seen.add(host)
        ip = _public_ip(host)
        if ip:
            out.append({"ip": ip, "label": threat})
        elif _domain(host):
            out.append({"domain": _domain(host), "label": threat})
    return out


def parse_threatfox(text):
    body = json.loads(text)
    if not isinstance(body, dict) or body.get("query_status") not in (
        "ok",
        "no_result",
    ):
        raise ValueError(
            "ThreatFox answered "
            + _label(body.get("query_status") if isinstance(body, dict) else "?")
        )
    out, seen = [], set()
    for row in body.get("data") or []:
        if not isinstance(row, dict):
            continue
        try:
            if int(row.get("confidence_level") or 0) < 50:
                continue
        except (TypeError, ValueError):
            continue
        kind, value = str(row.get("ioc_type") or ""), str(row.get("ioc") or "")
        label = _label(row.get("malware_printable") or row.get("threat_type"))
        item = None
        if kind == "ip:port":
            ip = _public_ip(value.rsplit(":", 1)[0])
            item = {"ip": ip, "label": label} if ip else None
        elif kind == "domain":
            d = _domain(value)
            item = {"domain": d, "label": label} if d else None
        elif kind == "url":
            host = _host(value)
            ip = _public_ip(host) if host else None
            d = None if ip else _domain(host)
            item = (
                {"ip": ip, "label": label}
                if ip
                else {"domain": d, "label": label}
                if d
                else None
            )
        if item:
            key = item.get("ip") or item.get("domain")
            if key not in seen:
                seen.add(key)
                out.append(item)
    return out


PARSERS = {
    "spamhaus_drop": parse_spamhaus,
    "spamhaus_drop6": parse_spamhaus,
    "feodo": parse_feodo,
    "et_compromised": parse_lines,
    "urlhaus": parse_urlhaus,
    "threatfox": parse_threatfox,
}


# ---- Fetching ---------------------------------------------------------------------


def _client(transport=None):
    return httpx.Client(
        timeout=httpx.Timeout(60.0, connect=10.0),
        transport=transport,
        follow_redirects=False,
        headers={"User-Agent": "Stratum threat feeds"},
    )


def _read(response):
    response.raise_for_status()
    data = b""
    for chunk in response.iter_bytes():
        data += chunk
        if len(data) > MAX_BYTES:
            raise ValueError("Download larger than the limit")
    if data[:2] == b"PK":  # a zipped export: take its first file
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            if not names:
                raise ValueError("Empty archive")
            info = z.getinfo(names[0])
            if info.file_size > MAX_BYTES:
                raise ValueError("Download larger than the limit")
            data = z.read(names[0])
    return data.decode("utf-8", "replace")


def fetch(client, feed: Feed, key=""):
    """Normalized indicators for one feed."""
    url = feed_url(feed)
    headers = (
        {"Auth-Key": key}
        if key and feed.id in ("feodo", "urlhaus", "threatfox")
        else {}
    )
    if feed.id == "threatfox":
        request = client.build_request(
            "POST", url, json={"query": "get_iocs", "days": 7}, headers=headers
        )
    else:
        request = client.build_request(
            "GET", url.replace("{key}", key), headers=headers
        )
    response = client.send(request, stream=True)
    try:
        text = _read(response)
    finally:
        response.close()
    items = PARSERS[feed.id](text)
    if not items and feed.id.startswith("spamhaus"):
        raise ValueError("No networks in the download")
    return items[:MAX_ITEMS]


def _error(feed, exc):
    # Only the host and the exception type or HTTP status: never URLs (keys) or bodies.
    host = httpx.URL(feed_url(feed).replace("{key}", "k")).host
    if isinstance(exc, httpx.HTTPStatusError):
        detail = f"HTTP {exc.response.status_code}"
    elif isinstance(exc, ValueError) and str(exc) and len(str(exc)) < 80:
        detail = str(exc).split("\n")[0]
    else:
        detail = type(exc).__name__
    return f"{host}: {detail}"


def due(c, now=None):
    if not enabled():
        return False
    now = now or db.now()
    s, _ = state(c)
    if s.get("running") and now - s.get("started", 0) < 3600:
        return False
    if s.get("requested", 0) != s.get("handled", 0):
        return True
    return now - s.get("finished", 0) >= refresh_hours() * 3600


def claim(now=None):
    now = now or db.now()
    with db.engine.begin() as c:
        if not due(c, now):
            return False
        s, version = state(c)
        s.update(running=True, started=now, handled=s.get("requested", 0))
        text = json.dumps(s, separators=(",", ":"))
        if version:
            return bool(
                run(
                    c,
                    "UPDATE threat_intel SET body=:b,fetched=:f WHERE name=:n AND fetched=:v",
                    n=STATE,
                    b=text,
                    f=now,
                    v=version,
                ).rowcount
            )
        _put(c, STATE, s, now)
        return True


def refresh(transport=None, sleep=time.sleep):
    """Download every enabled feed, then VirusTotal lookups when turned on."""
    with db.engine.connect() as c:
        s, _ = state(c)
        key = abuse_key(c)
        vkey = vt_key(c)
    errors, counts = {}, {}
    with _client(transport) as client:
        for feed in FEEDS.values():
            if feed.id in s["disabled"]:
                continue
            if feed.needs == "abuse" and not key:
                continue
            try:
                items = fetch(client, feed, key)
            except (httpx.HTTPError, ValueError, KeyError, zipfile.BadZipFile) as exc:
                errors[feed.id] = _error(feed, exc)
                continue
            counts[feed.id] = len(items)
            with db.engine.begin() as c:
                _put(c, "feed:" + feed.id, {"items": items})
        looked = 0
        if s.get("vt") and vkey and vt_budget():
            try:
                looked = virustotal(client, vkey, sleep=sleep)
            except (httpx.HTTPError, ValueError) as exc:
                errors["virustotal"] = (
                    f"www.virustotal.com: HTTP {exc.response.status_code}"
                    if isinstance(exc, httpx.HTTPStatusError)
                    else f"www.virustotal.com: {type(exc).__name__}"
                )
    with db.engine.begin() as c:
        s, _ = state(c)
        s.update(
            running=False,
            finished=db.now(),
            errors=errors,
            counts=counts,
            vt_lookups=looked,
        )
        _put(c, STATE, s)
    return s


def run_due(transport=None, sleep=time.sleep):
    if not claim():
        return None
    try:
        return refresh(transport, sleep)
    except Exception:
        with db.engine.begin() as c:
            s, _ = state(c)
            s.update(
                running=False,
                finished=db.now(),
                errors={"refresh": "Refresh failed. See the worker log."},
            )
            _put(c, STATE, s)
        raise


async def worker():
    while True:
        try:
            await asyncio.to_thread(run_due)
        except Exception:
            log.exception("Threat feed refresh failed.")
        await asyncio.sleep(60)


# ---- VirusTotal (optional lookups) -------------------------------------------------


def _vt_candidates(c, cache, limit):
    """The most-reached public destinations and domains of the last day, all tenants,
    that are not on a list already and were not looked up in the last week."""
    since = db.now() - 86400
    index = load(c)
    fresh = db.now() - 7 * 86400
    out = []

    def wanted(value):
        hit = cache.get(value)
        return not (hit and hit[3] >= fresh)

    for r in run(
        c,
        """SELECT dst,SUM(hits) AS n FROM firewall_flows WHERE bucket>=:s AND action='allow'
        GROUP BY dst ORDER BY SUM(hits) DESC LIMIT 400""",
        s=since,
    ):
        ip = _public_ip(r.dst)
        if ip and wanted(ip) and not index.ip(ip, vt=False):
            out.append(("ip", ip))
        if len(out) >= limit // 2:
            break
    for r in run(
        c,
        """SELECT name,SUM(hits) AS n FROM firewall_dns WHERE bucket>=:s AND blocked=0
        GROUP BY name ORDER BY SUM(hits) DESC LIMIT 400""",
        s=since,
    ):
        d = _domain(r.name)
        if d and wanted(d) and not index.domain(d, vt=False):
            out.append(("domain", d))
        if len(out) >= limit:
            break
    return out[:limit]


def virustotal(client, key, sleep=time.sleep):
    with db.engine.connect() as c:
        cache, _ = _get(c, VT_CACHE)
        cache = cache or {}
        todo = _vt_candidates(c, cache, vt_budget())
    base = os.getenv("STRATUM_VT_URL", VT_URL)
    done = 0
    for i, (kind, value) in enumerate(todo):
        if i:
            sleep(15.5)  # The free API allows four lookups a minute.
        path = "ip_addresses" if kind == "ip" else "domains"
        response = client.get(f"{base}/{path}/{value}", headers={"x-apikey": key})
        if response.status_code == 404:
            cache[value] = [0, 0, 0, db.now()]
            continue
        if response.status_code == 429:
            break  # Daily quota spent: keep what we have.
        response.raise_for_status()
        stats = ((response.json().get("data") or {}).get("attributes") or {}).get(
            "last_analysis_stats"
        ) or {}
        cache[value] = [
            int(stats.get("malicious") or 0),
            int(stats.get("suspicious") or 0),
            sum(int(v or 0) for v in stats.values() if isinstance(v, int)),
            db.now(),
        ]
        done += 1
    # Keep the cache bounded: newest 20,000 answers.
    if len(cache) > 20000:
        cache = dict(sorted(cache.items(), key=lambda kv: -kv[1][3])[:20000])
    with db.engine.begin() as c:
        _put(c, VT_CACHE, cache)
    return done


# ---- Index and matching ------------------------------------------------------------


class Index:
    def __init__(self, feeds, vt):
        self.ips: dict[str, list] = {}
        self.domains: dict[str, list] = {}
        # Ranges per feed and IP version, sorted. One list's ranges do not overlap, so
        # one bisect per list finds the only range that can hold an address.
        nets: dict[tuple, list] = {}
        for fid, items in feeds.items():
            for item in items:
                hit = (fid, item.get("label") or "")
                if "ip" in item:
                    self.ips.setdefault(item["ip"], []).append(hit)
                elif "domain" in item:
                    self.domains.setdefault(item["domain"], []).append(hit)
                elif "cidr" in item:
                    try:
                        net = ipaddress.ip_network(item["cidr"])
                    except ValueError:
                        continue
                    nets.setdefault((fid, net.version), []).append(
                        (int(net.network_address), int(net.broadcast_address), hit)
                    )
        self.nets = {}
        for key, rows in nets.items():
            rows.sort()
            self.nets[key] = ([r[0] for r in rows], rows)
        self.vt = vt or {}
        self.size = (
            len(self.ips)
            + len(self.domains)
            + sum(len(v[1]) for v in self.nets.values())
        )

    def _vt(self, value):
        hit = self.vt.get(value)
        if hit and hit[0] >= vt_minimum():
            return [("virustotal", f"{hit[0]} of {hit[2]} engines")]
        return []

    def ip(self, value, vt=True):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return []
        if not ip.is_global:
            return []
        found = list(self.ips.get(str(ip), []))
        n = int(ip)
        for (_, version), (starts, rows) in self.nets.items():
            if version != ip.version:
                continue
            i = bisect_right(starts, n) - 1
            if i >= 0 and rows[i][0] <= n <= rows[i][1] and rows[i][2] not in found:
                found.append(rows[i][2])
        return found + (self._vt(str(ip)) if vt else [])

    def domain(self, name, vt=True):
        name = str(name or "").strip(".").lower()
        found = []
        parts = name.split(".")
        for i in range(len(parts) - 1):
            found += self.domains.get(".".join(parts[i:]), [])
        return found + (self._vt(name) if vt else [])


_cache: dict = {"key": None, "index": None}


def load(c) -> Index:
    """The index of every stored feed, rebuilt only when a feed changed."""
    rows = run(
        c,
        "SELECT name,fetched FROM threat_intel WHERE name LIKE 'feed:%' OR name=:v ORDER BY name",
        v=VT_CACHE,
    ).all()
    s, _ = state(c)
    key = (
        id(db.engine),
        tuple((r.name, r.fetched) for r in rows),
        tuple(s["disabled"]),
    )
    if _cache["key"] == key and _cache["index"] is not None:
        return _cache["index"]
    feeds, vt = {}, {}
    for r in rows:
        body, _ = _get(c, r.name)
        if r.name == VT_CACHE:
            vt = body or {}
        elif r.name[5:] in FEEDS and r.name[5:] not in s["disabled"]:
            feeds[r.name[5:]] = (body or {}).get("items", [])
    index = Index(feeds, vt)
    _cache.update(key=key, index=index)
    return index


def describe(hits):
    """Feed hits as shown on a finding, strongest first."""
    out = []
    for fid, label in hits:
        if fid == "virustotal":
            out.append(
                {
                    "feed": fid,
                    "name": "VirusTotal",
                    "category": "Flagged by antivirus engines",
                    "severity": "high"
                    if label and int(label.split()[0]) >= 10
                    else "medium",
                    "label": label,
                }
            )
            continue
        feed = FEEDS[fid]
        out.append(
            {
                "feed": fid,
                "name": feed.name,
                "category": feed.category,
                "severity": feed.severity,
                "label": label,
            }
        )
    out.sort(key=lambda h: -SEVERITY[h["severity"]])
    return out


def _chunks(values, size=400):
    values = sorted(values)
    for i in range(0, len(values), size):
        yield values[i : i + size]


def scan(c, user, site="", window=WINDOW):
    """Flows and DNS lookups in scope that touch a listed address or domain.

    Returns {"flows": [...], "dns": [...]}. Each flow has the internal and external
    address, direction, action, hits, bytes, first port, last bucket and the hits.
    """
    if not enabled():
        return {"flows": [], "dns": []}
    index = load(c)
    if not index.size:
        return {"flows": [], "dns": []}
    since = db.now() - window
    params = {"site": site or "", "since": since, **scope(user)}
    where = "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site) AND bucket>=:since"
    listed_dst, listed_src = {}, {}
    for r in run(c, f"SELECT DISTINCT dst FROM firewall_flows WHERE {where}", **params):
        hits = index.ip(r.dst)
        if hits:
            listed_dst[r.dst] = hits
    for r in run(
        c,
        f"SELECT DISTINCT src FROM firewall_flows WHERE {where} AND action='allow'",
        **params,
    ):
        hits = index.ip(r.src)
        if hits:
            listed_src[r.src] = hits
    flows = []
    for chunk in _chunks(listed_dst):
        marks = ",".join(f":a{i}" for i in range(len(chunk)))
        extra = {f"a{i}": v for i, v in enumerate(chunk)}
        for r in run(
            c,
            f"""SELECT site,src,dst,action,proto,MIN(dport) AS dport,SUM(hits) AS hits,
            SUM(bytes) AS bytes,MAX(bucket) AS last FROM firewall_flows
            WHERE {where} AND dst IN ({marks}) GROUP BY site,src,dst,action,proto""",
            **params,
            **extra,
        ).mappings():
            if r["src"] in listed_dst or _public_ip(r["src"]):
                continue  # Internet to Internet (NAT logs): no internal side.
            flows.append(
                dict(
                    r,
                    internal=r["src"],
                    external=r["dst"],
                    direction="out",
                    hits_list=listed_dst[r["dst"]],
                )
            )
    for chunk in _chunks(listed_src):
        marks = ",".join(f":a{i}" for i in range(len(chunk)))
        extra = {f"a{i}": v for i, v in enumerate(chunk)}
        for r in run(
            c,
            f"""SELECT site,src,dst,action,proto,MIN(dport) AS dport,SUM(hits) AS hits,
            SUM(bytes) AS bytes,MAX(bucket) AS last FROM firewall_flows
            WHERE {where} AND action='allow' AND src IN ({marks}) GROUP BY site,src,dst,action,proto""",
            **params,
            **extra,
        ).mappings():
            if _public_ip(r["dst"]):
                continue
            flows.append(
                dict(
                    r,
                    internal=r["dst"],
                    external=r["src"],
                    direction="in",
                    hits_list=listed_src[r["src"]],
                )
            )
    listed_names = {}
    for r in run(c, f"SELECT DISTINCT name FROM firewall_dns WHERE {where}", **params):
        hits = index.domain(r.name)
        if hits:
            listed_names[r.name] = hits
    dns = []
    for chunk in _chunks(listed_names):
        marks = ",".join(f":a{i}" for i in range(len(chunk)))
        extra = {f"a{i}": v for i, v in enumerate(chunk)}
        for r in run(
            c,
            f"""SELECT site,client,name,blocked,SUM(hits) AS hits,MAX(bucket) AS last
            FROM firewall_dns WHERE {where} AND name IN ({marks}) GROUP BY site,client,name,blocked""",
            **params,
            **extra,
        ).mappings():
            dns.append(dict(r, internal=r["client"], hits_list=listed_names[r["name"]]))
    return {"flows": flows, "dns": dns}


# ---- Console ---------------------------------------------------------------------


def status(user):
    """Feed status for the Suspicious clients page."""
    with db.engine.connect() as c:
        s, _ = state(c)
        stamps = {
            r.name[5:]: r.fetched
            for r in run(
                c, "SELECT name,fetched FROM threat_intel WHERE name LIKE 'feed:%'"
            )
        }
        index = load(c)
        akey, vkey = bool(abuse_key(c)), bool(vt_key(c))
        vt_cache, vt_at = _get(c, VT_CACHE)
    errors = s.get("errors") or {}
    counts = s.get("counts") or {}
    feeds = []
    for f in FEEDS.values():
        if not enabled():
            state_ = "off"
        elif f.id in s["disabled"]:
            state_ = "disabled"
        elif f.needs == "abuse" and not akey:
            state_ = "needs_key"
        elif f.id in errors:
            state_ = "error"
        elif f.id in stamps:
            state_ = "ready"
        else:
            state_ = "pending"
        feeds.append(
            {
                "id": f.id,
                "name": f.name,
                "category": f.category,
                "info": f.info,
                "needs": f.needs,
                "state": state_,
                "error": errors.get(f.id) if user["role"] == "admin" else None,
                "count": counts.get(f.id),
                "fetched": stamps.get(f.id),
            }
        )
    return {
        "enabled": enabled(),
        "feeds": feeds,
        "indicators": index.size,
        "running": bool(s.get("running")),
        "pending": s.get("requested", 0) != s.get("handled", 0),
        "finished": s.get("finished"),
        "hours": refresh_hours(),
        "abuse_key": akey,
        "abuse_key_env": bool(os.getenv("STRATUM_ABUSECH_KEY")),
        "vt": bool(s.get("vt")),
        "vt_key": vkey,
        "vt_key_env": bool(os.getenv("STRATUM_VIRUSTOTAL_KEY")),
        "vt_checked": len(vt_cache or {}),
        "vt_at": vt_at or None,
        "vt_error": errors.get("virustotal") if user["role"] == "admin" else None,
        "vt_minimum": vt_minimum(),
        "credit": "DROP data © The Spamhaus Project. Feodo Tracker, URLhaus and ThreatFox data by abuse.ch (CC0).",
    }


def request_refresh(user):
    # The data is shared by every organization, so only platform administrators refresh it.
    require_admin(user, platform=True)
    if not enabled():
        raise HTTPException(
            409,
            "Threat feeds are turned off on this server (STRATUM_THREAT_INTEL=0 or STRATUM_THREAT_FEEDS=0)",
        )
    with db.engine.begin() as c:
        s, _ = state(c)
        s["requested"] = max(db.now(), s.get("requested", 0) + 1)
        _put(c, STATE, s)
        audit(c, user, "Refresh threat feeds", "Suspicious clients")
    return {"requested": True}


class Settings(BaseModel):
    disabled: list[str] | None = Field(default=None, max_length=len(FEEDS))
    vt: bool | None = None
    # None keeps the saved key, "" removes it.
    abuse_key: str | None = Field(
        default=None, max_length=100, pattern=r"^[A-Za-z0-9_-]*$"
    )
    vt_key: str | None = Field(
        default=None, max_length=100, pattern=r"^[A-Za-z0-9_-]*$"
    )


def save_settings(user, x: Settings):
    require_admin(user, platform=True)
    if x.disabled is not None and set(x.disabled) - set(FEEDS):
        raise HTTPException(422, "Unknown feed")
    with db.engine.begin() as c:
        s, _ = state(c)
        if x.disabled is not None:
            s["disabled"] = sorted(set(x.disabled))
            audit(
                c,
                user,
                "Threat feeds turned off: " + (", ".join(s["disabled"]) or "none"),
                "Suspicious clients",
            )
        if x.vt is not None:
            s["vt"] = x.vt
            audit(
                c,
                user,
                "VirusTotal lookups " + ("on" if x.vt else "off"),
                "Suspicious clients",
            )
        for value, name, label in (
            (x.abuse_key, ABUSE_KEY, "abuse.ch Auth-Key"),
            (x.vt_key, VT_KEY, "VirusTotal API key"),
        ):
            if value is None:
                continue
            run(c, "DELETE FROM threat_intel WHERE name=:n", n=name)
            if value:
                _put(c, name, {"secret": db.vault().encrypt(value.encode()).decode()})
            audit(
                c,
                user,
                label + (" saved" if value else " removed"),
                "Suspicious clients",
            )
        # New settings take effect at the next refresh, which starts now.
        s["requested"] = max(db.now(), s.get("requested", 0) + 1)
        _put(c, STATE, s)
    _cache["key"] = None
    return {"disabled": s["disabled"], "vt": s["vt"]}
