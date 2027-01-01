"""Threat intelligence: every credible open list of bad addresses, domains, web
addresses, file hashes and TLS fingerprints, kept current and matched against what
Stratum sees (Security › Threat intelligence, and the findings of suspicious.py).

The catalog and the parsers are in threat_sources.py. This module downloads the
lists, stores them, answers lookups and finds matches.

Storage. One row per indicator and list in ``threat_indicators`` (147.sql), so a few
million entries cost the database an index lookup and this process no memory. Only
networks are held in memory (a few thousand ranges). ``threat_sources`` has one row
per list: last attempt, last success, what it held, the error. Settings, keys (sealed
with the installation key), the allowlist and VirusTotal answers stay in
``threat_intel`` rows.

Refresh. The worker looks every minute and downloads each list that is due: its own
interval from the catalog, never more often than ``STRATUM_THREAT_FEED_HOURS`` (12).
A list is replaced as a difference, so only entries that came or went are written.
An unchanged download writes nothing. A list that suddenly comes back empty keeps its
old entries for 7 days. ``STRATUM_THREAT_INTEL=0`` or ``STRATUM_THREAT_FEEDS=0`` turns
every outbound call off, and each URL can point at an internal mirror with
``STRATUM_FEED_<ID>_URL``.

Lookups, for every other module (results are ``hits``: a list of ``(feed, label)``):

- ``match_ips(c, addresses)``, ``match_domains(c, names)``, ``match_urls(c, urls)``,
  ``match_hashes(c, kind, values)`` return ``{value: hits}`` with only listed values.
  A domain also matches the lists of its parent domains.
- ``load(c)`` returns an object with ``.ip(a)``, ``.domain(n)`` and ``.size``.
- ``describe(hits)`` turns hits into ``[{feed, name, category, severity, label}]``.
- ``revision(c)`` changes whenever a list, a switch or the allowlist changed.

Matching (``scan``) looks at the last 7 days in the caller's scope: firewall traffic
and DNS logs (firewall_logs.py), NetFlow and sFlow conversations (flow_analysis.py)
and the DNS lookups the Windows DNS agent reports (dns_lookups.py). Only public
addresses are checked. Lists of low severity (scanners, Tor exits, brute force
sources) add context but never raise a finding alone. ``seen`` adds what has no
internal client: remote access VPN sign-ins from a listed address, a site's own
Internet address on a list, and administrators using Stratum from one.
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import time
import zipfile
from bisect import bisect_right
from itertools import chain, islice

import httpx
from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text as sql_text

import db
import threat_intel
import threat_sources
from db import run
from tenancy import audit, require_admin, scope
from threat_sources import BEACON, FEEDS, FLARE, KEYS, SHARED, Feed  # noqa: F401 - used by callers

log = logging.getLogger(__name__)

STATE = "_feeds_state"
REVISION = "_feeds_rev"
ALLOW = "_feeds_allow"
ABUSE_KEY = "_abuse_key"
ABUSEIPDB_KEY = "_abuseipdb_key"
OTX_KEY = "_otx_key"
VT_KEY = "_vt_key"
VT_CACHE = "vt"
MAX_BYTES = 64 * 1024 * 1024  # one download, at most
MAX_ITEMS = 3_000_000  # indicators kept per list
MAX_PARTS = 20  # files of one list
MAX_PAGES = 40  # pages of one paged list
MAX_EVENTS = 150  # events read from one MISP feed, newest first
WINDOW = 7 * 86400  # traffic looked at
RETRY = 3600  # a failed download is tried again after this
KEEP_EMPTY = 7 * 86400  # a list that comes back empty keeps its entries this long
EXPIRE = 30 * 86400  # entries of a list that cannot be read any more are dropped
SEVERITY = {"high": 3, "medium": 2, "low": 1}
CHUNK = 400  # values per lookup query on SQLite
REMEMBER = 400_000  # answers kept in memory for addresses, and as many for names

# Names other modules use.
_public_ip = threat_sources.public_ip
_public_net = threat_sources.public_net
_domain = threat_sources.domain
_host = threat_sources.host_of
_label = threat_sources.label_text
VT_URL = "https://www.virustotal.com/api/v3"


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


def interval(feed: Feed) -> int:
    """Seconds between two downloads of a list."""
    return max(feed.every, refresh_hours()) * 3600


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


def _key(c, name, env):
    if c is not None:
        return _secret(c, name, env)
    with db.engine.connect() as conn:
        return _secret(conn, name, env)


def abuse_key(c=None):
    return _key(c, ABUSE_KEY, "STRATUM_ABUSECH_KEY")


def abuseipdb_key(c=None):
    return _key(c, ABUSEIPDB_KEY, "STRATUM_ABUSEIPDB_KEY")


def otx_key(c=None):
    return _key(c, OTX_KEY, "STRATUM_OTX_KEY")


def vt_key(c=None):
    return _key(c, VT_KEY, "STRATUM_VIRUSTOTAL_KEY")


def keys(c):
    """The account keys that are set: ``{"abuse": "...", "abuseipdb": "..."}``."""
    return {"abuse": abuse_key(c), "abuseipdb": abuseipdb_key(c), "otx": otx_key(c)}


def state(c):
    body, version = _get(c, STATE)
    body = body or {}
    body.setdefault("disabled", [])
    body.setdefault("allowed", [])
    body.setdefault("vt", False)
    body.setdefault("single", False)
    return body, version


def wanted(s, feed: Feed):
    """True when an administrator's switches say this list is used."""
    if feed.terms == "free":
        return feed.id not in s["disabled"]
    return feed.id in s["allowed"]


def active(s, have):
    """Ids of the lists in use: switched on, and with the key they need."""
    return {
        f.id
        for f in FEEDS.values()
        if wanted(s, f) and (not f.needs or have.get(f.needs))
    }


def sources(c):
    return {
        r["feed"]: dict(r)
        for r in run(
            c,
            "SELECT feed,fetched,tried,changed,digest,items,kinds,error FROM threat_sources",
        ).mappings()
    }


def revision(c) -> int:
    """A number that changes whenever a list, a switch or the allowlist changed."""
    row = run(c, "SELECT fetched FROM threat_intel WHERE name=:n", n=REVISION).first()
    return int(row.fetched) if row else 0


def _bump(c):
    now = max(db.now(), revision(c) + 1)
    _put(c, REVISION, {}, now)
    _shape["key"] = None
    return now


def allowlist(c):
    body, _ = _get(c, ALLOW)
    body = body or {}
    return {
        "domains": list(body.get("domains") or []),
        "ips": list(body.get("ips") or []),
    }


# ---- Fetching ---------------------------------------------------------------------


def _client(transport=None):
    return httpx.Client(
        timeout=httpx.Timeout(120.0, connect=10.0),
        transport=transport,
        follow_redirects=False,
        headers={"User-Agent": "Stratum threat feeds"},
    )


def _read(response):
    response.raise_for_status()
    chunks, size = [], 0
    for chunk in response.iter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_BYTES:
            raise ValueError("Download larger than the limit")
    data = b"".join(chunks)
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


def _download(client, feed, url, key):
    headers = {}
    if feed.needs == "abuse" and key:
        headers["Auth-Key"] = key
    elif feed.needs == "abuseipdb":
        headers.update({"Key": key, "Accept": "text/plain"})
    elif feed.needs == "otx":
        headers["X-OTX-API-KEY"] = key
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
        return _read(response)
    finally:
        response.close()


_PART = re.compile(r"^[\w.-]{1,120}$")


class _Same(Exception):
    """The source's index names nothing new, so its files are not read again."""


class _Parts(list):
    digest: str | None = (
        None  # what stands for the content, when it is not the content itself
    )


_EVENT = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


def _events(client, feed, url, key, known=None):
    """A MISP feed: manifest.json names every event and when it last changed. The
    newest events of the last ``feed.option`` days are read, one file each."""
    manifest = json.loads(_download(client, feed, url, key))
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError("No events named in the feed's index")
    days = int(feed.option or 90)
    since = time.strftime("%Y-%m-%d", time.gmtime(db.now() - days * 86400))
    picked = []
    for uuid, about in manifest.items():
        if not isinstance(about, dict) or not _EVENT.match(str(uuid)):
            continue
        date = str(about.get("date") or "")
        if date >= since:
            picked.append((date, str(about.get("timestamp") or ""), uuid))
    picked = sorted(picked, reverse=True)[:MAX_EVENTS]
    parts = _Parts()
    parts.digest = hashlib.sha256(
        "\n".join(f"{uuid}:{stamp}" for _, stamp, uuid in picked).encode()
    ).hexdigest()
    if known and known == parts.digest:
        raise _Same
    base, size = url.rsplit("/", 1)[0], 0
    for _, _, uuid in picked:
        text = _download(client, feed, f"{base}/{uuid}.json", key)
        size += len(text)
        if size > MAX_BYTES:
            break
        parts.append(text)
    return parts


def download(client, feed: Feed, key="", known=None):
    """The text of every file of one list."""
    url = feed_url(feed)
    if feed.parser == "misp":
        return _events(client, feed, url, key, known)
    if feed.parts:
        base = url.rsplit("/", 1)[0]
        names = []
        for line in _download(client, feed, url, key).splitlines():
            name = line.strip()
            if _PART.match(name) and ".." not in name and name not in names:
                names.append(name)
        if not names:
            raise ValueError("No files named in the list's index")
        return [_download(client, feed, f"{base}/{n}", key) for n in names[:MAX_PARTS]]
    if feed.parser == "otx":
        return _pages(client, feed, url, key)
    urls = [url] if url != feed.url else [url, *feed.more]
    return [_download(client, feed, u, key) for u in urls]


def _pages(client, feed, url, key):
    """Reports changed in the last 30 days, page by page, from the same host only."""
    since = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(db.now() - 30 * 86400))
    url = url.replace("{since}", since.replace("+", "%2B"))
    host = httpx.URL(url).host
    parts: list[str] = []
    while url and len(parts) < MAX_PAGES:
        text = _download(client, feed, url, key)
        parts.append(text)
        try:
            url = json.loads(text).get("next")
        except (ValueError, AttributeError):
            break
        if (
            not isinstance(url, str)
            or not url.startswith("https://")
            or httpx.URL(url).host != host
        ):
            break
    return parts


def parse(feed: Feed, parts):
    """Every ``(kind, value, label)`` of a downloaded list."""
    parser = threat_sources.PARSERS[feed.parser]
    return islice(chain.from_iterable(parser(t, feed.option) for t in parts), MAX_ITEMS)


def fetch(client, feed: Feed, key=""):
    """Normalized indicators of one list, as a list (tests and small lists)."""
    return list(parse(feed, download(client, feed, key)))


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


def _batches(items, size=5000):
    items = iter(items)
    while batch := list(islice(items, size)):
        yield batch


def store(c, feed_id, items):
    """Replace one list with ``items``. Returns (count, kinds, added, removed).

    The new entries go into a temporary table and only the difference is written, so
    a list of a million names that changed by a few hundred costs a few hundred rows.
    """
    postgres = c.dialect.name == "postgresql"
    run(c, "DROP TABLE IF EXISTS threat_stage")
    run(
        c,
        "CREATE TEMPORARY TABLE threat_stage (kind TEXT NOT NULL, value TEXT NOT NULL,"
        " label TEXT NOT NULL, PRIMARY KEY(kind,value))"
        + (" ON COMMIT DROP" if postgres else ""),
    )
    add = sql_text(
        "INSERT INTO threat_stage(kind,value,label) VALUES(:k,:v,:l) ON CONFLICT(kind,value) DO NOTHING"
    )
    for batch in _batches(items):
        c.execute(add, [{"k": k, "v": v, "l": l or ""} for k, v, l in batch])
    if postgres:
        run(c, "ANALYZE threat_stage")
    kinds = {
        r.kind: r.n
        for r in run(c, "SELECT kind,COUNT(*) AS n FROM threat_stage GROUP BY kind")
    }
    removed = run(
        c,
        """DELETE FROM threat_indicators WHERE feed=:f AND NOT EXISTS (SELECT 1 FROM threat_stage s
        WHERE s.kind=threat_indicators.kind AND s.value=threat_indicators.value)""",
        f=feed_id,
    ).rowcount
    added = run(
        c,
        """INSERT INTO threat_indicators(kind,value,feed,label) SELECT s.kind,s.value,:f,s.label
        FROM threat_stage s WHERE NOT EXISTS (SELECT 1 FROM threat_indicators t
        WHERE t.kind=s.kind AND t.value=s.value AND t.feed=:f)""",
        f=feed_id,
    ).rowcount
    run(c, "DROP TABLE IF EXISTS threat_stage")
    return sum(kinds.values()), kinds, max(added, 0), max(removed, 0)


def _note(c, feed_id, now, **values):
    """Write one list's row in threat_sources."""
    if not run(c, "SELECT 1 FROM threat_sources WHERE feed=:f", f=feed_id).first():
        run(c, "INSERT INTO threat_sources(feed) VALUES(:f)", f=feed_id)
    values["tried"] = now
    sets = ",".join(f"{k}=:{k}" for k in values)
    run(c, f"UPDATE threat_sources SET {sets} WHERE feed=:f", f=feed_id, **values)


def forget(c, feed_id):
    run(c, "DELETE FROM threat_indicators WHERE feed=:f", f=feed_id)
    run(c, "DELETE FROM threat_sources WHERE feed=:f", f=feed_id)


def _plan(c, now):
    """(lists to download now, lists whose entries must go)."""
    s, _ = state(c)
    use = active(s, keys(c))
    rows = sources(c)
    forced = s.get("requested", 0) != s.get("handled", 0)
    todo = []
    for fid in FEEDS:
        if fid not in use:
            continue
        row = rows.get(fid)
        if (
            not row
            # "Refresh now" still leaves a list alone that was read within the hour.
            or (forced and now - row["fetched"] >= RETRY)
            or (
                now - row["fetched"] >= interval(FEEDS[fid])
                and now - row["tried"] >= RETRY
            )
        ):
            todo.append(fid)
    return todo, sorted(set(rows) - use)


def _vt_due(c, now):
    s, _ = state(c)
    return bool(
        s.get("vt")
        and vt_budget()
        and now - s.get("vt_at", 0) >= refresh_hours() * 3600
        and vt_key(c)
    )


def due(c, now=None):
    if not enabled():
        return False
    now = now or db.now()
    s, _ = state(c)
    if s.get("running") and now - s.get("started", 0) < 3600:
        return False
    if s.get("requested", 0) != s.get("handled", 0):
        return True
    todo, gone = _plan(c, now)
    return bool(todo or gone) or _vt_due(c, now)


def claim(now=None):
    """Take the refresh for this process. Returns what to do, or None."""
    now = now or db.now()
    with db.engine.begin() as c:
        if not due(c, now):
            return None
        todo, gone = _plan(c, now)
        work = {"feeds": todo, "gone": gone, "vt": _vt_due(c, now)}
        s, version = state(c)
        if s.get("requested", 0) != s.get("handled", 0):
            work["vt"] = bool(s.get("vt") and vt_budget() and vt_key(c))
        s.update(running=True, started=now, handled=s.get("requested", 0))
        text = json.dumps(s, separators=(",", ":"))
        if version:
            if not run(
                c,
                "UPDATE threat_intel SET body=:b,fetched=:f WHERE name=:n AND fetched=:v",
                n=STATE,
                b=text,
                f=max(now, version + 1),
                v=version,
            ).rowcount:
                return None
        else:
            _put(c, STATE, s, now)
        return work


class _Kept(ValueError):
    """The download is not taken over and the old entries stay."""


def refresh_feed(client, feed: Feed, key=""):
    """Download and store one list. Returns its error text, or None."""
    now = db.now()
    known = None
    if feed.parser == "misp":
        with db.engine.connect() as c:
            old = sources(c).get(feed.id)
        known = old["digest"] if old and not old["error"] else None
    try:
        try:
            parts = download(client, feed, key, known)
        except _Same:
            with db.engine.begin() as c:
                _note(c, feed.id, now, fetched=now)
            return None
        digest = getattr(parts, "digest", None)
        if not digest:
            digest = hashlib.sha256()
            for part in parts:
                digest.update(part.encode("utf-8", "replace"))
                digest.update(b"\0")
            digest = digest.hexdigest()
        with db.engine.begin() as c:
            old = sources(c).get(feed.id)
            if old and old["digest"] == digest and not old["error"]:
                _note(c, feed.id, now, fetched=now)
                return None
            items = parse(feed, parts)
            first = next(items, None)
            if (
                first is None
                and old
                and old["items"]
                and now - old["fetched"] < KEEP_EMPTY
            ):
                raise _Kept(
                    "The list came back empty. The last good copy is kept for 7 days."
                )
            count, kinds, added, removed = store(
                c, feed.id, chain([first], items) if first is not None else []
            )
            if (
                old
                and old["items"] >= 1000
                and count < old["items"] // 5
                and now - old["fetched"] < KEEP_EMPTY
            ):
                # Raising undoes the change: a list that lost four fifths of its
                # entries overnight is more often a broken download than the truth.
                raise _Kept(
                    f"The list shrank from {old['items']} to {count} entries. "
                    "The last good copy is kept for 7 days."
                )
            values = {
                "fetched": now,
                "digest": digest,
                "items": count,
                "kinds": json.dumps(kinds, separators=(",", ":")),
                "error": None,
            }
            if added or removed or not old:
                values["changed"] = now
                _bump(c)
            _note(c, feed.id, now, **values)
        return None
    except (
        httpx.HTTPError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        csv.Error,
        zipfile.BadZipFile,
    ) as exc:
        error = str(exc) if isinstance(exc, _Kept) else _error(feed, exc)
        with db.engine.begin() as c:
            _note(c, feed.id, now, error=error)
        return error


def refresh(transport=None, sleep=time.sleep, work=None):
    """Download every list that is due, then VirusTotal lookups when turned on."""
    with db.engine.connect() as c:
        s, _ = state(c)
        have = keys(c)
        vkey = vt_key(c)
        if work is None:
            work = {
                "feeds": sorted(active(s, have)),
                "gone": [],
                "vt": bool(s.get("vt")),
            }
    errors = {}
    looked = None
    if work["gone"]:
        with db.engine.begin() as c:
            for fid in work["gone"]:
                forget(c, fid)
            _bump(c)
    with _client(transport) as client:
        for fid in work["feeds"]:
            feed = FEEDS[fid]
            error = refresh_feed(client, feed, have.get(feed.needs, ""))
            if error:
                errors[fid] = error
        if work["vt"] and vkey and vt_budget():
            try:
                looked = virustotal(client, vkey, sleep=sleep)
            except (httpx.HTTPError, ValueError) as exc:
                errors["virustotal"] = (
                    f"www.virustotal.com: HTTP {exc.response.status_code}"
                    if isinstance(exc, httpx.HTTPStatusError)
                    else f"www.virustotal.com: {type(exc).__name__}"
                )
    with db.engine.begin() as c:
        now = db.now()
        # Entries of a list that could not be read for a month are too old to trust.
        for fid, row in sources(c).items():
            if row["error"] and row["items"] and now - row["fetched"] > EXPIRE:
                run(c, "DELETE FROM threat_indicators WHERE feed=:f", f=fid)
                _note(c, fid, row["tried"], items=0, kinds="{}", digest="", changed=now)
                _bump(c)
        s, _ = state(c)
        s.update(running=False, finished=now)
        s.pop("errors", None)
        s.pop("counts", None)
        if work["vt"]:
            s["vt_at"] = now
            s["vt_error"] = errors.get("virustotal")
            if looked is not None:
                s["vt_lookups"] = looked
        if "refresh" in s:
            del s["refresh"]
        _put(c, STATE, s)
    return {**s, "errors": errors}


def run_due(transport=None, sleep=time.sleep):
    work = claim()
    if work is None:
        return None
    try:
        return refresh(transport, sleep, work)
    except Exception:
        with db.engine.begin() as c:
            s, _ = state(c)
            s.update(
                running=False,
                finished=db.now(),
                refresh="Refresh failed. See the worker log.",
            )
            _put(c, STATE, s)
        raise


async def worker():
    while True:
        try:
            await asyncio.to_thread(run_due)
        except Exception:
            log.exception("Threat feed refresh failed.")
        try:
            import flare  # it reads this module

            await asyncio.to_thread(flare.run_due)
        except Exception:
            log.exception("The list of Stratum Flare could not be made.")
        try:
            import flare_meraki  # it reads flare.py

            await asyncio.to_thread(flare_meraki.run_due)
        except Exception:
            log.exception("Stratum Flare's rules on Meraki could not be renewed.")
        try:
            import flare_guard  # it reads flare.py

            await asyncio.to_thread(flare_guard.run_due)
        except Exception:
            log.exception("Whether firewalls still use Stratum Flare was not checked.")
        try:
            import meraki_access  # it reads flare_meraki's keys

            await asyncio.to_thread(meraki_access.run_due)
        except Exception:
            log.exception("Stratum's own Meraki API keys could not be renewed.")
        try:
            import firewall_feeds  # it reads this module

            await asyncio.to_thread(firewall_feeds.run_due)
        except Exception:
            log.exception("The threat lists for firewalls could not be made.")
        await asyncio.sleep(60)


# ---- VirusTotal (optional lookups) -------------------------------------------------


def _vt_candidates(c, cache, limit):
    """The most-reached public destinations and domains of the last day, all tenants,
    that are not on a list already and were not looked up in the last week."""
    since = db.now() - 86400
    fresh = db.now() - 7 * 86400

    def new(value):
        hit = cache.get(value)
        return not (hit and hit[3] >= fresh)

    out = []
    ips = [
        ip
        for r in run(
            c,
            """SELECT dst,SUM(hits) AS n FROM firewall_flows WHERE bucket>=:s AND action='allow'
            GROUP BY dst ORDER BY SUM(hits) DESC LIMIT 400""",
            s=since,
        )
        if (ip := _public_ip(r.dst)) and new(ip)
    ]
    listed = match_ips(c, ips, vt=False)
    out += [("ip", ip) for ip in ips if ip not in listed][: limit // 2]
    names = [
        d
        for r in run(
            c,
            """SELECT name,SUM(hits) AS n FROM firewall_dns WHERE bucket>=:s AND blocked=0
            GROUP BY name ORDER BY SUM(hits) DESC LIMIT 400""",
            s=since,
        )
        if (d := _domain(r.name)) and new(d)
    ]
    listed = match_domains(c, names, vt=False)
    out += [("domain", d) for d in names if d not in listed]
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
        _bump(c)
    return done


# ---- Lookups ------------------------------------------------------------------------


class _Ranges:
    """Networks per list and IP version, sorted. One list's ranges do not overlap, so
    one bisect per list finds the only range that can hold an address."""

    def __init__(self, rows):
        nets: dict[tuple, list] = {}
        for fid, cidr, label in rows:
            try:
                net = ipaddress.ip_network(cidr)
            except ValueError:
                continue
            nets.setdefault((fid, net.version), []).append(
                (
                    int(net.network_address),
                    int(net.broadcast_address),
                    (fid, label or ""),
                )
            )
        self.nets = {}
        self.size = 0
        for key, found in nets.items():
            found.sort()
            self.nets[key] = ([r[0] for r in found], found)
            self.size += len(found)

    def find(self, ip):
        out = []
        n = int(ip)
        for (_, version), (starts, rows) in self.nets.items():
            if version != ip.version:
                continue
            last = bisect_right(starts, n) - 1
            # Lists rarely overlap, but a wider range may start just before a narrow one.
            for i in range(last, max(last - 3, -1), -1):
                if rows[i][0] <= n <= rows[i][1]:
                    if rows[i][2] not in out:
                        out.append(rows[i][2])
                    break
        return out


def _parents(name):
    """The name and each parent domain, never a bare ending such as com or co.uk."""
    parts = name.split(".")
    out = []
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if i and threat_sources.registry(candidate):
            continue
        out.append(candidate)
    return out


class _Allow:
    def __init__(self, body):
        self.domains = {threat_sources.tidy(d) for d in body.get("domains") or [] if d}
        self.nets = []
        for value in body.get("ips") or []:
            try:
                self.nets.append(ipaddress.ip_network(str(value).strip(), strict=False))
            except ValueError:
                continue

    def domain(self, name):
        if threat_sources.shared(name):
            return True
        if not self.domains:
            return False
        parts = name.split(".")
        return any(".".join(parts[i:]) in self.domains for i in range(len(parts)))

    def ip(self, ip):
        return any(ip.version == n.version and ip in n for n in self.nets)


class _Matcher:
    """What Store and Index share: turning values into candidates and back."""

    vt: dict = {}  # noqa: RUF012 - read only here, set per instance
    allow = _Allow({})
    size = 0

    def _vt(self, value):
        hit = self.vt.get(value)
        if hit and hit[0] >= vt_minimum():
            return [("virustotal", f"{hit[0]} of {hit[2]} engines")]
        return []

    def _exact(self, kind, values):  # {value: hits}
        raise NotImplementedError

    def _ranges(self, ip):
        return []

    def ips(self, values, vt=True):
        """``{address as given: hits}`` for the listed ones."""
        parsed = {}
        for value in set(values):
            try:
                ip = ipaddress.ip_address(str(value).strip())
            except ValueError:
                continue
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            if ip.is_global and not self.allow.ip(ip):
                parsed[value] = ip
        exact = self._exact("ip", {str(ip) for ip in parsed.values()})
        out = {}
        for value, ip in parsed.items():
            hits = list(exact.get(str(ip), []))
            for hit in self._ranges(ip):
                if hit not in hits:
                    hits.append(hit)
            if vt:
                hits += self._vt(str(ip))
            if hits:
                out[value] = hits
        return out

    def domains(self, values, vt=True):
        """``{name as given: hits}``: its own lists and those of its parent domains."""
        wanted = {}
        for value in set(values):
            name = threat_sources.tidy(value)
            if name and not self.allow.domain(name):
                wanted[value] = (name, _parents(name))
        exact = self._exact(
            "domain", {p for _, parents in wanted.values() for p in parents}
        )
        if exact:
            # A list that names a whole well-known site is wrong about it far more
            # often than right. A longer name under that site is another matter.
            for known in self._exact(threat_sources.GOOD, set(exact)):
                exact.pop(known, None)
        out = {}
        for value, (name, parents) in wanted.items():
            hits = []
            for parent in parents:
                for hit in exact.get(parent, []):
                    if hit not in hits:
                        hits.append(hit)
            if vt:
                hits += self._vt(name)
            if hits:
                out[value] = hits
        return out

    def urls(self, values):
        """``{web address as given: hits}``: the exact page, and the lists of its site."""
        wanted = {v: threat_sources.web_address(v) for v in set(values)}
        exact = self._exact("url", {u for u in wanted.values() if u})
        hosts = {v: _host(v if "://" in str(v) else f"http://{v}") for v in wanted}
        sites = self.domains({h for h in hosts.values() if h and not _public_ip(h)})
        addresses = self.ips({h for h in hosts.values() if h and _public_ip(h)})
        out = {}
        for value, url in wanted.items():
            hits = list(exact.get(url, [])) if url else []
            for hit in sites.get(hosts[value], []) + addresses.get(hosts[value], []):
                if hit not in hits:
                    hits.append(hit)
            if hits:
                out[value] = hits
        return out

    def hashes(self, kind, values):
        """``{hash as given: hits}`` for sha256, sha1, md5, cert or ja3."""
        wanted = {v: str(v).strip().lower().replace(":", "") for v in set(values)}
        exact = self._exact(kind, set(wanted.values()))
        return {v: exact[h] for v, h in wanted.items() if h in exact}

    def ip(self, value, vt=True):
        return self.ips([value], vt).get(value, [])

    def domain(self, name, vt=True):
        return self.domains([name], vt).get(name, [])


class Index(_Matcher):
    """Lists held in memory: ``{feed: [{"ip"|"cidr"|"domain"|...: value, "label": x}]}``.
    For tests and small sets. The real lists are read through ``Store``."""

    def __init__(self, feeds, vt=None, allow=None):
        self.table: dict[tuple, list] = {}
        nets = []
        for fid, items in feeds.items():
            for item in items:
                hit = (fid, item.get("label") or "")
                for kind in (*threat_sources.KINDS, threat_sources.GOOD):
                    if kind not in item:
                        continue
                    if kind == "cidr":
                        nets.append((fid, item[kind], hit[1]))
                    else:
                        self.table.setdefault((kind, item[kind]), []).append(hit)
        self.ranges = _Ranges(nets)
        self.vt = vt or {}
        self.allow = _Allow(allow or {})
        self.size = len(self.table) + self.ranges.size

    def _exact(self, kind, values):
        return {v: self.table[kind, v] for v in values if (kind, v) in self.table}

    def _ranges(self, ip):
        return self.ranges.find(ip)


_shape: dict = {"key": None, "value": None}


def _guard(feed_id):
    """True for a list of well-known sites, which holds no indicators."""
    return feed_id in FEEDS and FEEDS[feed_id].category == threat_sources.GUARD


def _load_shape(c):
    """What matching needs besides the table, rebuilt only when the revision moved."""
    rev = revision(c)
    key = (id(db.engine), rev, enabled())
    if _shape["key"] == key and _shape["value"] is not None:
        return _shape["value"]
    s, _ = state(c)
    use = active(s, keys(c)) if enabled() else set()
    rows = sources(c)
    nets = [
        (r.feed, r.value, r.label)
        for r in run(
            c, "SELECT feed,value,label FROM threat_indicators WHERE kind='cidr'"
        )
        if r.feed in use
    ]
    vt, _ = _get(c, VT_CACHE)
    _single["on"] = bool(s.get("single"))
    value = {
        "rev": rev,
        "use": use,
        "ranges": _Ranges(nets),
        "vt": vt or {},
        "allow": _Allow(allowlist(c)),
        "memo": {},
        "size": sum(
            row["items"] for fid, row in rows.items() if fid in use and not _guard(fid)
        ),
    }
    _shape.update(key=key, value=value)
    return value


class Store(_Matcher):
    """The lists in the database, read through one connection."""

    def __init__(self, c, shape, extra=None):
        self.c = c
        self.extra = extra or {}  # {address: hits} of Stratum Flare
        self.use = shape["use"]
        self.ranges = shape["ranges"]
        self.vt = shape["vt"]
        self.allow = shape["allow"]
        self.size = shape["size"]
        self.memo = shape["memo"]

    def _exact(self, kind, values):
        out: dict[str, list] = {}
        if not self.use:
            return out
        for among, params in _among(self.c, "value", sorted(values)):
            for r in run(
                self.c,
                f"SELECT value,feed,label FROM threat_indicators WHERE kind=:k AND {among}",
                k=kind,
                **params,
            ):
                if r.feed in self.use:
                    out.setdefault(r.value, []).append((r.feed, r.label))
        return out

    def _ranges(self, ip):
        return self.ranges.find(ip)

    def _known(self, what, values, vt, find):
        """The answers of ``find``, kept until a list changes: a network talks to the
        same addresses and names all day, and most of them are on no list."""
        memo = self.memo.setdefault((what, vt), {})
        new, out = [], {}
        for v in set(values):
            hits = memo.get(v)
            if hits is None:
                new.append(v)
            elif hits:
                out[v] = list(hits)
        if not new:
            return out
        found = find(new, vt)
        if len(memo) + len(new) > REMEMBER:
            # A new one: another thread may still be reading the old one.
            memo = self.memo[what, vt] = {}
        for v in new[:REMEMBER]:
            memo[v] = found.get(v, ())
        return out | {v: list(hits) for v, hits in found.items()}

    def ips(self, values, vt=True):
        values = set(values)
        out = self._known("ip", values, vt, super().ips)
        for v in values & self.extra.keys():
            if not self.allow.ip(ipaddress.ip_address(v)):
                out[v] = [*out.get(v, []), *self.extra[v]]
        return out

    def domains(self, values, vt=True):
        return self._known("domain", values, vt, super().domains)


def load(c, extra=None) -> Store:
    """Lookups over every list in use. Cheap to call: one small query."""
    return Store(c, _load_shape(c), extra)


def _flare(c, tenant):
    """(what Stratum Flare lists, whom to tell). A site without the plugin is told nothing
    of it, and one with it only what its own number of days keeps."""
    import flare  # it reads this module
    import flare_known

    since = {
        site: db.now() - days * flare.DAY
        for (_, site), (_, days) in flare_known.choices(c, tenant).items()
    }
    last = flare.latest(c) if since else {}

    def told(site, address):
        return site in since and last.get(address, since[site]) >= since[site]

    return (flare.hits(c) if since else {}), told


def match_ips(c, addresses, vt=True):
    return load(c).ips(addresses, vt) if enabled() else {}


def match_domains(c, names, vt=True):
    return load(c).domains(names, vt) if enabled() else {}


def match_urls(c, urls):
    return load(c).urls(urls) if enabled() else {}


def match_hashes(c, kind, values):
    if kind not in ("sha256", "sha1", "md5", "cert", "ja3"):
        raise ValueError("kind is sha256, sha1, md5, cert or ja3")
    return load(c).hashes(kind, values) if enabled() else {}


def describe(hits):
    """Hits as shown on a finding, strongest first."""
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
                    "proof": threat_sources.ALONE,
                }
            )
            continue
        feed = FEEDS.get(fid) or FLARE.get(fid)
        if not feed:
            continue
        out.append(
            {
                "feed": fid,
                "name": feed.name,
                "category": feed.category,
                "severity": feed.severity,
                "label": label,
                "proof": proof(fid),
            }
        )
    # The strongest first. Among equals, the list that proves most.
    out.sort(key=lambda h: (-SEVERITY[h["severity"]], _PROOF[h["proof"]]))
    return out


_PROOF = {threat_sources.ALONE: 0, threat_sources.SECOND: 1, threat_sources.CONTEXT: 2}


# Raise when ``alerting`` changes its mind about the same hits, so that findings kept
# in a table (dns_lookups.py) are graded again after the upgrade.
RULES = 2
# Set from the saved settings whenever the lists are loaded (``_load_shape``): True when
# an administrator wants a finding for one wide list too, as before 2027-01.
_single = {"on": False}


def proof(fid) -> str:
    """How much a match on this list proves: threat_sources.ALONE, SECOND or CONTEXT."""
    if fid == "virustotal":
        return threat_sources.ALONE
    feed = FEEDS.get(fid) or FLARE.get(fid)
    if not feed:
        return threat_sources.CONTEXT
    found = threat_sources.proof(feed)
    if found == threat_sources.SECOND and _single["on"]:
        return threat_sources.ALONE
    return found


def alerting(hits, inbound=False):
    """True when ``hits`` are enough for a finding: a list whose entries somebody
    checked, VirusTotal, or two wide collections of different publishers. Lists of
    attackers and scanners never are.

    ``inbound`` is for a connection from the listed address to a device here: the
    internet tries every open port, so only a checked list counts."""
    wide = set()
    for fid, _ in hits:
        found = proof(fid)
        if found == threat_sources.ALONE:
            return True
        if found == threat_sources.SECOND:
            wide.add(threat_sources.family(fid))
    return len(wide) >= 2 and not inbound


def lookup(c, query, tenant=""):
    """One address, name, web address or hash typed by a person: is it listed?"""
    text = str(query or "").strip().strip("\"'<>[]()")
    text = text.replace("[.]", ".").replace("hxxp", "http")
    if not text or len(text) > 600:
        raise HTTPException(
            422, "Enter an address, a domain, a web address or a file hash"
        )
    index = load(c, _flare(c, tenant)[0] if tenant else None)
    kind, hits, note = "", [], ""
    plain = (
        text.lower().replace(":", "")
        if re.fullmatch(r"[0-9A-Fa-f:]{32,95}", text)
        else ""
    )
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    if ip is not None:
        kind = "address"
        if not ip.is_global:
            note = "This is a private or reserved address. Lists only hold public addresses."
        elif index.allow.ip(ip):
            note = "This address is on your allowlist, so it never matches."
        else:
            hits = index.ip(text)
    elif plain and len(plain) in (32, 40, 64):
        kind = "hash"
        for name in {32: ("md5", "ja3"), 40: ("sha1", "cert"), 64: ("sha256",)}[
            len(plain)
        ]:
            hits += index.hashes(name, [plain]).get(plain, [])
    elif "/" in text or text.lower().startswith(("http://", "https://")):
        kind = "web address"
        hits = index.urls([text]).get(text, [])
        host = _host(text if "://" in text else f"http://{text}") or ""
        if threat_sources.shared(host):
            note = "The site belongs to a large provider, so only this exact page can match, not the site."
    else:
        kind = "domain"
        name = threat_sources.tidy(text)
        if not threat_sources._DOMAIN.match(name):
            raise HTTPException(
                422, "Enter an address, a domain, a web address or a file hash"
            )
        if threat_sources.shared(name):
            note = "This name belongs to a large provider. Lists name such providers by mistake, so it never matches."
        elif index.allow.domain(name):
            note = "This name is on your allowlist, so it never matches."
        else:
            hits = index.domain(name)
    return {
        "query": text,
        "kind": kind,
        "listed": bool(hits),
        "lists": describe(hits),
        # Whether a client that goes there gets a finding, or the match is only noted.
        "finding": alerting(hits) if kind in ("address", "domain") else None,
        "note": note,
        "indicators": index.size,
    }


# ---- Matching what Stratum sees -------------------------------------------------------


def _among(c, column, values):
    """``(condition, parameters)`` pairs that together find ``column`` in ``values``.

    PostgreSQL takes all values as one array, so a table is read once. SQLite limits
    the number of parameters and gets them in parts."""
    values = list(values)
    if not values:
        return
    if c.dialect.name == "postgresql":
        yield f"{column}=ANY(:among)", {"among": values}
        return
    for i in range(0, len(values), CHUNK):
        chunk = values[i : i + CHUNK]
        marks = ",".join(f":a{n}" for n in range(len(chunk)))
        yield f"{column} IN ({marks})", {f"a{n}": v for n, v in enumerate(chunk)}


_PROTO = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}


def _netflow(c, index, params, have):
    """NetFlow and sFlow conversations with a listed address on one side.

    A conversation seen in both directions was answered, so it counts as allowed.
    One that only ever went out got no answer: it counts as blocked.
    """
    where = """e.tenant=:tenant AND (:scope='' OR e.site=:scope) AND (:site='' OR e.site=:site)
        AND u.step=3600 AND u.bucket>=:since AND u.echo=0 AND u.client<>''"""
    seen = {
        v
        for r in run(
            c,
            f"""SELECT DISTINCT u.client,u.server FROM flow_usage u
            JOIN flow_exporters e ON e.id=u.exporter WHERE {where}""",
            **params,
        )
        for v in (r.client, r.server)
    }
    listed = index.ips(seen)
    if not listed:
        return []
    out: dict[tuple, dict] = {}
    for column in ("client", "server"):
        for among, values in _among(c, f"u.{column}", listed):
            for r in run(
                c,
                f"""SELECT e.site AS site,u.client,u.server,u.proto,u.port,u.up,SUM(u.flows) AS hits,
                SUM(u.bytes) AS bytes,MAX(u.bucket) AS last FROM flow_usage u
                JOIN flow_exporters e ON e.id=u.exporter WHERE {where} AND {among}
                GROUP BY e.site,u.client,u.server,u.proto,u.port,u.up""",
                **params,
                **values,
            ).mappings():
                external = r[column]
                internal = r["server" if column == "client" else "client"]
                if _public_ip(internal) or (r["site"], internal, external) in have:
                    continue
                # The internal side began it when it is the client.
                direction = "out" if column == "server" else "in"
                key = (r["site"], internal, external, r["proto"], r["port"])
                row = out.setdefault(
                    key,
                    {
                        "site": r["site"],
                        "src": internal if direction == "out" else external,
                        "dst": external if direction == "out" else internal,
                        "proto": _PROTO.get(r["proto"], str(r["proto"])),
                        "dport": r["port"],
                        "hits": 0,
                        "bytes": 0,
                        "last": 0,
                        "internal": internal,
                        "external": external,
                        "direction": direction,
                        "hits_list": listed[external],
                        "source": "netflow",
                        "ways": set(),
                    },
                )
                row["hits"] += r["hits"] or 0
                row["bytes"] += r["bytes"] or 0
                row["last"] = max(row["last"], r["last"] or 0)
                row["ways"].add(r["up"])
    rows = []
    for row in out.values():
        answered = len(row.pop("ways")) == 2
        if row["direction"] == "in" and not answered:
            continue  # Somebody knocked and nothing answered: the Internet's background.
        row["action"] = "allow" if answered else "block"
        rows.append(row)
    return rows


def scan(c, user, site="", window=WINDOW, context=False, agent=True):
    """Traffic and DNS lookups in scope that touch a listed address or domain.

    Returns {"flows": [...], "dns": [...]}. Each flow has the internal and external
    address, direction, action, hits, bytes, first port, last bucket and the hits.
    Rows whose lists are not enough for a finding (``alerting``) are left out unless
    ``context`` is set.
    ``agent=False`` leaves out the lookups the Windows DNS agent reported.
    """
    if not enabled():
        return {"flows": [], "dns": []}
    extra, told = _flare(c, scope(user)["tenant"])
    index = load(c, extra)
    if not index.size and not index.vt and not extra:
        return {"flows": [], "dns": []}
    keep = (lambda hits: True) if context else alerting
    keep_in = keep if context else (lambda hits: alerting(hits, inbound=True))

    def kept(f):
        return (keep_in if f["direction"] == "in" else keep)(f["hits_list"])

    since = db.now() - window
    params = {"site": site or "", "since": since, **scope(user)}
    where = "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site) AND bucket>=:since"
    listed_dst = {
        k: v
        for k, v in index.ips(
            r.dst
            for r in run(
                c, f"SELECT DISTINCT dst FROM firewall_flows WHERE {where}", **params
            )
        ).items()
        if keep(v)
    }
    listed_src = {
        k: v
        for k, v in index.ips(
            r.src
            for r in run(
                c,
                f"SELECT DISTINCT src FROM firewall_flows WHERE {where} AND action='allow'",
                **params,
            )
        ).items()
        if keep_in(v)
    }
    flows = []
    for among, values in _among(c, "dst", listed_dst):
        for r in run(
            c,
            f"""SELECT site,src,dst,action,proto,MIN(dport) AS dport,SUM(hits) AS hits,
            SUM(bytes) AS bytes,MAX(bucket) AS last,MIN(bucket) AS first FROM firewall_flows
            WHERE {where} AND {among} GROUP BY site,src,dst,action,proto""",
            **params,
            **values,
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
                    source="firewall",
                )
            )
    for among, values in _among(c, "src", listed_src):
        for r in run(
            c,
            f"""SELECT site,src,dst,action,proto,MIN(dport) AS dport,SUM(hits) AS hits,
            SUM(bytes) AS bytes,MAX(bucket) AS last,MIN(bucket) AS first FROM firewall_flows
            WHERE {where} AND action='allow' AND {among} GROUP BY site,src,dst,action,proto""",
            **params,
            **values,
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
                    source="firewall",
                )
            )
    have = {(f["site"], f["internal"], f["external"]) for f in flows}
    flows += [f for f in _netflow(c, index, params, have) if kept(f)]
    for f in flows:
        f["hits_list"] = _for_site(f["hits_list"], f["site"], f["external"], told)
    flows = [f for f in flows if f["hits_list"] and kept(f)]
    listed_names = {
        k: v
        for k, v in index.domains(
            r.name
            for r in run(
                c, f"SELECT DISTINCT name FROM firewall_dns WHERE {where}", **params
            )
        ).items()
        if keep(v)
    }
    dns = []
    for among, values in _among(c, "name", listed_names):
        for r in run(
            c,
            f"""SELECT site,client,name,blocked,SUM(hits) AS hits,MAX(bucket) AS last,
            MIN(bucket) AS first FROM firewall_dns WHERE {where} AND {among} GROUP BY site,client,name,blocked""",
            **params,
            **values,
        ).mappings():
            dns.append(
                dict(
                    r,
                    internal=r["client"],
                    hits_list=listed_names[r["name"]],
                    source="firewall",
                )
            )
    if agent:
        dns += [q for q in _agent_dns(c, user, site, window) if keep(q["hits_list"])]
    return {"flows": flows, "dns": dns}


def _for_site(hits, site, address, told):
    """The hits without Stratum Flare's, where the site is not told of this address."""
    return hits if told(site, address) else [h for h in hits if h[0] not in FLARE]


def incident_events(c, tenant, since, until):
    """Findings for incidents.py: one per client and listed address or name whose
    last sighting is between ``since`` and ``until`` (epoch seconds), at every site
    of the tenant. Read-only. Lists that only add context raise nothing here, and
    the Windows DNS agent's lookups are left to dns_lookups, which reports them itself.

    Matches are not stored: the traffic since ``since`` is compared again, so the
    cost grows with that interval. Ask for the time since the last run, not a week.
    """
    if not enabled():
        return []
    window = min(WINDOW, max(3600, db.now() - int(since)))
    found = scan(c, {"tenant": tenant, "scope": ""}, "", window, agent=False)
    merged: dict[str, dict] = {}
    for row in found["flows"] + found["dns"]:
        if row.get("direction") == "out" and all(f in FLARE for f, _ in row["hits_list"]):  # fmt: skip
            continue  # flare_watch.py reports these, scanners too and by device
        name = row.get("name")
        target = name or row["external"]
        key = f"{row['site']}|{row['internal']}|{target}"
        lists = describe(row["hits_list"])
        last = int(row["last"] or 0)
        first = int(row.get("first") or last)
        blocked = bool(row.get("blocked")) if name else row.get("action") != "allow"
        if name:
            title = "Looked up a known bad name" + (" (blocked)" if blocked else "")
        elif row.get("direction") == "in":
            title = "A known bad address connected in"
        elif blocked:
            title = "Tried to reach a known bad address (blocked)"
        else:
            title = "Connected to a known bad address"
        event = merged.get(key)
        if event is None:
            merged[key] = {
                "site": row["site"],
                "key": key,
                "at": first,
                "last": last,
                "severity": _strongest(lists),
                "title": title,
                "text": f"{target}: "
                + "; ".join(
                    f"{h['category']} ({h['name']}{', ' + h['label'] if h['label'] else ''})"
                    for h in lists[:3]
                ),
                "ip": row["internal"],
                "mac": row.get("mac"),
                "page": "threatintel",
                "_blocked": blocked,
            }
            continue
        event["at"], event["last"] = min(event["at"], first), max(event["last"], last)
        if event["_blocked"] and not blocked:  # an allowed one tells more
            event.update(title=title, _blocked=False)
    out = []
    for event in merged.values():
        del event["_blocked"]
        if int(since) <= event["last"] <= int(until):
            out.append(event)
    return sorted(out, key=lambda e: (e["last"], e["key"]))


def _agent_dns(c, user, site, window):
    """Listed lookups reported by the Windows DNS agent (dns_lookups.py matches them
    itself with match_domains, and leaves out DNS servers and expected findings)."""
    try:
        import dns_lookups
    except ImportError:
        return []
    try:
        with c.begin_nested():  # a failed query must not end the caller's transaction
            rows = dns_lookups.flagged(c, user, site, window)
    except Exception:
        log.exception("Listed DNS lookups could not be read.")
        return []
    out = []
    for r in rows:
        hits = [tuple(h) for h in r.get("hits_list") or []]
        if not hits or not r.get("client"):
            continue
        out.append(
            {
                "site": r.get("site") or "",
                "client": r["client"],
                "mac": r.get("mac"),
                "name": r.get("name") or "",
                "blocked": int(bool(r.get("blocked"))),
                "hits": int(r.get("hits") or 0),
                "last": int(r.get("last") or 0),
                "internal": r["client"],
                "hits_list": hits,
                "source": "dns",
            }
        )
    return out


def _strongest(lists):
    return lists[0]["severity"] if lists else "low"


def _compared(c, params):
    """When each source last gave addresses or names to compare, None for never."""
    where = "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site) AND bucket>=:since"
    out = {}
    for key, table in (
        ("traffic", "firewall_flows"),
        ("dns", "firewall_dns"),
        ("agent", "dns_lookups"),
    ):
        out[key] = run(
            c, f"SELECT MAX(bucket) FROM {table} WHERE {where}", **params
        ).scalar()
    return out


def seen(user, site="", window=WINDOW):
    """Everything in scope that touched a list, for the Threat intelligence page."""
    since = db.now() - window
    with db.engine.connect() as c:
        if not enabled():
            return {"enabled": False, "matches": [], "window": window}
        found = scan(c, user, site, window, context=True)
        params = {"site": site or "", "since": since, **scope(user)}
        extra, told = _flare(c, params["tenant"])
        index = load(c, extra)
        where = (
            "tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)"
        )
        compared = _compared(c, params)
        groups: dict[tuple, dict] = {}

        def add(kind, site_, who, what, hits, count, last, blocked=0, port="", via=""):
            # Who used Stratum itself (no site) concerns every site.
            hits = _for_site(hits, site_, what, told) if site_ else hits
            lists = describe(hits)
            if not lists:
                return
            item = groups.setdefault(
                (kind, site_, who, what),
                {
                    "kind": kind,
                    "site": site_,
                    "who": who,
                    "indicator": what,
                    "lists": lists,
                    "category": lists[0]["category"],
                    "severity": _strongest(lists),
                    # Enough for a finding, or only noted here. Sign-ins and our own
                    # addresses are judged as strictly as a connection from outside.
                    "finding": alerting(
                        hits, inbound=kind not in ("outbound", "lookup")
                    ),
                    "hits": 0,
                    "blocked": 0,
                    "last": 0,
                    "port": port,
                    "via": via,
                },
            )
            item["hits"] += count or 0
            item["blocked"] += blocked or 0
            item["last"] = max(item["last"], last or 0)

        for f in found["flows"]:
            port = f"{f['proto']}/{f['dport']}" if f.get("dport") else ""
            blocked = f["hits"] if f.get("action") == "block" else 0
            add(
                "inbound" if f["direction"] == "in" else "outbound",
                f["site"],
                f["internal"],
                f["external"],
                f["hits_list"],
                f["hits"],
                f["last"],
                blocked,
                port,
                f.get("source", ""),
            )
        for q in found["dns"]:
            add(
                "lookup",
                q["site"],
                q["internal"] or "",
                q["name"],
                q["hits_list"],
                q["hits"],
                q["last"],
                q["hits"] if q["blocked"] else 0,
                via=q.get("source", ""),
            )
        rows = run(
            c,
            f"""SELECT site,username,public_ip,COUNT(*) AS n,MAX(seen) AS last FROM vpn_sessions
            WHERE {where} AND seen>=:since AND public_ip<>'' GROUP BY site,username,public_ip""",
            **params,
        ).all()
        listed = index.ips(r.public_ip for r in rows)
        for r in rows:
            if r.public_ip in listed:
                add(
                    "vpn",
                    r.site,
                    r.username or "Unknown user",
                    r.public_ip,
                    listed[r.public_ip],
                    r.n,
                    r.last,
                )
        rows = run(
            c,
            """SELECT d.site AS site,d.name AS name,w.name AS link,w.public_ip,w.ip,w.last_seen
            FROM wan_links w JOIN devices d ON d.id=w.device
            WHERE d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)""",
            **{k: v for k, v in params.items() if k != "since"},
        ).all()
        own = {
            r: (_public_ip(r.public_ip or "") or _public_ip(r.ip or "")) for r in rows
        }
        listed = index.ips(v for v in own.values() if v)
        for r, address in own.items():
            if address in listed:
                add(
                    "own",
                    r.site,
                    f"{r.name} {r.link}".strip(),
                    address,
                    listed[address],
                    1,
                    r.last_seen,
                )
        if user.get("role") == "admin" and not params["scope"] and not site:
            rows = run(
                c,
                """SELECT actor,ip,COUNT(*) AS n,MAX(stamp) AS last FROM audit
                WHERE tenant=:tenant AND stamp>=:since AND ip IS NOT NULL AND ip<>'' GROUP BY actor,ip""",
                tenant=params["tenant"],
                since=since,
            ).all()
            listed = index.ips(r.ip for r in rows)
            for r in rows:
                if r.ip in listed:
                    add("console", "", r.actor, r.ip, listed[r.ip], r.n, r.last)
    matches = sorted(
        groups.values(),
        key=lambda m: (
            not m["finding"],
            -SEVERITY[m["severity"]],
            -m["last"],
            m["indicator"],
        ),
    )
    return {
        "enabled": True,
        "window": window,
        "total": len(matches),
        "strong": sum(1 for m in matches if m["finding"]),
        "compared": compared,
        "matches": matches[:500],
    }


# ---- Console ---------------------------------------------------------------------


def _feed_state(f, s, have, row):
    if not enabled():
        return "off"
    if not wanted(s, f):
        return "consent" if f.terms != "free" else "disabled"
    if f.needs and not have.get(f.needs):
        return "needs_key"
    if not row:
        return "pending"
    if row["error"]:
        return "error" if not row["items"] else "stale"
    return "ready"


def status(user):
    """Every list and its state, for Threat intelligence and Suspicious clients."""
    with db.engine.connect() as c:
        s, _ = state(c)
        rows = sources(c)
        have = keys(c)
        vkey = bool(vt_key(c))
        vt_cache, vt_at = _get(c, VT_CACHE)
        allow = allowlist(c)
        rev = revision(c)
    admin = user["role"] == "admin"
    use = active(s, have) if enabled() else set()
    feeds = []
    for f in FEEDS.values():
        row = rows.get(f.id)
        try:
            kinds = json.loads(row["kinds"]) if row else {}
        except ValueError:
            kinds = {}
        feeds.append(
            {
                "id": f.id,
                "name": f.name,
                "category": f.category,
                "severity": f.severity,
                "proof": threat_sources.proof(f),
                "guard": f.category == threat_sources.GUARD,
                "info": f.info,
                "needs": f.needs,
                "terms": f.terms,
                "licence": f.licence,
                "state": _feed_state(f, s, have, row),
                "error": (row or {}).get("error") if admin else None,
                "count": row["items"] if row and f.id in use else None,
                "kinds": kinds if f.id in use else {},
                "fetched": (row["fetched"] or None) if row else None,
                "changed": (row["changed"] or None) if row else None,
                "hours": interval(f) // 3600,
            }
        )
    totals: dict[str, int] = {}
    for row_ in feeds:
        for kind, n in row_["kinds"].items():
            if not row_["guard"]:
                totals[kind] = totals.get(kind, 0) + n
    return {
        "enabled": enabled(),
        "feeds": feeds,
        "indicators": sum(f["count"] or 0 for f in feeds if not f["guard"]),
        "kinds": totals,
        "kind_words": threat_sources.KIND_WORDS,
        "revision": rev,
        "running": bool(s.get("running")),
        "pending": s.get("requested", 0) != s.get("handled", 0),
        "finished": s.get("finished"),
        "failed": s.get("refresh") if admin else None,
        "hours": refresh_hours(),
        "keys": {
            name: {
                "name": k["name"],
                "where": k["where"],
                "saved": bool(have.get(name)),
                "env": bool(os.getenv(k["env"])),
                "env_name": k["env"],
            }
            for name, k in KEYS.items()
        },
        "abuse_key": bool(have.get("abuse")),
        "abuse_key_env": bool(os.getenv("STRATUM_ABUSECH_KEY")),
        "vt": bool(s.get("vt")),
        "single": bool(s.get("single")),
        "vt_key": vkey,
        "vt_key_env": bool(os.getenv("STRATUM_VIRUSTOTAL_KEY")),
        "vt_checked": len(vt_cache or {}),
        "vt_at": vt_at or None,
        "vt_error": s.get("vt_error") if admin else None,
        "vt_minimum": vt_minimum(),
        "allow": allow,
        "credit": threat_sources.CREDIT,
    }


def summary(user):
    """A few numbers for the Security overview."""
    with db.engine.connect() as c:
        s, _ = state(c)
        rows = sources(c)
        have = keys(c)
        use = active(s, have) if enabled() else set()
        ready = sum(
            1
            for fid in use
            if fid in rows and rows[fid]["items"] and not rows[fid]["error"]
        )
        failing = sum(1 for fid in use if fid in rows and rows[fid]["error"])
        met: dict[tuple, str] = {}
        if enabled():
            found = scan(c, user, "", 86400)
            for row in found["flows"] + found["dns"]:
                key = (row["site"], row["internal"], row.get("name") or row["external"])
                met.setdefault(key, _strongest(describe(row["hits_list"])))
    return {
        "enabled": enabled(),
        "sources_ready": ready,
        "sources_total": len(use),
        "sources_failing": failing,
        "indicators": sum(
            rows[fid]["items"] for fid in use if fid in rows and not _guard(fid)
        ),
        "finished": s.get("finished"),
        "matches_24h": len(met),
        # Which client met what. Monitor-only access sees no clients.
        "alerts": []
        if user.get("monitor_only")
        else [
            {"site": s, "client": who, "indicator": what, "severity": level}
            for (s, who, what), level in met.items()
        ][:500],
    }


_directory: dict = {}

# How an entry of the directory that Stratum does not read is filed.
DIRECTORY_STATES = {
    "in_use": "In use",
    "off": "Built in, switched off",
    "needs_key": "Built in, needs your key",
    "consent": "Built in, not for commercial use",
    "builtin": "Built in",
    "vt": "Built in, optional",
    "cves": "Used by CVEs",
    "rules": "Detection rules",
    "covered": "Covered another way",
    "key": "Needs an account",
    "terms": "Terms do not allow it yet",
    "paid": "Paid",
    "members": "Members only",
    "lookup": "Lookup service",
    "later": "Not built yet",
    "reference": "Reference",
    "nothing": "Nothing to compare",
    "unreviewed": "Not reviewed",
    "rejected": "Rejected",
}


def directory(user):
    """Every source anyone named, in use or not, and why (threat_directory.json)."""
    if not _directory:
        from pathlib import Path

        _directory.update(
            json.loads(
                Path(__file__).with_name("threat_directory.json").read_text("utf-8")
            )
        )
    live = {f["id"]: f for f in status(user)["feeds"]}

    def entry(e):
        out = {k: e.get(k) for k in ("id", "name", "group", "what", "link", "format")}
        feeds = [live[f] for f in e.get("feeds", ()) if f in live]
        if feeds:
            best = feeds[0]
            for f in feeds:  # one working list is enough to call the source in use
                if f["state"] in ("ready", "stale", "pending", "error"):
                    best = f
                    break
            out["state"] = {
                "disabled": "off",
                "off": "off",
                "needs_key": "needs_key",
                "consent": "consent",
            }.get(best["state"], "in_use")
            out["note"] = "Read as " + ", ".join(f["name"] for f in feeds) + "."
            if out["state"] == "consent":
                out["note"] += f" Terms: {best['licence']}."
        else:
            out["state"], out["note"] = e.get("state", "later"), e.get("note", "")
        out["state_name"] = DIRECTORY_STATES.get(out["state"], out["state"])
        return out

    sources_ = [entry(e) for e in _directory["sources"]]
    misp = [entry(e) for e in _directory["misp"]]
    counts: dict[str, int] = {}
    for e in sources_:
        counts[e["state"]] = counts.get(e["state"], 0) + 1
    return {
        "reviewed": _directory["reviewed"],
        "origin": _directory["origin"],
        "groups": _directory["groups"],
        "states": DIRECTORY_STATES,
        "counts": counts,
        "sources": sources_,
        "misp": misp,
        "misp_attribution": _directory["misp_attribution"],
    }


def find(user, query):
    with db.engine.connect() as c:
        if not enabled():
            raise HTTPException(409, "Threat intelligence is turned off on this server")
        return lookup(c, query, user["tenant"])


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
        audit(c, user, "Refresh threat feeds", "Threat intelligence")
    return {"requested": True}


_KEY = Field(default=None, max_length=100, pattern=r"^[A-Za-z0-9_-]*$")


class Settings(BaseModel):
    # Lists turned off. Kept for the Suspicious clients page: ``use`` is the new way.
    disabled: list[str] | None = Field(default=None, max_length=len(FEEDS))
    # {list id: on or off}. Turning on a list that is not for commercial use records
    # who decided that its terms fit this installation.
    use: dict[str, bool] | None = None
    vt: bool | None = None
    # A finding for one wide collection too, without a second list. None keeps it.
    single: bool | None = None
    # None keeps the saved key, "" removes it.
    abuse_key: str | None = _KEY
    abuseipdb_key: str | None = _KEY
    otx_key: str | None = _KEY
    vt_key: str | None = _KEY
    # Names and addresses or networks that never match. None keeps them.
    allow_domains: list[str] | None = Field(default=None, max_length=2000)
    allow_ips: list[str] | None = Field(default=None, max_length=2000)


def _allow_domains(values):
    out = []
    for value in values:
        name = threat_sources.tidy(value)
        name = name.removeprefix("*.")
        if not name:
            continue
        if not threat_sources._DOMAIN.match(name) or len(name.split(".")) < 2:
            raise HTTPException(422, f"Not a domain name: {str(value)[:80]}")
        if threat_sources.registry(name) and name not in threat_sources.TENANTS:
            raise HTTPException(422, f"Too wide to allow: {name}")
        out.append(name)
    return sorted(set(out))


def _allow_ips(values):
    out = []
    for value in values:
        if not str(value).strip():
            continue
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            raise HTTPException(
                422, f"Not an address or network: {str(value)[:80]}"
            ) from None
        if net.prefixlen < (8 if net.version == 4 else 19):
            raise HTTPException(422, f"Too wide to allow: {net}")
        out.append(str(net))
    return sorted(set(out))


def save_settings(user, x: Settings):
    require_admin(user, platform=True)
    if x.disabled is not None and set(x.disabled) - set(FEEDS):
        raise HTTPException(422, "Unknown feed")
    if x.use is not None and set(x.use) - set(FEEDS):
        raise HTTPException(422, "Unknown feed")
    with db.engine.begin() as c:
        s, _ = state(c)
        if x.disabled is not None:
            s["disabled"] = sorted(set(x.disabled))
            audit(
                c,
                user,
                "Threat feeds turned off: " + (", ".join(s["disabled"]) or "none"),
                "Threat intelligence",
            )
        for fid, on in (x.use or {}).items():
            feed = FEEDS[fid]
            if wanted(s, feed) == on:
                continue
            name = "disabled" if feed.terms == "free" else "allowed"
            listed = set(s[name])
            (listed.discard if (feed.terms == "free") == on else listed.add)(fid)
            s[name] = sorted(listed)
            audit(
                c,
                user,
                f"Threat list {feed.name} turned {'on' if on else 'off'}"
                + (f" (terms: {feed.licence})" if on and feed.terms != "free" else ""),
                "Threat intelligence",
            )
        if x.vt is not None:
            s["vt"] = x.vt
            audit(
                c,
                user,
                "VirusTotal lookups " + ("on" if x.vt else "off"),
                "Threat intelligence",
            )
        if x.single is not None and x.single != bool(s.get("single")):
            s["single"] = x.single
            audit(
                c,
                user,
                "A match on one wide threat list "
                + ("raises a finding again" if x.single else "needs a second list"),
                "Threat intelligence",
            )
        for value, name, label in (
            (x.abuse_key, ABUSE_KEY, "abuse.ch Auth-Key"),
            (x.abuseipdb_key, ABUSEIPDB_KEY, "AbuseIPDB API key"),
            (x.otx_key, OTX_KEY, "AlienVault OTX key"),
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
                "Threat intelligence",
            )
        if x.allow_domains is not None or x.allow_ips is not None:
            allow = allowlist(c)
            if x.allow_domains is not None:
                allow["domains"] = _allow_domains(x.allow_domains)
            if x.allow_ips is not None:
                allow["ips"] = _allow_ips(x.allow_ips)
            _put(c, ALLOW, allow)
            audit(
                c,
                user,
                f"Threat allowlist saved: {len(allow['domains'])} names, {len(allow['ips'])} addresses",
                "Threat intelligence",
            )
        # A list that failed with the old key is tried again right away. New lists
        # have no row yet, so the worker downloads them within a minute.
        for feed in FEEDS.values():
            if {
                "abuse": x.abuse_key,
                "abuseipdb": x.abuseipdb_key,
                "otx": x.otx_key,
            }.get(feed.needs):
                run(
                    c,
                    "UPDATE threat_sources SET tried=0,fetched=0 WHERE feed=:f",
                    f=feed.id,
                )
        if x.vt or x.vt_key:
            s["vt_at"] = 0
        _put(c, STATE, s)
        _bump(c)
    return {
        "disabled": s["disabled"],
        "allowed": s["allowed"],
        "vt": s["vt"],
        "single": s["single"],
    }
