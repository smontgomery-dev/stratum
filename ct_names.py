"""Host names from the public certificate records (Certificate Transparency), read in bulk
for lookalikes.py.

Every certificate a browser accepts is written to public logs. Some of the logs also offer
"names tiles": files with only the names of 256 certificates each, about a twentieth of the
size of the certificates (https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md).
This module reads those files from the moment somebody watches a domain, and hands every
name to a function.

Nothing about a client leaves the server. Stratum asks for the same files as everybody else
who reads a log, and compares them here. A search service would have to be told the domain.

What it does not do. Names tiles are not signed, so a log could leave a name out of them
without anybody noticing. That is fine for a hint and not for an audit of certificate
authorities. A certificate that was written only to logs without names tiles is missed.

The logs. Chrome's list says which logs exist and for which expiry dates (LIST, read once a
day), so new ones are found without an update of Stratum. A log is tried once and left alone
for a week when it has no names tiles.

One worker reads at a time (a lease in the database). It remembers how far it came in each
log. After a longer stop it goes on from there, and leaves out what is more than BEHIND
entries old, which the page says.

``STRATUM_CT=0`` turns this off. ``STRATUM_CT_LIST_URL`` names a mirror of the list.
``STRATUM_CT_CONTACT`` is sent with each request: log operators ask readers for a mail or
web address, and slow down those without one. Stratum never fills it in by itself.
"""

from __future__ import annotations

import calendar
import json
import logging
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx

import db
import threat_feeds
from db import now, run

log = logging.getLogger(__name__)

LIST = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
STATE, LEASE = "_ct_state", "_ct_lease"
DAY = 86400
TILE = 256  # certificates in one file
LONGEST = 200 * DAY  # a new certificate runs at most this long
HOLD = 300  # seconds a lease lasts
ROUND = 1500  # files of one log in one round, at most
STEP = 100  # files between two saves
BEHIND = 6_000_000  # entries of one log that are caught up on after a stop
WAIT = 1800  # an unfinished file is read after this
AGAIN = 7 * DAY  # a log without names tiles is tried again
LIMIT = 8 * 1024 * 1024  # one file, unpacked
AT_ONCE = 4
LATE = 3600  # a log that failed this long is shown as failing


def enabled():
    return threat_feeds.enabled() and os.getenv("STRATUM_CT", "1") != "0"


def _agent():
    contact = " ".join(os.getenv("STRATUM_CT_CONTACT", "").split())
    ok = contact.isascii() and contact.isprintable()
    return f"Stratum ({contact[:120]})" if contact and ok else "Stratum"


def _client(transport=None):
    return httpx.Client(
        timeout=httpx.Timeout(20, connect=10),
        headers={"User-Agent": _agent()},
        follow_redirects=False,
        transport=transport,
        limits=httpx.Limits(max_connections=AT_ONCE * 2),
    )


class Refused(Exception):
    def __init__(self, status):
        super().__init__(status)
        self.status = status


def _get(client, url, limit=LIMIT):
    """(content, bytes on the wire)."""
    out = bytearray()
    with client.stream("GET", url) as r:
        if r.status_code != 200:
            raise Refused(r.status_code)
        for part in r.iter_bytes():
            out += part
            if len(out) > limit:
                raise ValueError("too large")
        return bytes(out), r.num_bytes_downloaded


def _why(error):
    if isinstance(error, Refused):
        if error.status == 429:
            return "It asked Stratum to read more slowly."
        return f"It answered with HTTP {error.status}."
    if isinstance(error, httpx.TransportError):
        return "It could not be reached."
    return "Its answer could not be read."


def _time(value):
    return calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ"))


def logs(body):
    """The static logs of the list as [{url, name, operator, start, end}]."""
    out = []
    for operator in json.loads(body)["operators"]:
        for x in operator.get("tiled_logs", []):
            try:
                span = x["temporal_interval"]
                url = str(x["monitoring_url"])
                if not url.startswith("https://") or not (
                    x.get("state", {}).keys() & {"qualified", "usable", "readonly"}
                ):
                    continue
                out.append(
                    {
                        "url": url.rstrip("/") + "/",
                        "name": str(x["description"])[:80],
                        "operator": str(operator["name"])[:80],
                        "start": _time(span["start_inclusive"]),
                        "end": _time(span["end_exclusive"]),
                    }
                )
            except (KeyError, TypeError, ValueError):
                continue
    return out


def path(n):
    """5123 as x005/123, the way the logs name their files."""
    out = f"{n % 1000:03d}"
    while n := n // 1000:
        out = f"x{n % 1000:03d}/{out}"
    return out


def _size(client, url):
    body, _ = _get(client, url + "checkpoint", 65536)
    size = int(body.split(b"\n")[1])
    if not 0 <= size < 2**50:
        raise ValueError("size")
    return size


def names(body, skip=0):
    """(time, [names]) of each certificate in a file, without the first ``skip``."""
    for line in body.split(b"\n")[skip:]:
        if not line:
            continue
        try:
            entry = json.loads(line)
            hosts = [h for h in entry.get("DNS") or [] if isinstance(h, str)]
            common = (entry.get("Subject") or {}).get("CommonName")
            if isinstance(common, str) and "." in common and " " not in common:
                hosts.append(common)
            yield int(entry["Timestamp"]) // 1000, hosts
        except (ValueError, TypeError, KeyError, AttributeError):
            continue


# ------------------------------------------------------------------ the state


def state(c):
    body, _ = threat_feeds._get(c, STATE)
    body = body or {}
    for key in ("list", "logs", "days"):
        body.setdefault(key, {})
    return body


def _claim(token):
    t = now()
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO threat_intel(name,fetched,body) VALUES(:n,0,'{}')
            ON CONFLICT(name) DO NOTHING""",
            n=LEASE,
        )
        return bool(
            run(
                c,
                "UPDATE threat_intel SET fetched=:u,body=:b WHERE name=:n AND fetched<:t",
                u=t + HOLD,
                b=json.dumps({"by": token}),
                n=LEASE,
                t=t,
            ).rowcount
        )


class Lost(Exception):
    """Another worker took over."""


def _save(c, token, s, until=None):
    """Keep the lease and write the state, both or neither."""
    kept = run(
        c,
        "UPDATE threat_intel SET fetched=:u WHERE name=:n AND body=:b",
        u=now() + HOLD if until is None else until,
        n=LEASE,
        b=json.dumps({"by": token}),
    ).rowcount
    if not kept:
        raise Lost
    threat_feeds._put(c, STATE, s)


# ------------------------------------------------------------------ reading


def _known(client, s, t):
    """Which logs exist. A failed download keeps the list from before."""
    held = s["list"]
    if held.get("at", 0) > t - DAY or held.get("tried", 0) > t - 900:
        return
    held["tried"] = t
    try:
        body, _ = _get(client, os.getenv("STRATUM_CT_LIST_URL") or LIST)
        found = logs(body)
        if not found:
            raise ValueError("empty")
        held.update(at=t, logs=found, error=None)
    except (httpx.HTTPError, Refused, ValueError, KeyError, TypeError) as error:
        log.warning("The list of certificate logs could not be read: %s", error)
        held["error"] = _why(error)


def _wanted(s, t):
    """The logs a certificate issued now can be in."""
    return [
        x
        for x in s["list"].get("logs", [])
        if x["start"] < t + LONGEST and x["end"] > t
    ]


def _start(client, x, mine, size, t):
    """Whether the log has names tiles. Reading starts at its end."""
    mine["tried"] = t
    if size < TILE:
        mine.update(position=0, names=True)  # a new log
        return
    try:
        _get(client, f"{x['url']}tile/names/{path(size // TILE - 1)}")
    except Refused as error:
        if error.status in (400, 403, 404, 410):
            mine["names"] = False
            return
        raise
    mine.update(names=True, position=size, since=t)


def _parts(url, position, size, waited):
    """[(address, lines to leave out, position afterwards)] still to read."""
    out = []
    tile = position // TILE
    while (tile + 1) * TILE <= size and len(out) < ROUND:
        skip = max(0, position - tile * TILE)
        out.append((f"{url}tile/names/{path(tile)}", skip, (tile + 1) * TILE))
        tile += 1
    if len(out) < ROUND and size % TILE and waited and size > position:
        skip = max(0, position - tile * TILE)
        out.append((f"{url}tile/names/{path(tile)}.p/{size % TILE}", skip, size))
    return out


def _read(client, pool, x, s, token, take, t):
    mine = s["logs"].setdefault(x["url"], {})
    mine.update(name=x["name"], operator=x["operator"])
    if mine.get("names") is False and mine["tried"] > t - AGAIN:
        return
    size = _size(client, x["url"])
    if not mine.get("names"):
        _start(client, x, mine, size, t)
        mine["error"] = None
        return
    if size < mine["position"]:
        raise ValueError("smaller than before")
    if size - mine["position"] > BEHIND:
        mine["missed"] = mine.get("missed", 0) + size - BEHIND - mine["position"]
        mine["missed_at"] = t
        mine["position"] = size - BEHIND
    waited = mine.get("read", 0) < t - WAIT
    parts = _parts(x["url"], mine["position"], size, waited)
    for i in range(0, len(parts), STEP):
        step = parts[i : i + STEP]
        # What came before a file that failed is kept. The rest follows in a minute.
        bodies, failed = [], None
        for job in [pool.submit(_get, client, p[0]) for p in step]:
            try:
                if failed is None:
                    bodies.append(job.result())
                else:
                    job.cancel()
            except (httpx.HTTPError, Refused, ValueError) as error:
                failed = error
        step = step[: len(bodies)]
        if not step:
            raise failed
        certificates = received = 0
        for (_, skip, _), (body, wire) in zip(step, bodies, strict=True):
            received += wire
            for stamp, hosts in names(body, skip):
                certificates += 1
                take(stamp, hosts)
        with db.engine.begin() as c:
            take.save(c)
            day = s["days"].setdefault(time.strftime("%Y-%m-%d", time.gmtime(t)), {})
            day["certificates"] = day.get("certificates", 0) + certificates
            day["bytes"] = day.get("bytes", 0) + received
            mine.update(position=step[-1][2], read=now(), error=None)
            _save(c, token, s)
        if failed:
            mine["behind"] = size - mine["position"]
            raise failed
    mine.update(behind=size - mine["position"], error=None)


def read(take, transport=None):
    """One round over every log. ``take(time, hosts)`` gets each certificate, and
    ``take.save(c)`` writes what it found in the transaction that moves the position."""
    token = uuid.uuid4().hex
    if not _claim(token):
        return False
    t = now()
    with db.engine.connect() as c:
        s = state(c)
    try:
        with _client(transport) as client, ThreadPoolExecutor(AT_ONCE) as pool:
            _known(client, s, t)
            wanted = _wanted(s, t)
            keep = {x["url"] for x in wanted}
            if wanted:
                s["logs"] = {u: v for u, v in s["logs"].items() if u in keep}
            s["days"] = dict(sorted(s["days"].items())[-8:])
            for x in wanted:
                try:
                    _read(client, pool, x, s, token, take, t)
                except (httpx.HTTPError, Refused, ValueError, IndexError) as error:
                    mine = s["logs"][x["url"]]
                    mine["error"] = _why(error)
                    mine.setdefault("tried", t)
        s["finished"] = now()
        with db.engine.begin() as c:
            _save(c, token, s, until=0)
    except Lost:
        log.warning("Another worker reads the certificate logs.")
        return False
    return True


def stop():
    """Nobody watches a domain: forget the positions, so that a later start does not
    catch up on the time in between."""
    with db.engine.begin() as c:
        s = state(c)
        if s["logs"]:
            threat_feeds._put(c, STATE, {"list": s["list"], "days": s["days"]})


def progress(c):
    """How the reading goes, for the page."""
    s = state(c)
    t = now()
    read_ = [x for x in s["logs"].values() if x.get("names")]
    today = s["days"].get(time.strftime("%Y-%m-%d", time.gmtime(t)), {})
    full = [v for k, v in sorted(s["days"].items())[:-1]]
    return {
        "enabled": enabled(),
        "logs": [
            {
                "name": x["name"],
                "operator": x["operator"],
                "read": x.get("read"),
                "since": x.get("since"),
                "behind": x.get("behind", 0),
                "missed": x.get("missed", 0),
                "missed_at": x.get("missed_at"),
                # One failure is nothing: the next round goes on from the same place.
                "error": x.get("error")
                if max(x.get("read", 0), x.get("since", 0)) < t - LATE
                else None,
            }
            for x in sorted(read_, key=lambda x: x["name"])
        ],
        "other": sum(x.get("names") is False for x in s["logs"].values()),
        "unreached": sum(
            x.get("names") is None and bool(x.get("error")) for x in s["logs"].values()
        ),
        "error": s["list"].get("error") if not s["list"].get("logs") else None,
        "finished": s.get("finished"),
        "certificates": today.get("certificates", 0),
        "bytes": today.get("bytes", 0),
        "bytes_day": full[-1].get("bytes", 0) if full else None,
    }
