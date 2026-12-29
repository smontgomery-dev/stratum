"""Stratum Flare's list straight from this server, for a firewall at a site without a
Stratum Relay.

A firewall cannot sign in, so the address itself is the secret: 256 random bits, one for
each site, made by an administrator and shown once. Only its checksum is kept, so neither
the database nor a copy of it gives an address away. A new one ends the old one at once.

    https://<this server>/stratum/flare/<secret>/flare.txt

What the holder of an address can do: read the list. It holds internet addresses and
nothing else, no client, site or reason, and it is the same for every site. The answer to
a wrong secret does not say whether it ever was a right one.

It lies under /stratum/, which Cloudflare Access leaves alone, as the relays' own way in.
Nothing here is there until somebody makes an address.
"""

import base64
import gzip
import hashlib
import os
import secrets
import time
from collections import deque
from threading import Lock

from fastapi import HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

import db
import flare
import plugins
import security
from db import now, run

SECRET = 43  # characters of 256 bits in base64url
SAID = 60  # a read is written down once a minute
WRONG = 20  # wrong secrets a minute from one address
MANY = 30  # and reads a minute with one secret; a firewall asks every five minutes
EMPTY = b"192.0.2.1\n"  # an address nobody has: no firewall may take an empty list for "any"

_guard = Lock()
_asked: dict[str, deque] = {}
_file: dict[str, bytes] = {}


def origin():
    """The address firewalls reach this server at, or "" when it has none with TLS."""
    import connector_hub

    host = os.getenv("CONNECTOR_HOST", "").strip()
    if connector_hub.tunnel_enabled() and host:
        return f"https://{host}"
    return security.public_origin() if security.public_https() else ""


def _checksum(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def _pace(key, most):
    """Whether this one asks too often."""
    t = time.monotonic()
    with _guard:
        if len(_asked) > 5000:
            for k in [k for k, v in _asked.items() if v[-1] < t - 60]:
                del _asked[k]
        times = _asked.setdefault(key, deque(maxlen=most))
        if len(times) == most and times[0] > t - 60:
            return True
        times.append(t)
    return False


# ------------------------------------------------------------------ for the firewall


def _list(c, name):
    """(checksum, text) of the file that the relays serve too, or None before the first."""
    row = run(
        c,
        "SELECT sha256 FROM feed_files WHERE name=:n AND room=:r",
        n=name,
        r=flare.ROOM,
    ).first()
    if row is None:
        return None
    text = _file.get(row.sha256)
    if text is None:
        body = run(
            c, "SELECT body FROM feed_files WHERE sha256=:s", s=row.sha256
        ).scalar()
        if body is None:  # replaced at this very moment
            return None
        text = gzip.decompress(base64.b64decode(body))
        if len(_file) > 8:  # one for each choice that sites made
            _file.clear()
        _file[row.sha256] = text
    return row.sha256, text


def serve(secret, request):
    ip = security.client_ip(request)
    # The secret counts, not the address: a few firewalls may share one, and somebody who
    # guesses from there must not keep them from their list.
    checksum = _checksum(secret[:200])
    with db.engine.connect() as c:
        link = (
            run(c, "SELECT * FROM flare_links WHERE secret=:s", s=checksum).first()
            if len(secret) == SECRET
            else None
        )
        if link is None:
            if _pace("wrong " + ip, WRONG):
                return _say(429, "Too many requests.\n", {"Retry-After": "60"})
            return _say(404, "Not found\n")
        if _pace("link " + checksum, MANY):
            return _say(429, "Too many requests.\n", {"Retry-After": "60"})
        # Without the plugin the firewall gets an empty list and so blocks nobody any more.
        # On an error it would keep the last one for good.
        shines = plugins.on(c, link.tenant, flare.PLUGIN, link.site)
        found = (
            _list(c, flare.file_of(c, link.tenant, link.site))
            if shines
            else (hashlib.sha256(EMPTY).hexdigest(), EMPTY)
        )
    if found is None:
        return _say(503, "The list is not ready yet.\n", {"Retry-After": "60"})
    t = now()
    if (link.read_at or 0) <= t - SAID or link.reader != ip:
        with db.engine.begin() as c:
            run(
                c,
                """UPDATE flare_links SET read_at=:t,reader=:i,reads=reads+1
                WHERE secret=:s""",
                t=t,
                i=ip,
                s=checksum,
            )
    tag = f'"{found[0][:32]}"'
    if request.headers.get("if-none-match", "").removeprefix("W/") == tag:
        return _say(304, None, {"ETag": tag})
    return _say(200, found[1], {"ETag": tag})


def _say(code, body, headers=None):
    return Response(
        body,
        status_code=code,
        media_type="text/plain",
        headers={
            "Cache-Control": "private, no-store",
            "X-Robots-Tag": "noindex",
            **(headers or {}),
        },
    )


# ------------------------------------------------------------------ for the console


def links(c, tenant):
    """{site: its address, without the secret}"""
    return {
        r.site: {
            "created": r.created,
            "actor": r.actor,
            "read": r.read_at,
            "reader": r.reader,
        }
        for r in run(c, "SELECT * FROM flare_links WHERE tenant=:t", t=tenant)
    }


def forget(c, t, s):
    run(c, "DELETE FROM flare_links WHERE tenant=:t AND site=:s", t=t, s=s)


def keep(c, user, site, secret):
    """This secret, and no other, opens the list for the site from now on."""
    forget(c, user["tenant"], site)
    run(
        c,
        """INSERT INTO flare_links(tenant,site,secret,created,actor)
        VALUES(:t,:s,:x,:n,:a)""",
        t=user["tenant"],
        s=site,
        x=_checksum(secret),
        n=now(),
        a=user["name"],
    )


class Choice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool


def save(user, data: Choice):
    """A new address for a site, which ends the one before, or none any more."""
    from tenancy import audit, require_admin

    require_admin(user)
    if user["scope"] and data.site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    base = origin()
    if data.enabled and not base:
        raise HTTPException(
            409,
            "This Stratum Core has no public https address, so a firewall elsewhere cannot reach it.",
        )
    secret = secrets.token_urlsafe(32)
    with db.engine.begin() as c:
        where = {"t": user["tenant"], "s": data.site}
        if not run(c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", **where).first():  # fmt: skip
            raise HTTPException(404, "Site unavailable")
        if data.enabled:
            plugins.require(c, user, flare.PLUGIN, data.site)
        forget(c, **where)
        if data.enabled:
            keep(c, user, data.site, secret)
        audit(
            c,
            user,
            "make an address for Stratum Flare's list"
            if data.enabled
            else "remove the address for Stratum Flare's list",
            data.site,
            data.site,
        )
    return {"base": f"{base}/stratum/flare/{secret}/"} if data.enabled else {}
