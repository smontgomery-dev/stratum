"""Authentication: who is on the network, as whom, on which device, and where.

Three things feed it, all through the site connector and none by contacting a device:

- RADIUS accounting that a RADIUS server forwards, or that switches, controllers and
  access points send to the connector as a second accounting server
  (radius_collector.py). It becomes sessions: user, device, address, switch port or
  wireless network, VLAN, time and data.
- The sign-in log of the site's RADIUS servers, as syslog (radius_logs.py). It becomes
  sign-ins that passed or failed, each failure with a plain reason, and the
  certificates devices signed in with.
- What switches log themselves about 802.1X and MAC sign-ins and about a RADIUS
  server that stopped answering.

The connector also asks each RADIUS server whether it answers, how fast, and which
certificate it shows. This module keeps the settings (migration 115), stores what
arrives, answers the Authentication pages and decides when to alert.

User names are the point of these pages, so they are stored as the server gave
them. Passwords never arrive: accounting has none, and the log readers cut them.
The site's shared secret is stored encrypted and shown only to administrators.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
import time

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import history
import hub_traffic
import radius_collector
import radius_logs
from db import now, run
from radius_logs import REASONS, named, person, who

try:
    import mac_vendors
except ImportError:  # until the client profiles are merged
    mac_vendors = None

BUCKET = 600  # sign-ins are folded per ten minutes
FINE, HOUR, DAY = 300, 3600, 86400
SETTLE = 300  # a device has its address within this long of signing in
LOST = DAY  # an open session not heard of for this long is taken to be over
RECENT = 900  # a server log this fresh makes other sources of sign-ins redundant
FAILS = 3  # checks in a row without an answer before a server counts as down
SERVERS = radius_collector.SERVERS
RECORDS = 1000  # accounting records taken from one exchange
LIMIT = 200
WINDOWS = (1, 6, 24, 72, 168, 720)
SERVER_CERT_DAYS = 30
CLIENT_CERT_DAYS = 14
# Alerts: see alerts().
SPIKE_FLOOR, SPIKE_TIMES = 20, 4
GUESS_NAMES, GUESS_DEVICES, GUESS_TRIES = 5, 3, 15
GUESS_WINDOW = 900
MEDIA = {15: "wired", 19: "wireless", 18: "wireless", 5: "vpn"}
# Acct-Terminate-Cause (RFC 2866) in plain words.
CAUSES = {
    1: "Disconnected by the user or device",
    2: "Link lost",
    3: "Service lost",
    4: "Idle too long",
    5: "Session time ran out",
    6: "Ended by an administrator",
    7: "Port restarted by an administrator",
    8: "Port error",
    9: "Switch or access point error",
    10: "Ended by the switch or access point",
    11: "Switch or access point restarted",
    12: "Port no longer needed",
    13: "Port taken for another use",
    14: "Port suspended",
    15: "Service unavailable",
    17: "Sign-in ended by the user",
    18: "Ended by the device",
}
CHECK_WORDS = {
    "timeout": "No answer within 3 seconds, asked twice.",
    "closed": "Nothing listens on the server's RADIUS port.",
    "unreachable": "The connector has no route to the server.",
    "secret": "It answers, but not with this site's shared secret. Add the connector "
    "as a RADIUS client on the server with the site's shared secret.",
    "outside": "The server's address is outside this site's management networks.",
}
CERT_WORDS = {
    "timeout": "The server did not answer the test sign-in.",
    "rejected": "The server rejected the test sign-in before showing a certificate. "
    "It needs a policy that lets an 802.1X sign-in from the connector begin.",
    "secret": "The server does not share this site's secret with the connector.",
    "method": "The server offered no PEAP, EAP-TTLS or EAP-TLS.",
    "alert": "The server ended the secure connection early. It may accept TLS 1.3 only.",
    "anonymous": "The server showed no certificate.",
    "none": "The server showed no certificate.",
    "empty": "The server showed no certificate.",
    "unreadable": "The certificate could not be read.",
    "unexpected": "The server answered in a way the check does not know.",
}
DOCKER_FIX = "sudo sh /opt/stratum-site/install.sh"
WINDOWS_FIX = (
    'netsh advfirewall firewall add rule name="Stratum RADIUS accounting" dir=in '
    "action=allow protocol=UDP localport={} "
    "remoteip=LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
)
_assembler = radius_logs.Assembler()


# ------------------------------------------------------------------ settings


class SiteSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    port: int = Field(default=radius_collector.PORT, ge=1, le=65535)
    # None keeps the secret (or makes one the first time).
    # RFC 2865 asks for at least 16 octets. A test sign-in can be captured on the way
    # and the secret guessed offline, so a short typed one is not taken.
    secret: str | None = Field(default=None, min_length=16, max_length=128)


class Server(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = Field(default=None, max_length=64)
    site: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=80)
    address: str = Field(min_length=7, max_length=15)
    kind: str = Field(default="other", max_length=20)
    port: int = Field(default=radius_collector.AUTH_PORT, ge=1, le=65535)
    probe: str = Field(default="off", max_length=10)
    certificate: bool = False


class SiteName(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)


def _where(user, site, alias):
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return (
        f"{alias}.tenant=:tenant AND (:scope='' OR {alias}.site=:scope) AND (:site='' OR {alias}.site=:site)",
        {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""},
    )


def _site_exists(c, user, site):
    _where(user, site, "s")
    if not run(
        c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site
    ).first():
        raise HTTPException(404, "Site unavailable")


def _open(value: str) -> str:
    return db.vault().decrypt(value.encode()).decode()


def save_site(user, data: SiteSettings):
    from tenancy import audit, require_admin

    require_admin(user)
    if data.port in radius_collector.RESERVED:
        raise HTTPException(
            422,
            "Choose a UDP port the connector does not use for syslog, SNMP traps, "
            "flow records or its agents.",
        )
    if data.secret is not None and not data.secret.isascii():
        raise HTTPException(422, "Use letters, digits and signs from the keyboard.")
    with db.engine.begin() as c:
        _site_exists(c, user, data.site)
        key = {"t": user["tenant"], "s": data.site}
        old = run(
            c, "SELECT secret FROM radius_sites WHERE tenant=:t AND site=:s", **key
        ).scalar()
        secret = data.secret or (_open(old) if old else secrets.token_urlsafe(24))
        run(
            c,
            """INSERT INTO radius_sites(tenant,site,enabled,port,secret,changed,actor)
            VALUES(:t,:s,:e,:p,:k,:now,:actor) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,port=excluded.port,secret=excluded.secret,
            changed=excluded.changed,actor=excluded.actor""",
            e=int(data.enabled),
            p=data.port,
            k=db.vault().encrypt(secret.encode()).decode(),
            now=now(),
            actor=user["name"],
            **key,
        )
        audit(
            c,
            user,
            "turn on authentication" if data.enabled else "turn off authentication",
            f"{data.site} RADIUS accounting on UDP {data.port}"
            + (", new shared secret" if data.secret else ""),
            data.site,
        )
    return {"ok": True}


def reveal(user, data: SiteName):
    """The site's shared secret, for an administrator to enter on a RADIUS server."""
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        _site_exists(c, user, data.site)
        value = run(
            c,
            "SELECT secret FROM radius_sites WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=data.site,
        ).scalar()
        if not value:
            raise HTTPException(404, "Authentication is not set up for this site")
        audit(c, user, "show RADIUS shared secret", data.site, data.site)
        return {"secret": _open(value)}


def save_server(user, data: Server):
    from tenancy import audit, require_admin

    require_admin(user)
    try:
        address = ipaddress.IPv4Address(data.address.strip())
    except ValueError:
        raise HTTPException(422, "Enter the server's IPv4 address") from None
    if address.is_loopback or address.is_multicast or address.is_unspecified:
        raise HTTPException(422, "Enter the server's own address on the network")
    if data.kind not in radius_logs.KINDS:
        raise HTTPException(422, "Unknown kind of RADIUS server")
    if data.probe not in radius_collector.MODES:
        raise HTTPException(422, "Unknown check")
    with db.engine.begin() as c:
        _site_exists(c, user, data.site)
        key = {"t": user["tenant"], "s": data.site}
        taken = run(
            c,
            "SELECT id FROM radius_servers WHERE tenant=:t AND site=:s AND address=:a",
            a=str(address),
            **key,
        ).scalar()
        if taken and taken != data.id:
            raise HTTPException(409, "This address is already a RADIUS server here")
        values = {
            "n": data.name.strip(),
            "a": str(address),
            "k": data.kind,
            "p": data.port,
            "b": data.probe,
            "cert": int(data.certificate and data.probe != "off"),
        }
        if data.id:
            changed = run(
                c,
                """UPDATE radius_servers SET name=:n,address=:a,kind=:k,port=:p,probe=:b,
                certificate=:cert,state='',fails=0,problem='' WHERE id=:i AND tenant=:t AND site=:s""",
                i=data.id,
                **values,
                **key,
            ).rowcount
            if not changed:
                raise HTTPException(404, "Server unavailable")
            uid = data.id
        else:
            count = run(
                c,
                "SELECT COUNT(*) FROM radius_servers WHERE tenant=:t AND site=:s",
                **key,
            ).scalar()
            if count >= SERVERS:
                raise HTTPException(422, f"A site can have {SERVERS} RADIUS servers")
            uid = secrets.token_hex(8)
            run(
                c,
                """INSERT INTO radius_servers(id,tenant,site,name,address,kind,port,probe,
                certificate,created,actor) VALUES(:i,:t,:s,:n,:a,:k,:p,:b,:cert,:now,:actor)""",
                i=uid,
                now=now(),
                actor=user["name"],
                **values,
                **key,
            )
        audit(
            c,
            user,
            "change RADIUS server" if data.id else "add RADIUS server",
            f"{data.name.strip()} {address}",
            data.site,
        )
    return {"id": uid}


def remove_server(user, uid):
    from tenancy import audit, require_admin

    require_admin(user)
    where, params = _where(user, "", "x")
    with db.engine.begin() as c:
        row = run(
            c,
            f"SELECT x.name,x.address,x.site FROM radius_servers x WHERE x.id=:i AND {where}",
            i=uid,
            **params,
        ).first()
        if not row:
            raise HTTPException(404, "Server unavailable")
        run(c, "DELETE FROM radius_checks WHERE server=:i", i=uid)
        run(c, "DELETE FROM radius_servers WHERE id=:i", i=uid)
        audit(c, user, "remove RADIUS server", f"{row.name} {row.address}", row.site)
    return {"ok": True}


def config(c, tenant, site) -> dict:
    """The site's settings, with the shared secret, for this server's own use. The
    connectors get told() only."""
    row = run(
        c,
        "SELECT port,secret FROM radius_sites WHERE tenant=:t AND site=:s AND enabled=1",
        t=tenant,
        s=site,
    ).first()
    if row is None:
        return {"digest": ""}
    servers = [
        {
            "id": r.id,
            "address": r.address,
            "port": r.port,
            "check": r.probe,
            "certificate": bool(r.certificate),
        }
        for r in run(
            c,
            """SELECT id,address,port,probe,certificate FROM radius_servers
            WHERE tenant=:t AND site=:s ORDER BY id""",
            t=tenant,
            s=site,
        )
    ]
    out = {"port": row.port, "secret": _open(row.secret), "servers": servers}
    text = json.dumps(out, sort_keys=True, separators=(",", ":")).encode()
    # Keyed, so the digest says nothing about a secret someone typed.
    digest = hashlib.sha256(db.installation_key() + text).hexdigest()
    return {**out, "digest": digest}


def told(wanted) -> dict:
    """What a site's connectors are told: which port to open. The digest lets one say
    what it runs with, so it is sent only when something changed."""
    if "port" not in wanted:
        return {"digest": ""}
    return {"port": wanted["port"], "digest": f"port-{wanted['port']}"}


def enabled(c, tenant, site) -> bool:
    return bool(
        run(
            c,
            "SELECT 1 FROM radius_sites WHERE tenant=:t AND site=:s AND enabled=1",
            t=tenant,
            s=site,
        ).first()
    )


# ------------------------------------------------------------------ intake


def accept_from_site(c, remote, payload, allowed) -> dict | None:
    """Accounting records and listener status from a connector's
    exchange. Returns the settings when the connector runs with others."""
    if not isinstance(payload, dict):
        return None  # a connector from before this feature
    wanted = config(c, remote["tenant"], remote["site"])
    reply = told(wanted)
    if payload.get("digest") == reply["digest"]:
        reply = None
    status = payload.get("status")
    if isinstance(status, dict):
        status = _tallied(remote, status)
        text = json.dumps(status)
        if len(text) <= 8000:
            run(
                c,
                """INSERT INTO radius_receivers(connector,status,updated) VALUES(:i,:s,:t)
                ON CONFLICT(connector) DO UPDATE SET status=excluded.status,updated=excluded.updated""",
                i=remote["id"],
                s=text,
                t=now(),
            )
    if "secret" not in wanted:
        return reply  # off: what is still on its way is dropped
    t = now()
    clock = payload.get("clock")
    skew = t - clock if type(clock) is int else 0
    if abs(skew) < 30:
        skew = 0  # the exchange itself takes a moment
    records = payload.get("records")
    if isinstance(records, list):
        kept = []
        secret, tally = wanted["secret"].encode(), None
        for raw in records[:RECORDS]:
            if isinstance(raw, dict) and "sealed" in raw:
                tally = tally or hub_traffic.tally(remote["id"])
                source = str(raw.get("source"))[:45]
                good, raw = radius_collector.opened(raw, secret)
                tally.heard(LISTENER, source, None if good else "wrong shared secret")
            record = _record(raw, skew, t)
            if record and allowed(remote, record["source"]):
                kept.append(record)
        if kept:
            _sessions(c, remote["tenant"], remote["site"], kept, t)
    if secrets.randbelow(300) == 0:
        prune(c)
    return reply


LISTENER = radius_collector.KIND


def _tallied(remote, status) -> dict:
    """A connector's status with the packets this server refused."""
    tally = hub_traffic.tally(remote["id"])
    if not (bad := tally.bad(LISTENER)):
        return status
    refused, senders = status.get("refused"), status.get("senders")
    out = {**status, "refused": {**refused} if isinstance(refused, dict) else {}}
    out["refused"].update(tally.reasons(LISTENER))
    out["senders"] = []
    for s in senders if isinstance(senders, list) else []:
        if isinstance(s, dict) and (n := bad.get(s.get("address"))):
            packets = s["packets"] if type(s.get("packets")) is int else 0
            s = {**s, "packets": max(0, packets - n), "bad": n}
        out["senders"].append(s)
    return out


_TEXT = {
    "user": 128, "mac": 17, "caller": 64, "ip": 45, "ip6": 45, "nas": 45, "nas_name": 80,
    "port": 80, "ap": 17, "ap_name": 64, "ssid": 64, "called": 64, "session": 96,
    "vlan": 32, "method": 20, "role": 64, "profile": 96, "source": 45, "kind": 10,
}  # fmt: skip
_NUMBERS = ("medium", "seconds", "rx", "tx", "at")


def _record(raw, skew=0, t=0) -> dict | None:
    """One accounting record, checked: a connector is trusted for its own site, but
    what it relays was written by whoever holds the shared secret."""
    if (
        not isinstance(raw, dict)
        or raw.get("kind") not in radius_collector.KINDS.values()
    ):
        return None
    out: dict = {}
    for key, limit in _TEXT.items():
        value = raw.get(key)
        if isinstance(value, str) and value:
            out[key] = radius_logs.clean(value, limit)
    for key in _NUMBERS:
        value = raw.get(key)
        if type(value) is int and 0 <= value < 2**62:
            out[key] = value
    cause = raw.get("cause")
    if type(cause) is int:
        out["cause"] = CAUSES.get(cause, f"Cause {cause}"[:40])
    elif isinstance(cause, str) and cause:
        out["cause"] = radius_logs.clean(cause, 60)
    if not out.get("source"):
        return None
    at = out.get("at", t) + skew
    out["at"] = at if t and abs(at - t) < DAY else t or at
    return out


def _medium(record) -> str:
    medium = MEDIA.get(record.get("medium"), "")
    if not medium and record.get("ssid"):
        medium = "wireless"
    return medium


def _method(record) -> str:
    method = (record.get("method") or "").lower()
    if method in ("dot1x", "mab"):
        return method
    if "web" in method:
        return "web"
    user = record.get("user") or ""
    if user and radius_collector.mac(user):
        return "mab"
    return method[:20]


def _sessions(c, tenant, site, records, t):
    """Fold accounting records into sessions, oldest first."""
    key = {"t": tenant, "s": site}
    quiet = not _logged_lately(c, tenant, site, t)
    passed, sources = [], set()
    for r in sorted(records, key=lambda r: r["at"]):
        nas = r.get("nas") or r.get("nas_name") or r["source"]
        sources.add(r["source"])
        if r["kind"] in ("on", "off"):
            # The switch or access point restarted: everything it had open is over.
            run(
                c,
                """UPDATE radius_sessions SET ended=:at,cause='Switch or access point restarted'
                WHERE tenant=:t AND site=:s AND nas=:n AND ended=0 AND started<=:at""",
                at=r["at"],
                n=nas,
                **key,
            )
            continue
        if not r.get("session"):
            continue
        new = {
            "who": who(r.get("user", "")),
            "user_name": r.get("user", ""),
            "mac": r.get("mac", ""),
            "ip": r.get("ip", ""),
            "ip6": r.get("ip6", ""),
            "nas_name": r.get("nas_name", ""),
            "port": r.get("port", ""),
            "medium": _medium(r),
            "ssid": r.get("ssid", ""),
            "ap": r.get("ap_name") or r.get("ap", ""),
            "vlan": r.get("vlan", ""),
            "method": _method(r),
            "role": r.get("role", ""),
            "profile": r.get("profile", ""),
        }
        seconds = r.get("seconds", 0)
        stop = r["kind"] == "stop"
        old = (
            run(
                c,
                """SELECT * FROM radius_sessions WHERE tenant=:t AND site=:s AND nas=:n
                AND session=:x""",
                n=nas,
                x=r["session"],
                **key,
            )
            .mappings()
            .first()
        )
        again = bool(old) and r["kind"] == "start" and bool(old["ended"])
        if old and again and r["at"] <= old["ended"]:
            continue  # an old start that arrived late
        if old is None or again:
            if again:
                # The same number used again after a restart: a new session. The old
                # one keeps its place in the history under a number of its own.
                run(
                    c,
                    "UPDATE radius_sessions SET session=:x WHERE id=:i",
                    x=f"{r['session']}#{old['id']}",
                    i=old["id"],
                )
            run(
                c,
                """INSERT INTO radius_sessions(id,tenant,site,nas,session,who,user_name,mac,ip,
                ip6,nas_name,port,medium,ssid,ap,vlan,method,role,profile,started,updated,ended,
                seconds,rx,tx,cause,source) VALUES(:i,:t,:s,:n,:x,:who,:user_name,:mac,:ip,
                :ip6,:nas_name,:port,:medium,:ssid,:ap,:vlan,:method,:role,:profile,:started,
                :updated,:ended,:seconds,:rx,:tx,:cause,:source)""",
                i=secrets.token_hex(10),
                n=nas,
                x=r["session"],
                started=r["at"] - seconds,
                updated=r["at"],
                ended=r["at"] if stop else 0,
                seconds=seconds,
                rx=r.get("rx", 0),
                tx=r.get("tx", 0),
                cause=r.get("cause", "") if stop else "",
                source=r["source"],
                **new,
                **key,
            )
            if (
                r["kind"] == "start"
                and quiet
                and not _signed_in(c, tenant, site, r.get("mac"), r["at"])
            ):
                passed.append(
                    {
                        "outcome": "passed",
                        "origin": "accounting",
                        "at": r["at"],
                        "user": new["user_name"],
                        "mac": new["mac"],
                        "nas": r.get("nas", ""),
                        "nas_name": new["nas_name"],
                        "port": new["port"],
                        "method": new["method"],
                    }
                )
            continue
        if old["ended"] and r["at"] <= old["ended"]:
            continue  # late news of a session that is over
        merged = {k: v or old[k] for k, v in new.items()}
        run(
            c,
            """UPDATE radius_sessions SET who=:who,user_name=:user_name,mac=:mac,ip=:ip,ip6=:ip6,
            nas_name=:nas_name,port=:port,medium=:medium,ssid=:ssid,ap=:ap,vlan=:vlan,
            method=:method,role=:role,profile=:profile,updated=:updated,ended=:ended,
            seconds=:seconds,rx=:rx,tx=:tx,cause=:cause WHERE id=:i""",
            i=old["id"],
            updated=max(old["updated"], r["at"]),
            ended=r["at"] if stop else 0,
            seconds=max(
                old["seconds"], seconds, 0 if stop else r["at"] - old["started"]
            ),
            rx=max(old["rx"], r.get("rx", 0)),
            tx=max(old["tx"], r.get("tx", 0)),
            cause=r.get("cause", "") if stop else "",
            **merged,
        )
    if passed:
        _events(c, tenant, site, passed, t)
    for source in sources:
        run(
            c,
            """UPDATE radius_servers SET last_accounting=:now
            WHERE tenant=:t AND site=:s AND address=:a""",
            now=t,
            a=source,
            **key,
        )


def _signed_in(c, tenant, site, mac, at) -> bool:
    """Whether a switch already told of this sign-in. Its log and the start of the
    session are two reports of one thing."""
    return bool(
        mac
        and run(
            c,
            """SELECT 1 FROM radius_events WHERE tenant=:t AND site=:s AND mac=:m
            AND outcome='passed' AND origin<>'accounting' AND seen_last>=:a
            AND seen_first<=:b LIMIT 1""",
            t=tenant,
            s=site,
            m=mac,
            a=at - SETTLE,
            b=at + SETTLE,
        ).first()
    )


def _logged_lately(c, tenant, site, t) -> bool:
    """Whether a RADIUS server of the site sends its sign-in log. Then accounting
    and switches are not counted as sign-ins a second time."""
    return bool(
        run(
            c,
            """SELECT 1 FROM radius_servers WHERE tenant=:t AND site=:s AND last_log>:cut
            LIMIT 1""",
            t=tenant,
            s=site,
            cut=t - RECENT,
        ).first()
    )


def _events(c, tenant, site, items, t):
    """Fold sign-ins into ten-minute rows and store them."""
    folded: dict = {}
    for e in items:
        at = e.get("at") or t
        key = (
            at - at % BUCKET,
            e["outcome"],
            who(e.get("user", "")),
            e.get("mac", ""),
            e.get("nas") or e.get("nas_name", ""),
            e.get("port", ""),
            e.get("reason", "") if e["outcome"] == "failed" else "",
            e.get("server", ""),
        )
        held = folded.get(key)
        if held is None:
            folded[key] = {"hits": 1, "first": at, "last": at, "e": e}
        else:
            held["hits"] += 1
            held["first"], held["last"] = min(held["first"], at), max(held["last"], at)
    for key, held in folded.items():
        e = held["e"]
        names = dict(
            zip(
                ("bucket", "outcome", "who", "mac", "nas", "port", "reason", "server"),
                key,
                strict=True,
            )
        )
        run(
            c,
            """INSERT INTO radius_events(tenant,site,bucket,outcome,who,mac,nas,port,reason,
            server,user_name,nas_name,method,protocol,detail,policy,origin,hits,seen_first,
            seen_last) VALUES(:t,:s,:bucket,:outcome,:who,:mac,:nas,:port,:reason,:server,
            :user_name,:nas_name,:method,:protocol,:detail,:policy,:origin,:hits,:first,:last)
            ON CONFLICT(tenant,site,bucket,outcome,who,mac,nas,port,reason,server) DO UPDATE SET
            hits=radius_events.hits+excluded.hits,
            seen_last=CASE WHEN excluded.seen_last>radius_events.seen_last
              THEN excluded.seen_last ELSE radius_events.seen_last END""",
            t=tenant,
            s=site,
            user_name=e.get("user", "")[:128],
            nas_name=e.get("nas_name", "")[:80],
            method=e.get("method", "")[:20],
            protocol=e.get("protocol", "")[:60],
            detail=e.get("detail", "")[:200],
            policy=e.get("policy", "")[:80],
            origin=e.get("origin", "")[:20],
            hits=held["hits"],
            first=held["first"],
            last=held["last"],
            **names,
        )
        certificate = e.get("certificate")
        if certificate and certificate.get("subject"):
            expires = certificate.get("expires") or (
                held["last"] - held["last"] % DAY + (certificate["days"] + 1) * DAY
            )
            run(
                c,
                """INSERT INTO radius_certificates(tenant,site,subject,serial,issuer,who,
                user_name,mac,expires,seen) VALUES(:t,:s,:subject,:serial,:issuer,:who,
                :user,:mac,:expires,:seen) ON CONFLICT(tenant,site,subject,serial) DO UPDATE SET
                issuer=excluded.issuer,who=excluded.who,user_name=excluded.user_name,
                mac=excluded.mac,expires=excluded.expires,seen=excluded.seen""",
                t=tenant,
                s=site,
                subject=certificate["subject"][:120],
                serial=certificate.get("serial", "")[:64],
                issuer=certificate.get("issuer", "")[:120],
                who=names["who"],
                user=e.get("user", "")[:128],
                mac=names["mac"],
                expires=int(expires),
                seen=held["last"],
            )


def _stamp(record, t):
    received = record.get("received")
    if isinstance(received, (int, float)) and abs(received - t) < DAY:
        return int(received)
    return t


def split(c, remote, records):
    """Take a connector's syslog records apart: lines of the site's RADIUS servers
    are read here, the rest goes back. Returns the records that are not theirs."""
    rows = run(
        c,
        "SELECT id,address FROM radius_servers WHERE tenant=:t AND site=:s",
        t=remote["tenant"],
        s=remote["site"],
    ).all()
    if not rows:
        return records
    by_address = {r.address: r.id for r in rows}
    t = now()
    rest, lines, read = [], set(), set()
    events, accounting = [], []
    for record in records:
        source = record.get("source")
        raw = record.get("raw")
        server = by_address.get(source) if isinstance(source, str) else None
        if not server or not isinstance(raw, str):
            rest.append(record)
            continue
        lines.add(server)
        found = radius_logs.parse(
            raw, source, _assembler, (remote["tenant"], remote["site"])
        )
        if found is None:
            continue
        read.add(server)
        if who(found.get("user", "")) == radius_collector.CHECK_USER:
            continue  # the connector's own health check, which the server rejected
        found["at"] = _stamp(record, t)
        if found.pop("type") == "accounting":
            checked = _record(found | {"source": source}, 0, t)
            if checked:
                accounting.append(checked)
        else:
            found["server"] = source
            events.append(found)
    tenant, site = remote["tenant"], remote["site"]
    for column, ids in (("last_line", lines), ("last_log", read)):
        for uid in ids:
            run(c, f"UPDATE radius_servers SET {column}=:t WHERE id=:i", t=t, i=uid)
    if events:
        _events(c, tenant, site, events, t)
    if accounting:
        _sessions(c, tenant, site, accounting, t)
    return rest


def from_switch(c, device, raw, stamp):
    """What an enrolled switch logged about a sign-in or a RADIUS server
    (syslog_intake.store). Only kept where the site's RADIUS servers do not
    send their own, fuller log."""
    found = radius_logs.switch(raw)
    if found is None:
        return
    tenant, site, t = device["tenant"], device["site"], now()
    key = {"t": tenant, "s": site}
    if found["type"] == "outage":
        open_now = run(
            c,
            """SELECT id FROM radius_outages WHERE tenant=:t AND site=:s AND device=:d
            AND server=:a AND ended=0""",
            d=device["id"],
            a=found["server"],
            **key,
        ).scalar()
        if found["down"] and not open_now:
            run(
                c,
                """INSERT INTO radius_outages(id,tenant,site,server,device,device_name,started)
                VALUES(:i,:t,:s,:a,:d,:n,:at)""",
                i=secrets.token_hex(8),
                a=found["server"],
                d=device["id"],
                n=device.get("name") or "",
                at=stamp,
                **key,
            )
        elif not found["down"]:
            # One server answering again also ends "no server answers".
            run(
                c,
                """UPDATE radius_outages SET ended=:at WHERE tenant=:t AND site=:s
                AND device=:d AND server IN (:a,'') AND ended=0""",
                at=stamp,
                d=device["id"],
                a=found["server"],
                **key,
            )
        return
    if _logged_lately(c, tenant, site, t):
        return
    found.pop("type")
    if found["outcome"] == "passed" and found.get("mac"):
        # The start of the session may have arrived first.
        run(
            c,
            """DELETE FROM radius_events WHERE tenant=:t AND site=:s AND mac=:m
            AND origin='accounting' AND seen_last>=:a AND seen_first<=:b""",
            m=found["mac"],
            a=stamp - SETTLE,
            b=stamp + SETTLE,
            **key,
        )
    found.update(
        at=stamp, nas=device.get("address") or "", nas_name=device.get("name") or ""
    )
    _events(c, tenant, site, [found], t)


def accept_checks(c, remote, items):
    """Results of the checks this server makes over the relay (site_relay.py)."""
    if items:
        _checks(c, remote, items, now())


def _checks(c, remote, items, t):
    servers = {
        r["id"]: dict(r)
        for r in run(
            c,
            "SELECT id,state,fails FROM radius_servers WHERE tenant=:t AND site=:s",
            t=remote["tenant"],
            s=remote["site"],
        ).mappings()
    }
    for item in items:
        if not isinstance(item, dict) or item.get("server") not in servers:
            continue
        server = servers[item["server"]]
        at = item.get("at")
        at = at if type(at) is int and abs(at - t) < DAY else t
        certificate = item.get("certificate")
        if isinstance(certificate, dict):
            kept = {
                k: radius_logs.clean(certificate.get(k), 130)
                for k in ("subject", "issuer", "serial", "fingerprint")
            }
            for k in ("starts", "expires"):
                kept[k] = certificate[k] if type(certificate.get(k)) is int else 0
            run(
                c,
                """UPDATE radius_servers SET cert=:v,cert_checked=:at,cert_problem=''
                WHERE id=:i""",
                v=json.dumps(kept),
                at=at,
                i=server["id"],
            )
            continue
        if isinstance(item.get("certificate_error"), str):
            run(
                c,
                "UPDATE radius_servers SET cert_checked=:at,cert_problem=:p WHERE id=:i",
                at=at,
                p=item["certificate_error"][:40],
                i=server["id"],
            )
            continue
        ms = item.get("ms")
        ms = max(1, round(ms)) if isinstance(ms, (int, float)) and ms >= 0 else None
        error = item.get("error")
        error = error[:20] if isinstance(error, str) and error else ""
        answered = not error and ms is not None
        run(
            c,
            """INSERT INTO radius_checks(server,bucket,sent,answered,ms_sum,ms_max)
            VALUES(:i,:b,1,:a,:ms,:ms) ON CONFLICT(server,bucket) DO UPDATE SET
            sent=radius_checks.sent+1,answered=radius_checks.answered+excluded.answered,
            ms_sum=radius_checks.ms_sum+excluded.ms_sum,
            ms_max=CASE WHEN excluded.ms_max>radius_checks.ms_max THEN excluded.ms_max
              ELSE radius_checks.ms_max END""",
            i=server["id"],
            b=at - at % FINE,
            a=int(answered),
            ms=ms if answered else 0,
        )
        fails = 0 if answered else server["fails"] + 1
        if answered:
            state = "up"
        elif error == "secret":
            state = "secret"
        elif fails >= FAILS or error == "outside":
            state = "down"
        else:
            state = server["state"] or "up"
        run(
            c,
            """UPDATE radius_servers SET state=:st,checked=:at,fails=:f,problem=:p,
            ms=CASE WHEN :ok=1 THEN :ms ELSE ms END,
            since=CASE WHEN state=:st AND since>0 THEN since ELSE :at END WHERE id=:i""",
            st=state,
            at=at,
            f=fails,
            p=error,
            ok=int(answered),
            ms=ms or 0,
            i=server["id"],
        )
        server.update(state=state, fails=fails)


def days() -> int:
    return int(history.days("authentication"))


def prune(c):
    t = now()
    cut = t - days() * DAY
    # Sessions nobody ended and nobody mentioned for a day are over.
    run(
        c,
        """UPDATE radius_sessions SET ended=updated,cause='No more news of it'
        WHERE ended=0 AND updated<:lost""",
        lost=t - LOST,
    )
    run(c, "DELETE FROM radius_sessions WHERE ended>0 AND ended<:cut", cut=cut)
    run(c, "DELETE FROM radius_events WHERE bucket<:cut", cut=cut)
    run(c, "DELETE FROM radius_checks WHERE bucket<:cut", cut=cut)
    # What belonged to a server or connector that is gone (a removed site takes its
    # servers along, and these two tables hang on them without a site of their own).
    run(
        c,
        "DELETE FROM radius_checks WHERE server NOT IN (SELECT id FROM radius_servers)",
    )
    run(
        c,
        """DELETE FROM radius_receivers WHERE connector NOT IN
        (SELECT id FROM site_connectors WHERE revoked IS NULL)""",
    )
    run(c, "DELETE FROM radius_outages WHERE ended>0 AND ended<:cut", cut=cut)
    run(
        c,
        "DELETE FROM radius_certificates WHERE seen<:cut OR expires<:gone",
        cut=cut,
        gone=t - 30 * DAY,
    )


# ------------------------------------------------------------------ names


def _devices(c, tenant) -> dict:
    """Enrolled devices by (site, address), to link a switch or controller."""
    return {
        (r.site, r.address): {"id": r.id, "name": r.name, "platform": r.platform}
        for r in run(
            c,
            "SELECT id,site,address,name,platform FROM devices WHERE tenant=:t",
            t=tenant,
        )
    }


def _listed(values, size=400):
    """(":m0,:m1,…", params) for an IN list, a few hundred values at a time."""
    values = sorted({v for v in values if v})
    for i in range(0, len(values), size):
        params = {f"m{n}": v for n, v in enumerate(values[i : i + size])}
        yield ",".join(f":{k}" for k in params), params


def _client_names(c, user, macs) -> dict:
    """What a device is called: a nickname someone gave it, else its host name. Only
    from the site in view: a laptop that visited two sites keeps what each calls it."""
    from tenancy import scope

    found: dict[str, str] = {}
    for listed, params in _listed(macs):
        for sql in (
            f"""SELECT mac,name FROM client_aliases WHERE tenant=:tenant
            AND (:scope='' OR site=:scope) AND mac IN ({listed})""",
            f"""SELECT mac,hostname FROM client_identities WHERE tenant=:tenant
            AND (:scope='' OR site=:scope) AND hostname IS NOT NULL AND mac IN ({listed}) ORDER BY last_seen DESC""",
        ):
            for mac, name in run(c, sql, **scope(user), **params):
                if name:
                    found.setdefault(mac, name)
    return found


def _vendor(mac) -> str:
    """Who made the device, by its MAC address, or empty."""
    return (mac_vendors.name(mac) or "") if mac_vendors and mac else ""


class Addresses:
    """Which IP address a device had at a moment, for rows that do not say. A sign-in
    happens before the device has an address, and many switches never report one. The
    device's own RADIUS session knows best, then what Stratum read from switches and
    controllers (netsearch.client_places)."""

    def __init__(self, c, tenant, wanted):
        """wanted: (mac, first, last) of every row that will be asked about."""
        wanted = [w for w in wanted if w[0]]
        self.held: dict[str, list] = {}
        if not wanted:
            return
        span = {
            "first": min(w[1] for w in wanted) - SETTLE,
            "last": max(w[2] for w in wanted) + SETTLE,
            "t": tenant,
        }
        for listed, params in _listed(w[0] for w in wanted):
            for source, sql in (
                (
                    "session",
                    f"""SELECT mac,site,ip,ip6,started AS first,
                    CASE WHEN ended>0 THEN ended ELSE updated+{DAY} END AS last
                    FROM radius_sessions WHERE tenant=:t AND mac IN ({listed})
                    AND (ip<>'' OR ip6<>'') AND started<=:last AND updated>=:first-{DAY}
                    ORDER BY started DESC,id""",
                ),
                (
                    "network",
                    f"""SELECT mac,site,ip,'' AS ip6,since AS first,last_seen AS last
                    FROM client_places WHERE tenant=:t AND mac IN ({listed})
                    AND ip IS NOT NULL AND ip<>'' AND since<=:last AND last_seen>=:first
                    ORDER BY last_seen DESC,since DESC,site""",
                ),
            ):
                for r in run(c, sql, **span, **params):
                    self.held.setdefault(r.mac, []).append(
                        (source, r.site, r.first, r.last, r.ip or r.ip6)
                    )

    def at(self, mac, site, first, last) -> tuple[str, str]:
        """(address, "session" or "network"), or two empty texts."""
        for source, where, start, end, ip in self.held.get(mac, ()):
            if where == site and start <= last + SETTLE and end >= first - SETTLE:
                return ip, source
        return "", ""


def _like(q: str) -> str:
    text = (
        q.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    )
    return f"%{text}%"


def _where_text(alias, columns):
    return (
        "("
        + " OR ".join(f"LOWER({alias}.{k}) LIKE :find ESCAPE '\\'" for k in columns)
        + ")"
    )


# A session that had an address (:v), by its own word or, where the switch did not say,
# by what Stratum saw on the network while the session was open.
HELD = """x.ip=:v OR x.ip6=:v OR (x.ip='' AND x.ip6='' AND EXISTS(
 SELECT 1 FROM client_places p WHERE p.tenant=x.tenant AND p.site=x.site AND p.mac=x.mac
 AND p.ip=:v AND p.last_seen>=x.started
 AND p.since<=CASE WHEN x.ended>0 THEN x.ended ELSE x.updated END{then}))"""
# With a moment (:at), the network must have seen the address on the device around then.
THEN = " AND p.since<=:at AND p.last_seen>=:at-1800"


def _place(row) -> str:
    """Where a session or sign-in happened, in a few words."""
    at = row["nas_name"] or row["nas"]
    if row.get("ssid"):
        return f"{row['ssid']} · {row.get('ap') or at}"
    return f"{at} · {row['port']}" if row["port"] else at


def _session_span(r):
    return r["mac"], r["started"], r["ended"] or r["updated"]


def _session_row(r, devices, names, t, addresses=None):
    device = devices.get((r["site"], r["nas"]))
    live = not r["ended"]
    ip, ip_from = r["ip"] or r["ip6"], "radius"
    if not ip and addresses:
        ip, ip_from = addresses.at(
            r["mac"], r["site"], r["started"], r["ended"] or r["updated"]
        )
    return named(r["user_name"]) | {
        "id": r["id"],
        "site": r["site"],
        "user": r["user_name"],
        "who": r["who"],
        "person": person(r["user_name"], r["mac"]),
        "mac": r["mac"],
        "client": names.get(r["mac"], ""),
        "vendor": _vendor(r["mac"]),
        "ip": ip,
        "ip_from": ip_from if ip else "",
        "nas": r["nas"],
        "nas_name": device["name"] if device else r["nas_name"] or r["nas"],
        "device": device["id"] if device else None,
        "port": r["port"],
        "medium": r["medium"],
        "ssid": r["ssid"],
        "ap": r["ap"],
        "vlan": r["vlan"],
        "method": r["method"],
        "role": r["role"],
        "profile": r["profile"],
        "started": r["started"],
        "updated": r["updated"],
        "ended": r["ended"],
        "seconds": max(r["seconds"], t - r["started"]) if live else r["seconds"],
        "rx": r["rx"],
        "tx": r["tx"],
        "cause": r["cause"],
    }


def _event_span(r):
    return r["mac"], r["seen_first"], r["seen_last"]


def _event_row(r, devices, names, servers, addresses=None):
    device = devices.get((r["site"], r["nas"]))
    title = REASONS.get(r["reason"], REASONS["other"])
    failed = r["outcome"] == "failed"
    ip, ip_from = (
        addresses.at(r["mac"], r["site"], r["seen_first"], r["seen_last"])
        if addresses
        else ("", "")
    )
    return named(r["user_name"]) | {
        "site": r["site"],
        "at": r["seen_last"],
        "first": r["seen_first"],
        "hits": r["hits"],
        "outcome": r["outcome"],
        "user": r["user_name"],
        "who": r["who"],
        "mac": r["mac"],
        "client": names.get(r["mac"], ""),
        "vendor": _vendor(r["mac"]),
        "ip": ip,
        "ip_from": ip_from,
        "nas": r["nas"],
        "nas_name": device["name"] if device else r["nas_name"] or r["nas"],
        "device": device["id"] if device else None,
        "port": r["port"],
        "method": r["method"],
        "protocol": r["protocol"],
        "reason": r["reason"] if failed else "",
        "title": title[0] if failed else "",
        "detail": r["detail"],
        "policy": r["policy"],
        "server": servers.get((r["site"], r["server"]), r["server"]),
        "origin": r["origin"],
    }


def _server_names(c, tenant) -> dict:
    return {
        (r.site, r.address): r.name
        for r in run(
            c, "SELECT site,address,name FROM radius_servers WHERE tenant=:t", t=tenant
        )
    }


def _reason(name) -> dict:
    title, text, fix = REASONS.get(name, REASONS["other"])
    return {"reason": name, "title": title, "text": text, "fix": fix}


# ------------------------------------------------------------------ findings


def _day(stamp) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(stamp))


def findings(c, tenant, site, t, held=()) -> list[dict]:
    """What needs attention at a site right now: {"key", "kind", "label", "text"}.
    The Overview lists them and alerts() tells the channels. held names what is
    already being alerted on, which ends a little later than it began."""
    key = {"t": tenant, "s": site}
    out = []
    first = t - t % BUCKET - BUCKET  # the last 10 to 20 minutes
    # 1. Many more failures than usual.
    recent = run(
        c,
        """SELECT COALESCE(SUM(hits),0) FROM radius_events WHERE tenant=:t AND site=:s
        AND outcome='failed' AND bucket>=:b""",
        b=first,
        **key,
    ).scalar()
    before = run(
        c,
        """SELECT COALESCE(SUM(hits),0) FROM radius_events WHERE tenant=:t AND site=:s
        AND outcome='failed' AND bucket>=:a AND bucket<:b""",
        a=first - DAY,
        b=first,
        **key,
    ).scalar()
    usual = before * 2 * BUCKET / DAY
    floor, times = (
        (SPIKE_FLOOR // 2, SPIKE_TIMES / 2)
        if "spike" in held
        else (SPIKE_FLOOR, SPIKE_TIMES)
    )
    if recent >= floor and recent >= times * max(usual, 1):
        top = run(
            c,
            """SELECT reason,SUM(hits) AS n FROM radius_events WHERE tenant=:t AND site=:s
            AND outcome='failed' AND bucket>=:b GROUP BY reason ORDER BY n DESC,reason LIMIT 1""",
            b=first,
            **key,
        ).first()
        why = REASONS.get(top.reason, REASONS["other"])[0] if top else ""
        out.append(
            {
                "key": "spike",
                "kind": "spike",
                "label": "Sign-in failures",
                "text": f"{recent} failed sign-ins in the last 20 minutes, usually about "
                f"{round(usual)}" + (f". Most often: {why.lower()}" if why else ""),
            }
        )
    # 2. Guessing: one device trying many names, or many devices trying one name.
    rows = run(
        c,
        """SELECT who,mac,MAX(user_name) AS user_name,SUM(hits) AS hits FROM radius_events
        WHERE tenant=:t AND site=:s AND outcome='failed'
        AND reason IN ('credentials','unknown_user','account_locked') AND bucket>=:b
        GROUP BY who,mac""",
        b=first,
        **key,
    ).all()
    by_mac: dict = {}
    by_who: dict = {}
    for r in rows:
        if not person(r.user_name, r.mac):
            continue
        if r.mac:
            by_mac.setdefault(r.mac, set()).add(r.who)
        entry = by_who.setdefault(
            r.who, {"name": named(r.user_name)["name"], "macs": set(), "hits": 0}
        )
        entry["hits"] += r.hits
        if r.mac:
            entry["macs"].add(r.mac)
    for mac, tried in sorted(by_mac.items()):
        if len(tried) >= GUESS_NAMES:
            out.append(
                {
                    "key": f"guess/device/{mac}",
                    "kind": "guessing",
                    "label": f"Password guessing from {mac}",
                    "text": f"{len(tried)} different user names failed from this one device "
                    "in 20 minutes",
                    "mac": mac,
                }
            )
    for name, entry in sorted(by_who.items()):
        if len(entry["macs"]) >= GUESS_DEVICES and entry["hits"] >= GUESS_TRIES:
            out.append(
                {
                    "key": f"guess/user/{name}",
                    "kind": "guessing",
                    "label": f"Password guessing against {entry['name']}",
                    "text": f"{entry['hits']} failed sign-ins from {len(entry['macs'])} "
                    "devices in 20 minutes",
                    "who": name,
                }
            )
    # 3. One person signed in at two sites at once.
    for r in run(
        c,
        """SELECT a.who,MAX(a.user_name) AS user_name,MIN(b.site) AS other
        FROM radius_sessions a JOIN radius_sessions b ON b.tenant=a.tenant AND b.who=a.who
        AND b.site<>a.site AND b.ended=0 AND b.updated>:live AND b.mac<>a.mac
        WHERE a.tenant=:t AND a.site=:s AND a.ended=0 AND a.updated>:live AND a.who<>''
        GROUP BY a.who ORDER BY a.who LIMIT 50""",
        live=t - 4 * HOUR,
        **key,
    ):
        if person(r.user_name):
            out.append(
                {
                    "key": f"two/{r.who}",
                    "kind": "two_sites",
                    "label": f"{named(r.user_name)['name']} at two sites",
                    "text": f"signed in at {site} and at another site at the same time",
                    "other": r.other,
                    "who": r.who,
                }
            )
    # 4 and 5. RADIUS servers: no answer, and a certificate about to end.
    called = {}
    for r in run(
        c,
        """SELECT id,name,address,probe,state,problem,cert FROM radius_servers
        WHERE tenant=:t AND site=:s ORDER BY name""",
        **key,
    ):
        called[r.address] = r.name
        if r.probe != "off" and r.state in ("down", "secret"):
            text = CHECK_WORDS.get(r.problem, "It does not answer.")
            out.append(
                {
                    "key": f"server/{r.id}",
                    "kind": "server",
                    "label": f"RADIUS server {r.name}",
                    "text": text[0].lower() + text[1:].rstrip("."),
                    "server": r.id,
                }
            )
        expires = _loads(r.cert).get("expires")
        if expires and expires - t < SERVER_CERT_DAYS * DAY:
            out.append(
                {
                    "key": f"cert/{r.id}",
                    "kind": "certificate",
                    "label": f"Certificate of RADIUS server {r.name}",
                    "text": f"expired on {_day(expires)}, devices can no longer sign in"
                    if expires <= t
                    else f"expires on {_day(expires)}",
                    "server": r.id,
                }
            )
    # 6. Certificates of devices about to end.
    ending = run(
        c,
        """SELECT COUNT(*) AS n,MIN(expires) AS first FROM radius_certificates
        WHERE tenant=:t AND site=:s AND expires>:now AND expires<:soon AND seen>:seen""",
        now=t,
        soon=t + CLIENT_CERT_DAYS * DAY,
        seen=t - 30 * DAY,
        **key,
    ).first()
    if ending.n:
        out.append(
            {
                "key": "client-certificates",
                "kind": "certificate",
                "label": "Device certificates",
                "text": f"{ending.n} expire within {CLIENT_CERT_DAYS} days, the first on "
                f"{_day(ending.first)}",
            }
        )
    # 7. Switches that get no answer from a RADIUS server.
    for r in run(
        c,
        """SELECT server,COUNT(DISTINCT device) AS n,MIN(device_name) AS name
        FROM radius_outages WHERE tenant=:t AND site=:s AND ended=0 AND started>:cut
        GROUP BY server ORDER BY server""",
        cut=t - DAY,
        **key,
    ):
        whom = r.name if r.n == 1 else f"{r.n} switches"
        out.append(
            {
                "key": f"dead/{r.server or 'all'}",
                "kind": "server",
                "label": f"RADIUS server {called.get(r.server, r.server)}"
                if r.server
                else "RADIUS servers",
                "text": f"{whom} get{'s' if r.n == 1 else ''} no answer from "
                + ("it" if r.server else "any server"),
            }
        )
    return out


def _loads(text) -> dict:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


_ENDED = {
    "spike": ("Sign-in failures", " · back to the usual number"),
    "guess": ("Password guessing", " · stopped"),
    "two": ("One user at two sites", " · no longer at two sites"),
    "server": ("RADIUS server", " · answers again"),
    "cert": ("Certificate of a RADIUS server", " · renewed"),
    "client-certificates": ("Device certificates", " · none expire soon"),
    "dead": ("RADIUS server", " · answers the switches again"),
}


def _named_site(user, site, finding):
    """findings() goes to everybody who gets the alerts of one site, so it does not
    name the other. The page does, for those who have access to that site too."""
    other, sites = finding["other"], user.get("sites")
    finding = {k: v for k, v in finding.items() if k != "other"}
    if sites is None or other in sites:
        finding["text"] = f"signed in at {site} and {other} at the same time"
    return finding


def alerts(c, tenant, site, previous):
    """key, label, down, words for alerts.evaluate: one for each thing findings()
    names, and one that ends each of those it no longer names."""
    held = {k.lstrip("~") for k, v in previous.items() if v}
    found = (
        {f["key"]: f for f in findings(c, tenant, site, now(), held)}
        if enabled(c, tenant, site)
        else {}
    )
    for key, f in found.items():
        yield key, f["label"], True, (" · " + f["text"], "")
    names = None
    for key in sorted(held - found.keys()):
        label, over = _ENDED.get(key.split("/")[0], ("Authentication", " · over"))
        kind, _, rest = key.partition("/")
        if kind in ("server", "cert", "dead") and rest and names is None:
            names = {}
            for r in run(
                c,
                "SELECT id,name,address FROM radius_servers WHERE tenant=:t AND site=:s",
                t=tenant,
                s=site,
            ):
                names[r.id] = names[r.address] = r.name
        if kind == "server" and rest:
            label = f"{label} {names.get(rest, '')}".strip()
        elif kind == "cert" and rest:
            label = f"Certificate of RADIUS server {names.get(rest, '')}".strip()
        elif kind == "guess":
            aim = "from" if rest.startswith("device/") else "against"
            label = f"{label} {aim} {rest.split('/', 1)[-1]}"
        elif kind == "two":
            label = f"{rest} at two sites"
        elif kind == "dead":
            label = (
                f"{label} {names.get(rest, rest)}"
                if rest != "all"
                else "RADIUS servers"
            )
        yield key, label, False, ("", over)


# ------------------------------------------------------------------ console


def _site_rows(c, user, site):
    where, params = _where(user, site, "s")
    return run(
        c,
        f"""SELECT s.name,r.enabled,r.port,r.changed FROM sites s LEFT JOIN radius_sites r
        ON r.tenant=s.tenant AND r.site=s.name
        WHERE {where.replace("s.site", "s.name")} ORDER BY s.name""",
        **params,
    ).all()


def overview(user, site="", hours=24):
    """The figures of the Overview page."""
    if hours not in WINDOWS:
        raise HTTPException(422, "Unknown period")
    where, params = _where(user, site, "x")
    t = now()
    since = t - hours * HOUR
    hidden = bool(user.get("monitor_only"))
    step = BUCKET if hours <= 6 else HOUR if hours <= 72 else 6 * HOUR
    with db.engine.connect() as c:
        sites = _site_rows(c, user, site)
        on = [s.name for s in sites if s.enabled]
        devices = _devices(c, user["tenant"])
        live = (
            run(
                c,
                f"""SELECT x.site,x.who,x.user_name,x.mac,x.medium,x.method,x.vlan,x.ssid,x.nas,
                x.nas_name FROM radius_sessions x WHERE {where} AND x.ended=0 AND x.updated>:live""",
                live=t - LOST,
                **params,
            )
            .mappings()
            .all()
        )
        counted: dict[str, dict] = {
            k: {} for k in ("medium", "method", "vlan", "ssid", "nas")
        }
        for r in live:
            for k in ("medium", "method", "vlan", "ssid"):
                if r[k]:
                    counted[k][r[k]] = counted[k].get(r[k], 0) + 1
            spot = (r["site"], r["nas"])
            counted["nas"][spot] = counted["nas"].get(spot, 0) + 1
        nas_names = {(r["site"], r["nas"]): r["nas_name"] for r in live}
        timeline: dict[int, dict] = {}
        for r in run(
            c,
            f"""SELECT x.bucket,x.outcome,SUM(x.hits) AS n FROM radius_events x
            WHERE {where} AND x.bucket>=:since GROUP BY x.bucket,x.outcome""",
            since=since - since % step,
            **params,
        ):
            slot = timeline.setdefault(
                r.bucket - r.bucket % step, {"passed": 0, "failed": 0}
            )
            slot[r.outcome] = slot.get(r.outcome, 0) + int(r.n)
        passed = sum(v["passed"] for v in timeline.values())
        failed = sum(v["failed"] for v in timeline.values())
        reasons = [
            _reason(r.reason)
            | {"hits": int(r.n), "users": r.users, "devices": r.devices}
            for r in run(
                c,
                f"""SELECT x.reason,SUM(x.hits) AS n,COUNT(DISTINCT x.who) AS users,
                COUNT(DISTINCT x.mac) AS devices FROM radius_events x WHERE {where}
                AND x.outcome='failed' AND x.bucket>=:since GROUP BY x.reason ORDER BY n DESC,x.reason""",
                since=since,
                **params,
            )
        ]
        users, clients = [], []
        if not hidden:
            users = _failing(c, where, params, since, "who")
            clients = _failing(c, where, params, since, "mac")
            names = _client_names(c, user, [d["mac"] for d in clients])
            for d in clients:
                d["client"] = names.get(d["mac"], "")
                d["vendor"] = _vendor(d["mac"])
        attention, twice = [], set()
        for name in on:
            for f in findings(c, user["tenant"], name, t):
                if hidden and f["kind"] in ("guessing", "two_sites"):
                    continue
                if f["kind"] == "two_sites":
                    if f["who"] in twice:
                        continue  # each of the two sites says it
                    twice.add(f["who"])
                    f = _named_site(user, name, f)
                attention.append({**f, "site": name})
        servers = run(
            c,
            f"""SELECT COUNT(*) AS n,SUM(CASE WHEN x.probe<>'off' AND x.state IN ('down','secret')
            THEN 1 ELSE 0 END) AS down FROM radius_servers x WHERE {where}""",
            **params,
        ).first()
    people = {r["who"] for r in live if person(r["user_name"], r["mac"])}
    top = sorted(counted["nas"].items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    return {
        "sites": [{"site": s.name, "enabled": bool(s.enabled)} for s in sites],
        "enabled": bool(on),
        "hours": hours,
        "since": since,
        "until": t,
        "step": step,
        "active": {
            "sessions": len(live),
            "users": len(people),
            "devices": len({r["mac"] for r in live if r["mac"]}),
            **{k: counted["medium"].get(k, 0) for k in ("wired", "wireless", "vpn")},
        },
        "signins": {"passed": passed, "failed": failed},
        "timeline": [{"bucket": b, **v} for b, v in sorted(timeline.items())],
        "reasons": reasons,
        "failing_users": users,
        "failing_devices": clients,
        "methods": _ranked(counted["method"]),
        "vlans": _ranked(counted["vlan"]),
        "ssids": _ranked(counted["ssid"]),
        "nas": [
            {
                "nas": spot[1],
                "site": spot[0],
                "name": (devices.get(spot) or {}).get("name")
                or nas_names.get(spot)
                or spot[1],
                "device": (devices.get(spot) or {}).get("id"),
                "sessions": n,
            }
            for spot, n in top
        ],
        "attention": attention,
        "servers": {"total": servers.n, "down": int(servers.down or 0)},
        "clients_hidden": hidden,
        "days": days(),
        "generated": t,
    }


def _ranked(counts, limit=8):
    return [
        {"name": k, "sessions": n}
        for k, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    ]


def _failing(c, where, params, since, column):
    """The users or devices with the most failed sign-ins, each with its main reason."""
    rows = run(
        c,
        f"""SELECT x.{column} AS subject,x.reason,SUM(x.hits) AS n,MAX(x.seen_last) AS last,
        MAX(x.user_name) AS user_name,MAX(x.mac) AS mac,COUNT(DISTINCT x.who) AS users,
        COUNT(DISTINCT x.mac) AS devices FROM radius_events x WHERE {where}
        AND x.outcome='failed' AND x.bucket>=:since AND x.{column}<>''
        GROUP BY x.{column},x.reason ORDER BY x.{column},x.reason""",
        since=since,
        **params,
    ).all()
    found: dict = {}
    for r in rows:
        if column == "who" and not person(r.user_name):
            continue  # a computer or a MAC address, listed with the devices
        entry = found.setdefault(
            r.subject,
            named(r.user_name)
            | {
                "who": r.subject if column == "who" else "",
                "user": r.user_name,
                "mac": r.mac if column == "mac" else "",
                "hits": 0,
                "last": 0,
                "top": 0,
                "others": r.devices if column == "who" else r.users,
            },
        )
        entry["hits"] += int(r.n)
        entry["last"] = max(entry["last"], r.last)
        entry["others"] = max(
            entry["others"], r.devices if column == "who" else r.users
        )
        if r.n > entry["top"]:
            entry.update(top=int(r.n), **_reason(r.reason))
    ranked = sorted(found.values(), key=lambda e: -e["hits"])[:10]
    for entry in ranked:
        del entry["top"], entry["text"]
    return ranked


def _query(q):
    """A search text, and the MAC address it is when it is one."""
    q = (q or "").strip()[:128]
    return q, radius_collector.mac(q) if len(q) >= 12 else None


def sessions(user, site="", state="active", q="", limit=LIMIT):
    """Who is on which port or wireless network, now or lately."""
    from tenancy import require_clients

    require_clients(user)
    if state not in ("active", "ended", "all"):
        raise HTTPException(422, "Unknown state")
    where, params = _where(user, site, "x")
    t = now()
    q, mac = _query(q)
    if state == "active":
        where += " AND x.ended=0 AND x.updated>:live"
    elif state == "ended":
        where += " AND (x.ended>0 OR x.updated<=:live)"
    params["live"] = t - LOST
    if mac:
        where += " AND x.mac=:mac"
        params["mac"] = mac
    elif q:
        where += " AND " + _where_text(
            "x",
            (
                "who",
                "user_name",
                "mac",
                "ip",
                "port",
                "nas_name",
                "nas",
                "ssid",
                "vlan",
                "ap",
            ),
        )
        params["find"] = _like(q)
    order = "x.started DESC,x.id" if state == "active" else "x.updated DESC,x.id"
    limit = max(1, min(int(limit), 1000))
    with db.engine.connect() as c:
        total = run(
            c, f"SELECT COUNT(*) FROM radius_sessions x WHERE {where}", **params
        ).scalar()
        rows = (
            run(
                c,
                f"SELECT x.* FROM radius_sessions x WHERE {where} ORDER BY {order} LIMIT :n",
                n=limit,
                **params,
            )
            .mappings()
            .all()
        )
        devices = _devices(c, user["tenant"])
        names = _client_names(c, user, [r["mac"] for r in rows])
        addresses = Addresses(
            c, user["tenant"], [_session_span(r) for r in rows if not r["ip"]]
        )
        on = any(s.enabled for s in _site_rows(c, user, site))
    return {
        "sessions": [_session_row(r, devices, names, t, addresses) for r in rows],
        "total": total,
        "state": state,
        "enabled": on,
        "generated": t,
    }


def signins(user, site="", hours=24, outcome="", reason="", q="", limit=LIMIT):
    """Sign-ins that passed and failed, newest first, each failure with its reason."""
    from tenancy import require_clients

    require_clients(user)
    if hours not in WINDOWS or outcome not in ("", "passed", "failed"):
        raise HTTPException(422, "Unknown filter")
    where, params = _where(user, site, "x")
    everyone, scope = where, dict(params)
    t = now()
    where += " AND x.bucket>=:since"
    params["since"] = t - hours * HOUR - BUCKET
    q, mac = _query(q)
    if outcome:
        where += " AND x.outcome=:outcome"
        params["outcome"] = outcome
    if reason:
        where += " AND x.outcome='failed' AND x.reason=:reason"
        params["reason"] = reason[:40]
    if mac:
        where += " AND x.mac=:mac"
        params["mac"] = mac
    elif q:
        where += " AND " + _where_text(
            "x",
            ("who", "user_name", "mac", "port", "nas_name", "nas", "detail", "policy"),
        )
        params["find"] = _like(q)
    limit = max(1, min(int(limit), 1000))
    with db.engine.connect() as c:
        counts = {
            r.outcome: int(r.n)
            for r in run(
                c,
                f"SELECT x.outcome,SUM(x.hits) AS n FROM radius_events x WHERE {where} GROUP BY x.outcome",
                **params,
            )
        }
        rows = (
            run(
                c,
                f"""SELECT x.* FROM radius_events x WHERE {where}
                ORDER BY x.seen_last DESC,x.bucket DESC,x.who,x.mac,x.outcome,x.nas,x.port,x.reason,x.server LIMIT :n""",
                n=limit,
                **params,
            )
            .mappings()
            .all()
        )
        reasons = [
            _reason(r.reason) | {"hits": int(r.n)}
            for r in run(
                c,
                f"""SELECT x.reason,SUM(x.hits) AS n FROM radius_events x WHERE {where}
                AND x.outcome='failed' GROUP BY x.reason ORDER BY n DESC,x.reason""",
                **params,
            )
        ]
        # Who fails most in the period, whatever the list is filtered to.
        users = _failing(c, everyone, scope, params["since"], "who")
        clients = _failing(c, everyone, scope, params["since"], "mac")
        devices = _devices(c, user["tenant"])
        names = _client_names(
            c, user, [r["mac"] for r in rows] + [d["mac"] for d in clients]
        )
        for d in clients:
            d["client"] = names.get(d["mac"], "")
            d["vendor"] = _vendor(d["mac"])
        servers = _server_names(c, user["tenant"])
        addresses = Addresses(c, user["tenant"], [_event_span(r) for r in rows])
        on = any(s.enabled for s in _site_rows(c, user, site))
    return {
        "signins": [_event_row(r, devices, names, servers, addresses) for r in rows],
        "failing_users": users,
        "failing_devices": clients,
        "passed": counts.get("passed", 0),
        "failed": counts.get("failed", 0),
        "reasons": reasons,
        "hours": hours,
        "enabled": on,
        "generated": t,
    }


def _address(q):
    try:
        return str(ipaddress.ip_address(q))
    except ValueError:
        return None


def identities(user, site="", q="", at=0):
    """Users and devices. Without a search: who was seen, with how many devices and
    where last. With one: everything known about a user, a device (MAC address) or
    an address, and for an address at a time, who had it then."""
    from tenancy import require_clients

    require_clients(user)
    t = now()
    q, mac = _query(q)
    with db.engine.connect() as c:
        devices = _devices(c, user["tenant"])
        if not q:
            return _directory(c, user, site, devices, t)
        # A search covers every site the account may see: people move.
        where, params = _where(user, "", "x")
        address = None if mac else _address(q)
        if mac:
            kind, match, value = "device", "x.mac=:v", mac
        elif address:
            kind, match, value = (
                "address",
                f"({HELD.format(then=THEN if at else '')})",
                address,
            )
        else:
            kind, match, value = "user", "x.who=:v", who(q)
            known = (
                run(
                    c,
                    f"SELECT 1 FROM radius_sessions x WHERE {where} AND x.who=:v LIMIT 1",
                    v=value,
                    **params,
                ).first()
                or run(
                    c,
                    f"SELECT 1 FROM radius_events x WHERE {where} AND x.who=:v LIMIT 1",
                    v=value,
                    **params,
                ).first()
            )
            if not known:
                return _matches(c, where, params, q, t)
        clause = f"{where} AND {match}"
        if kind == "address" and at:
            clause += " AND x.started<=:at AND (x.ended=0 OR x.ended>=:at)"
            params["at"] = int(at)
        held = (
            run(
                c,
                f"""SELECT x.* FROM radius_sessions x WHERE {clause}
                ORDER BY x.started DESC,x.id LIMIT 300""",
                v=value,
                **params,
            )
            .mappings()
            .all()
        )
        seen = []
        if kind != "address":
            seen = (
                run(
                    c,
                    f"""SELECT x.* FROM radius_events x WHERE {where} AND {match}
                    ORDER BY x.seen_last DESC,x.bucket DESC,x.who,x.mac,x.outcome,x.nas,x.port,x.reason,x.server LIMIT 300""",
                    v=value,
                    **params,
                )
                .mappings()
                .all()
            )
        names = _client_names(c, user, [r["mac"] for r in [*held, *seen]])
        servers = _server_names(c, user["tenant"])
        addresses = Addresses(
            c,
            user["tenant"],
            [_session_span(r) for r in held if not r["ip"]]
            + [_event_span(r) for r in seen],
        )
        certificates = []
        if kind != "address":
            column = "mac" if kind == "device" else "who"
            certificates = [
                _certificate(r, t)
                for r in run(
                    c,
                    f"""SELECT x.* FROM radius_certificates x WHERE {where} AND x.{column}=:v
                    ORDER BY x.expires,x.subject,x.serial""",
                    v=value,
                    **params,
                ).mappings()
            ]
    rows = [_session_row(r, devices, names, t, addresses) for r in held]
    events = [_event_row(r, devices, names, servers, addresses) for r in seen]
    timeline = sorted(
        [{"type": "session", "at": r["started"], **r} for r in rows]
        # A session that started is already there as a session.
        + [{"type": "signin", **e} for e in events if e["origin"] != "accounting"],
        key=lambda e: -e["at"],
    )[:400]
    return {
        "kind": kind,
        "subject": _subject(kind, value, rows, events, names),
        "at": int(at) if kind == "address" and at else 0,
        "summary": _summary(kind, rows, events, t),
        "certificates": certificates,
        "timeline": timeline,
        "generated": t,
    }


def _subject(kind, value, rows, events, names) -> dict:
    if kind == "user":
        shown = next((r["user"] for r in [*rows, *events] if r["user"]), value)
        return {"name": named(shown)["name"] or shown, "user": shown, "who": value}
    if kind == "device":
        return {"name": names.get(value) or value, "mac": value}
    return {"name": value, "ip": value}


def _summary(kind, rows, events, t) -> dict:
    """What the timeline adds up to: the devices of a user, the users of a device,
    or who held an address."""
    groups: dict = {}
    for r in rows:
        part = (
            r["mac"]
            if kind == "user"
            else r["who"]
            if kind == "device"
            else (r["who"], r["mac"])
        )
        if not part:
            continue
        g = groups.setdefault(
            part,
            {
                "user": r["user"],
                "name": r["name"],
                "realm": r["realm"],
                "account": r["account"],
                "who": r["who"],
                "mac": r["mac"],
                "client": r["client"],
                "vendor": r["vendor"],
                "sessions": 0,
                "first": r["started"],
                "last": 0,
                "active": False,
                "where": "",
                "ip": "",
            },
        )
        g["sessions"] += 1
        g["first"] = min(g["first"], r["started"])
        seen = r["ended"] or r["updated"]
        if seen >= g["last"]:
            g.update(last=seen, where=_place(r), ip=r["ip"] or g["ip"], site=r["site"])
        g["active"] = g["active"] or not r["ended"]
    listed = sorted(groups.values(), key=lambda g: -g["last"])
    stamps = [r["started"] for r in rows] + [e["first"] for e in events]
    return {
        "items": listed[:100],
        "sessions": len(rows),
        "active": sum(1 for r in rows if not r["ended"]),
        "sites": sorted({r["site"] for r in rows} | {e["site"] for e in events}),
        "addresses": sorted({r["ip"] for r in rows if r["ip"]})[:50],
        "first": min(stamps) if stamps else 0,
        "last": max(
            [r["ended"] or r["updated"] for r in rows] + [e["at"] for e in events],
            default=0,
        ),
        "failed": sum(
            e["hits"]
            for e in events
            if e["outcome"] == "failed" and e["at"] > t - 7 * DAY
        ),
        "passed": sum(
            e["hits"]
            for e in events
            if e["outcome"] == "passed" and e["at"] > t - 7 * DAY
        ),
        "data": sum(r["rx"] + r["tx"] for r in rows),
    }


def _matches(c, where, params, q, t):
    """Names that contain the search text, when none is exactly it."""
    rows = run(
        c,
        f"""SELECT x.who,MAX(x.user_name) AS user_name,MAX(x.updated) AS last,
        COUNT(DISTINCT x.mac) AS devices FROM radius_sessions x WHERE {where}
        AND (LOWER(x.user_name) LIKE :find ESCAPE '\\' OR LOWER(x.port) LIKE :find ESCAPE '\\'
        OR LOWER(x.nas_name) LIKE :find ESCAPE '\\') AND x.who<>''
        GROUP BY x.who ORDER BY last DESC,x.who LIMIT 50""",
        find=_like(q),
        **params,
    ).all()
    found = {
        r.who: named(r.user_name)
        | {"who": r.who, "user": r.user_name, "last": r.last, "devices": r.devices}
        for r in rows
    }
    for r in run(
        c,
        f"""SELECT x.who,MAX(x.user_name) AS user_name,MAX(x.seen_last) AS last
        FROM radius_events x WHERE {where} AND LOWER(x.user_name) LIKE :find ESCAPE '\\'
        AND x.who<>'' GROUP BY x.who ORDER BY last DESC,x.who LIMIT 50""",
        find=_like(q),
        **params,
    ):
        found.setdefault(
            r.who,
            named(r.user_name)
            | {"who": r.who, "user": r.user_name, "last": r.last, "devices": 0},
        )
    return {
        "kind": "matches",
        "query": q,
        "matches": sorted(found.values(), key=lambda m: -m["last"])[:50],
        "generated": t,
    }


def _directory(c, user, site, devices, t):
    where, params = _where(user, site, "x")
    since = t - 7 * DAY
    failed = {
        r.who: int(r.n)
        for r in run(
            c,
            f"""SELECT x.who,SUM(x.hits) AS n FROM radius_events x WHERE {where}
            AND x.outcome='failed' AND x.bucket>=:since AND x.who<>'' GROUP BY x.who""",
            since=since,
            **params,
        )
    }
    people = []
    for r in run(
        c,
        f"""SELECT x.who,MAX(x.user_name) AS user_name,COUNT(DISTINCT x.mac) AS devices,
        SUM(CASE WHEN x.ended=0 AND x.updated>:live THEN 1 ELSE 0 END) AS active,
        MAX(x.updated) AS last,COUNT(*) AS sessions,COUNT(DISTINCT x.site) AS sites
        FROM radius_sessions x WHERE {where} AND x.who<>'' GROUP BY x.who
        ORDER BY last DESC,x.who LIMIT 600""",
        live=t - LOST,
        **params,
    ):
        if person(r.user_name):
            people.append(
                named(r.user_name)
                | {
                    "who": r.who,
                    "user": r.user_name,
                    "devices": r.devices,
                    "active": int(r.active or 0),
                    "last": r.last,
                    "sessions": r.sessions,
                    "sites": r.sites,
                    "failed": failed.pop(r.who, 0),
                }
            )
    # People who only ever failed belong here too.
    for name, n in sorted(failed.items(), key=lambda kv: (-kv[1], kv[0]))[:50]:
        if person(name):
            people.append(
                named(name) | {"who": name, "user": name, "devices": 0, "active": 0, "last": 0,
                 "sessions": 0, "sites": 0, "failed": n}
            )  # fmt: skip
    rows = (
        run(
            c,
            f"""SELECT x.* FROM radius_sessions x JOIN (SELECT mac,MAX(updated) AS last
            FROM radius_sessions x WHERE {where} AND x.mac<>'' GROUP BY mac) m
            ON m.mac=x.mac AND m.last=x.updated WHERE {where}
            ORDER BY x.updated DESC,x.id LIMIT 400""",
            **params,
        )
        .mappings()
        .all()
    )
    names = _client_names(c, user, [r["mac"] for r in rows])
    addresses = Addresses(
        c, user["tenant"], [_session_span(r) for r in rows if not r["ip"]]
    )
    users = {
        r.mac: r.n
        for r in run(
            c,
            f"""SELECT x.mac,COUNT(DISTINCT x.who) AS n FROM radius_sessions x
            WHERE {where} AND x.mac<>'' GROUP BY x.mac""",
            **params,
        )
    }
    seen, clients = set(), []
    for r in rows:
        if r["mac"] in seen:
            continue
        seen.add(r["mac"])
        row = _session_row(r, devices, names, t, addresses)
        clients.append(row | {"users": users.get(r["mac"], 0), "where": _place(row)})
    return {
        "kind": "directory",
        "users": people[:300],
        "devices": clients[:300],
        "enabled": any(s.enabled for s in _site_rows(c, user, site)),
        "days": days(),
        "generated": t,
    }


def _certificate(r, t) -> dict:
    left = (r["expires"] - t) // DAY
    return named(r["user_name"]) | {
        "site": r["site"],
        "subject": r["subject"],
        "issuer": r["issuer"],
        "user": r["user_name"],
        "who": r["who"],
        "mac": r["mac"],
        "expires": r["expires"],
        "seen": r["seen"],
        "days": left,
        "state": "expired" if r["expires"] <= t else "soon" if left < 30 else "ok",
    }


def _receiver(row, status, online, fresh):
    """(state, sentence, port) for one connector's accounting listener."""
    if not online:
        return "offline", "The connector is offline.", None
    if not fresh:
        waited = now() - max(row["changed"] or 0, row["connected_at"] or 0)
        if waited < 90:
            return "pending", "Waiting for the connector to open its port.", None
        return (
            "unsupported",
            "This connector has not reported on RADIUS. Update it to the current version.",
            None,
        )
    port = status.get("port")
    port = port if type(port) is int else None
    if status.get("failed"):
        return "failed", str(status["failed"])[:160] + ".", port
    if status.get("docker") and port is None:
        return (
            "host",
            (
                "The connector's Docker host does not publish a port for RADIUS accounting. "
                f"Run this there: {DOCKER_FIX}"
            ),
            None,
        )
    if status.get("windows_firewall") is False:
        return (
            "blocked",
            (
                "Windows Firewall on the connector's computer keeps RADIUS accounting out. "
                f"Run this there as administrator: {WINDOWS_FIX.format(port or row['port'])}"
            ),
            port,
        )
    if port is None:
        return "pending", "The connector is opening its port.", None
    return "ready", f"Listening for RADIUS accounting on UDP {port}.", port


def _receivers(c, user, site):
    from connectors import OFFLINE_SECONDS

    where, params = _where(user, site, "k")
    out: dict[str, list] = {}
    for r in run(
        c,
        f"""SELECT k.site,k.name,k.lan_address,k.session_id,k.last_seen,k.connected_at,
        f.enabled,f.port,f.changed,r.status,r.updated
        FROM site_connectors k LEFT JOIN radius_sites f ON f.tenant=k.tenant AND f.site=k.site
        LEFT JOIN radius_receivers r ON r.connector=k.id
        WHERE {where} AND k.revoked IS NULL AND k.certificate IS NOT NULL
        ORDER BY k.site,k.priority,k.id""",
        **params,
    ).mappings():
        status = _loads(r["status"])
        online = bool(
            r["session_id"] and (r["last_seen"] or 0) > now() - OFFLINE_SECONDS
        )
        fresh = bool(r["updated"]) and r["updated"] >= max(
            r["connected_at"] or 0, r["changed"] or 0
        )
        state, text, port = "off", "", None
        if r["enabled"]:
            state, text, port = _receiver(r, status, online, fresh)
        shown = fresh and bool(r["enabled"])
        out.setdefault(r["site"], []).append(
            {
                "name": r["name"],
                "address": r["lan_address"],
                "online": online,
                "state": state,
                "text": text,
                "port": port,
                "senders": [
                    {
                        "address": str(s.get("address"))[:45],
                        "packets": s.get("packets")
                        if type(s.get("packets")) is int
                        else 0,
                        "bad": s.get("bad") if type(s.get("bad")) is int else 0,
                        "seen": s.get("seen") if type(s.get("seen")) is int else 0,
                    }
                    for s in (status.get("senders") or [])[:20]
                    if isinstance(s, dict)
                ]
                if shown
                else [],
                "refused": {
                    str(k)[:40]: v
                    for k, v in (status.get("refused") or {}).items()
                    if type(v) is int
                }
                if shown
                else {},
            }
        )
    return out


def _server(c, r, t, counts, outages, hidden, hourly):
    cert = _loads(r["cert"])
    probing = r["probe"] != "off"
    state = r["state"] if probing else "unchecked"
    if probing and r["checked"] and t - r["checked"] > 600:
        state = "silent"  # no connector has asked lately
    words = {
        "up": f"Answers in {r['ms'] or 0} ms.",
        "down": CHECK_WORDS.get(r["problem"], "It does not answer."),
        "secret": CHECK_WORDS["secret"],
        "silent": "No connector has checked it for 10 minutes.",
        "unchecked": "Not checked. Turn on a check to see whether it answers and how fast.",
        "": "Waiting for the first check.",
    }
    series = [
        {
            "bucket": b.bucket,
            "sent": b.sent,
            "answered": b.answered,
            "ms": round(b.ms_sum / b.answered) if b.answered else None,
            "max": b.ms_max if b.answered else None,
        }
        for b in run(
            c,
            """SELECT bucket,sent,answered,ms_sum,ms_max FROM radius_checks
            WHERE server=:i AND bucket>=:since ORDER BY bucket""",
            i=r["id"],
            since=t - DAY,
        )
    ]
    sent = sum(b["sent"] for b in series)
    answered = sum(b["answered"] for b in series)
    timed = [b["ms"] for b in series if b["ms"] is not None]
    expires = cert.get("expires") or 0
    if expires:
        left = (expires - t) // DAY
        cert_state = (
            "expired" if expires <= t else "soon" if left < SERVER_CERT_DAYS else "ok"
        )
        cert_text = (
            f"Expired on {_day(expires)}. Devices that check it can no longer sign in."
            if expires <= t
            else f"Expires on {_day(expires)}, in {left} days."
        )
    elif r["cert_problem"]:
        cert_state, cert_text = (
            "problem",
            CERT_WORDS.get(r["cert_problem"], CERT_WORDS["unexpected"]),
        )
    elif r["certificate"] and probing:
        cert_state, cert_text = (
            "pending",
            "Waiting for the first look at the certificate.",
        )
    else:
        cert_state, cert_text = "off", "Not looked at."
    passed, failed = counts.get((r["site"], r["address"]), (0, 0))
    return {
        "id": r["id"],
        "site": r["site"],
        "name": r["name"],
        "address": r["address"],
        "kind": r["kind"],
        "kind_name": radius_logs.KINDS.get(r["kind"], r["kind"]),
        "port": r["port"],
        "probe": r["probe"],
        "certificate": bool(r["certificate"]),
        "state": state,
        "text": words.get(state, ""),
        "ms": r["ms"] if state == "up" else None,
        "since": r["since"],
        "checked": r["checked"],
        "answered": round(100 * answered / sent, 1) if sent else None,
        "timeouts": sent - answered,
        "average": round(sum(timed) / len(timed)) if timed else None,
        "slowest": max((b["max"] or 0 for b in series), default=0) or None,
        "series": series,
        "cert": {
            "state": cert_state,
            "text": cert_text,
            "subject": cert.get("subject", ""),
            "issuer": cert.get("issuer", ""),
            "expires": expires,
            "fingerprint": cert.get("fingerprint", ""),
            "checked": r["cert_checked"],
        },
        "log": {
            "line": r["last_line"],
            "read": r["last_log"],
            "accounting": r["last_accounting"],
            "state": "ready"
            if r["last_log"] > t - DAY
            else "unread"
            if r["last_line"] > t - DAY
            else "none",
        },
        # Which server carries the sign-ins right now: after a failover, the other one.
        "hour": hourly.get((r["site"], r["address"]), 0),
        "passed": 0 if hidden else passed,
        "failed": 0 if hidden else failed,
        "outages": outages.get((r["site"], r["address"]), 0),
    }


def servers(user, site=""):
    """RADIUS servers and certificates: settings, listeners, health and expiry."""
    where, params = _where(user, site, "x")
    t = now()
    hidden = bool(user.get("monitor_only"))
    with db.engine.connect() as c:
        receivers = _receivers(c, user, site)
        counts: dict = {}
        for r in run(
            c,
            f"""SELECT x.site,x.server,x.outcome,SUM(x.hits) AS n FROM radius_events x
            WHERE {where} AND x.bucket>=:since AND x.server<>'' GROUP BY x.site,x.server,x.outcome""",
            since=t - DAY,
            **params,
        ):
            held = counts.get((r.site, r.server), (0, 0))
            counts[(r.site, r.server)] = (
                (held[0] + int(r.n), held[1])
                if r.outcome == "passed"
                else (held[0], held[1] + int(r.n))
            )
        hourly = {
            (r.site, r.server): int(r.n)
            for r in run(
                c,
                f"""SELECT x.site,x.server,SUM(x.hits) AS n FROM radius_events x WHERE {where}
                AND x.bucket>=:since AND x.server<>'' GROUP BY x.site,x.server""",
                since=t - HOUR - BUCKET,
                **params,
            )
        }
        events = [
            {
                "site": r["site"],
                "server": r["server"],
                "device": r["device"],
                "device_name": r["device_name"],
                "started": r["started"],
                "ended": r["ended"],
            }
            for r in run(
                c,
                f"""SELECT x.* FROM radius_outages x WHERE {where} AND x.started>=:since
                ORDER BY x.started DESC,x.id LIMIT 100""",
                since=t - 7 * DAY,
                **params,
            ).mappings()
        ]
        open_now: dict = {}
        for e in events:
            if not e["ended"] and e["started"] > t - DAY:
                spot = (e["site"], e["server"])
                open_now[spot] = open_now.get(spot, 0) + 1
        listed: dict[str, list] = {}
        for r in run(
            c,
            f"SELECT x.* FROM radius_servers x WHERE {where} ORDER BY x.site,x.name",
            **params,
        ).mappings():
            listed.setdefault(r["site"], []).append(
                _server(c, r, t, counts, open_now, hidden, hourly)
            )
        names = {
            (s["site"], s["address"]): s["name"] for v in listed.values() for s in v
        }
        for e in events:
            e["server_name"] = names.get(
                (e["site"], e["server"]), e["server"] or "Every server"
            )
        certificates = []
        if not hidden:
            certificates = [
                _certificate(r, t)
                for r in run(
                    c,
                    f"""SELECT x.* FROM radius_certificates x WHERE {where} AND x.seen>:seen
                    ORDER BY x.expires,x.subject,x.serial LIMIT 300""",
                    seen=t - 30 * DAY,
                    **params,
                ).mappings()
            ]
        sites = [
            {
                "site": s.name,
                "enabled": bool(s.enabled),
                "configured": s.enabled is not None,
                "port": s.port or radius_collector.PORT,
                "connectors": receivers.get(s.name, []),
                "servers": listed.get(s.name, []),
            }
            for s in _site_rows(c, user, site)
        ]
    return {
        "sites": sites,
        "outages": events,
        "certificates": certificates,
        "kinds": radius_logs.KINDS,
        "clients_hidden": hidden,
        "days": days(),
        "generated": t,
    }
