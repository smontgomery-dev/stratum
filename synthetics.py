"""Synthetic monitoring: do the services people need work from each site, and how well.

An administrator names checks here: a DNS lookup, a web address, a SaaS application or
call quality to a phone system. The connector of every chosen site runs them on time
(synthetic_probe.py) and reports one short result per run. This module stores the
results (migration 110), keeps the current state of each check at each site, answers
Overview > Synthetic monitoring and feeds the alert rule "synthetic" (alerts.py).

A run is ok, slow or failed. "Slow" is decided here, so that a changed limit needs no
new connector. One failed run is not an outage: the connector looks again after half a
minute, and only a second failure in a row raises an alert. A site that does not
report has no state; that is never counted as failed.
"""

from __future__ import annotations

import json
import secrets
import time
import uuid
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import history
import synthetic_probe
import wan_quality
from db import now, run

HOUR = 3600
KEEP_RUNS = 3 * 86400  # good runs; slow and failed ones stay as long as the hours do
LATE = 86400 + HOUR  # a connector delivers at most a day after an outage
FAILS, SLOWS = 2, 3  # runs in a row before an alert
CERT_DAYS = 14
MAX_VOICE = 4  # voice checks at one site
MAX_SITE = synthetic_probe.MAX_CHECKS
WINDOWS = (24, 72, 168, 720, 2160, 8760)
POINTS = 180
SLOW = {"dns": 500, "http": 3000, "saas": 3000, "voice": 36}
# Applications to pick from, with hosts a user's device needs to reach. Each host is
# asked for its front page; any answer below 500 proves the way there works.
APPS = {
    "Microsoft 365": ["login.microsoftonline.com", "outlook.office365.com", "graph.microsoft.com"],
    "Microsoft Teams": ["teams.microsoft.com", "login.microsoftonline.com"],
    "Azure": ["portal.azure.com", "management.azure.com"],
    "Google Workspace": ["accounts.google.com", "mail.google.com", "drive.google.com"],
    "Google Meet": ["meet.google.com"],
    "Zoom": ["zoom.us"],
    "Webex": ["www.webex.com", "webexapis.com"],
    "Slack": ["slack.com"],
    "Salesforce": ["login.salesforce.com"],
    "Amazon Web Services": ["console.aws.amazon.com", "signin.aws.amazon.com"],
    "GitHub": ["github.com", "api.github.com"],
    "Dropbox": ["www.dropbox.com"],
    "Box": ["app.box.com"],
    "Atlassian": ["id.atlassian.com"],
    "HubSpot": ["app.hubspot.com"],
    "Adobe": ["www.adobe.com"],
    "RingCentral": ["login.ringcentral.com"],
}  # fmt: skip
WORDS = {
    "bad-target": "The check is not valid",
    "blocked": "This address is outside the management networks of the site's Stratum Sensor",
    "resolve": "The name could not be looked up at the site",
    "refused": "The server refused the connection",
    "timeout": "No answer in time",
    "unreachable": "The server could not be reached",
    "proxy": "The site's web proxy did not let the connection through",
    "certificate": "The certificate is not trusted",
    "certificate-expired": "The certificate has expired",
    "certificate-name": "The certificate is for another name",
    "tls": "The encrypted connection could not be set up",
    "status": "The server answered with an unexpected status",
    "text": "The page does not contain the expected text",
    "redirects": "Too many redirects",
    "answer": "The answer was not valid HTTP",
    "no-resolver": "The Stratum Sensor's computer has no DNS server set",
    "nxdomain": "The name does not exist",
    "servfail": "The DNS server could not resolve the name",
    "dns-refused": "The DNS server refused the question",
    "dns-error": "The DNS answer was not valid",
    "empty": "There is no record of this type",
    "mismatch": "The answer is not the expected one",
    "no-answer": "No answer to the test packets",
    "sip-silent": "The phone system did not answer SIP",
    "sip-error": "The phone system answered SIP with an error",
    "failed": "The check could not be completed",
}


def explain(code, detail):
    """What went wrong, in one sentence."""
    if code == "status" and detail.get("status"):
        return f"The server answered with status {detail['status']}"
    return WORDS.get(code, WORDS["failed"])


# ------------------------------------------------------------------ settings


class Check(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(default="", pattern=r"^([0-9a-f]{32})?$")
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["dns", "http", "saas", "voice"]
    spec: dict
    every: Literal[60, 300, 900, 1800, 3600] = 300
    # Milliseconds; for voice the lowest good call quality times ten. 0: the usual one.
    slow: int = Field(default=0, ge=0, le=60000)
    enabled: bool = True
    sites: list[str] = Field(default_factory=list, max_length=500)  # none: every site


def _sites(c, user):
    return [
        r.name
        for r in run(
            c,
            """SELECT name FROM sites WHERE tenant=:t AND (:scope='' OR name=:scope)
            ORDER BY name""",
            t=user["tenant"],
            scope=user["scope"] or "",
        )
    ]


def _chosen(c, tenant):
    """{check id: [sites it is limited to]}"""
    out: dict[str, list] = {}
    for r in run(
        c,
        "SELECT check_id,site FROM synthetic_sites WHERE tenant=:t ORDER BY site",
        t=tenant,
    ):
        out.setdefault(r.check_id, []).append(r.site)
    return out


def _editable(user, row, limited):
    """A site administrator manages the checks that run at that site alone."""
    if user["role"] != "admin":
        return False
    return not user["scope"] or (not row["everywhere"] and limited == [user["scope"]])


def _row(c, user, uid, edit=False):
    row = (
        run(
            c,
            "SELECT * FROM synthetic_checks WHERE id=:i AND tenant=:t",
            i=uid,
            t=user["tenant"],
        )
        .mappings()
        .first()
    )
    limited = _chosen(c, user["tenant"]).get(uid, []) if row else []
    if not row or (
        user["scope"] and not row["everywhere"] and user["scope"] not in limited
    ):
        raise HTTPException(404, "This check no longer exists")
    if edit and not _editable(user, row, limited):
        raise HTTPException(
            403, "Organization administrators manage checks of several sites"
        )
    return row, limited


def save(user, data: Check):
    from tenancy import audit, changes, require_admin

    require_admin(user)
    try:
        spec = synthetic_probe.spec(data.kind, data.spec)
    except ValueError as problem:
        raise HTTPException(422, str(problem)) from None
    name = data.name.strip()
    if not name or not name.isprintable():
        raise HTTPException(422, "Enter a name")
    if data.kind == "voice" and data.every < synthetic_probe.VOICE_EVERY:
        raise HTTPException(422, "Check call quality every 5 minutes or less often")
    slow = data.slow or SLOW[data.kind]
    if data.kind == "voice" and not 10 <= slow <= 45:
        raise HTTPException(422, "Choose a call quality from 1.0 to 4.5")
    sites = sorted(set(data.sites))
    if user["scope"] and sites != [user["scope"]]:
        raise HTTPException(403, "Choose your own site")
    uid = data.id or uuid.uuid4().hex
    with db.engine.begin() as c:
        known = _sites(c, user)
        if not set(sites) <= set(known):
            raise HTTPException(404, "Site unavailable")
        before = None
        if data.id:
            row, limited = _row(c, user, uid, edit=True)
            if row["kind"] != data.kind:
                raise HTTPException(422, "A check keeps its kind. Add a new one")
            before = _told(row, limited)
        _room(c, user, uid, data, sites or known)
        run(
            c,
            """INSERT INTO synthetic_checks(id,tenant,name,kind,spec,every,slow,enabled,everywhere,asked,created,creator)
            VALUES(:i,:t,:n,:k,:spec,:every,:slow,:on,:all,0,:now,:who)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,spec=excluded.spec,
            every=excluded.every,slow=excluded.slow,enabled=excluded.enabled,everywhere=excluded.everywhere""",
            i=uid,
            t=user["tenant"],
            n=name,
            k=data.kind,
            spec=json.dumps(spec),
            every=data.every,
            slow=slow,
            on=int(data.enabled),
            all=int(not sites),
            now=now(),
            who=user["name"],
        )
        run(c, "DELETE FROM synthetic_sites WHERE check_id=:i", i=uid)
        for site in sites:
            run(
                c,
                "INSERT INTO synthetic_sites(check_id,tenant,site) VALUES(:i,:t,:s)",
                i=uid,
                t=user["tenant"],
                s=site,
            )
        # A site it no longer runs at must not keep showing an old state.
        for r in run(
            c, "SELECT site FROM synthetic_state WHERE check_id=:i", i=uid
        ).all():
            if sites and r.site not in sites:
                run(
                    c,
                    "DELETE FROM synthetic_state WHERE check_id=:i AND site=:s",
                    i=uid,
                    s=r.site,
                )
        row, limited = _row(c, user, uid)
        audit(
            c,
            user,
            "change synthetic check" if data.id else "add synthetic check",
            name,
            sites[0] if len(sites) == 1 else None,
            detail=changes(before, _told(row, limited)),
        )
    return {"id": uid}


def _told(row, limited):
    """A check for the audit log. Its web address may hold a key, so not that."""
    return {
        "name": row["name"],
        "kind": row["kind"],
        "every": row["every"],
        "slow": row["slow"],
        "enabled": bool(row["enabled"]),
        "sites": "every site" if row["everywhere"] else ", ".join(limited),
        "target": target(row["kind"], json.loads(row["spec"]), False),
    }


def _room(c, user, uid, data, sites):
    """Refuse more checks than a connector can keep up with."""
    if not data.enabled:
        return
    limited = _chosen(c, user["tenant"])
    count = dict.fromkeys(sites, 0)
    voice = dict.fromkeys(sites, 0)
    for r in run(
        c,
        """SELECT id,kind,everywhere FROM synthetic_checks
        WHERE tenant=:t AND enabled=1 AND id<>:i""",
        t=user["tenant"],
        i=uid,
    ):
        for site in sites if r.everywhere else limited.get(r.id, []):
            if site in count:
                count[site] += 1
                voice[site] += r.kind == "voice"
    for site in sites:
        if count[site] >= MAX_SITE:
            raise HTTPException(409, f"{site} already has {MAX_SITE} checks")
        if data.kind == "voice" and voice[site] >= MAX_VOICE:
            raise HTTPException(
                409, f"{site} already has {MAX_VOICE} call quality checks"
            )


def remove(user, uid):
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        row, limited = _row(c, user, uid, edit=True)
        for table in ("results", "hours", "state", "sites"):
            run(c, f"DELETE FROM synthetic_{table} WHERE check_id=:i", i=uid)
        run(c, "DELETE FROM synthetic_checks WHERE id=:i", i=uid)
        audit(
            c,
            user,
            "remove synthetic check",
            row["name"],
            limited[0] if len(limited) == 1 else None,
        )
    return {"removed": True}


def ask(user, uid):
    """Run a check now, at every site it runs at."""
    from tenancy import require_admin

    require_admin(user)
    with db.engine.begin() as c:
        row, _ = _row(c, user, uid, edit=True)
        if not row["enabled"]:
            raise HTTPException(409, "Turn the check on first")
        if now() - row["asked"] >= 10:
            run(c, "UPDATE synthetic_checks SET asked=:n WHERE id=:i", n=now(), i=uid)
    return {"asked": True}


def _at_site(c, tenant, site):
    return (
        run(
            c,
            """SELECT * FROM synthetic_checks k WHERE tenant=:t AND (everywhere=1 OR EXISTS(
            SELECT 1 FROM synthetic_sites s WHERE s.check_id=k.id AND s.site=:s)) ORDER BY id""",
            t=tenant,
            s=site,
        )
        .mappings()
        .all()
    )


def config(c, tenant, site):
    """What a site's connectors run (connector_hub.site_config), or None."""
    return [
        {
            "id": r["id"],
            "kind": r["kind"],
            "every": r["every"],
            "run": r["asked"],
            "spec": json.loads(r["spec"]),
        }
        for r in _at_site(c, tenant, site)
        if r["enabled"]
    ][:MAX_SITE] or None


# ------------------------------------------------------------------ results


def _int(value, top=2**40):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= top:
        return None
    return value


def _text(value, limit=255):
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value[:limit] if ch.isprintable())


def _detail(value):
    """Only the known parts of a result, each within its bounds."""
    if not isinstance(value, dict):
        return {}
    out: dict = {}
    for key in ("host", "address", "server"):
        if found := _text(value.get(key)):
            out[key] = found
    for key in ("status", "cert", "sent", "lost", "low", "high", "jitter", "sip", "sip_status"):  # fmt: skip
        if (whole := _int(value.get(key))) is not None:
            out[key] = whole
    phases = value.get("phases")
    if isinstance(phases, dict):
        out["phases"] = {
            k: _int(phases.get(k)) or 0 for k in ("dns", "connect", "tls", "wait")
        }
    if isinstance(value.get("answers"), list):
        out["answers"] = [_text(a) for a in value["answers"][:8]]
    if isinstance(value.get("hosts"), list):
        out["hosts"] = [
            [_text(h[0]), _int(h[1]), h[2] if h[2] in WORDS else ""]
            for h in value["hosts"][:5]
            if isinstance(h, list) and len(h) == 3
        ]
    return out


def judge(kind, slow, ms, code, detail):
    """(state, call quality times ten) of one run."""
    quality = None
    if kind == "voice" and detail.get("sent") and ms is not None and not code:
        loss = 100 * detail.get("lost", 0) / detail["sent"]
        quality = round(
            wan_quality.quality(ms / 10, detail.get("jitter", 0) / 10, loss) * 10
        )
    if code or ms is None:
        return "failed", None
    if kind == "voice":
        # A phone system that only drops pings has no quality to judge.
        return "slow" if quality is not None and quality < slow else "ok", quality
    return "slow" if ms > slow * 10 else "ok", None


def accept_from_site(c, remote, message):
    """Results in a connector's exchange. What does not fit is left out, never fatal."""
    if not isinstance(message, dict) or not isinstance(message.get("runs"), list):
        return
    t, clock = now(), message.get("clock")
    skew = t - clock if type(clock) is int else 0
    # The site's clock may be off. Small differences are transit time.
    skew = round(skew / 10) * 10 if abs(skew) > 5 else 0
    tenant, site = remote["tenant"], remote["site"]
    checks = {r["id"]: r for r in _at_site(c, tenant, site)}
    for item in message["runs"][: synthetic_probe.SEND]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            continue
        check, at = checks.get(item["id"]), _int(item.get("at"))
        if check is None or at is None or not check["enabled"]:
            continue
        if t - LATE <= at + skew <= t + 60:
            _store(c, tenant, site, check, min(at + skew, t), item)
    if secrets.randbelow(200) == 0:
        prune(c, t)


def _store(c, tenant, site, check, at, item):
    code = item.get("code")
    if code and code not in WORDS:
        code = "failed"
    ms = None if code else _int(item.get("ms"), 10**7)
    code = code or ("" if ms is not None else "failed")
    detail = _detail(item.get("detail"))
    state, quality = judge(check["kind"], check["slow"], ms, code, detail)
    key = {"i": check["id"], "t": tenant, "s": site}
    text = json.dumps(detail, separators=(",", ":"))
    # A run repeated after a lost acknowledgement, or done by a second connector of
    # the site, counts once.
    if not run(
        c,
        """INSERT INTO synthetic_results(check_id,tenant,site,at,state,ms,quality,code,detail)
        VALUES(:i,:t,:s,:at,:state,:ms,:quality,:code,:detail) ON CONFLICT(check_id,site,at) DO NOTHING""",
        at=at,
        state=state,
        ms=ms,
        quality=quality,
        code=code,
        detail=text,
        **key,
    ).rowcount:
        return
    run(
        c,
        """INSERT INTO synthetic_hours(check_id,tenant,site,bucket,runs,failed,slow,
        ms_sum,ms_count,ms_high,quality_sum,quality_count)
        VALUES(:i,:t,:s,:b,1,:failed,:slow,:ms,:heard,:ms,:quality,:judged)
        ON CONFLICT(check_id,site,bucket) DO UPDATE SET runs=synthetic_hours.runs+1,
        failed=synthetic_hours.failed+excluded.failed,slow=synthetic_hours.slow+excluded.slow,
        ms_sum=synthetic_hours.ms_sum+excluded.ms_sum,ms_count=synthetic_hours.ms_count+excluded.ms_count,
        ms_high=CASE WHEN excluded.ms_high>synthetic_hours.ms_high THEN excluded.ms_high ELSE synthetic_hours.ms_high END,
        quality_sum=synthetic_hours.quality_sum+excluded.quality_sum,
        quality_count=synthetic_hours.quality_count+excluded.quality_count""",
        b=at - at % HOUR,
        failed=int(state == "failed"),
        slow=int(state == "slow"),
        ms=ms or 0,
        heard=int(ms is not None),
        quality=quality or 0,
        judged=int(quality is not None),
        **key,
    )
    # An older result that arrives late is history, not the current state.
    run(
        c,
        """INSERT INTO synthetic_state(check_id,tenant,site,at,state,since,fails,slows,ms,quality,code,detail)
        VALUES(:i,:t,:s,:at,:state,:at,:failed,:slow,:ms,:quality,:code,:detail)
        ON CONFLICT(check_id,site) DO UPDATE SET at=excluded.at,
        since=CASE WHEN synthetic_state.state=excluded.state THEN synthetic_state.since ELSE excluded.at END,
        fails=CASE WHEN excluded.state='failed' THEN synthetic_state.fails+1 ELSE 0 END,
        slows=CASE WHEN excluded.state='slow' THEN synthetic_state.slows+1 ELSE 0 END,
        state=excluded.state,ms=excluded.ms,quality=excluded.quality,code=excluded.code,detail=excluded.detail
        WHERE excluded.at>=synthetic_state.at""",
        at=at,
        state=state,
        failed=int(state == "failed"),
        slow=int(state == "slow"),
        ms=ms,
        quality=quality,
        code=code,
        detail=text,
        **key,
    )


def prune(c, t=None):
    t = t or now()
    keep = history.seconds("synthetics")
    run(
        c,
        "DELETE FROM synthetic_results WHERE at<:cut OR (at<:good AND state='ok')",
        cut=t - keep,
        good=t - KEEP_RUNS,
    )
    run(c, "DELETE FROM synthetic_hours WHERE bucket<:cut", cut=t - keep)


# ------------------------------------------------------------------ alerts (alerts.py)


def stale(row, every, t):
    """A state so old that the site has stopped reporting."""
    return t - row["at"] > max(3 * every, 600)


def alerts(c, tenant, site, previous):
    """key, label, down, words for each check of a site."""
    t = now()
    states = {
        r["check_id"]: r
        for r in run(
            c,
            "SELECT * FROM synthetic_state WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        ).mappings()
    }

    def held(key):
        return previous.get("~" + key, previous.get(key))

    for check in _at_site(c, tenant, site):
        uid, label = check["id"], f"{check['name']} from {site}"
        row, late, end = states.get(uid), f"{uid}/slow", f"{uid}/certificate"
        if not check["enabled"]:
            # Settle what was open, or an incident would stay open for good.
            for key in (uid, late, end):
                if held(key):
                    yield key, label, False, ("", " · check turned off")
            continue
        if row is None or stale(row, check["every"], t):
            # Not heard from: neither better nor worse than before.
            for key in (uid, late, end):
                if held(key) is not None:
                    yield key, label, held(key), ("", "")
            continue
        detail = json.loads(row["detail"])
        why = explain(row["code"], detail)
        why = why[0].lower() + why[1:]
        yield (
            uid,
            label,
            row["fails"] >= FAILS or bool(held(uid) and row["fails"]),
            (f" · failing: {why}", " · works again"),
        )
        # While it fails nothing is known about its speed.
        if row["state"] != "failed" or held(late) is not None:
            slow = (
                bool(held(late))
                if row["state"] == "failed"
                else row["slows"] >= SLOWS or bool(held(late) and row["slows"])
            )
            if check["kind"] == "voice":
                words = (
                    f" · call quality is down to {(row['quality'] or 0) / 10} of 4.5",
                    " · call quality is good again",
                )
            else:
                words = (
                    f" · slow, {round((row['ms'] or 0) / 10)} ms",
                    " · answers at its usual speed again",
                )
            yield late, label, slow, words
        cert = detail.get("cert")
        if cert:
            day = time.strftime("%Y-%m-%d", time.gmtime(cert))
            yield (
                end,
                label,
                cert - t < CERT_DAYS * 86400,
                (f" · certificate expires {day}", " · certificate renewed"),
            )
        elif held(end) is not None:
            yield end, label, held(end), ("", "")


# ------------------------------------------------------------------ reading


def target(kind, spec, full=True):
    """What a check looks at, in a few words. Not full: without what follows a "?"."""
    if kind == "dns":
        at = f" at {spec['server']}" if spec["server"] else ""
        return f"{spec['name']} ({spec['record']}){at}"
    if kind == "http":
        return spec["url"] if full else spec["url"].split("?")[0].split("#")[0]
    if kind == "saas":
        return ", ".join(spec["hosts"])
    return spec["host"] + (f", SIP {spec['sip']}" if spec["sip"] else "")


def _connectors(c, tenant):
    """{site: whether one of its connectors is online}"""
    from connectors import OFFLINE_SECONDS

    out: dict[str, bool] = {}
    for r in run(
        c,
        """SELECT site,session_id,last_seen FROM site_connectors WHERE tenant=:t
        AND revoked IS NULL AND certificate IS NOT NULL""",
        t=tenant,
    ):
        online = bool(r.session_id and (r.last_seen or 0) > now() - OFFLINE_SECONDS)
        out[r.site] = out.get(r.site, False) or online
    return out


def _shown(row, hidden):
    """The last result for the browser."""
    detail = json.loads(row["detail"])
    if hidden:
        for key in ("address", "server", "answers"):
            detail.pop(key, None)
    for key in ("low", "high", "jitter", "sip"):
        if detail.get(key) is not None:
            detail[key] = detail[key] / 10
    if "phases" in detail:
        detail["phases"] = {k: v / 10 for k, v in detail["phases"].items()}
    if "hosts" in detail:
        detail["hosts"] = [
            {
                "host": h,
                "ms": None if ms is None else ms / 10,
                "problem": WORDS.get(code, ""),
            }
            for h, ms, code in detail["hosts"]
        ]
    return {
        "at": row["at"],
        "state": row["state"],
        "ms": None if row["ms"] is None else row["ms"] / 10,
        "quality": None if row["quality"] is None else row["quality"] / 10,
        "problem": explain(row["code"], detail) if row["code"] else "",
        "detail": detail,
    }


def _public(user, row, limited):
    editable = _editable(user, row, limited)
    out = {k: row[k] for k in ("id", "name", "kind", "every", "slow")}
    spec = json.loads(row["spec"])
    return out | {
        "enabled": bool(row["enabled"]),
        "everywhere": bool(row["everywhere"]),
        "sites": [s for s in limited if not user["scope"] or s == user["scope"]],
        "target": target(row["kind"], spec, editable),
        "app": spec.get("app", ""),
        "editable": editable,
        "spec": spec if editable else None,
    }


def _share(good, all_):
    if not all_:
        return None
    # Never round a failure away.
    return 100.0 if good == all_ else min(99.99, round(100 * good / all_, 2))


def listing(user, site=""):
    """Every check with its state at each site."""
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    t, hidden = now(), bool(user.get("monitor_only"))
    site = site or user["scope"] or ""
    with db.engine.connect() as c:
        names = [s for s in _sites(c, user) if not site or s == site]
        online = _connectors(c, user["tenant"])
        limited = _chosen(c, user["tenant"])
        rows = (
            run(
                c,
                "SELECT * FROM synthetic_checks WHERE tenant=:t ORDER BY name,id",
                t=user["tenant"],
            )
            .mappings()
            .all()
        )
        states = {
            (r["check_id"], r["site"]): r
            for r in run(
                c,
                """SELECT * FROM synthetic_state WHERE tenant=:t AND (:s='' OR site=:s)""",
                t=user["tenant"],
                s=site,
            ).mappings()
        }
        day = {
            (r.check_id, r.site): r
            for r in run(
                c,
                """SELECT check_id,site,SUM(runs) AS runs,SUM(failed) AS failed,
                SUM(ms_sum) AS total,SUM(ms_count) AS heard FROM synthetic_hours
                WHERE tenant=:t AND (:s='' OR site=:s) AND bucket>=:b GROUP BY check_id,site""",
                t=user["tenant"],
                s=site,
                b=t - t % HOUR - 23 * HOUR,
            )
        }
    checks = []
    for row in rows:
        chosen = limited.get(row["id"], [])
        at = [s for s in names if row["everywhere"] or s in chosen]
        if not at:
            continue
        places = []
        for name in at:
            state, sums = states.get((row["id"], name)), day.get((row["id"], name))
            place = {"site": name, "state": "waiting", "last": None, "since": None}
            if state:
                place["last"] = _shown(state, hidden)
                place["since"] = state["since"]
                place["state"] = (
                    "silent" if stale(state, row["every"], t) else state["state"]
                )
            if name not in online:
                place["state"] = "none"
            elif not online[name] and place["state"] == "waiting":
                place["state"] = "silent"
            if not row["enabled"]:
                place["state"] = "off"
            runs = int(sums.runs) if sums else 0
            place["availability"] = _share(runs - int(sums.failed), runs) if sums else None  # fmt: skip
            place["average_ms"] = (
                round(int(sums.total) / int(sums.heard) / 10, 1)
                if sums and sums.heard
                else None
            )
            places.append(place)
        checks.append(_public(user, row, chosen) | {"places": places})
    return {
        "checks": checks,
        "sites": [
            {"site": s, "connector": s in online, "online": online.get(s, False)}
            for s in names
        ],
        "apps": APPS,
        "slow": SLOW,
        "days": int(history.days("synthetics")),
        "generated": t,
    }


def report(user, uid, site, hours=24):
    """One check at one site over time."""
    if hours not in WINDOWS:
        raise HTTPException(422, "Choose one of the periods shown")
    if user["scope"] and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    t, hidden = now(), bool(user.get("monitor_only"))
    start = t - hours * HOUR
    with db.engine.connect() as c:
        row, limited = _row(c, user, uid)
        if site not in _sites(c, user) or not (row["everywhere"] or site in limited):
            raise HTTPException(404, "This check does not run at this site")
        key = {"i": uid, "s": site}
        fine = hours * HOUR <= KEEP_RUNS
        if fine:
            unit = row["every"]
            step = max(unit, -(-hours * HOUR // POINTS // unit) * unit)
            columns = """COUNT(*) AS runs,SUM(CASE WHEN state='failed' THEN 1 ELSE 0 END) AS failed,
            SUM(CASE WHEN state='slow' THEN 1 ELSE 0 END) AS slow,SUM(ms) AS ms_sum,COUNT(ms) AS ms_count,
            MAX(ms) AS ms_high,SUM(quality) AS quality_sum,COUNT(quality) AS quality_count"""
            table, column = "synthetic_results", "at"
        else:
            step = max(HOUR, -(-hours // POINTS) * HOUR)
            columns = ",".join(
                f"SUM({n}) AS {n}" for n in ("runs", "failed", "slow", "ms_sum", "ms_count", "quality_sum", "quality_count")
            ) + ",MAX(ms_high) AS ms_high"  # fmt: skip
            table, column = "synthetic_hours", "bucket"
        rows = (
            run(
                c,
                f"""SELECT {column}-{column}%{step} AS moment,{columns} FROM {table}
                WHERE check_id=:i AND site=:s AND {column}>=:b GROUP BY 1 ORDER BY 1""",
                b=start - (0 if fine else start % HOUR),
                **key,
            )
            .mappings()
            .all()
        )
        trouble = [
            _shown(r, hidden)
            for r in run(
                c,
                """SELECT * FROM synthetic_results WHERE check_id=:i AND site=:s AND at>=:b
                AND state<>'ok' ORDER BY at DESC LIMIT 50""",
                b=start,
                **key,
            ).mappings()
        ]
        state = (
            run(
                c,
                "SELECT * FROM synthetic_state WHERE check_id=:i AND site=:s",
                **key,
            )
            .mappings()
            .first()
        )

    def ten(total, count):
        return round(int(total or 0) / int(count) / 10, 1) if count else None

    def total(name):
        return sum(int(r[name] or 0) for r in rows)

    points = [
        {
            "at": int(r["moment"]),
            "runs": int(r["runs"]),
            "failed": int(r["failed"] or 0),
            "slow": int(r["slow"] or 0),
            "ms": ten(r["ms_sum"], r["ms_count"]),
            "high_ms": int(r["ms_high"] or 0) / 10 if r["ms_count"] else None,
            "quality": ten(r["quality_sum"], r["quality_count"]),
        }
        for r in rows
    ]
    runs = total("runs")
    return {
        "check": _public(user, row, limited),
        "site": site,
        "hours": hours,
        "start": start,
        "end": t,
        "step": step,
        "summary": {
            "runs": runs,
            "failed": total("failed"),
            "slow": total("slow"),
            "availability": _share(runs - total("failed"), runs),
            "average_ms": ten(total("ms_sum"), total("ms_count")),
            "high_ms": max((p["high_ms"] or 0 for p in points), default=None),
            "quality": ten(total("quality_sum"), total("quality_count")),
        },
        "points": points,
        "trouble": trouble,
        "last": _shown(state, hidden) if state else None,
        "since": state["since"] if state else None,
        "stale": bool(state and stale(state, row["every"], t)),
        "days": int(history.days("synthetics")),
    }
