"""Updates go to a test group first, then to every other site.

A site's update setting is automatic, manual or test. Sites set to test take a new
release at once. Automatic sites wait until every Stratum Sensor of the test group that
could take it has run it for the hours the organization chose, connected and without a
serious problem. A test site that went back, or was not seen again, stops the release
until an administrator decides. Without a test group nothing waits.

An organization follows its own test group and, when there is one, the group of the
default organization, which belongs to whoever runs this server. The code and each kind
of install around it (outer_release.py) are judged separately. Update on one Stratum
Sensor goes past all of this, because an administrator asked for it.
"""

import json
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

import connector_release
import connectors
import db
import tenancy
from db import now, run

HOME = "default"  # the organization of whoever runs this server
STEADY = 600  # a Stratum Sensor that keeps reconnecting does not pass
WORST = ("problem", "held", "waiting", "testing", "open", "off")


class Wait(BaseModel):
    hours: Literal[1, 4, 24, 72, 168]


class Decision(BaseModel):
    action: Literal["release", "hold", "resume"]
    release: str = Field(min_length=1, max_length=80)  # what the page showed


def parts():
    """What is released now: {"code": version, "docker": version, ...}."""
    import outer_release

    # Everything in the smaller release for old launchers is also in this one.
    out = {"code": connector_release.version(2)}
    for kind in outer_release.NAMES:
        if wanted := outer_release.target(kind):
            out[kind] = wanted
    return out


def _testers(c, group, part, version, t):
    """The computers of a test group this part concerns, in one shape."""
    out = []
    rows = run(
        c,
        """SELECT k.*,h.problems FROM site_connectors k
        JOIN remote_sites r ON r.tenant=k.tenant AND r.site=k.site
        LEFT JOIN connector_health h ON h.connector=k.id
        WHERE k.tenant=:t AND r.updates='test' AND k.revoked IS NULL
        AND k.certificate IS NOT NULL AND k.uninstall_requested IS NULL
        ORDER BY k.site,k.name""",
        t=group,
    ).all()
    for r in rows:
        if part == "code":
            goal = connector_release.target(r.runtime_api)
            runs = r.code_version == goal and r.code_mode != "trial"
            offered, since = r.offered == goal, r.code_since
            refused = goal in json.loads(r.rejected or "[]")
            can = bool(r.runtime_kind and r.can_update)
        elif r.runtime_kind == part:
            runs, since = r.outer_version == version, r.outer_since
            offered = r.outer_offered == version
            refused = version in json.loads(r.outer_rejected or "[]")
            can = bool(r.outer_updater)
        else:
            continue
        serious = [p[2] for p in json.loads(r.problems or "[]") if p[1] == "high"]
        live = bool(r.session_id) and (r.last_seen or 0) > t - connectors.OFFLINE_SECONDS  # fmt: skip
        out.append(
            (r.name, runs, offered, refused, can, live, since, r.connected_at, serious)
        )
    if part == "windows":
        for r in run(
            c,
            """SELECT d.* FROM dhcp_servers d JOIN remote_sites r
            ON r.tenant=d.tenant AND r.site=d.site
            WHERE d.tenant=:t AND r.updates='test' AND d.paired IS NOT NULL""",
            t=group,
        ):
            live = (r.last_seen or 0) > t - connectors.OFFLINE_SECONDS * 20
            refused = version in json.loads(r.outer_rejected or "[]")
            runs, offered = r.outer_version == version, r.outer_offered == version
            can, since = bool(r.outer_updater), r.outer_since
            out.append((r.name, runs, offered, refused, can, live, since, None, []))
    return out


def _judge(c, group, part, version, hours, t):
    """(state, words, until) of one test group, or None when it has no say."""
    testers = _testers(c, group, part, version, t)
    if part != "code" and not testers:
        return None  # nothing of this kind to try it on: one computer goes first
    until, behind = None, None
    for name, runs, offered, refused, can, live, since, up, serious in testers:
        if runs and not live:
            return "problem", f"{name} is on the new version and is not connected.", None  # fmt: skip
        if runs and serious:
            return "problem", f"{name}: {serious[0]}.", None
        if runs:
            ends = max((since or 0) + hours * 3600, (up or 0) + STEADY)
            until = max(until or 0, ends)
        elif refused:
            return "problem", f"{name} went back to its earlier version.", None
        elif offered and not live:
            return "problem", f"{name} was not seen again after it got the update.", None  # fmt: skip
        elif live and can:
            behind = behind or name
    if behind:
        return "waiting", f"{behind} has not finished updating yet.", None
    if until is None:
        return "waiting", "No Stratum Sensor in the test group can take it right now.", None  # fmt: skip
    return ("testing" if until > t else "passed"), None, until


def decide(c, tenant, part, version, t):
    """What an automatic site of this organization does with a release now."""
    settled = run(
        c,
        """SELECT state,actor FROM connector_rollouts
        WHERE tenant=:t AND part=:p AND version=:v""",
        t=tenant,
        p=part,
        v=version,
    ).first()
    if settled:
        return {"state": settled.state, "text": None, "until": None, "by": settled.actor}  # fmt: skip
    groups = (
        run(
            c,
            """SELECT DISTINCT tenant FROM remote_sites WHERE updates='test'
        AND tenant IN (:t,:h)""",
            t=tenant,
            h=HOME,
        )
        .scalars()
        .all()
    )
    found = []
    if groups:
        hours = dict(
            run(
                c,
                "SELECT id,rollout_hours FROM organizations WHERE id IN (:t,:h)",
                t=tenant,
                h=HOME,
            ).all()
        )
        for group in sorted(groups):
            verdict = _judge(c, group, part, version, hours[group], t)
            if verdict:
                state, words, until = verdict
                if group != tenant and words:
                    # Names of another organization stay there.
                    words = "The test group of this server's own organization is not through with it."  # fmt: skip
                found.append({"state": state, "text": words, "until": until, "by": None})  # fmt: skip
    if not found:
        return {"state": "off", "text": None, "until": None, "by": None}
    for state in ("problem", "waiting"):
        for one in found:
            if one["state"] == state:
                return one
    return max(found, key=lambda one: one["until"])


def allowed(c, tenant, part, version):
    """Whether an automatic site may take this release now. Asked only for one that is
    behind. A release that passed stays open, whatever happens in the test group later."""
    t = now()
    state = decide(c, tenant, part, version, t)["state"]
    if state == "passed":
        run(
            c,
            """INSERT INTO connector_rollouts(tenant,part,version,state,decided)
            VALUES(:t,:p,:v,'open',:n) ON CONFLICT(tenant,part,version) DO NOTHING""",
            t=tenant,
            p=part,
            v=version,
            n=t,
        )
    return state in ("passed", "open", "off")


def _about(seconds):
    hours = seconds / 3600
    if hours >= 48:
        return f"{round(hours / 24)} days"
    if hours >= 1.5:
        return f"{round(hours)} hours"
    return f"{max(1, round(seconds / 60))} minutes"


def notes(c, tenant, t):
    """{part: why automatic sites wait for it}. A part that does not wait is absent."""
    out = {}
    for part, version in parts().items():
        now_ = decide(c, tenant, part, version, t)
        out[part] = {
            "testing": f"The test group runs it. It comes here in about {_about((now_['until'] or t) - t)}.",
            "waiting": "Waits for the test group, which updates first.",
            "problem": f"Stopped by the test group. {now_['text']}",
            "held": f"Held back by {now_['by']}.",
        }.get(now_["state"])
    return {k: v for k, v in out.items() if v}


def view(c, user):
    """The test group and the current release, for Overview, Stratum Sensors."""
    tenant, t = user["tenant"], now()
    sites = run(
        c,
        """SELECT r.site,r.updates,COUNT(k.id) AS sensors FROM remote_sites r
        LEFT JOIN site_connectors k ON k.tenant=r.tenant AND k.site=r.site
        AND k.revoked IS NULL AND k.certificate IS NOT NULL
        WHERE r.tenant=:t GROUP BY r.site,r.updates ORDER BY r.site""",
        t=tenant,
    ).all()
    kinds = set(
        run(
            c,
            """SELECT DISTINCT runtime_kind FROM site_connectors WHERE tenant=:t
            AND revoked IS NULL AND runtime_kind IS NOT NULL""",
            t=tenant,
        ).scalars()
    )
    states = [
        decide(c, tenant, part, version, t)
        for part, version in parts().items()
        if part == "code" or part in kinds
    ]
    for one in states:
        if one["state"] == "passed":
            one.update(state="open", until=None)
    worst = min(WORST.index(one["state"]) for one in states)
    same = [one for one in states if one["state"] == WORST[worst]]
    return {
        **max(same, key=lambda one: one["until"] or 0),
        "enabled": connector_release.enabled(),
        "release": connector_release.label(),
        "hours": run(
            c, "SELECT rollout_hours FROM organizations WHERE id=:t", t=tenant
        ).scalar(),
        "sites": [
            {"name": s.site, "mode": s.updates, "sensors": s.sensors} for s in sites
        ],
    }


def set_wait(user, data):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        before = run(
            c, "SELECT rollout_hours FROM organizations WHERE id=:t", t=user["tenant"]
        ).scalar()
        run(
            c,
            "UPDATE organizations SET rollout_hours=:h WHERE id=:t",
            h=data.hours,
            t=user["tenant"],
        )
        tenancy.audit(
            c,
            user,
            "connector rollout wait",
            f"{data.hours} hours",
            detail=tenancy.changes({"hours": before}, {"hours": data.hours}),
        )
    return True


def decision(user, data):
    """Release to every site now, hold back, or let the test group decide again."""
    tenancy.require_admin(user, organization=True)
    if data.release != connector_release.label():
        raise HTTPException(409, "Stratum has a newer version now. Look at it first.")
    with db.engine.begin() as c:
        for part, version in parts().items():
            at = {"t": user["tenant"], "p": part, "v": version}
            if data.action == "resume":
                run(
                    c,
                    """DELETE FROM connector_rollouts WHERE tenant=:t AND part=:p
                    AND version=:v AND state='held'""",
                    **at,
                )
                continue
            run(
                c,
                """INSERT INTO connector_rollouts(tenant,part,version,state,decided,actor)
                VALUES(:t,:p,:v,:s,:n,:a) ON CONFLICT(tenant,part,version)
                DO UPDATE SET state=:s,decided=:n,actor=:a""",
                s="open" if data.action == "release" else "held",
                n=now(),
                a=user["name"],
                **at,
            )
        tenancy.audit(c, user, "connector rollout " + data.action, data.release)
    return True
