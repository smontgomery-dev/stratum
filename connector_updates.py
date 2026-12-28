"""Keep every site connector on the central version, one connector per site at a time.

Each connector reports what it runs on every exchange. When it differs from the
release central would offer, the hub offers the signed release. A connector that
cannot run it says why, and it is not offered the same release again. At a site
with two connectors only one updates at a time, and in active/standby mode the
standby goes first, so the site stays monitored throughout. Sites of the test group
go before all others (connector_rollout.py).
"""

import json
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import connector_log
import connector_release
import connector_rollout
import connectors
import db
import outer_release
import tenancy
from db import now, run

HEX = r"^[0-9a-f]{64}$"
REOFFER_SECONDS = 120  # wait before offering the same release to the same connector
UPDATE_SECONDS = 300  # an offered connector counts as updating for this long


class Reported(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    code: str | None = Field(default=None, pattern=HEX)
    mode: Literal["installed", "current", "trial"]
    api: int = Field(ge=0, le=1000)
    kind: Literal["docker", "windows", "native"]
    updates: bool
    problem: str | None = Field(default=None, max_length=200)
    rejected: list[str] = Field(default_factory=list, max_length=5)


class Policy(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    mode: Literal["auto", "manual", "test"]  # test: before the automatic sites


def record(c, remote, raw):
    """Store what a connector reports. Older connectors report nothing."""
    if raw is None:
        return None
    info = Reported.model_validate(raw)
    if not all(
        len(v) == 64 and set(v) <= set("0123456789abcdef") for v in info.rejected
    ):
        raise ValueError()
    rejected = json.dumps(info.rejected)
    if "code_version" in remote and (
        remote["code_version"],
        remote["code_mode"],
        remote["runtime_kind"],
        remote["runtime_api"],
        remote["can_update"],
        remote["update_problem"],
        remote["rejected"],
    ) == (
        info.code,
        info.mode,
        info.kind,
        info.api,
        int(info.updates),
        info.problem,
        rejected,
    ):
        return info
    run(
        c,
        """UPDATE site_connectors SET code_version=:v,code_mode=:m,runtime_kind=:k,
        runtime_api=:a,can_update=:u,update_problem=:p,rejected=:r,
        code_since=CASE WHEN COALESCE(code_version,'')=COALESCE(CAST(:v AS TEXT),'')
        AND COALESCE(code_mode,'')=CAST(:m AS TEXT) THEN code_since ELSE :now END
        WHERE id=:i""",
        now=now(),
        v=info.code,
        m=info.mode,
        k=info.kind,
        a=info.api,
        u=int(info.updates),
        p=info.problem,
        r=rejected,
        i=remote["id"],
    )
    if "code_version" in remote:
        said(c, remote, info)
    return info


def said(c, remote, info):
    """Keep what an update came to (connector_log.py)."""
    if info.problem and info.problem != remote["update_problem"]:
        connector_log.note(c, remote["id"], "update", info.problem, tone="bad")
    trial = remote["code_mode"] == "trial"
    if info.mode == "current" and remote["code_version"] and info.code and (
        trial or remote["code_version"] != info.code
    ):  # fmt: skip
        name = labels(c, [info.code]).get(info.code) or info.code[:12]
        connector_log.note(c, remote["id"], "update", f"Updated to {name}", tone="good")


def live(row, t):
    return (
        bool(row.session_id) and (row.last_seen or 0) > t - connectors.OFFLINE_SECONDS
    )


def eligible(row, target, forced=False):
    """Whether a connector could take this release, from its last report.

    An administrator's patch request (forced) retries a release the connector
    rolled back or refused, but never one it cannot store or load.
    """
    rejected = json.loads(row.rejected or "[]")
    return (
        row.runtime_api is not None
        and row.runtime_api >= 1
        and bool(row.can_update)
        and row.code_version != target
        and (
            forced
            or (
                target not in rejected
                and not (
                    row.offered == target
                    and str(row.update_problem or "").startswith("Incompatible")
                )
            )
        )
    )


def requested(row):
    """An administrator asked for a patch since the last offer."""
    return row.update_requested is not None and (
        row.offered_at is None or row.update_requested >= row.offered_at
    )


def offer(c, remote, info):
    """The release to send in this exchange, or None."""
    if info is None or not connector_release.enabled():
        return None
    release = connector_release.current(info.api)
    target = release["manifest"]["version"]
    t = now()
    me = run(
        c,
        """SELECT id,offered,offered_at,update_requested,code_version,code_mode,runtime_api,can_update,
        update_problem,rejected,session_id,last_seen FROM site_connectors WHERE id=:i""",
        i=remote["id"],
    ).first()
    forced = requested(me)
    if me.code_mode == "trial" or not eligible(me, target, forced):
        return None
    if (
        not forced
        and me.offered == target
        and (me.offered_at or 0) > t - REOFFER_SECONDS
    ):
        return None
    # Serialize decisions per site, so two connectors are never offered at once.
    policy = run(
        c,
        """UPDATE remote_sites SET updates=updates WHERE tenant=:t AND site=:s RETURNING updates""",
        t=remote["tenant"],
        s=remote["site"],
    ).scalar()
    if policy == "manual" and not forced:
        return None
    if (
        policy != "test"
        and not forced
        and not connector_rollout.allowed(
            c, remote["tenant"], "code", connector_release.version(2)
        )
    ):
        return None  # the test group first
    others = run(
        c,
        """SELECT id,offered,offered_at,code_version,code_mode,runtime_api,can_update,update_problem,
        rejected,session_id,last_seen FROM site_connectors WHERE tenant=:t AND site=:s
        AND id<>:i AND revoked IS NULL AND certificate IS NOT NULL""",
        t=remote["tenant"],
        s=remote["site"],
        i=remote["id"],
    ).all()
    for other in others:
        if other.code_mode == "trial" and (
            live(other, t) or (other.offered_at or 0) > t - UPDATE_SECONDS
        ):
            return None
        theirs = connector_release.target(other.runtime_api)
        if (
            other.offered == theirs
            and (other.offered_at or 0) > t - UPDATE_SECONDS
            and other.code_version != theirs
        ):
            return None  # another connector here is mid-update
    if remote.get("role") == "active" and any(
        live(o, t) and eligible(o, connector_release.target(o.runtime_api))
        for o in others
    ):
        return None  # update the standby first; it takes over if this one restarts
    run(
        c,
        """UPDATE site_connectors SET offered=:v,offered_at=:t,update_requested=NULL
        WHERE id=:i""",
        v=target,
        t=t,
        i=remote["id"],
    )
    if forced and target in json.loads(me.rejected or "[]"):
        # Tells the site to try a release it rolled back once more.
        return {**release, "retry": True}
    return release


def describe(row, target, policy, t):
    """A connector's update state for the console, from its last report."""
    if row.runtime_kind is None:
        return (
            "unknown",
            "This Stratum Sensor predates automatic updates. Reinstall it once.",
        )
    if row.code_mode == "trial":
        return "updating", "Trial in progress. Waiting for healthy check-ins."
    if row.code_version == target:
        return "current", None
    if requested(row) and row.can_update:
        return (
            "requested",
            "Patch requested. It installs at the next check-in, one Stratum Sensor at a time.",
        )
    problem = row.update_problem
    if target in json.loads(row.rejected or "[]"):
        return "rolled_back", problem or "The update was rolled back."
    if row.offered == target and str(problem or "").startswith("Incompatible"):
        return "incompatible", problem
    if not row.can_update:
        return "blocked", "The Stratum Sensor cannot write its update folder."
    if (row.runtime_api or 0) < 1:
        return "incompatible", "Reinstall the Stratum Sensor to receive updates."
    if row.offered == target and (row.offered_at or 0) > t - UPDATE_SECONDS:
        return "updating", None
    if policy == "manual":
        return "available", "Choose Update to install it."
    return (
        "queued",
        "Updates when it is connected and no other Stratum Sensor here is updating.",
    )


def central():
    """What central offers. Shown to administrators, never the key itself.

    version is the API 1 release every launcher can run; version2 is the same
    code plus the site-side modules, for launchers installed from 2026-12-19."""
    return {
        "version": connector_release.version(),
        "version2": connector_release.version(2),
        "label": connector_release.label(),
        "key": connector_release.fingerprint(),
        "enabled": connector_release.enabled(),
    }


def set_policy(user, data):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        connectors.lock_site(c, user["tenant"], data.site)
        if not run(
            c,
            "UPDATE remote_sites SET updates=:m WHERE tenant=:t AND site=:s",
            m=data.mode,
            t=user["tenant"],
            s=data.site,
        ).rowcount:
            raise HTTPException(404, "Remote site unavailable.")
        tenancy.audit(c, user, "connector updates " + data.mode, data.site, data.site)
    return True


# A connector is behind when it does not run the release for its launcher API.
BEHIND = """(code_version IS NULL OR (COALESCE(runtime_api,0)<2 AND code_version<>:v1)
    OR (COALESCE(runtime_api,0)>=2 AND code_version<>:v2))"""


def targets():
    return {"v1": connector_release.version(1), "v2": connector_release.version(2)}


def remember(c):
    """Record which Stratum version each release hash shipped with, so the
    console names a connector's code by its Stratum version even after central
    moved on."""
    label = connector_release.stratum_version()
    if not label:
        return
    for api in connector_release.APIS:
        version = connector_release.version(api)
        if not run(
            c, "SELECT 1 FROM connector_releases WHERE version=:v", v=version
        ).first():
            run(
                c,
                "INSERT INTO connector_releases(version,label,created) VALUES(:v,:l,:t)",
                v=version,
                l=label,
                t=now(),
            )


def labels(c, versions):
    """Stratum version names for release hashes, where known."""
    wanted = [v for v in set(versions) if v]
    if not wanted:
        return {}
    found = {}
    for version in wanted:
        row = run(
            c, "SELECT label FROM connector_releases WHERE version=:v", v=version
        ).first()
        if row:
            found[version] = row.label
    return found


class Patch(BaseModel):
    site: str = Field(min_length=1, max_length=80)


def patch_site(user, data):
    """Ask every connector at a site that is behind central to update now."""
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        connectors.lock_site(c, user["tenant"], data.site)
        count = run(
            c,
            f"""UPDATE site_connectors SET update_requested=:t WHERE tenant=:tenant AND site=:s
            AND revoked IS NULL AND certificate IS NOT NULL AND runtime_kind IS NOT NULL
            AND {BEHIND}""",
            t=now(),
            tenant=user["tenant"],
            s=data.site,
            **targets(),
        ).rowcount
        outer_release.request(c, user["tenant"], data.site)
        tenancy.audit(c, user, "patch connectors", f"{count} behind", data.site)
    return {"requested": count}


def request(user, uid):
    tenancy.require_admin(user, organization=True)
    with db.engine.begin() as c:
        row = run(
            c,
            # Code that is current is not asked for again: the request would stay
            # and let the next release in at a site set to manual updates.
            f"""UPDATE site_connectors SET update_requested=
            CASE WHEN {BEHIND} THEN :t ELSE NULL END WHERE id=:i AND tenant=:tenant
            AND revoked IS NULL AND certificate IS NOT NULL RETURNING name,site""",
            t=now(),
            i=uid,
            tenant=user["tenant"],
            **targets(),
        ).first()
        if not row:
            raise HTTPException(404, "Stratum Sensor unavailable.")
        outer_release.request(c, user["tenant"], row.site, uid)
        tenancy.audit(c, user, "request connector update", row.name, row.site)
    return True
