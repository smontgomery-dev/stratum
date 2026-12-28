"""The outer installs this server ships, and which site computer may take one now.

outer_update.py is the site's half and explains the two signatures. Here the
server adds its own, and decides the order: the agents' code first, then the outer
install, one computer at a time per site, connectors before DHCP/DNS agents and a
standby before the active one. One computer in the whole installation goes first
and the others wait until it runs the new version. A site set to manual updates
is offered nothing until an administrator chooses Update. Sites of the test group go
before the automatic ones (connector_rollout.py).
"""

import base64
import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

import connector_log
import connector_release
import connector_rollout
import connectors
import outer_linux  # noqa: F401 (adds the kind "native")
import outer_update
from db import now, run

ROOT = Path(__file__).resolve().parent
OFFER_SECONDS = 2400  # download, install, ten minutes to confirm, and going back
NAMES = {"windows": "Windows app", "docker": "Docker image", "native": "Linux service"}
BY_HAND = {
    "windows": "To install it now, run the new installer on that computer.",
    "docker": "To install it now, run on that computer: sudo stratum-site update",
    "native": "To install it now, run on that computer: sudo stratum-site update",
}
LOOKED = 180  # by then the updater at the site has looked at an offer and said so


class Reported(BaseModel):
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)
    kind: Literal["windows", "docker", "native"]
    version: str | None = Field(default=None, max_length=20)
    updater: bool = False
    state: str | None = Field(default=None, max_length=20, pattern=r"^[a-z]+$")
    problem: str | None = Field(default=None, max_length=200)
    rejected: list[str] = Field(default_factory=list, max_length=5)
    wants: str | None = Field(default=None, max_length=20)


@lru_cache(maxsize=8)
def _read(kind, stamp, publishers):
    said = json.loads((ROOT / f"outer-{kind}.json").read_text(encoding="utf-8"))
    manifest = outer_update.check_manifest(
        said.get("manifest"), said.get("signature") or "", kind, publishers
    )
    for name, entry in manifest["files"].items():
        path = ROOT / outer_update.SOURCES[name]
        if (
            path.stat().st_size != entry["size"]
            or outer_update.digest(path) != entry["sha256"]
        ):
            raise ValueError("The files are not the signed ones")
    return said


def shipped(kind):
    """{"manifest", "signature"} of the signed install in this release, or None.

    An unsigned build, or files that are not the signed ones, are never offered."""
    try:
        paths = [ROOT / f"outer-{kind}.json"]
        paths += [ROOT / outer_update.SOURCES[n] for n in outer_update.FILES[kind]]
        stamp = tuple((p.stat().st_mtime_ns, p.stat().st_size) for p in paths)
        return _read(kind, stamp, outer_update.PUBLISHERS)
    except (OSError, ValueError, KeyError, AttributeError, outer_update.Refused):
        return None


def target(kind):
    """The outer version this server offers for a kind, or None."""
    if kind not in outer_update.FILES or not connector_release.enabled():
        return None
    said = shipped(kind)
    return said["manifest"]["version"] if said else None


def offer(kind):
    """The shipped install, signed by this server too."""
    said = shipped(kind)
    issued = now()
    key, _ = connector_release.signing_key()
    body = {"manifest": said["manifest"], "issued": issued}
    return {
        **body,
        "signature": said["signature"],
        "server": base64.b64encode(key.sign(outer_update.canonical(body))).decode(),
    }


def file(sha):
    """The path and size of a shipped file by its SHA-256, for a download."""
    for kind in outer_update.FILES:
        for name, entry in (
            ((shipped(kind) or {}).get("manifest") or {}).get("files", {}).items()
        ):
            if entry["sha256"] == sha:
                return ROOT / outer_update.SOURCES[name], entry["size"]
    return None


# What computers report -----------------------------------------------------

TABLES = ("site_connectors", "dhcp_servers")
COLUMNS = """id,outer_version,outer_updater,outer_state,outer_problem,outer_rejected,
    outer_offered,outer_offered_at,outer_requested"""


def record(c, table, uid, raw):
    """Keep what a computer says about its outer install. Returns it, or None."""
    assert table in TABLES
    if not isinstance(raw, dict):
        return None
    try:
        info = Reported.model_validate(raw)
    except ValidationError:
        return None
    version = info.version if outer_update.order(info.version) else None
    new = {
        "v": version,
        "u": int(info.updater),
        "s": info.state,
        "p": info.problem,
        "r": json.dumps([v for v in info.rejected if outer_update.order(v)]),
    }
    row = run(c, f"SELECT {COLUMNS} FROM {table} WHERE id=:i", i=uid).first()
    if row is None:
        return None
    if (
        row.outer_version,
        row.outer_updater,
        row.outer_state,
        row.outer_problem,
        row.outer_rejected,
    ) != tuple(new.values()):
        run(
            c,
            f"""UPDATE {table} SET outer_version=:v,outer_updater=:u,outer_state=:s,
            outer_problem=:p,outer_rejected=:r,
            outer_since=CASE WHEN :moved=1 THEN :now ELSE outer_since END WHERE id=:i""",
            i=uid,
            moved=int(row.outer_version != version),
            now=now(),
            **new,
        )
        if table == "site_connectors":
            if version and row.outer_version and version != row.outer_version:
                words = f"The {NAMES[info.kind]} was updated to {version}"
                connector_log.note(c, uid, "update", words, tone="good")
            if info.problem and info.problem != row.outer_problem:
                words = f"{NAMES[info.kind]}: {info.problem}"
                connector_log.note(c, uid, "update", words, tone="warn")
    return info


def rejected(row):
    return json.loads(row.outer_rejected or "[]")


def behind(row, wanted):
    """Whether this computer could take the wanted version by itself."""
    return bool(wanted and row.outer_updater and row.outer_version != wanted)


def underway(row, wanted, t):
    return (
        behind(row, wanted)
        and row.outer_offered == wanted
        and (row.outer_offered_at or 0) > t - OFFER_SECONDS
        and wanted not in rejected(row)
    )


def refused(row, wanted, t):
    """The updater at the site looked at the offer under way and did not take it."""
    return (
        underway(row, wanted, t)
        and row.outer_state == "refused"
        and row.outer_offered_at < t - LOOKED
    )


# Deciding ------------------------------------------------------------------


def _first(c, kind, wanted, uid):
    """Whether this computer may go now, counting the whole installation: until one
    computer runs the new version, only the first one offered it may try."""
    if c.dialect.name == "postgresql":
        # Two sites deciding at the same moment must not both be the first.
        run(c, "SELECT pg_advisory_xact_lock(712351)")
    rows = run(
        c,
        f"""SELECT {COLUMNS} FROM site_connectors WHERE revoked IS NULL
        AND certificate IS NOT NULL AND runtime_kind=:k
        AND (outer_version=:v OR outer_offered=:v)""",
        k=kind,
        v=wanted,
    ).all()
    if kind == "windows":
        rows += run(
            c,
            f"""SELECT {COLUMNS} FROM dhcp_servers WHERE paired IS NOT NULL
            AND (outer_version=:v OR outer_offered=:v)""",
            v=wanted,
        ).all()
    if any(r.outer_version == wanted for r in rows):
        return True
    return all(r.id == uid for r in rows)


def _site(c, tenant, site):
    """This site's rows, after taking the lock that serializes update decisions."""
    policy = run(
        c,
        "UPDATE remote_sites SET updates=updates WHERE tenant=:t AND site=:s RETURNING updates",
        t=tenant,
        s=site,
    ).scalar()
    boxes = run(
        c,
        f"""SELECT {COLUMNS},runtime_kind,session_id,last_seen,code_version,code_mode,
        runtime_api,can_update,update_problem,rejected,offered,offered_at
        FROM site_connectors WHERE tenant=:t AND site=:s AND revoked IS NULL
        AND certificate IS NOT NULL""",
        t=tenant,
        s=site,
    ).all()
    agents = run(
        c,
        f"""SELECT {COLUMNS},last_seen FROM dhcp_servers WHERE tenant=:t AND site=:s
        AND paired IS NOT NULL ORDER BY id""",
        t=tenant,
        s=site,
    ).all()
    return policy, boxes, agents


def _may(c, tenant, row, kind, wanted, policy, t):
    """The rules every computer follows, connector or agent."""
    forced = row.outer_requested is not None
    if not behind(row, wanted):
        return False
    if underway(row, wanted, t) and not (forced and refused(row, wanted, t)):
        return False
    if forced:
        return True
    return (
        policy != "manual"
        and wanted not in rejected(row)
        and (policy == "test" or connector_rollout.allowed(c, tenant, kind, wanted))
        and _first(c, kind, wanted, row.id)
    )


def _send(c, table, row, kind, wanted, t):
    run(
        c,
        f"""UPDATE {table} SET outer_offered=:v,outer_offered_at=:t,outer_requested=NULL
        WHERE id=:i""",
        v=wanted,
        t=t,
        i=row.id,
    )
    made = offer(kind)
    if wanted in rejected(row):
        made["retry"] = True  # an administrator asked to try it once more
    return made


def _code_moving(row, t):
    import connector_updates

    goal = connector_release.target(row.runtime_api)
    return row.code_mode == "trial" or (
        row.offered == goal
        and (row.offered_at or 0) > t - connector_updates.UPDATE_SECONDS
        and row.code_version != goal
        and goal not in json.loads(row.rejected or "[]")
    )


def for_connector(c, remote, raw):
    """The outer install to offer this connector in this exchange, or None."""
    import connector_updates

    info = record(c, "site_connectors", remote["id"], raw)
    if info is None:
        return None
    wanted = target(info.kind)
    if not info.updater or not wanted or info.version == wanted:
        return None
    t = now()
    policy, boxes, agents = _site(c, remote["tenant"], remote["site"])
    me = next((b for b in boxes if b.id == remote["id"]), None)
    if me is None or not _may(c, remote["tenant"], me, info.kind, wanted, policy, t):
        return None
    # The agents' own code goes first: it is the smaller step and undone faster.
    if policy != "manual" and connector_updates.eligible(
        me, connector_release.target(me.runtime_api)
    ):
        return None
    if any(_code_moving(b, t) for b in boxes):
        return None
    others = [b for b in boxes if b.id != me.id]
    if any(underway(b, target(b.runtime_kind), t) for b in others) or any(
        underway(a, target("windows"), t) for a in agents
    ):
        return None
    if remote.get("role") == "active" and any(
        connector_updates.live(b, t)
        and behind(b, target(b.runtime_kind))
        and target(b.runtime_kind) not in rejected(b)
        for b in others
    ):
        return None  # the standby first; it takes over while this one restarts
    return _send(c, "site_connectors", me, info.kind, wanted, t)


def for_agents(c, remote, seen):
    """{"agent", "name", "offer"} for one DHCP/DNS agent of this connector, or None."""
    if not isinstance(seen, dict) or not seen:
        return None
    said = {}
    for uid, item in list(seen.items())[:200]:
        raw = item.get("outer") if isinstance(item, dict) else None
        if (
            raw
            and run(
                c,
                """SELECT 1 FROM dhcp_servers WHERE id=:i AND tenant=:t AND site=:s
            AND paired IS NOT NULL""",
                i=str(uid),
                t=remote["tenant"],
                s=remote["site"],
            ).first()
        ):
            info = record(c, "dhcp_servers", str(uid), raw)
            if info and info.kind == "windows":
                said[str(uid)] = info
    wanted = target("windows")
    if not wanted or not any(i.updater and i.version != wanted for i in said.values()):
        return None
    t = now()
    policy, boxes, agents = _site(c, remote["tenant"], remote["site"])
    if any(_code_moving(b, t) or underway(b, target(b.runtime_kind), t) for b in boxes):
        return None
    if any(underway(a, wanted, t) for a in agents):
        return None
    for agent in agents:
        info = said.get(agent.id)
        if (
            info is None
            or (agent.last_seen or 0) < t - connectors.OFFLINE_SECONDS * 20
            or not _may(c, remote["tenant"], agent, "windows", wanted, policy, t)
        ):
            continue
        name = info.wants if info.wants in outer_update.FILES["windows"] else None
        return {
            "agent": agent.id,
            "name": name or "agent.msi",
            "offer": _send(c, "dhcp_servers", agent, "windows", wanted, t),
        }
    return None


def request(c, tenant, site, uid=None):
    """An administrator chose Update: also for the outer installs that are behind.

    With uid, that connector and the site's agents; without, the whole site."""
    t = now()
    for kind in outer_update.FILES:
        wanted = target(kind)
        if not wanted:
            continue
        run(
            c,
            """UPDATE site_connectors SET outer_requested=:now WHERE tenant=:t AND site=:s
            AND (CAST(:i AS TEXT)='' OR id=:i) AND revoked IS NULL AND runtime_kind=:k
            AND outer_updater=1 AND (outer_version IS NULL OR outer_version<>:v)""",
            now=t,
            t=tenant,
            s=site,
            i=uid or "",
            k=kind,
            v=wanted,
        )
        if kind == "windows":
            run(
                c,
                """UPDATE dhcp_servers SET outer_requested=:now WHERE tenant=:t AND site=:s
                AND paired IS NOT NULL AND outer_updater=1
                AND (outer_version IS NULL OR outer_version<>:v)""",
                now=t,
                t=tenant,
                s=site,
                v=wanted,
            )


def describe(row, kind, policy, t, agent=False):
    """(state, note) when the outer install is what keeps this computer behind, else None."""
    wanted = target(kind)
    if not wanted or row.outer_version == wanted:
        return None
    what = NAMES[kind]
    if not row.outer_updater:
        if row.outer_version:
            return "blocked", f"The {what} cannot update itself: its updater is not running."  # fmt: skip
        if kind == "native":
            return None  # the ZIP package run by hand: nothing to run once
        if agent:
            return None  # an agent brings its own first installer with its next release
        return (
            "installer",
            "Run the new installer once on this computer. After that it updates itself."
            if kind == "windows"
            else "Run install.sh once on this host. After that it updates itself.",
        )
    if wanted in rejected(row) and row.outer_requested is None:
        why = row.outer_problem or "It did not confirm in time."
        return "rolled_back", f"The {what} went back to {row.outer_version or 'the earlier version'}. {why}"  # fmt: skip
    if refused(row, wanted, t):
        return "queued", f"The {what} {wanted} was not installed. {row.outer_problem or ''} {BY_HAND[kind]}"  # fmt: skip
    if underway(row, wanted, t):
        # Also when Update was pressed since: that one waits for this one to end.
        return "updating", f"Installing the {what} {wanted}."
    if row.outer_requested is not None:
        return "requested", f"The {what} updates at the next check-in, one computer at a time."  # fmt: skip
    if row.outer_problem:
        return "queued", f"{what}: {row.outer_problem}"
    if policy == "manual":
        return "available", f"A new {what} is ready. Choose Update to install it."
    return "queued", f"The {what} updates after the first computer has confirmed {wanted}, one at a time. Choose Update to install it here now."  # fmt: skip
