"""Plugins: features that an organization adds to its site connectors when it wants them.

The one list of plugins is PLUGINS. A plugin is on for a site when the site has a row that
says so (plugin_sites), or when the organization has it at every site (plugins.everywhere)
and the site has no row of its own. "Every site" includes sites that are added later.

A plugin's code is part of Stratum and of the signed connector release, so it reaches a
connector with every other update and has the same version. Turning a plugin on or off
never sends code: connector_hub.site_config leaves out the settings of a plugin that is
off, and a connector without them runs nothing of it. Settings and history stay when a
plugin is removed, so adding it again goes on where it stopped.

The module of a plugin may have these functions:

``plugin_changed(c, user, tenant, key, before, after)``
    Called in the transaction that changes the plugin, with the sites (sets of names)
    that had it and that have it now.
``plugin_chosen(c, tenant, sites)``
    Called in the same transaction with the sites that somebody named.
``plugin_state(c, tenant, site)``
    How it does at each connector of a site ("" for all), for the Plugins page: a list of
    {"id", "name", "site", "state", "text"}. The states are STATES.
"""

import importlib
from dataclasses import asdict, dataclass

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import connector_release
import connector_updates
import db
from db import now, run

STATES = ("running", "partial", "starting", "command", "failed", "waiting", "offline", "unsupported", "off")  # fmt: skip


@dataclass(frozen=True)
class Plugin:
    key: str
    name: str
    line: str  # one sentence: what it does
    about: tuple[str, ...]  # what somebody gets, one point each
    needs: str
    pages: tuple[
        str, ...
    ]  # pages of the console that only exist with it, the main one first
    module: str
    guide: str
    # Chosen for each site by itself. There is no "every site", now or for later ones.
    single: bool = False
    # Days of trial that somebody can begin with (``plugin_trial`` of its module).
    trial: int = 0


PLUGINS = {
    p.key: p
    for p in (
        Plugin(
            key="deception",
            name="Stratum Deception",
            line="Fake services on your Stratum Relays that nobody has a reason to touch, so whoever does stands out.",
            about=(
                "A fake file share, sign-in page and Telnet at every site you choose",
                "Who touched one, when, with which program, and what they tried",
                "The same visitor or account recognized across your sites",
                "Alerts and incidents. Passwords that somebody types are never kept",
            ),
            needs="A Stratum Relay on Linux or in Docker. It opens TCP 23, 80 and 445 to private addresses only.",
            pages=("decoys",),
            module="decoys",
            guide="decoys.md",
        ),
        Plugin(
            key="intake",
            name="Stratum Intake",
            line="Reads a copy of a site's traffic that a switch or firewall sends, to see what logs cannot show.",
            about=(
                "Sets up the port mirror on your switch, or shows the steps for it",
                "Intrusion detection also finds attacks and malware by what they send",
                "Call quality: which voice and video calls were bad, and why",
                "Decrypted traffic, if your firewall decrypts HTTPS and sends a copy",
            ),
            needs="A Stratum Relay on Linux with a second network card for the copy. Intrusion detection on firewall logs works without this plugin.",
            pages=("decrypted", "calls"),
            module="intake",
            guide="intake.md",
        ),
        Plugin(
            key="flare",
            name="Stratum Flare",
            line="When one firewall sees a scan or an attack, every firewall with Flare knows the address and can block it.",
            about=(
                "Port scans, password guessing and attacks that any site's firewall reports",
                "One list for all, renewed every 5 minutes, that your firewalls read and block",
                "A warning when an address that attacked elsewhere gets in here",
                "Nobody sees whose firewall reported an address. Your own addresses are never listed",
            ),
            needs="Firewall logs in Stratum, with blocked connections, to report. A firewall that reads block lists from a web address, to block: from the site's Stratum Relay, or straight from Stratum.",
            pages=("flare",),
            module="flare",
            guide="flare.md",
            single=True,
            trial=7,
        ),
    )
}


def _plugin(key):
    if key not in PLUGINS:
        raise HTTPException(404, "Plugin unavailable")
    return PLUGINS[key]


# ------------------------------------------------------------------ is it on

ON = """COALESCE((SELECT x.enabled FROM plugin_sites x WHERE x.tenant=s.tenant
    AND x.site=s.name AND x.plugin=:plugin),
    (SELECT p.everywhere FROM plugins p WHERE p.tenant=s.tenant AND p.plugin=:plugin),0)=1"""


def sites(c, tenant, key):
    """The names of the sites that have the plugin."""
    return {
        r.name
        for r in run(
            c,
            f"SELECT s.name FROM sites s WHERE s.tenant=:t AND {ON}",
            t=tenant,
            plugin=key,
        )
    }


def on(c, tenant, key, site=""):
    """Whether this site has the plugin. Without a site: whether any has."""
    return (
        run(
            c,
            f"""SELECT 1 FROM sites s WHERE s.tenant=:t AND (:s='' OR s.name=:s)
            AND {ON} LIMIT 1""",
            t=tenant,
            s=site,
            plugin=key,
        ).first()
        is not None
    )


def require(c, user, key, site=""):
    """For routes of a plugin: 404 where it is not on."""
    site = user["scope"] or site
    if not on(c, user["tenant"], key, site):
        where = "at this site" if site else "yet"
        raise HTTPException(
            404,
            f"{_plugin(key).name} is not installed {where}. Add it under Relays › Plugins.",
        )


def visible(c, user):
    """{plugin: its sites} that this account may see, for the console's menu."""
    out = {}
    for key in PLUGINS:
        found = sites(c, user["tenant"], key)
        if user["scope"]:
            found &= {user["scope"]}
        elif user["sites"] is not None:
            found &= set(user["sites"])
        if found:
            out[key] = sorted(found)
    return out


def pages():
    """{page: plugin} for the console: which pages need which plugin."""
    return {page: p.key for p in PLUGINS.values() for page in p.pages}


# ------------------------------------------------------------------ the page


def _module(plugin):
    return importlib.import_module(plugin.module)


def _boxes(c, tenant, site):
    """What each paired connector runs, by id."""
    t, out = now(), {}
    rows = run(
        c,
        """SELECT k.*,r.updates FROM site_connectors k LEFT JOIN remote_sites r
        ON r.tenant=k.tenant AND r.site=k.site WHERE k.tenant=:t
        AND (:s='' OR k.site=:s) AND k.revoked IS NULL AND k.certificate IS NOT NULL
        ORDER BY k.site,k.priority,k.name""",
        t=tenant,
        s=site,
    ).all()
    names = connector_updates.labels(c, [r.code_version for r in rows])
    for r in rows:
        state, note = connector_updates.describe(
            r, connector_release.target(r.runtime_api), r.updates, t
        )
        out[r.id] = {
            "id": r.id,
            "name": r.name,
            "site": r.site,
            "version": names.get(r.code_version) or "",
            "update": state,
            "update_note": note or "",
        }
    return out


def listing(user):
    """Every plugin, where it is on, and how it does at each connector there."""
    from tenancy import require_admin

    require_admin(user)
    tenant, site = user["tenant"], user["scope"] or ""
    with db.engine.connect() as c:
        places = [
            r.name
            for r in run(
                c,
                """SELECT name FROM sites WHERE tenant=:t AND (:s='' OR name=:s)
                ORDER BY name""",
                t=tenant,
                s=site,
            )
        ]
        boxes = _boxes(c, tenant, site)
        found = []
        for p in PLUGINS.values():
            have = sites(c, tenant, p.key)
            row = run(
                c,
                "SELECT everywhere FROM plugins WHERE tenant=:t AND plugin=:p",
                t=tenant,
                p=p.key,
            ).first()
            tell = getattr(_module(p), "plugin_state", None)
            said = {b["id"]: b for b in tell(c, tenant, site)} if tell else {}
            here: dict[str, list] = {}
            for uid, box in boxes.items():
                if box["site"] in have:
                    state = {"state": "waiting", "text": "", **said.get(uid, {})}
                    here.setdefault(box["site"], []).append(
                        {**box, "state": state["state"], "text": state["text"]}
                    )
            found.append(
                {
                    **{k: v for k, v in asdict(p).items() if k != "module"},
                    "everywhere": bool(row and row.everywhere),
                    "sites": [
                        {"site": s, "on": s in have, "boxes": here.get(s, [])}
                        for s in places
                    ],
                }
            )
    return {
        "plugins": found,
        "version": connector_release.label(),
        "connectors": {s: sum(b["site"] == s for b in boxes.values()) for s in places},
        "organization": not user["scope"],
    }


class Choice(BaseModel):
    """everywhere replaces the whole choice: at every site or not, and what differs
    for single sites. Without it, only the named sites change."""

    model_config = ConfigDict(extra="forbid")
    plugin: str = Field(max_length=40)
    everywhere: bool | None = None
    sites: dict[str, bool] = Field(default_factory=dict, max_length=5000)
    # Sites that get it with this choice begin with so many days of trial.
    trial: int | None = Field(default=None, ge=1, le=30)


def save(user, data: Choice):
    from tenancy import audit, require_admin

    require_admin(user)
    plugin, tenant = _plugin(data.plugin), user["tenant"]
    if user["scope"] and (
        data.everywhere is not None or set(data.sites) != {user["scope"]}
    ):
        raise HTTPException(403, "You manage plugins of your own site only.")
    if data.everywhere is None and not data.sites:
        raise HTTPException(422, "Choose at least one site.")
    if plugin.single and data.everywhere:
        raise HTTPException(
            422, f"{plugin.name} is added to each site by itself. Choose the sites."
        )
    where = {"t": tenant, "p": plugin.key}
    with db.engine.begin() as c:
        # One change at a time, so before and after belong together.
        run(c, "UPDATE organizations SET id=id WHERE id=:t", t=tenant)
        known = {
            r.name for r in run(c, "SELECT name FROM sites WHERE tenant=:t", t=tenant)
        }
        if set(data.sites) - known:
            raise HTTPException(404, "Site unavailable")
        before = sites(c, tenant, plugin.key)
        if data.everywhere is not None:
            run(c, "DELETE FROM plugin_sites WHERE tenant=:t AND plugin=:p", **where)
            run(
                c,
                """INSERT INTO plugins(tenant,plugin,everywhere,changed,actor)
                VALUES(:t,:p,:e,:n,:a) ON CONFLICT(tenant,plugin) DO UPDATE SET
                everywhere=excluded.everywhere,changed=excluded.changed,
                actor=excluded.actor""",
                e=int(data.everywhere),
                n=now(),
                a=user["name"],
                **where,
            )
        for site, wanted in data.sites.items():
            if wanted == data.everywhere:
                continue  # as at every other site
            run(
                c,
                """INSERT INTO plugin_sites(tenant,plugin,site,enabled,changed,actor)
                VALUES(:t,:p,:s,:e,:n,:a) ON CONFLICT(tenant,plugin,site) DO UPDATE SET
                enabled=excluded.enabled,changed=excluded.changed,actor=excluded.actor""",
                s=site,
                e=int(wanted),
                n=now(),
                a=user["name"],
                **where,
            )
        after = sites(c, tenant, plugin.key)
        hook = getattr(_module(plugin), "plugin_changed", None)
        if hook and before != after:
            hook(c, user, tenant, plugin.key, before, after)
        begin = getattr(_module(plugin), "plugin_trial", None)
        if data.trial and begin:
            begin(c, tenant, sorted(after - before), data.trial)
        if said := getattr(_module(plugin), "plugin_chosen", None):
            said(c, tenant, sorted(data.sites))
        for word, changed in (("add", after - before), ("remove", before - after)):
            if changed:
                audit(
                    c,
                    user,
                    f"{word} plugin",
                    plugin.name,
                    next(iter(changed)) if len(changed) == 1 else user["scope"],
                    {"sites": sorted(changed)[:200], "every site": data.everywhere},
                )
        return {"plugins": visible(c, user), "plugin_pages": pages()}
