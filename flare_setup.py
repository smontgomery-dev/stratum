"""Stratum Flare set up on a firewall that Stratum manages, as the page asks for it
(Security › Flare, Set up the firewall): review, make, remove, and follow a commit.

flare_fortigate.py and flare_paloalto.py do the work at the firewall, on this server or on
the site's Stratum Relay, as a job of connection_checks.py. flare_meraki.py and
flare_unifi.py answer for firewalls that Stratum writes the addresses into. This decides who may ask, where
the firewall reads the list, and writes down what was done.
"""

import asyncio
import secrets
from types import SimpleNamespace

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import approvals
import connection_checks
import db
import drivers
import flare
import flare_guard
import flare_link
import flare_meraki
import flare_unifi
import fortigate_setup as setup
import plugins
import port_config
import tenancy

MAKES = {
    "fortigate": ("FortiGate", "flare-"),
    "panos": ("Palo Alto firewall", "paloalto-"),
}
PALO_ALTO = """1. Device › Admin Roles: open or add the role of the API key's administrator.
2. On the tab XML API, enable Configuration, Operational Requests and Commit.
3. On the tab Web UI, leave Policies › Security, Objects › External Dynamic
   Lists and Commit enabled.
4. Commit. A key stays the same when only its role changes."""
PARTS = {"list", "inbound", "outbound", "local", "commit"}


class Ask(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: str = Field(min_length=1, max_length=80)
    remove: bool = False
    # A UniFi controller can hold UniFi sites of several sites: for which one of ours, and
    # which one of theirs (its id).
    site: str = Field(default="", max_length=80)
    place: str = Field(default="", pattern=r"^[0-9A-Za-z-]{0,64}$")
    # What the review showed. Without it nothing is written.
    approve: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    # The commit that a Palo Alto firewall has under way, to follow it.
    job: int | None = Field(default=None, ge=1, lt=2**31)
    # A key that may write, for a Meraki MX.
    password: SecretStr = Field(default=SecretStr(""), max_length=512)


def rights(platform):
    """What to do about a key that may not do this."""
    if platform == "panos":
        return PALO_ALTO
    return "\n".join(
        [
            "config system accprofile",
            f'    edit "{setup.USER}"',
            "        config sysgrp-permission",
            "            set cfg read-write",
            "        end",
            "        set secfabgrp read-write",
            "        set fwgrp read-write",
            "    next",
            "end",
        ]
    )


def firewalls(c, tenant):
    """{site: its firewalls that can be set up here}, for the page."""
    out = flare_meraki.firewalls(c, tenant)
    for site, found in flare_unifi.firewalls(c, tenant).items():
        out.setdefault(site, []).extend(found)
    for r in db.run(
        c,
        """SELECT id,name,site,platform FROM devices WHERE tenant=:t
        AND platform IN ('fortigate','panos') AND parent IS NULL ORDER BY name""",
        t=tenant,
    ):
        out.setdefault(r.site, []).append(
            {"id": r.id, "name": r.name, "platform": r.platform}
        )
    return out


def may(c, user):
    """Whether this organization lets one administrator change a device."""
    if not port_config.enabled(c):
        raise HTTPException(
            409,
            "Device changes are turned off in Settings › Device writes. Use the steps by hand.",
        )
    if approvals.required(c, user["tenant"]):
        raise HTTPException(
            409,
            "Your organization wants a second administrator to approve changes to "
            "devices, which this change cannot ask for yet. Use the steps by hand.",
        )


def _task(user, x):
    """(the firewall with its stored sign-in, the job, the secret of a new address)."""
    import firewall_feeds

    data = connection_checks.enrolled(user, x.device)
    if data.platform not in MAKES:
        raise HTTPException(409, "Stratum cannot set up this make by itself.")
    make, ops = MAKES[data.platform]
    if not drivers.api_login(data.username, data.password.get_secret_value())[0]:
        raise HTTPException(
            409,
            f"This {make} was added without an API key, so Stratum cannot change it. "
            "Add a key under Edit on its page, or use the steps by hand.",
        )
    if x.job is not None:
        if data.platform != "panos":
            raise HTTPException(409, "This firewall has no commit to follow.")
        return data, {"op": ops + "watch", "job": x.job, "remove": x.remove}, ""
    task = {
        "op": ops + ("apply" if x.approve else "read"),
        "remove": x.remove,
        "approve": x.approve or "",
    }
    with db.engine.connect() as c:
        may(c, user)
        if x.remove:
            return data, task, ""
        plugins.require(c, user, flare.PLUGIN, data.site)
        place = firewall_feeds.places(c, user["tenant"], data.site)[0]
        old = db.run(
            c,
            "SELECT secret FROM flare_links WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=data.site,
        ).scalar()
    if place["connector"]:
        box = next(
            (b for b in place["boxes"] if b["url"] and "flare" in b["held"]), None
        )
        if box is None:
            raise HTTPException(
                409,
                "The Stratum Relay of this site does not offer the list yet. Try again in "
                "a few minutes.",
            )
        shown = f"the Stratum Relay {box['name']}"
        return data, {**task, "resource": box["url"] + "flare.txt", "shown": shown}, ""
    base = flare_link.origin()
    if not base:
        raise HTTPException(
            409,
            "This site has no Stratum Relay, and Stratum has no public https address to "
            "read the list from.",
        )
    secret = secrets.token_urlsafe(32)
    task |= {
        "direct": True,
        "checksum": old,
        "resource": f"{base}/stratum/flare/{secret}/flare.txt",
        "shown": f"{base.removeprefix('https://')} at a secret address of this site",
    }
    return data, task, secret


def _platform(user, device):
    with db.engine.connect() as c:
        return db.run(
            c,
            "SELECT platform FROM devices WHERE id=:i AND tenant=:t",
            i=device,
            t=user["tenant"],
        ).scalar()


async def ask(user, session, x: Ask, request):
    """Review, make, remove or follow. Only what was reviewed is written."""
    tenancy.require_admin(user)
    platform = await asyncio.to_thread(_platform, user, x.device)
    if platform == flare_meraki.PLATFORM:
        return await flare_meraki.ask(user, x)
    if platform == flare_unifi.PLATFORM:
        return await flare_unifi.ask(user, session, x, request)
    data, task, secret = await asyncio.to_thread(_task, user, x)
    found = await connection_checks.run_check(
        user,
        session,
        SimpleNamespace(**vars(data)),
        request,
        device=x.device,
        task=task,
    )
    lines, why = found.get("setup"), found.get("reason") or ""
    old = {
        "error": "The Stratum Relay of this site is too old for this. It updates "
        "itself; try again later, or use the steps by hand."
    }
    if lines is None or any(n["part"] not in PARTS for n in lines):
        # A Stratum Relay from before this took any such job for one about a FortiGate.
        if (
            found.get("status") != "error"
            or "steps" in found
            or (data.platform == "panos" and "FortiGate" in why)
        ):
            return old
        if "refused the commit" in why:
            await asyncio.to_thread(_failed, user, x, data)
        refused = "may not" in why or "needs Read/Write" in why
        return {"error": why, "rights": rights(data.platform) if refused else None}
    if x.job is None and not x.approve:
        return {"lines": lines, "approve": setup.digest(lines)}
    job = found.get("job")
    await asyncio.to_thread(_written, user, x, data, lines, secret, job)
    return {"lines": lines, "job": job}


def _log(c, user, x, data, what, detail=""):
    tenancy.log(
        c,
        user["name"],
        what + MAKES[data.platform][0],
        x.device,
        user["tenant"],
        data.site,
        {"changes": {"before": "", "after": detail[:2000]}} if detail else None,
    )


def _written(user, x, data, lines, secret, job):
    changed = {
        n["part"]: n["detail"] for n in lines if n["state"] in ("done", "change")
    }
    with db.engine.begin() as c:
        if x.job is not None:  # a commit that was followed
            if job is None:
                _log(c, user, x, data, "Stratum Flare committed on a ")
                if x.remove:
                    flare_link.forget(c, user["tenant"], data.site)
            return
        if "list" in changed and x.remove and job is None:
            flare_link.forget(c, user["tenant"], data.site)
        elif "list" in changed and secret and not x.remove:
            flare_link.keep(c, user, data.site, secret)
        if changed and x.remove:
            flare_guard.forget(c, user["tenant"], x.device, data.site)
        if changed:
            what = "removed from a " if x.remove else "set up on a "
            _log(c, user, x, data, "Stratum Flare " + what, " ".join(changed.values()))


def _failed(user, x, data):
    """A commit that was followed and failed: worth a line, as its start has one."""
    with db.engine.begin() as c:
        _log(c, user, x, data, "Stratum Flare not committed on a ")
