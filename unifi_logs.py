"""A UniFi console that Stratum tells to send its logs, right after it was added.

UniFi Network has one remote syslog server for a site (Settings, CyberSecure, Traffic
Logging, "Activity Logging (Syslog)"). Its own API keeps it as the setting "rsyslogd", which
Ubiquiti does not document: read with get/setting, written with set/setting/rsyslogd. Stratum
adds the address and port of the site's Stratum Relay and every kind of log to it, reads it
back, and puts the former setting back when the console kept something else. A server that
somebody else entered stays, because there is only one.

The console is one at the site's address, read with an API key. One that is reached through
Ubiquiti's cloud or a hosted controller is often shared by sites and is not changed here.
run() works on the server, over the relay of a site with a Stratum Relay. Nothing of the
settings leaves this module, as they can hold passwords.
"""

import asyncio
from types import SimpleNamespace

from fastapi import HTTPException
from pydantic import SecretStr

import connection_checks
import db
import drivers
import firewall_logs
import fortigate_setup as setup
import tenancy
import unifi_config

KEY = "rsyslogd"
# The kinds of logs UniFi Network offers for its syslog server.
KINDS = (
    *("device", "client", "firewall_default_policy", "triggers", "updates"),
    *("admin_activity", "critical", "security_detections", "vpn"),
)
BY_HAND = "Enter it in UniFi under Settings, CyberSecure, Traffic Logging."
SAID = {
    "key_refused": "This console does not let an API key read its settings. ",
    "refused": "This API key may not change the settings of the console. ",
    "rejected": "The console did not accept the setting. ",
}


def wanted(now, aim):
    """The setting as it has to be: what is there, with the Stratum Relay and every log."""
    kinds = now.get("contents")
    kinds = [x for x in kinds if isinstance(x, str)] if isinstance(kinds, list) else []
    return {
        **now,
        "key": KEY,
        "enabled": True,
        "ip": aim["address"],
        "port": aim["port"],
        "contents": [*kinds, *(x for x in KINDS if x not in kinds)],
        "log_all_contents": True,
        "this_controller": False,
    }


def goes_to(now, aim):
    """Whether the logs go to the Stratum Relay."""
    return (
        now.get("enabled") is True
        and now.get("ip") == aim["address"]
        and str(now.get("port")) == str(aim["port"])
    )


async def _setting(site):
    rows = await site.get("get/setting")
    return next((r for r in rows if r.get("key") == KEY), {})


async def _one(site, aim):
    """(state, text) for one UniFi site."""
    now = await _setting(site)
    where = f"{aim['address']}, UDP {aim['port']}"
    if goes_to(now, aim):
        return "done", f"Its logs already go to the Stratum Relay at {where}."
    other = str(now.get("ip") or "")
    if now.get("enabled") is True and other and now.get("this_controller") is not True:
        text = drivers.FortiFabric.text(other, 60)
        return "skip", f"UniFi has one syslog server, and it is in use: {text}. {BY_HAND}"  # fmt: skip
    await site.send("POST", f"set/setting/{KEY}", wanted(now, aim))
    if goes_to(await _setting(site), aim):
        return "done", f"The console sends its logs to the Stratum Relay at {where}."
    if now:
        await site.send("POST", f"set/setting/{KEY}", now)
    return "fail", f"The console did not keep the syslog server {where}. {BY_HAND}"


async def run(address, account, task, transport=None):
    """Turn the logs on. The shape of a connection test, and never raises.

    task: {"op": "unifilogs-apply", "syslog": {"address", "port"}}"""
    empty = dict.fromkeys(("model", "serial", "release", "hostname"))
    aim, found = task["syslog"], []
    if not drivers.permitted(address):
        return {**empty, "status": "error", "reason": "This address is outside the permitted management networks."}  # fmt: skip
    try:
        async with unifi_config.sites(address, account, transport) as places:
            for site in places:
                found.append(await _one(site, aim))
        if not found:
            found = [("fail", "The console shows no UniFi site to this API key.")]
    except Exception as exc:  # noqa: BLE001 - fixed sentences, no answer of the console
        why = SAID.get(getattr(exc, "code", ""), "The console did not answer. ")
        found.append(("fail", why + BY_HAND))
    state, text = min(found, key=lambda x: ("fail", "skip", "done").index(x[0]))
    return {**empty, "status": "online", "setup": [setup.line("syslog", state, text)]}


# ---------------------------------------------------------------- what the page asks


def _task(user, uid):
    """(the console, the job), or why it cannot be."""
    tenancy.require_admin(user)
    with db.engine.connect() as c:
        row = (
            db.run(
                c,
                """SELECT name,address,site,platform,parent,secret FROM devices
                WHERE id=:i AND tenant=:t AND (:scope='' OR site=:scope)""",
                i=uid,
                t=user["tenant"],
                scope=user["scope"],
            )
            .mappings()
            .first()
        )
        if not row or row["platform"] != "unifi" or row["parent"]:
            raise HTTPException(404, "UniFi console not found")
        if drivers.UniFiHosted.applies(row["address"]):
            raise HTTPException(409, "Only a console at the site sends its logs this way. " + BY_HAND)  # fmt: skip
        if why := setup.refusal(c, user):
            raise HTTPException(409, why)
        relay, found = setup.receiver(c, user["tenant"], row["site"])
    if not found:
        return dict(row), None
    if not relay:
        text = found[0]["syslog"]["text"]
        raise HTTPException(409, "The Stratum Relay cannot receive logs yet: " + text)
    aim = {"address": relay["address"], "port": relay["syslog"]["port"]}
    return dict(row), {"op": "unifilogs-apply", "syslog": aim}


def _accept(user, row):
    """Take the logs of this console from now on, as those of a firewall."""
    name = "".join(x if x.isalnum() or x in " .()/-_" else "-" for x in row["name"])
    try:
        firewall_logs.add(user, firewall_logs.Firewall(site=row["site"], name=name[:64], address=row["address"], vendor="unifi"))  # fmt: skip
    except HTTPException as problem:
        if problem.status_code != 409:  # there already
            return str(problem.detail)
    return ""


async def start(user, session, uid, request):
    """Make the console send its logs to the site's Stratum Relay."""
    row, task = await asyncio.to_thread(_task, user, uid)
    if not task:  # nothing to send them to, and nothing to say about it
        return {"state": "none", "detail": "Logs need a Stratum Relay at this site."}
    data = await asyncio.to_thread(connection_checks.enrolled, user, uid)
    found = await connection_checks.run_check(
        user,
        session,
        SimpleNamespace(
            address=row["address"],
            site=row["site"],
            platform="unifi",
            username=data.username,
            password=SecretStr(data.password.get_secret_value()),
        ),
        request,
        device=uid,
        task=task,
    )
    line = (found.get("setup") or [None])[0]
    if not line:
        line = setup.line("syslog", "fail", (found.get("reason") or "The console did not answer.") + " " + BY_HAND)  # fmt: skip
    if line["state"] == "done":
        if why := await asyncio.to_thread(_accept, user, row):
            line = setup.line("syslog", "fail", "The console sends its logs, but Stratum does not take them yet: " + why)  # fmt: skip
        await asyncio.to_thread(_note, user, uid, row["site"], line["detail"])
    return line


def _note(user, uid, site, text):
    with db.engine.begin() as c:
        tenancy.log(c, user["name"], "UniFi logs set up by Stratum", uid, user["tenant"], site, {"changes": {"before": "", "after": text}})  # fmt: skip
