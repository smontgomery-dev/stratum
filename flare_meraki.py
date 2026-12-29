"""Stratum Flare on a Cisco Meraki MX: outbound rules that Stratum keeps up to date.

An MX cannot read a list from an address, so Stratum writes the addresses into the layer 3
outbound rules of its network through the Dashboard API, and again when the list changed:

- only traffic from inside to these addresses. **Nothing inbound.** An MX lets nobody in but
  through its port forwards, 1:1 NAT and client VPN, and whether any rule of the API stops
  one address there is unproven. Layer 3 rules do not, by Cisco's documentation;
- few addresses, the highest threat level first, ``EACH`` to a rule: ``ROOMS`` by the size
  of the MX. Neither the sizing guide nor the pages about firewall rules give a limit by
  model (checked 2026-12-29). A Cisco employee wrote in the community that there is no
  technical maximum and that thousands of /32 make trouble in the dashboard, and others
  that many entries cost the small models processor and memory. The numbers here are
  Stratum's own, chosen far below that. An unknown model counts as a small one;
- the client's own rules count too. Together the addresses in all rules stay under
  ``TOGETHER`` times the room of the model, so Flare takes less, or nothing, where the
  administrators have many of their own;
- IPv4 only, and not more often than every ``SPACE`` seconds, and only when the list for
  this MX changed: each write makes the MX fetch its configuration, and is a line in
  Meraki's own change log. A false positive leaves with the next minute;
- when Meraki refuses the rules or saves something else, Stratum stops writing there, says
  so on the page, and waits until an administrator confirms again.

Requests share the pace of every other reader of the organization (meraki.PACE, half of the
10 a second that Meraki allows), and one MX is written after the other.

The API takes all outbound rules of a network at once. So each write reads them first, keeps
every rule that is not Stratum's as it is and in its order, reads back, and puts the old
ones back when something else was saved. Two people writing within the same second can still
lose one of the two changes, as with every tool that uses this API.

An administrator confirms once for each MX, which lets Stratum renew its own rules until
somebody takes them away: here, or by deleting them in the dashboard, which Stratum takes for
a stop. It does nothing in a network whose rules come from a configuration template.

Writing needs an API key with full access to the network. Most keys in Stratum may only
read, so one can be given for this alone. It is kept encrypted (``flare_meraki.secret``).

Endpoints, from Meraki's OpenAPI document v1.77.0 (checked 2026-12-29):
  GET /networks/{id}
  GET /networks/{id}/syslogServers
  GET, PUT /networks/{id}/appliance/firewall/l3FirewallRules
The answer to the GET ends with the default rule, which a PUT must leave out.
Not yet tried on a real MX.
"""

import asyncio
import hashlib
import ipaddress
import json
import logging
import re

import httpx
from fastapi import HTTPException

import db
import flare
import flare_known
import meraki
import plugins
import port_config
from db import run
from fortigate_setup import line
from meraki import MerakiProblem

log = logging.getLogger(__name__)

PLATFORM = meraki.MX
NAME = "Stratum Flare"
ROOMS = {"small": 100, "middle": 250, "large": 500}
MIDDLE = re.compile(r"MX(75|80|84|85|90|95|100|105)\b")
LARGE = re.compile(r"MX(250|400|450|600)\b")
MOST = ROOMS["large"]
TOGETHER = 3
EACH = 100
SPACE = 3600
AGAIN = 3600  # after a failure
# Tests put a simulated dashboard here (meraki_lab.py).
TRANSPORT = None

FIELDS = ("comment", "policy", "protocol", "srcPort", "srcCidr", "destPort", "destCidr", "syslogEnabled")  # fmt: skip
READ_ONLY = (
    "The API key in Stratum may only read. Enter one with full access to this network: "
    "Stratum keeps it encrypted and uses it for these rules only."
)


class ReadOnly(MerakiProblem):
    pass


def room(model):
    """How many addresses an MX of this model gets."""
    name = str(model or "").upper()
    if LARGE.search(name):
        return ROOMS["large"]
    return ROOMS["middle" if MIDDLE.search(name) else "small"]


def left(others, most):
    """How many of these fit beside the client's own rules."""
    own = sum(
        len(str(r.get(k) or "").split(","))
        for r in others
        for k in ("srcCidr", "destCidr")
    )
    return max(0, min(most, TOGETHER * most - own))


class Stopped(MerakiProblem):
    """Trying again by itself would not help, or could do harm."""


class Gone(Stopped):
    """Somebody deleted Stratum's rules in the dashboard."""


# ------------------------------------------------------------------ the rules


def ours(rule):
    return str(rule.get("comment") or "").startswith(NAME + " ")


def rules_for(addresses, logged):
    """Stratum's own rules."""
    parts = [addresses[i : i + EACH] for i in range(0, len(addresses), EACH)]
    return [
        {
            "comment": f"{NAME} {n} (kept up to date by Stratum)",
            "policy": "deny",
            "protocol": "any",
            "srcPort": "Any",
            "srcCidr": "Any",
            "destPort": "Any",
            "destCidr": ",".join(f"{ip}/32" for ip in part),
            "syslogEnabled": logged,
        }
        for n, part in enumerate(parts, 1)
    ]


def _shape(rule):
    """A rule for comparing: the dashboard may write Any or any, and 1.2.3.4 or /32."""
    out = {k: str(rule.get(k) or "").strip().lower() for k in FIELDS}
    out["comment"] = str(rule.get("comment") or "").strip()
    for k in ("srcPort", "destPort"):
        out[k] = out[k] or "any"
    parts = (p.strip().removesuffix("/32") for p in out["destCidr"].split(","))
    out["destCidr"] = ",".join(sorted(parts))
    return out


def same(one, other):
    return [_shape(r) for r in one] == [_shape(r) for r in other]


class Writer(meraki.Dashboard):
    def __init__(self, place, key, transport=None):
        super().__init__(transport)
        self.host, organization, self.network = place
        self.bucket = (self.host, organization)
        self.key = key
        self.path = f"/networks/{self.network}/appliance/firewall/l3FirewallRules"

    async def read(self, client, path):
        deadline = asyncio.get_running_loop().time() + 20
        return await self.get(client, path, host=self.host, deadline=deadline)

    async def rules(self, client):
        """(all rules without the default one, whether that one is logged or None)"""
        found = await self.read(client, self.path)
        rows = found.get("rules") if isinstance(found, dict) else None
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise MerakiProblem("The outbound rules were not in the documented form.")
        default = None
        if rows and rows[-1].get("comment") == "Default rule":
            default = bool(rows[-1].get("syslogEnabled"))
            rows = rows[:-1]
        if any(v is not None for r in rows for k, v in r.items() if k not in FIELDS):
            # Writing would lose it, because everything is written at once.
            raise MerakiProblem(
                "An outbound rule there has a setting Stratum does not know, so Stratum "
                "does not write the rules."
            )
        return rows, default

    async def write(self, client, rows, default):
        body = {"rules": [{k: r[k] for k in FIELDS if r.get(k) is not None} for r in rows]}  # fmt: skip
        if default is not None:
            body["syslogDefaultRule"] = default
        await asyncio.sleep(meraki.PACE.wait(self.bucket))
        answer = await client.put(self.path, json=body)
        if answer.status_code in (401, 403, 404):
            raise ReadOnly(READ_ONLY)
        if answer.status_code == 400:
            raise Stopped("Meraki refused the outbound rules, so nothing changed and Stratum stopped writing them.")  # fmt: skip
        answer.raise_for_status()

    async def look(self, client):
        about = await self.read(client, f"/networks/{self.network}")
        if not isinstance(about, dict) or about.get("isBoundToConfigTemplate"):
            raise MerakiProblem(
                "The rules of this network come from a configuration template in Meraki, "
                "so Stratum does not write them here."
            )
        return await self.rules(client)

    async def logged(self, client):
        """Whether the network sends its connections to a syslog server."""
        found = await self.optional(
            self.read(client, f"/networks/{self.network}/syslogServers")
        )
        servers = found.get("servers") if isinstance(found, dict) else None
        return any(
            {"flows", "applianceipfilter"}
            & {str(r).lower() for r in s.get("roles") or []}
            for s in servers or []
            if isinstance(s, dict)
        )

    async def put(self, addresses, approve=None, had=False, most=ROOMS["small"]):
        """Make Stratum's rules hold these addresses, the most important first, as far as
        they fit. None takes the rules away. Returns how many there are."""
        async with self.client(self.host, self.key) as client:
            rows, default = await self.look(client)
            others = [r for r in rows if not ours(r)]
            if approve is not None and approve != digest(self.network, others):
                raise MerakiProblem("The rules were changed since you checked them. Check again.")  # fmt: skip
            if had and len(others) == len(rows):
                raise Gone("Somebody deleted Stratum's rules in the Meraki dashboard, so Stratum stopped.")  # fmt: skip
            fits = left(others, most)
            if addresses and not fits:
                raise Stopped("The administrators' own rules on this MX already name so many addresses that Stratum adds none, to keep the load on it low.")  # fmt: skip
            chosen = sorted((addresses or [])[:fits], key=ipaddress.ip_address)
            logs = bool(chosen) and await self.logged(client)
            after = [*rules_for(chosen, logs), *others]
            if same(after, rows):
                return len(chosen)
            await self.write(client, after, default)
            try:
                held, held_default = await self.rules(client)
            except (httpx.HTTPError, MerakiProblem) as exc:
                raise MerakiProblem("Meraki took the rules, but they could not be read back. Check Security & SD-WAN, Firewall in the Meraki dashboard.") from exc  # fmt: skip
            if not same(held, after) or held_default != default:
                await self.write(client, rows, default)
                raise Stopped("Meraki saved something else than was asked for, so the old rules were put back.")  # fmt: skip
            return len(chosen)


def digest(network, others):
    """What an administrator confirms: this network, and their rules as they are."""
    text = json.dumps([network, [_shape(r) for r in others]], sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


# ------------------------------------------------------------------ what to write


def addresses(c, tenant, site):
    """The addresses for this site, or [] without the plugin there."""
    return sorted(ranked(c, tenant, site, MOST), key=ipaddress.ip_address)


def ranked(c, tenant, site, most):
    """The same, the most important first: the threat level, attackers, then the day it was
    last seen. By the day and not the second, so that every new try does not move others
    out and cause a write."""
    if not plugins.on(c, tenant, flare.PLUGIN, site):
        return []
    first = flare.chosen(
        flare.good(c, flare._ours(c)), flare_known.choice(c, tenant, site)
    )
    v4 = [r for r in first if ipaddress.ip_address(r.address).version == 4]
    v4.sort(key=lambda r: (-r.grade, r.kind, -(r.last // flare.DAY), r.address))
    return [r.address for r in v4[:most]]


def _sum(ips):
    return hashlib.sha256(",".join(sorted(ips)).encode()).hexdigest()


def _open(secret):
    return db.vault().decrypt(secret.encode()).decode()


def _place(row):
    """((API host, organization, network), the stored key), or None for no such MX."""
    member = (json.loads(row["latest"] or "{}") or {}).get("meraki_member") or {}
    host, _, rest = str(row["parent_address"]).partition("/")
    network = member.get("network_id")
    if host not in meraki.HOSTS or not network or member.get("warm_spare") == "spare":
        return None
    return (host, rest.partition("/")[0], network), json.loads(_open(row["parent_secret"]))[1]  # fmt: skip


_DEVICE = """SELECT d.id,d.name,d.site,d.tenant,d.latest,p.address AS parent_address,
    p.secret AS parent_secret FROM devices d JOIN devices p ON p.id=d.parent
    WHERE d.platform='meraki-mx' AND p.platform='meraki'"""


def firewalls(c, tenant):
    """{site: the MX there that can be set up}"""
    out: dict[str, list] = {}
    for r in run(c, _DEVICE + " AND d.tenant=:t ORDER BY d.name", t=tenant).mappings():
        if _place(r):
            out.setdefault(r["site"], []).append(
                {"id": r["id"], "name": r["name"], "platform": PLATFORM}
            )
    return out


def states(c, tenant):
    """{site: how its MX are kept}"""
    out: dict[str, list] = {}
    for r in run(
        c,
        """SELECT m.*,d.name,d.site AS at FROM flare_meraki m JOIN devices d ON d.id=m.device
        WHERE m.tenant=:t ORDER BY d.name""",
        t=tenant,
    ):
        out.setdefault(r.at, []).append(
            {
                "name": r.name,
                "items": r.items,
                "written": r.written,
                "error": r.error,
                "stopped": bool(r.stopped),
            }
        )
    return out


# ------------------------------------------------------------------ from the page


def _asked(user, x):
    import flare_setup

    with db.engine.connect() as c:
        row = (
            run(
                c,
                _DEVICE + " AND d.id=:i AND d.tenant=:t AND (:s='' OR d.site=:s)",
                i=x.device,
                t=user["tenant"],
                s=user["scope"] or "",
            )
            .mappings()
            .first()
        )
        found = row and _place(row)
        if not found:
            raise HTTPException(404, "Device not found")
        flare_setup.may(c, user)
        if not x.remove:
            plugins.require(c, user, flare.PLUGIN, row["site"])
        kept = run(c, "SELECT * FROM flare_meraki WHERE device=:i", i=x.device).first()
        most = room((json.loads(row["latest"] or "{}") or {}).get("model"))
        ips = [] if x.remove else ranked(c, user["tenant"], row["site"], most)
    place, key = found
    if x.password.get_secret_value().strip():
        key = x.password.get_secret_value().strip()
    elif kept and kept.secret:
        key = _open(kept.secret)
    return row, place, key, kept, ips, most


def _lines(remove, rows, kept, ips, most):
    fits = left([r for r in rows if not ours(r)], most)
    mine, others = sum(map(ours, rows)), sum(not ours(r) for r in rows)
    stay = f"Your {others} own rule{'s' * (others != 1)} below stay as they are."
    if remove:
        if not mine and not kept:
            return [line("outbound", "ready", "Nothing of Stratum Flare is on this firewall.")]  # fmt: skip
        return [line("outbound", "change", f"Delete the {mine} outbound rule{'s' * (mine != 1)} named {NAME}, and stop renewing them. {stay}")]  # fmt: skip
    good = kept and not kept.error and not kept.stopped
    inbound = line("inbound", "skip", "Not blocked. Cisco documents no rule that stops single addresses at port forwards and client VPN, and Stratum has not tried it on a real MX. To limit who gets in, set Allowed remote IPs on each port forward.")  # fmt: skip
    if good:
        return [line("outbound", "ready", f"Stratum keeps {kept.items} addresses in the outbound rules named {NAME}."), inbound]  # fmt: skip
    return [
        line("list", "change", f"An MX cannot read a list, so Stratum writes the addresses into its rules: {min(len(ips), fits)} now, {fits} at most on this model with your own rules counted, the highest threat first. It renews its own rules by itself when the list changes, once an hour at most, until you remove them here or delete them in the Meraki dashboard."),
        line("outbound", "change", f"Deny everything from inside to these addresses: the layer 3 outbound rules named {NAME}, above all others. {stay}"),
        inbound,
    ]  # fmt: skip


async def ask(user, x):
    """Review, set up or remove, for flare_setup.ask."""
    import tenancy

    row, place, key, kept, ips, most = await asyncio.to_thread(_asked, user, x)
    writer = Writer(place, key, TRANSPORT)
    try:
        async with asyncio.timeout(60):
            if not x.approve:
                async with writer.client(place[0], key) as client:
                    rows, _ = await writer.look(client)
                return {
                    "lines": _lines(x.remove, rows, kept, ips, most),
                    "approve": digest(place[2], [r for r in rows if not ours(r)]),
                }
            count = await writer.put(None if x.remove else ips, approve=x.approve, most=most)  # fmt: skip
    except ReadOnly as exc:
        return {"error": exc.reason, "key": True}
    except MerakiProblem as exc:
        return {"error": exc.reason}
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 401 and x.password.get_secret_value():
            return {"error": "Meraki rejected this API key.", "key": True}
        return {"error": meraki.explain(exc.response.status_code)}
    except (httpx.HTTPError, TimeoutError):
        return {"error": "The Meraki Dashboard API did not answer in time. Check the rules again in a minute."}  # fmt: skip

    given = x.password.get_secret_value().strip()
    secret = db.vault().encrypt(given.encode()).decode() if given else kept and kept.secret  # fmt: skip

    def keep():
        with db.engine.begin() as c:
            run(c, "DELETE FROM flare_meraki WHERE device=:i", i=x.device)
            if not x.remove:
                run(
                    c,
                    """INSERT INTO flare_meraki(device,tenant,created,actor,secret,sum,
                    items,written,tried) VALUES(:d,:t,:n,:a,:k,:sum,:i,:n,:n)""",
                    d=x.device,
                    t=user["tenant"],
                    n=db.now(),
                    a=user["name"],
                    k=secret,
                    sum=_sum(ips),
                    i=count,
                )
            what = "removed from" if x.remove else "set up on"
            tenancy.audit(c, user, f"Stratum Flare {what} a Meraki MX", x.device, row["site"])  # fmt: skip

    await asyncio.to_thread(keep)
    text = (
        f"The outbound rules named {NAME} are gone, and Stratum writes no more."
        if x.remove
        else f"{count} addresses are in the outbound rules named {NAME}. Stratum renews them when the list changes."
    )
    return {"lines": [line("outbound", "done", text)], "job": None}


# ------------------------------------------------------------------ keeping them


def _due(c, now):
    """[(row, addresses, room)] whose rules no longer hold the list."""
    if not port_config.enabled(c):
        return []
    out = []
    for r in run(
        c,
        """SELECT m.*,d.site AS at,d.latest FROM flare_meraki m JOIN devices d ON d.id=m.device
        WHERE m.stopped=0 AND d.offline_at IS NULL""",
    ).all():
        if now - r.written < SPACE or (r.error and now - r.tried < AGAIN):
            continue
        most = room((json.loads(r.latest or "{}") or {}).get("model"))
        ips = ranked(c, r.tenant, r.at, most)
        if r.error or _sum(ips) != r.sum:
            out.append((r, ips, most))
    return out


async def _renew(place, key, ips, had, most):
    async with asyncio.timeout(60):
        return await Writer(place, key, TRANSPORT).put(ips, had=had, most=most)


def run_due(now=None):
    """Called by the worker every minute, after flare.py made the list."""
    import tenancy

    now = now or db.now()
    with db.engine.connect() as c:
        due = _due(c, now) if flare._state(c)[0].get("made") else []
    for r, ips, most in due:
        with db.engine.begin() as c:
            if not run(
                c,
                "UPDATE flare_meraki SET tried=:n WHERE device=:d AND tried=:o",
                n=max(now, r.tried + 1),
                d=r.device,
                o=r.tried,
            ).rowcount:
                continue  # another server does it
            row = run(c, _DEVICE + " AND d.id=:i", i=r.device).mappings().first()
        found = row and _place(row)
        if not found:
            continue
        place, key = found
        error, stopped = None, 0
        try:
            count = asyncio.run(_renew(place, _open(r.secret) if r.secret else key, ips, r.items > 0, most))  # fmt: skip
        except (Stopped, ReadOnly) as exc:
            error, stopped = exc.reason, 1
        except MerakiProblem as exc:
            error = exc.reason
        except httpx.HTTPStatusError as exc:
            error = meraki.explain(exc.response.status_code)
        except (httpx.HTTPError, TimeoutError):
            error = "The Meraki Dashboard API did not answer in time."
        except Exception:
            log.exception("Stratum Flare could not renew the rules of an MX.")
            error = "Meraki gave an answer Stratum cannot read."
        with db.engine.begin() as c:
            if error:
                run(
                    c,
                    "UPDATE flare_meraki SET error=:e,stopped=:s WHERE device=:d",
                    e=error,
                    s=stopped,
                    d=r.device,
                )
                if error != r.error:
                    tenancy.log(c, "stratum", "Stratum Flare could not renew a Meraki MX", r.device, r.tenant, r.at)  # fmt: skip
            else:
                run(
                    c,
                    """UPDATE flare_meraki SET error=NULL,sum=:s,items=:i,written=:n
                    WHERE device=:d""",
                    s=_sum(ips),
                    i=count,
                    n=now,
                    d=r.device,
                )


def soon(c, t="", s=""):
    """An address was taken off by hand, or this site changed how it uses the list: do not
    wait for the next turn."""
    run(
        c,
        """UPDATE flare_meraki SET written=0 WHERE stopped=0 AND (:t='' OR tenant=:t AND
        device IN (SELECT id FROM devices WHERE tenant=:t AND site=:s))""",
        t=t,
        s=s,
    )
