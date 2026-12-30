"""What the makes of a site-to-site VPN share (site_vpn_fortigate.py, site_vpn_paloalto.py
and site_vpn_shells.py): where a network is, what is in the way, and the shape of an answer.

A job is one of
  vpn-read    what the firewall has, in "vpn". Writes nothing.
  vpn-apply   makes this end, only when the review ("approve") still holds.
  vpn-watch   follows the commit "job" of a Palo Alto firewall, or confirms that of an SRX.
  vpn-remove  takes this end away, by its name.
  vpn-state   whether the tunnel is up.
"left" in an answer that failed says that something may still be on the firewall.
"""

import asyncio
from ipaddress import IPv4Address, IPv4Network

import asyncssh
import httpx

import drivers
from fortigate_setup import Problem

EVERY = IPv4Network("0.0.0.0/0")
MANY = 300  # interfaces, routes and tunnels in one answer


def life(task):
    """(hours until the IKE keys are renewed, hours for the IPsec keys). A tunnel from
    before the choice has none, and gets what was fixed then."""
    ike, child = task.get("life") or (8, 1)
    return int(ike), int(child)


def suite(task):
    """(AES key bits, SHA-2 bits) of both phases. 256 and 256 for a tunnel from before the
    choice. A make gets only what it says in CIPHERS and HASHES; site_vpn.py sees to it."""
    return int(task.get("cipher") or 256), int(task.get("hash") or 256)


def crypto(task, sha="SHA"):
    """ "AES-256, SHA-256" for the review, in the make's spelling of the hash."""
    bits, hash_ = suite(task)
    return f"AES-{bits}, {sha}-{hash_}"


def ports(task):
    """{"tcp": [...], "udp": [...]} of the ports that may pass, or None for everything. A
    make holds them only when it says PORTS; site_vpn.py gives them to no other."""
    return task.get("ports") or None


def traffic(task):
    """ "all traffic", or "only TCP 443, 8000-8100 and UDP 53" for the review."""
    found = ports(task)
    if not found:
        return "all traffic"
    parts = [f"{kind.upper()} {', '.join(found[kind])}" for kind in ("tcp", "udp") if found.get(kind)]  # fmt: skip
    return "only " + " and ".join(parts)


def net(value):
    """An interface address or a route as (address, network), or None."""
    try:
        parts = str(value or "").replace("/", " ").split()
        ip = IPv4Address(parts[0])
        found = IPv4Network((ip, parts[1] if parts[1:] else "32"), strict=False)
    except (ValueError, IndexError):
        return None
    return (ip, found)


def address(value):
    """The same, for an interface: None also for 0.0.0.0."""
    at = net(value)
    return at if at and int(at[0]) else None


def behind(found, network):
    """(the zone or interface, the virtual router) behind which a network is."""
    network = IPv4Network(network)
    options = [
        (at.prefixlen, x["link"], x.get("router"))
        for x in found["routes"]
        if (at := IPv4Network(x["to"])) != EVERY and network.subnet_of(at)
    ] + [
        (at.prefixlen, x["name"], x.get("router"))
        for x in found["links"]
        if network.subnet_of(at := IPv4Network(x["network"]))
    ]
    if not options:
        raise Problem(
            f"This firewall has no route to {network}, so it cannot be a network of this site."
        )
    _, link, router = max(options, key=lambda x: x[0])
    group = next((x["group"] for x in found["links"] if x["name"] == link), None)
    return (link if group is None else group), router


def link(found, task):
    """The internet interface that was chosen."""
    for x in found["links"]:
        if x["name"] == task["link"]:
            return x
    raise Problem(f"The firewall has no interface {task['link']} with an address.")


def clear(found, task, router=None):
    """Raises Problem when the other site's networks are already somewhere here."""
    if task["name"] in found["tunnels"]:
        raise Problem(f"There is already a tunnel {task['name']} on this firewall.")
    for remote in map(IPv4Network, task["remote"]):
        for x in found["links"]:
            there = IPv4Network(x["network"])
            if x.get("router") == router and there.overlaps(remote):
                raise Problem(
                    f"The interface {x['name']} of this firewall has the network {there}, and "
                    f"{remote} is at the other site. A tunnel needs different addresses at "
                    "both sites."
                )
        for x in found["routes"]:
            there = IPv4Network(x["to"])
            if x.get("router") == router and there.subnet_of(remote):
                raise Problem(
                    f"This firewall already has a route to {there}, through "
                    f"{x['link'] or 'another way'}. {remote} is at the other site. Remove that "
                    "route or tunnel first, or leave the network out."
                )


EMPTY = dict.fromkeys(("model", "serial", "release", "hostname"))


def failed(reason, left=False, **more):
    return {**EMPTY, "status": "error", "reason": reason[:500], "left": left, **more}


async def answer(title, where, port, task, work):
    """The shape of a connection test, and never raises. ``work`` is the job itself."""
    # A job that writes and does not say how it ended may have left something.
    risky = task["op"] in ("vpn-apply", "vpn-remove")
    if not drivers.permitted(where):
        return failed("This address is outside the permitted management networks.")
    try:
        found = await work
    except Problem as exc:
        # An SSH key nobody confirmed yet: nothing was sent.
        key = {"fingerprint": exc.fingerprint} if hasattr(exc, "fingerprint") else {}
        return failed(str(exc), getattr(exc, "left", False), **key)
    except drivers.Denied:
        return failed(f"The {title} refuses the sign-in. It is wrong or expired, or not allowed from the address Stratum connects from.")  # fmt: skip
    except TimeoutError:
        return failed(f"The {title} took too long to answer.", risky)
    except (httpx.RequestError, drivers.PinMismatch) as exc:
        problem = await drivers.api_problem(exc, where, port)
        if problem["fingerprint"]:
            return failed(
                f"The certificate of the {title} changed. Compare it on the firewall's page."
                if problem["state"] == "changed"
                else f"The certificate of the {title} is not trusted yet, so no sign-in was "
                "sent. Trust it on the firewall's page.",
                fingerprint=problem["fingerprint"],
            )
        connected = isinstance(exc, httpx.ReadError | httpx.ReadTimeout | httpx.RemoteProtocolError)  # fmt: skip
        return failed(f"The {title} does not answer HTTPS at {where}, port {port}.", risky and connected)  # fmt: skip
    except (OSError, asyncssh.Error):
        return failed(f"The {title} does not answer at {where}, port {port}.", risky)
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 - a fixed sentence, no device replies
        return failed(f"The {title} gave an answer Stratum cannot read.", risky)
    return {**EMPTY, "status": "online", **found}
