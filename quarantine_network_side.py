"""What the makes of a quarantine network share (quarantine_network_fortigate.py and
quarantine_network_watchguard.py): its names, its addresses and the words of the review.

A job is one of
  qnet-read    what the firewall has, in "qnet". Writes nothing.
  qnet-apply   adds the quarantine network, only when the review ("approve") still holds.
  qnet-state   whether every part is still there. Writes nothing.
  qnet-remove  takes away what Stratum added, by its names.

Everything Stratum adds has a name that begins with NAME, and says who made it (NOTE), so
nobody has to wonder where it comes from. Nothing else on the firewall is changed.
"""

from ipaddress import IPv4Address, IPv4Network

from fortigate_setup import Problem

NAME = "stratum-quarantine"
VLAN = NAME + "-vlan"  # the VLAN on the firewall and on every switch
NOTE = "Created by Stratum. Do not change."
EVERY = IPv4Network("0.0.0.0/0")
MANY = 300
HOURS = (
    8  # of a DHCP lease: short, so a released client is soon back on its own network
)
# What an administrator may open to a client in quarantine: (name, protocol, port).
REMOTE = (("rdp", "tcp", 3389), ("ssh", "tcp", 22), ("vnc", "tcp", 5900))
# Everything private, and what is never on the internet: a client in quarantine reaches
# none of it, whichever way the firewall would send it.
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")  # fmt: skip


def net(text):
    return IPv4Network(str(text))


def gateway(task):
    """The firewall's own address in the quarantine network: the first."""
    return net(task["subnet"])[1]


def pool(task):
    """(first, last) address the DHCP server gives out. The first nine stay free."""
    hosts = net(task["subnet"])
    return hosts[10], hosts[-2]


def clear(found, task):
    """Raises Problem when the VLAN, the network or the names are taken on this firewall."""
    if found["present"]:
        raise Problem(f"This firewall already has {VLAN}. Remove it first, or check it on the page of the firewall.")  # fmt: skip
    link = next((x for x in found["links"] if x["name"] == task["link"]), None)
    if link is None:
        raise Problem(f"The firewall has no interface {task['link']}.")
    if link["fit"]:
        raise Problem(link["fit"])
    if task["vlan"] in found["vlans"]:
        raise Problem(f"VLAN {task['vlan']} is already used on this firewall.")
    mine = net(task["subnet"])
    for x in found["links"]:
        if x["network"] and net(x["network"]).overlaps(mine):
            raise Problem(f"The interface {x['name']} already has the network {x['network']}, which overlaps {mine}.")  # fmt: skip
    for route in found["routes"]:
        there = net(route)
        if there != EVERY and there.overlaps(mine):
            raise Problem(f"The firewall already has a route to {there}, which overlaps {mine}.")  # fmt: skip
    for source in task["access"]:
        if net(source).overlaps(mine):
            raise Problem(f"{source} overlaps the quarantine network itself.")
    return link


def servers(found, task):
    """The DNS servers a client in quarantine may ask, as addresses."""
    out = []
    for x in task.get("dns") or found["dns"]:
        try:
            ip = IPv4Address(str(x))
        except ValueError:
            continue
        if int(ip) and not ip.is_loopback and ip not in out:
            out.append(ip)
    return out[:2]


def said(found, task, title, more=()):
    """The review, the same words for every make."""
    link = clear(found, task)
    first, last = pool(task)
    dns = servers(found, task)
    out = [
        ("vlan", "change", f"Add VLAN {task['vlan']} named {VLAN} on {link['name']}, with the address {gateway(task)}/{net(task['subnet']).prefixlen}. {link['name']} itself is not changed."),
        ("dhcp", "change", f"Give out {first} to {last} in it, for {HOURS} hours."),
        ("remote", "change", f"Allow RDP, SSH, VNC and ping from {', '.join(task['access'])} to the quarantine network, with logging."),
    ]  # fmt: skip
    names = f" It may ask {' and '.join(map(str, dns))} for names." if dns else ""
    out.append(("access", "change", f"Allow the quarantine network out to the internet, and block it from every private network ({', '.join(PRIVATE[:3])} and link-local).{names}"))  # fmt: skip
    out.append(("block", "change", "Block and log everything else to the quarantine network, above your other policies."))  # fmt: skip
    return [{"part": p, "state": s, "detail": d[:500]} for p, s, d in [*out, *more]]


def done(lines):
    return [{**x, "state": "done"} if x["state"] == "change" else x for x in lines]
