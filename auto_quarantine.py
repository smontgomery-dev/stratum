"""Quarantine recommendations: from a detected threat to the client that should be held.

Three kinds of threat that Stratum already finds name one client:

- dhcp:    an unknown DHCP server (lan_threats.py),
- arp:     ARP spoofing (lan_threats.py),
- address: a client that talks to a known bad address or domain (threat_feeds.py).

``find`` turns them into one recommendation for each client and kind. An administrator sees
it on the Monitoring and Alerts pages, in Security › Quarantine and in the phone app, reads
why (``explain``), and starts the usual quarantine from there (quarantine.py): the port is
read, the exact change is shown, and only then is it sent. The alert rule "threat" tells
people about it.

Acting without a person is off until an administrator turns it on for a site and a kind of
threat. Even then it is held to more than a person is:

- The threat is clear. For DHCP and ARP the switch itself caught the client, on the port it
  is on now. For addresses the client keeps calling a server on a botnet list. What can be
  forged from elsewhere, or is only likely, is left to a person.
- It began after this was turned on, and nobody dismissed it or released the client before.
- The client is alone on an access port, or on Wi-Fi. Nothing that belongs to the network is
  touched: gateways, managed devices, DHCP, DNS and RADIUS servers, firewalls, site connectors,
  Stratum's own server, and any port behind which something else loses its connection.
- It always ends by itself, and only a few clients a day are held at a site.
- An organization that requires approvals keeps its second administrator: Stratum only
  recommends there.

A check that cannot be made counts as a no.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import socket
from collections import defaultdict
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import approvals
import client_identity
import config_save
import connector_pki
import db
import impact
import intrusion
import lan_threats
import port_config
import quarantine
import suspicious
import threat_feeds
from client_identity import ip_text, mac_text
from db import now, run
from tenancy import log, require_admin, require_clients, scope

LOG = logging.getLogger(__name__)
EVERY = 5  # a port that is being read is followed this often
LOOK = 60  # DHCP and ARP
FEEDS = 300  # traffic against the threat lists
HOUR = 3600
DAY = 86400
RECENT = HOUR  # Stratum acts by itself only on what happened this recently
KEEP = 30 * DAY
FORGET = 7 * DAY  # a dismissed threat that stayed away this long is new when it is back
REPEATS = 5  # calls to a botnet server in an hour, spread over at least two reports
CROWD = 3  # so many clients on one listed address: an outbreak or a wrong list, ask a person
READING = 1200  # a read of the port that never came back
NAME = "stratum"  # the actor of what Stratum does by itself

KINDS = {
    "dhcp": "Unknown DHCP server",
    "arp": "ARP spoofing",
    "address": "Talks to a known bad address",
    "intrusion": "Matches a detection rule",
}
WHY = {
    "dhcp": (
        (
            "A DHCP server tells clients which gateway and DNS server to use. One that nobody "
            "set up can send their traffic through itself, or hand out addresses that do not "
            "work."
        ),
        (
            "A new DHCP server of your own, or a home router somebody plugged in without bad "
            "intent, looks the same. If it belongs here, choose Trust in Security › DHCP and "
            "ARP and this recommendation goes away."
        ),
    ),
    "arp": (
        (
            "A device that answers for the gateway or for other clients gets their traffic. It "
            "can read or change it before passing it on."
        ),
        (
            "A gateway or server that was just replaced, a failover pair, or an address typed in "
            "by mistake can look the same. If the new device is the right one, accept it in "
            "Security › DHCP and ARP and this recommendation goes away."
        ),
    ),
    "address": (
        (
            "The lists name servers that control infected computers or spread malware. A client "
            "that keeps calling one is probably infected, even when the firewall blocks it."
        ),
        (
            "Lists can be wrong or late: an address may have a new owner, or serve many sites at "
            "once. Look at what the client runs. If it is harmless, mark it as expected in "
            "Security › Suspicious clients."
        ),
    ),
    "intrusion": (
        (
            "The rule describes traffic of malware or of a successful attack. The Stratum Sensor saw "
            "it in the client's traffic or in the firewall's logs."
        ),
        (
            "Rules can match harmless programs that behave the same way. Look at the site and "
            "at what the client runs. If it is harmless, choose This is normal here in "
            "Security › Intrusion detection."
        ),
    ),
}

Kind = Literal["dhcp", "arp", "address"]


class Auto(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    # Empty turns it off.
    kinds: set[Kind] = Field(max_length=3)
    method: Literal["vlan", "shut"] = "vlan"
    hours: Annotated[int, Field(ge=1, le=168, strict=True)] = 24
    limit: Annotated[int, Field(ge=1, le=20, strict=True)] = 3
    # IP and MAC addresses to leave alone.
    never: list[Annotated[str, Field(max_length=64)]] = Field([], max_length=50)


class Dismiss(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field("", max_length=300)


def robot(tenant, site):
    """Who acts when nobody does: an administrator of this one site."""
    return {
        "name": NAME,
        "role": "admin",
        "tenant": tenant,
        "scope": site,
        "sites": None,
        "platform_admin": False,
        "monitor_only": False,
    }


# ---------------------------------------------------------------- what belongs to the network


_own: dict = {"at": 0, "ips": {}, "named": False}


def _server_addresses(t):
    """This server's addresses, as far as it can tell: the names people, connectors and the
    database use for it, and its own network cards."""
    if t - 600 < _own["at"] <= t:
        return _own["ips"]
    # The names a site reaches it by. Inside a container its own cards say little.
    named = {connector_pki.host(), *connector_pki.aliases()}
    for key in ("STRATUM_PUBLIC_URL", "STRATUM_CONSOLE_ORIGIN"):
        for url in os.getenv(key, "").split(","):
            named.add(urlsplit(url.strip()).hostname or "")
    other = {urlsplit(os.getenv("DATABASE_URL", "")).hostname or ""}
    try:
        other.add(socket.gethostname())
    except OSError:
        pass
    ips, private = {}, False
    for name in (named | other) - {""}:
        try:
            for item in socket.getaddrinfo(name, None):
                if ip := ip_text(item[4][0]):
                    ips[ip] = "Stratum's own server"
                    if name in named and not threat_feeds._public_ip(ip):
                        private = True
        except (OSError, UnicodeError):
            continue
    _own.update(at=t, ips=ips, named=private)
    return ips


def _blind(c, tenant, site, never, t):
    """Why Stratum could cut itself off at this site without noticing, or ''."""
    _server_addresses(t)
    if _own["named"] or never:
        return ""
    if run(
        c,
        """SELECT 1 FROM site_connectors WHERE tenant=:t AND site=:s AND revoked IS NULL
        AND certificate IS NOT NULL LIMIT 1""",
        t=tenant,
        s=site,
    ).first():
        return ""  # It reaches this site from elsewhere, through the connector.
    return (
        "Stratum cannot tell its own address on this network. Enter the address of its "
        "server under Never quarantine, so that it cannot cut itself off."
    )


def belongs(c, tenant, t):
    """site -> ({IP: label}, {MAC: label}) of everything a quarantine must never cut off.
    An address somebody claims (ARP spoofing) stays with the device it was learned for."""
    ips, macs = lan_threats._known(c, tenant)
    sites = [r.name for r in run(c, "SELECT name FROM sites WHERE tenant=:t", t=tenant)]
    more: dict[str, dict] = defaultdict(dict)
    for site in sites:
        more[site].update(_server_addresses(t))
    for sql, label in (
        (
            """SELECT site,name,lan_address AS address FROM site_connectors
            WHERE tenant=:t AND revoked IS NULL AND lan_address IS NOT NULL""",
            "Stratum Sensor {}",
        ),
        (
            "SELECT site,name,address FROM radius_servers WHERE tenant=:t",
            "RADIUS server {}",
        ),
        (
            "SELECT site,address AS name,address FROM flow_exporters WHERE tenant=:t",
            "Flow exporter {}",
        ),
    ):
        for r in run(c, sql, t=tenant):
            if ip := ip_text(r.address):
                # A server may be at another site than the one it serves.
                for site in sites:
                    more[site].setdefault(ip, label.format(r.name))
    for r in run(
        c,
        "SELECT site,name,latest FROM devices WHERE tenant=:t",
        t=tenant,
    ).mappings():
        for p in quarantine._latest(r).get("ports") or []:
            text = str(p.get("address") or "") if isinstance(p, dict) else ""
            if ip := ip_text(text.split("/")[0]):
                more[r["site"]].setdefault(ip, f"Managed device {r['name']}")
    # Who answers DNS for others. Its lookups are those of its clients.
    for r in run(
        c,
        """SELECT site,dst FROM firewall_flows WHERE tenant=:t AND bucket>=:cut
        AND dport=53 GROUP BY site,dst HAVING COUNT(DISTINCT src)>=:n""",
        t=tenant,
        cut=t - DAY,
        n=CROWD,
    ):
        if (ip := ip_text(r.dst)) and not threat_feeds._public_ip(ip):
            more[r.site].setdefault(ip, "DNS server")
    bound = {
        (r.site, r.ip): r.mac
        for r in run(
            c, "SELECT site,ip,mac FROM arp_bindings WHERE tenant=:t", t=tenant
        )
    }
    seen = {
        (r.site, r.ip): r.mac
        for r in run(
            c, "SELECT site,ip,mac FROM ip_sightings WHERE tenant=:t", t=tenant
        )
    }
    out = {}
    for site in sites:
        held = {**more[site], **ips[site]}
        owners = dict(macs[site])
        for ip, label in held.items():
            mac = bound.get((site, ip)) or seen.get((site, ip))
            if mac:
                owners.setdefault(mac, label)
        out[site] = (held, owners)
    return out


def _network(known, bound, mac, ips):
    """The label when this client is part of the network, or ''."""
    held, owners = known
    if mac in owners:
        return owners[mac]
    for ip in ips:
        if ip in held and bound.get(ip, mac) == mac:
            return held[ip]
    return ""


# ---------------------------------------------------------------- finding


def _caught(c, t):
    """(kind, tenant, site, MAC) -> {(device, port): when} of clients a switch caught in the
    last hour: DHCP answers and forged ARP packets it dropped. The port is where the
    packet came in, whatever address it claimed to come from."""
    out: dict[tuple, dict] = defaultdict(dict)

    def add(kind, r, mac):
        if mac and r.device and r.subject and r.stamp >= t - RECENT:
            spots = out[kind, r.tenant, r.site, mac]
            spot = (r.device, impact.port_key(r.subject))
            spots[spot] = max(spots.get(spot, 0), r.stamp)

    for r, text in lan_threats._messages(c, "client_security", ("DHCP",), t):
        found = lan_threats.parse_server(text)
        if found:
            add("dhcp", r, found[1])
    for r, text in lan_threats._messages(c, "client_security", ("DAI", "ARP"), t):
        for _, mac in lan_threats.parse_arp(text):
            add("arp", r, mac)
    return out


def _is_caught(c, caught, kind, tenant, site, mac):
    """Whether the switch that caught this client did so on the port it is on now."""
    spots = caught.get((kind, tenant, site, mac))
    if not spots:
        return False
    place = quarantine._place(c, tenant, mac, site)
    if not place or place["kind"] != "wired":
        return False
    # Caught on two ports: the address is copied, and nobody knows whose it is.
    return set(spots) == {(place["device"], impact.port_key(place["port"]))}


def _dhcp(c, tenant, caught, t):
    known, bound = lan_threats._known(c, tenant), lan_threats._bound(c, tenant)
    for r in lan_threats._sources(c, tenant, ""):
        if (
            not r["mac"]
            or (r["last_seen"] or 0) <= t - lan_threats.ACTIVE
            or lan_threats._status(r, known, bound)[0] != "unknown"
        ):
            continue
        e = r["evidence"]
        clients = [
            m
            for m, at in e.get("requests", {}).get("clients", {}).items()
            if at > t - DAY
        ]
        heard = [k for k in ("box", "requests", "firewall", "flows") if k in e]
        yield {
            "site": r["site"],
            "mac": r["mac"],
            "ip": r["ip"],
            "severity": "high" if heard else "medium",
            "clear": _is_caught(c, caught, "dhcp", tenant, r["site"], r["mac"]),
            "first": r["first_seen"] or r["last_seen"],
            "last": r["last_seen"],
            "detail": {
                "source": r["id"],
                "clients": len(clients),
                "heard": heard,
                "blocked": e.get("blocked"),
                "via": sorted(
                    {
                        e[k]["via"]
                        for k in ("box", "firewall", "flows")
                        if k in e and e[k]["via"]
                    }
                ),
            },
        }


def _arp(c, tenant, caught):
    worst: dict[tuple, dict] = {}
    for r in run(
        c,
        """SELECT * FROM arp_threats WHERE tenant=:t AND closed IS NULL
        AND ignored IS NULL AND severity<>'low' ORDER BY first_seen""",
        t=tenant,
    ).mappings():
        if not lan_threats.settled(r):
            continue
        d = json.loads(r["detail"])
        own = d.get("own") or []
        item = worst.setdefault(
            (r["site"], r["mac"]),
            {
                "site": r["site"],
                "mac": r["mac"],
                "ip": own[0] if own else None,
                "severity": r["severity"],
                "clear": r["severity"] == "high"
                and _is_caught(c, caught, "arp", tenant, r["site"], r["mac"]),
                "first": r["first_seen"],
                "last": r["last_seen"],
                "detail": {"findings": []},
            },
        )
        item["last"] = max(item["last"], r["last_seen"])
        if r["severity"] == "high" and item["severity"] != "high":
            item["severity"] = "high"
            item["clear"] = _is_caught(c, caught, "arp", tenant, r["site"], r["mac"])
        keep = (
            "role", "label", "expected", "both", "own", "count", "taken", "addresses",
            "times", "blocked", "logged_by",
        )  # fmt: skip
        item["detail"]["findings"].append(
            {
                "id": r["id"],
                "kind": r["kind"],
                "ip": r["ip"],
                **{k: d[k] for k in keep if k in d},
            }
        )
    return worst.values()


def _owner(c, tenant, site, ip, last):
    """(MAC, since when) of the client that had this address when the traffic was logged."""
    r = run(
        c,
        """SELECT mac,since FROM ip_sightings WHERE tenant=:t AND site=:s AND ip=:i
        AND last_seen>=:cut""",
        t=tenant,
        s=site,
        i=ip,
        cut=last - DAY,
    ).first()
    if r:
        # A bucket is ten minutes: the address may have changed hands inside it.
        return (r.mac, r.since) if r.since <= last + 600 else (None, 0)
    r = run(
        c,
        """SELECT mac,first_seen FROM firewall_leases WHERE tenant=:t AND site=:s
        AND ip=:i AND state<>'release' AND last_seen>=:cut
        ORDER BY last_seen DESC LIMIT 1""",
        t=tenant,
        s=site,
        i=ip,
        cut=last - DAY,
    ).first()
    return (mac_text(r.mac), r.first_seen) if r else (None, 0)


def _calls(c, tenant, site, ip, value, t):
    """(calls, reports, other clients) of one client to one address, for the last hour."""
    where = "tenant=:t AND site=:s AND dst=:d AND bucket>=:cut"
    values = {"t": tenant, "s": site, "d": value}
    r = run(
        c,
        f"""SELECT COALESCE(SUM(hits),0) AS hits,COUNT(DISTINCT bucket) AS buckets
        FROM firewall_flows WHERE {where} AND src=:i""",
        i=ip,
        cut=t - RECENT - 600,
        **values,
    ).one()
    crowd = run(
        c,
        f"SELECT COUNT(DISTINCT src) FROM firewall_flows WHERE {where}",
        cut=t - DAY,
        **values,
    ).scalar()
    return int(r.hits), int(r.buckets), int(crowd or 0)


def _addresses(c, tenant, t):
    found = threat_feeds.scan(c, {"tenant": tenant, "scope": ""}, window=DAY)
    groups: dict[tuple, list] = defaultdict(list)
    for x in found["flows"]:
        if x["direction"] == "out":
            groups[x["site"], x["internal"]].append(("address", x))
    for x in found["dns"]:
        if x["internal"]:
            groups[x["site"], x["internal"]].append(("domain", x))
    if not groups:
        return []
    expected = set(suspicious._expected(c, tenant))
    out: dict[tuple, dict] = {}
    for (site, ip), items in groups.items():
        rules = {"address": "threat_destination", "domain": "threat_domain"}
        items = [
            (kind, x)
            for kind, x in items
            if f"{rules[kind]}:{site}:{ip}" not in expected
        ]
        listed: dict[str, dict] = {}
        for kind, x in items:
            lists = threat_feeds.describe(x["hits_list"])
            stopped = (
                x["action"] == "block" if kind == "address" else bool(x["blocked"])
            )
            beacon = any(h["category"] in threat_feeds.BEACON for h in lists)
            if not beacon and (stopped or lists[0]["severity"] != "high"):
                continue  # Suspicious clients still shows it.
            value = x["external"] if kind == "address" else x["name"]
            item = listed.setdefault(
                value,
                {
                    "value": value,
                    "kind": kind,
                    "lists": lists,
                    "beacon": beacon,
                    "hits": 0,
                    "blocked": 0,
                    "last": 0,
                    "port": None,
                },
            )
            item["hits"] += int(x["hits"])
            item["blocked"] += int(x["hits"]) if stopped else 0
            item["last"] = max(item["last"], x["last"] or 0)
            if kind == "address" and x.get("dport") and not item["port"]:
                item["port"] = f"{x['proto']}/{x['dport']}"
        if not listed:
            continue
        last = max(x["last"] for x in listed.values())
        mac, since = _owner(c, tenant, site, ip, last)
        if not mac:
            continue
        clear = False
        for x in listed.values():
            # VirusTotal is a vote, not a list somebody maintains.
            sure = any(
                h["category"] in threat_feeds.BEACON and h["feed"] != "virustotal"
                for h in x["lists"]
            )
            if x["kind"] == "address" and sure:
                calls, reports, crowd = _calls(c, tenant, site, ip, x["value"], t)
                x.update(hour=calls, crowd=crowd)
                clear = clear or (
                    calls >= REPEATS
                    and reports >= 2
                    and crowd < CROWD
                    and since <= t - RECENT
                )
        ranked = sorted(
            listed.values(), key=lambda x: (not x["beacon"], -x["hits"], x["value"])
        )
        held = out.get((site, mac))
        if held:  # the client had two addresses
            held["clear"] = held["clear"] or clear
            held["last"] = max(held["last"], last)
            held["detail"]["listed"] = (held["detail"]["listed"] + ranked)[:12]
            held["detail"]["ips"].append(ip)
            continue
        out[site, mac] = {
            "site": site,
            "mac": mac,
            "ip": ip,
            "severity": "high" if any(x["beacon"] for x in ranked) else "medium",
            "clear": clear,
            "first": min(x["last"] for x in ranked),
            "last": last,
            "detail": {"listed": ranked[:12], "count": len(ranked), "ips": [ip]},
        }
    return out.values()


def _intrusions(c, tenant, t):
    """Clients with serious matches in Security › Intrusion detection. Never clear: a
    rule can be wrong, so a person decides."""
    groups: dict[tuple, list] = defaultdict(list)
    for r in intrusion.serious(c, tenant, since=t - DAY):
        # A DNS server asks for others, so a question for a name accuses nobody.
        if r["topic"] != "lookup" and not threat_feeds._public_ip(r["client"]):
            groups[r["site"], r["client"]].append(r)
    out: dict[tuple, dict] = {}
    for (site, ip), items in groups.items():
        last = max(r["last_seen"] for r in items)
        mac, _ = _owner(c, tenant, site, ip, last)
        if not mac:
            continue
        rules = [
            {k: r[k] for k in ("sid", "name", "host", "hits", "topic")}
            | {"last": r["last_seen"]}
            for r in items
        ]
        first = min(r["first_seen"] for r in items)
        held = out.get((site, mac))
        if held:  # the client had two addresses
            held["last"], held["first"] = max(held["last"], last), min(held["first"], first)  # fmt: skip
            held["detail"]["count"] += len(rules)
            held["detail"]["rules"] = (held["detail"]["rules"] + rules)[:12]
            held["detail"]["ips"].append(ip)
            continue
        out[site, mac] = {
            "site": site,
            "mac": mac,
            "ip": ip,
            "severity": "high",
            "clear": False,
            "first": first,
            "last": last,
            "detail": {"rules": rules[:12], "count": len(rules), "ips": [ip]},
        }
    return out.values()


def find(c, t, kinds):
    """One look at every organization for these kinds of threat."""
    caught = _caught(c, t) if {"dhcp", "arp"} & set(kinds) else {}
    for tenant in [r.id for r in run(c, "SELECT id FROM organizations").all()]:
        found: dict[tuple, dict] = {}
        for kind in kinds:
            items = (
                _dhcp(c, tenant, caught, t)
                if kind == "dhcp"
                else _arp(c, tenant, caught)
                if kind == "arp"
                else _intrusions(c, tenant, t)
                if kind == "intrusion"
                else _addresses(c, tenant, t)
            )
            for x in items:
                found[x["site"], x["mac"], kind] = x
        if found:
            known = belongs(c, tenant, t)
            bound = defaultdict(dict)
            for (site, ip), mac in lan_threats._bound(c, tenant).items():
                bound[site][ip] = mac
            found = {
                k: x
                for k, x in found.items()
                if k[0] in known
                and not _network(
                    known[k[0]],
                    bound[k[0]],
                    k[1],
                    {x["ip"], *x["detail"].get("ips", [])} - {None},
                )
            }
        _keep(c, tenant, kinds, found, t)


def _keep(c, tenant, kinds, found, t):
    held = {
        (r["site"], r["mac"], r["kind"]): r
        for r in run(
            c, "SELECT * FROM quarantine_advice WHERE tenant=:t", t=tenant
        ).mappings()
        if r["kind"] in kinds
    }
    for key, x in found.items():
        row = held.get(key)
        values = {
            "clear": int(x["clear"]),
            "sev": x["severity"],
            "ip": x["ip"],
            "detail": json.dumps(x["detail"], sort_keys=True),
            "last": x["last"],
        }
        if not row:
            run(
                c,
                """INSERT INTO quarantine_advice(id,tenant,site,mac,kind,state,clear,
                severity,ip,detail,first_seen,last_seen,found)
                VALUES(:id,:t,:site,:mac,:kind,'open',:clear,:sev,:ip,:detail,:first,
                :last,:n) ON CONFLICT(tenant,site,mac,kind) DO NOTHING""",
                id=secrets.token_hex(12),
                t=tenant,
                first=x["first"],
                n=t,
                **dict(zip(("site", "mac", "kind"), key, strict=True)),
                **values,
            )
            continue
        again = ""
        if row["state"] == "over":
            if x["last"] <= (row["decided"] or 0):
                continue  # Nothing new since it was over.
            again = """,state='open',found=:n,first_seen=:first,auto=0,tries=0,
                quarantine=NULL,problem='',decided=NULL,decided_by=NULL,note=''"""
            values |= {"n": t, "first": x["first"]}
        run(
            c,
            f"""UPDATE quarantine_advice SET clear=:clear,severity=:sev,ip=:ip,
            detail=:detail,last_seen=:last{again} WHERE id=:id AND state=:was""",
            id=row["id"],
            was=row["state"],
            **values,
        )
    for key, row in held.items():
        if key in found:
            continue
        if row["state"] == "open":
            _set(c, row, "open", state="over", decided=t, clear=0)
        elif row["state"] == "dismissed" and row["last_seen"] < t - FORGET:
            run(c, "DELETE FROM quarantine_advice WHERE id=:i", i=row["id"])


def _set(c, row, was, **values):
    """One step, once: False when somebody else got there first."""
    return bool(
        run(
            c,
            f"UPDATE quarantine_advice SET {','.join(f'{k}=:{k}' for k in values)} "
            "WHERE id=:aid AND state=:was",
            aid=row["id"],
            was=was,
            **values,
        ).rowcount
    )


# ---------------------------------------------------------------- following the quarantine


def follow(c, t, tenant=""):
    """Connect recommendations with the quarantines of their clients, whoever began them."""
    for row in _rows(c, "state IN ('open','held') AND (:t='' OR tenant=:t)", t=tenant):
        held = (
            run(
                c,
                f"""SELECT id,state,result,released_by,released FROM quarantines
                WHERE tenant=:t AND site=:s AND mac=:m AND ({quarantine.OPEN_SQL}
                OR id=:held) ORDER BY CASE WHEN {quarantine.OPEN_SQL} THEN 0 ELSE 1 END,
                created DESC""",
                t=row["tenant"],
                s=row["site"],
                m=row["mac"],
                held=row["quarantine"] or "",
            )
            .mappings()
            .first()
        )
        if held and held["state"] in quarantine.OPEN:
            if row["state"] == "open" or row["quarantine"] != held["id"]:
                values = {"state": "held", "quarantine": held["id"], "problem": ""}
                if row["quarantine"] != held["id"]:
                    values["auto"] = 0
                _set(c, row, row["state"], **values)
        elif row["state"] == "held":
            if held and held["state"] in ("failed", "cancelled"):
                _set(
                    c, row, "held", state="open", quarantine=None,
                    tries=row["tries"] + row["auto"], auto=0,
                    problem=("Not quarantined. " + held["result"]).strip(),
                )  # fmt: skip
            else:
                _set(
                    c, row, "held", state="over", clear=0,
                    decided=(held or {}).get("released") or t,
                    decided_by=(held or {}).get("released_by"),
                )  # fmt: skip
    run(
        c,
        "DELETE FROM quarantine_advice WHERE state='over' AND decided<:cut",
        cut=t - KEEP,
    )


def _rows(c, where, **values):
    return (
        run(c, "SELECT * FROM quarantine_advice WHERE " + where, **values)
        .mappings()
        .all()
    )


# ---------------------------------------------------------------- acting without a person


def _settings(c, tenant, site=""):
    """site -> its settings, for sites that have some."""
    return {
        r["site"]: {
            **r,
            "auto": [k for k in KINDS if k in r["auto"].split(",")],
            "never": r["auto_never"].split(),
        }
        for r in run(
            c,
            """SELECT * FROM quarantine_settings WHERE tenant=:t AND (:s='' OR site=:s)""",
            t=tenant,
            s=site,
        ).mappings()
    }


def _let_go(c, row, t):
    """Whether a person ended what Stratum or an automation did to this client before."""
    who = run(
        c,
        """SELECT released_by FROM quarantines WHERE tenant=:t AND site=:s AND mac=:m
        AND (actor=:a OR actor LIKE :auto) AND state='released' AND released>=:cut
        AND released_by NOT IN ('timer',:a) ORDER BY released DESC LIMIT 1""",
        t=row["tenant"],
        s=row["site"],
        m=row["mac"],
        a=NAME,
        auto=quarantine.AUTOMATION + "%",
        cut=t - KEEP,
    ).scalar()
    return (
        f"{who} released this client from an automatic quarantine before."
        if who
        else ""
    )


def _held_back(c, row, settings, t):
    """Why Stratum leaves this one to a person although it may act by itself, or ''.
    These need no look at the network."""
    if approvals.required(c, row["tenant"]):
        return "Your organization requires a second administrator for every change."
    if not row["clear"]:
        return "It is not certain enough. A person should look at it first."
    if row["first_seen"] < (settings["auto_since"] or t):
        return "It began before this was turned on."
    if row["tries"] >= 2:
        return row["problem"] or "It did not work twice."
    if let_go := _let_go(c, row, t):
        return let_go
    held = run(
        c,
        """SELECT COUNT(*) FROM quarantines WHERE tenant=:t AND site=:s AND actor=:a
        AND created>=:cut""",
        t=row["tenant"],
        s=row["site"],
        a=NAME,
        cut=t - DAY,
    ).scalar()
    # Ports that are being read now will count in a moment.
    held += run(
        c,
        """SELECT COUNT(*) FROM quarantine_advice WHERE tenant=:t AND site=:s
        AND state='acting' AND id<>:i""",
        t=row["tenant"],
        s=row["site"],
        i=row["id"],
    ).scalar()
    if held >= settings["auto_limit"]:
        return f"The limit of {settings['auto_limit']} a day at this site is reached."
    return ""


def _unsafe(c, row, settings, t):
    """(why this client must not be held by Stratum alone or '', method, what is known
    about its place)."""
    user = robot(row["tenant"], row["site"])
    at = quarantine.options(c, user, row["site"], row["mac"])
    place = at["place"]
    if not place or not at["current"]:
        return "Stratum does not know where the client is now.", "", at
    method = settings["auto_method"] if place["kind"] == "wired" else "block"
    if at["methods"][method]:
        return at["methods"][method], method, at
    if method == "vlan" and not settings["vlan"]:
        return "This site has no quarantine VLAN yet.", method, at
    if why := _protected(c, row, settings["never"], at, t):
        return why, method, at
    if place["kind"] != "wired":
        return "", method, at
    item = at["item"]
    if (
        "trunk" in (str(item.get("vlan") or "").lower(), item.get("mode"))
        or place["how"] not in ("learned", "advertised", "shared", "behind")
    ):  # fmt: skip
        return "The port is a trunk.", method, at
    phone = False
    for n in at["latest"].get("neighbors") or []:
        if isinstance(n, dict) and impact.same(n.get("port"), place["port"]):
            roles = {str(r).lower() for r in n.get("capabilities") or []}
            if not roles & {"telephone", "station"} or roles & {"access-point"}:
                name = n.get("remote_name") or "another device"
                return f"The port also leads to {name}.", method, at
            phone = phone or "telephone" in roles
    if phone and method == "shut":
        return "A phone is on the same port.", method, at
    if len(quarantine._others(c, place)) > int(phone):
        return "Other devices are on the same port.", method, at
    lost = impact.assess(c, user, [(place["device"], place["port"])], "shut")
    if (
        lost["alerts"]
        or any(lost[k]["total"] for k in ("devices", "access_points", "machines"))
        or lost["clients"]["total"] > 1 + int(phone)
    ):
        return (
            "More than this client is behind the port. " + lost["summary"],
            method,
            at,
        )
    return "", method, at


def _protected(c, row, never, at, t):
    """Why this client may be something the network needs, or ''."""
    if not at["ip"]:
        return (
            "Stratum does not know the client's IP address, so it cannot rule out a "
            "server or Stratum Sensor."
        )
    ips = {at["ip"], row["ip"], *at["addresses"]} - {None}
    ips |= {
        r.ip
        for r in run(
            c,
            "SELECT ip FROM ip_sightings WHERE tenant=:t AND site=:s AND mac=:m",
            t=row["tenant"],
            s=row["site"],
            m=row["mac"],
        )
    }
    bound = {
        ip: mac
        for (_, ip), mac in lan_threats._bound(c, row["tenant"], row["site"]).items()
    }
    label = _network(belongs(c, row["tenant"], t)[row["site"]], bound, row["mac"], ips)
    if label:
        return f"It is part of the network: {label}."
    if {row["mac"], *ips} & set(never):
        return "It is on this site's list of addresses to leave alone."
    if blind := _blind(c, row["tenant"], row["site"], never, t):
        return blind
    lost = run(
        c,
        """SELECT name FROM site_connectors WHERE tenant=:t AND site=:s
        AND revoked IS NULL AND certificate IS NOT NULL AND lan_address IS NULL""",
        t=row["tenant"],
        s=row["site"],
    ).scalar()
    if lost:
        return (
            f"Stratum does not know the address of the Stratum Sensor {lost}, so it "
            "cannot rule out that this is it."
        )
    return ""


def for_automation(c, aid, tenant, actor, limit, t):
    """What an automation needs to hold a client at its firewall (automations.py):
    (why not or '', the recommendation, what is known about the client, the firewall).
    The same care as acting without a person, except for what is behind the port: a ban
    is for the client's own address and touches nothing else."""
    row = next(iter(_rows(c, "id=:i AND tenant=:t", i=aid or "", t=tenant)), None)
    if not row or row["state"] not in ("open", "acting", "held"):
        return "It is not recommended for quarantine any more.", row, {}, None
    user = robot(tenant, row["site"])
    try:
        with c.begin_nested():
            at = quarantine.options(c, user, row["site"], row["mac"])
            why, wall = _ban_why(c, row, at, actor, limit, t)
    except Exception:
        LOG.exception("Checking a client before an automation blocks it failed.")
        return "Stratum could not check what this client is.", row, {}, None
    return why, row, at, wall


def _ban_why(c, row, at, actor, limit, t):
    if approvals.required(c, row["tenant"]):
        return (
            "Your organization requires a second administrator for every change.",
            None,
        )
    if not row["clear"]:
        return "It is not certain enough. A person should look at it first.", None
    if why := _let_go(c, row, t):
        return why, None
    if why := at["methods"]["firewall"]:
        return why, None
    settings = _settings(c, row["tenant"], row["site"]).get(row["site"]) or {}
    if why := _protected(c, row, settings.get("never", []), at, t):
        return why, None
    ready = [f for f in at["firewalls"] if not f["why"]]
    near = [f for f in ready if f["near"]] or ready
    if len(near) != 1:
        return "More than one firewall could block it. A person has to choose.", None
    held = run(
        c,
        """SELECT COUNT(*) FROM quarantines WHERE tenant=:t AND site=:s AND actor=:a
        AND created>=:cut""",
        t=row["tenant"],
        s=row["site"],
        a=actor,
        cut=t - DAY,
    ).scalar()
    if held >= limit:
        return f"The limit of {limit} a day at this site is reached.", None
    return "", near[0]


def _checked(c, row, settings, t):
    """_unsafe, where a check that fails counts as a no."""
    try:
        with c.begin_nested():
            return _unsafe(c, row, settings, t)
    except Exception:
        LOG.exception("Checking a client before an automatic quarantine failed.")
        return "Stratum could not check what is behind the client.", "", {}


def act(t):
    """Begin automatic quarantines: read the port, or block a wireless client at once."""
    with db.engine.connect() as c:
        chosen = [r["id"] for r in _rows(c, "state='open' ORDER BY found,id")]
    for aid in chosen:
        with db.engine.begin() as c:
            row = _rows(c, "id=:i", i=aid)[0]
            settings = _settings(c, row["tenant"], row["site"]).get(row["site"])
            if row["state"] != "open":
                continue
            if not settings or row["kind"] not in settings["auto"]:
                continue
            why = _held_back(c, row, settings, t)
            at: dict = {}
            method = ""
            if not why:
                why, method, at = _checked(c, row, settings, t)
            if why:
                if why != row["problem"]:
                    _set(c, row, "open", problem=why)
                continue
            if not _set(c, row, "open", state="acting", asked=t, job=None, problem=""):
                continue
            if method == "block":
                _hold(c, _rows(c, "id=:i", i=aid)[0], settings, t)
                continue
            device = {**at["place"], "id": at["place"]["device"]}
            try:
                with c.begin_nested():
                    job = port_config._queue(
                        c,
                        robot(row["tenant"], row["site"]),
                        device,
                        at["place"]["port"],
                        "read",
                        {},
                    )
                _set(c, row, "acting", job=job)
            except HTTPException:
                # The switch is busy with another change. The next look tries again.
                _set(c, row, "acting", state="open")


def _back(c, row, why, tried=1):
    _set(
        c, row, "acting", state="open", job=None, problem=why, tries=row["tries"] + tried
    )  # fmt: skip


def advance(t):
    """Go on with the ports that were read."""
    with db.engine.connect() as c:
        waiting = [r["id"] for r in _rows(c, "state='acting'")]
    for aid in waiting:
        with db.engine.begin() as c:
            row = _rows(c, "id=:i", i=aid)[0]
            if row["state"] != "acting":
                continue
            job = (
                run(c, "SELECT * FROM port_jobs WHERE id=:i", i=row["job"] or "")
                .mappings()
                .first()
            )
            if job and job["state"] in port_config.PENDING:
                port_config._expire(c, job["device"])
                if row["asked"] > t - READING:
                    continue
            if not job or job["state"] != "done":
                said = port_config._job("", job)["message"] if job else ""
                _back(c, row, said or "The switch did not answer.")
                continue
            settings = _settings(c, row["tenant"], row["site"]).get(row["site"])
            if not settings or row["kind"] not in settings["auto"]:
                _back(c, row, "", 0)  # Turned off meanwhile.
                continue
            _hold(c, row, settings, t)


def _hold(c, row, settings, t):
    """Everything is checked again, then the reviewed change is sent. Warnings that a
    person would have to confirm stop it."""
    why = _held_back(c, row, settings, t)
    method, at = "", {}
    if not why:
        why, method, at = _checked(c, row, settings, t)
    if why:
        return _back(c, row, why, 0)
    place, user = at["place"], robot(row["tenant"], row["site"])
    block = method == "block"
    if not block:
        job = run(
            c, "SELECT device,port FROM port_jobs WHERE id=:i", i=row["job"] or ""
        ).first()
        if not job or (job.device, job.port) != (place["device"], place["port"]):
            return _back(c, row, "The client moved to another port.", 0)
    ask = quarantine.Start(
        site=row["site"],
        mac=row["mac"],
        method=method,
        device=place["device"],
        port="" if block else place["port"],
        vlan=settings["vlan"] if method == "vlan" else None,
        revision="" if block else row["job"],
        hours=settings["auto_hours"],
        restart_link=method == "vlan",
        reason=f"Automatic: {KINDS[row['kind']]}",
    )
    try:
        with c.begin_nested():
            plan = quarantine.begin(c, user, ask)["plan"]
            if plan["approval"] or plan["needs_confirm"]:
                raise HTTPException(
                    409, " ".join(plan["warnings"]) or "A person has to confirm this."
                )
            sent = quarantine.begin(
                c, user, ask.model_copy(update={"approve": plan["digest"]})
            )["quarantine"]
            if not _set(
                c, row, "acting", state="held", auto=1, quarantine=sent["id"], decided=t,
                decided_by=NAME, problem="",
            ):  # fmt: skip
                raise HTTPException(409, "Somebody decided about it meanwhile.")
            log(
                c,
                NAME,
                "Client quarantined automatically",
                f"{at['name'] or 'Client'} ({client_identity._mask(row['mac'])})",
                row["tenant"],
                row["site"],
                {"threat": KINDS[row["kind"]], "hours": settings["auto_hours"]},
            )
    except HTTPException as stopped:
        _back(c, row, str(stopped.detail))
    return None


# ---------------------------------------------------------------- the worker


def work(t=None, kinds=tuple(KINDS)):
    import dbfailover

    if dbfailover.mode() != "primary":
        return
    t = t or now()
    if kinds:
        with db.engine.begin() as c:
            find(c, t, kinds)
    with db.engine.begin() as c:
        follow(c, t)
    advance(t)
    if kinds:
        act(t)


async def worker():
    looked = fed = 0
    while True:
        try:
            t, kinds = now(), []
            if t - looked >= LOOK:
                looked, kinds = t, ["dhcp", "arp"]
            if t - fed >= FEEDS:
                fed, kinds = t, [*kinds, "address", "intrusion"]
            await asyncio.to_thread(work, t, tuple(kinds))
        except Exception:
            LOG.exception("Looking for clients to quarantine failed.")
        await asyncio.sleep(EVERY)


# ---------------------------------------------------------------- what people see


def _count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def summary(kind, d):
    """What happened, in one sentence. Written for an alert too, so without secrets."""
    if kind == "dhcp":
        blocked = (d.get("blocked") or {}).get("hits")
        if d["heard"]:
            who = f" {_count(d['clients'], 'client')} chose it." if d["clients"] else ""
            return "Hands out IP addresses, and nobody approved it." + who
        return (
            "Tried to hand out IP addresses. The switch blocked it "
            f"{_count(blocked or 1, 'time')}."
        )
    if kind == "arp":
        order = {"claim": 0, "shared": 1, "blocked": 2}
        f = min(d["findings"], key=lambda x: order.get(x["kind"], 3))
        if f["kind"] == "claim":
            role = lan_threats.ROLES.get(f.get("role"), "Device").lower()
            return (
                f"Answers for {f['ip']}, the address of the {role} "
                f"{f.get('label') or ''}".rstrip()
                + "."
            )
        if f["kind"] == "shared":
            return f"Answers for {_count(f.get('count') or 1, 'address', 'addresses')} of other clients."
        return (
            f"Sent forged ARP packets for {_count(f.get('count') or 1, 'address', 'addresses')}. "
            "The switch blocked them."
        )
    if kind == "intrusion":
        x = d["rules"][0]
        more = f" and {d['count'] - 1} more" if d["count"] > 1 else ""
        words = intrusion.intrusion_words.tell(
            x.get("topic", "other"), "high", "This client", [x["host"]], x["name"]
        )
        return f"Matched a detection rule. {words['head']}. {words['means']} Rule: {x['name']}{more}."
    x = d["listed"][0]
    more = f" and {d['count'] - 1} more" if d["count"] > 1 else ""
    verb = "Looked up" if x["kind"] == "domain" else "Contacts"
    done = ", and the firewall blocked it" if x["blocked"] >= x["hits"] else ""
    return (
        f"{verb} {x['value']}{more}, listed by {x['lists'][0]['name']} as: "
        f"{x['lists'][0]['category'].lower()}{done}."
    )


def _best(at, vlan):
    """The way to hold this client that the console and the phone offer first."""
    for method in ("vlan", "shut", "block", "firewall"):
        if not at["methods"][method] and (method != "vlan" or vlan):
            return method
    # Only a VLAN would do, and the person can still name one.
    return "vlan" if not at["methods"]["vlan"] else None


def _view(c, user, row, settings):
    at = quarantine.options(c, user, row["site"], row["mac"])
    place, vlan = at["place"], (settings or {}).get("vlan")
    method = _best(at, vlan)
    held = None
    if row["quarantine"]:
        q = quarantine._row(c, row["quarantine"])
        held = quarantine._view(c, user, q) if q else None
    on = bool(settings and row["kind"] in settings["auto"])
    refused = ""
    if not method:
        kind = place["kind"] if place else ""
        refused = at["methods"]["block" if kind == "wireless" else "vlan"]
    return {
        **{
            k: row[k]
            for k in (
                "id",
                "site",
                "mac",
                "kind",
                "state",
                "severity",
                "first_seen",
                "last_seen",
                "found",
                "problem",
                "decided",
                "decided_by",
                "note",
            )
        },
        "clear": bool(row["clear"]),
        "auto": bool(row["auto"]),
        "automatic": on,
        "title": KINDS[row["kind"]],
        "summary": summary(row["kind"], json.loads(row["detail"])),
        "name": at["name"],
        "ip": row["ip"] or at["ip"],
        "place": {
            k: place[k] for k in ("device", "device_name", "kind", "port", "vlan")
        }
        if place
        else None,
        "method": method,
        "vlan": vlan,
        "refused": refused,
        "quarantine": held,
    }


ORDER = {"open": 0, "acting": 0, "held": 1, "dismissed": 2, "over": 3}


def listing(user, site=""):
    """Recommendations in view: what waits for a person, what is held, what was dismissed."""
    require_admin(user)
    require_clients(user)
    with db.engine.begin() as c:
        if site:
            quarantine._site(c, user, site)
        follow(c, now(), user["tenant"])  # What was just started by hand shows at once.
        settings = _settings(c, user["tenant"])
        rows = _rows(
            c,
            """tenant=:tenant AND (:scope='' OR site=:scope) AND (:site='' OR site=:site)
            AND state<>'over' ORDER BY last_seen DESC,id LIMIT 200""",
            site=site,
            **scope(user),
        )
        items = [_view(c, user, r, settings.get(r["site"])) for r in rows]
        sites = run(
            c,
            """SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope)
            AND (:site='' OR name=:site) ORDER BY name""",
            site=site,
            **scope(user),
        ).scalars()
        rank = {"high": 0, "medium": 1, "low": 2}
        items.sort(
            key=lambda x: (ORDER[x["state"]], rank[x["severity"]], -x["last_seen"])
        )
        return {
            "now": now(),
            "items": items,
            "waiting": sum(x["state"] in ("open", "acting") for x in items),
            "sites": [_public_settings(s, settings.get(s)) for s in sites],
            "approval": approvals.required(c, user["tenant"]),
            "ports": port_config.enabled(c),
            "block": config_save.enabled(c, quarantine.SETTING),
        }


def _public_settings(site, s):
    s = s or {}
    return {
        "site": site,
        "vlan": s.get("vlan"),
        "kinds": s.get("auto") or [],
        "method": s.get("auto_method") or "vlan",
        "hours": s.get("auto_hours") or 24,
        "limit": s.get("auto_limit") or 3,
        "never": s.get("never") or [],
        "since": s.get("auto_since"),
        "actor": s.get("auto_actor"),
    }


def _one(c, user, aid):
    require_admin(user)
    require_clients(user)
    row = (
        run(
            c,
            """SELECT * FROM quarantine_advice WHERE id=:i AND tenant=:tenant
            AND (:scope='' OR site=:scope)""",
            i=aid,
            **scope(user),
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "That recommendation is gone")
    return row


def explain(user, aid):
    """Why this client is recommended: the evidence behind it, what speaks against it,
    what a quarantine would do, and what Stratum itself may do."""
    with db.engine.begin() as c:
        row = _one(c, user, aid)
        t = now()
        settings = _settings(c, row["tenant"], row["site"]).get(row["site"])
        out = _view(c, user, row, settings)
        d = json.loads(row["detail"])
        danger, harmless = WHY[row["kind"]]
        names = {
            r.id: r.name
            for r in run(
                c,
                "SELECT id,name FROM devices WHERE tenant=:t AND site=:s",
                t=row["tenant"],
                s=row["site"],
            )
        }
        out.update(
            danger=danger,
            harmless=harmless,
            reasons=_reasons(row, d, names),
            messages=[],
            traffic=[],
            listed=d.get("listed") or [],
            others=[],
            impact="",
        )
        if row["kind"] == "address":
            out["traffic"] = _traffic(c, row, d, t)
        else:
            out["messages"] = _messages(c, row, names, t)
        place = quarantine._place(c, row["tenant"], row["mac"], row["site"])
        if place and place["kind"] == "wired":
            out["others"] = [
                {k: o[k] for k in ("name", "ip", "mac", "vlan")}
                for o in quarantine._others(c, place)[:20]
            ]
            out["impact"] = impact.assess(
                c, user, [(place["device"], place["port"])], "shut"
            )["summary"]
        out["alone"] = _alone(c, row, settings, t)
        return out


def _reasons(row, d, names):
    """[(what, value)] for the table of evidence."""
    out = []
    if row["kind"] == "dhcp":
        if row["ip"]:
            out.append(("DHCP server address", row["ip"]))
        words = {
            "box": "A Stratum Sensor heard its answers",
            "requests": "Clients asked it for an address",
            "firewall": "Firewall logs show its answers",
            "flows": "Flow records show its answers",
        }
        for how in d["heard"]:
            seen = _count(d["clients"], "client") + " in 24 hours"
            via = ", ".join(d["via"])
            out.append((words[how], seen if how == "requests" else via or "Yes"))
        if d.get("blocked"):
            b = d["blocked"]
            by = names.get(b.get("device"), "a switch")
            out.append(
                ("Blocked by DHCP snooping", f"{_count(b['hits'], 'time')} on {by}")
            )
        out.append(
            (
                "Not on the list of",
                "trusted servers, managed devices, firewalls, gateways and DHCP agents",
            )
        )
        return out
    if row["kind"] == "arp":
        for f in d["findings"]:
            if f["kind"] == "claim":
                role = lan_threats.ROLES.get(f.get("role"), "Device")
                out.append(
                    (
                        "Answers for",
                        f"{f['ip']} ({role} {f.get('label') or ''})".strip(),
                    )
                )
                if f.get("expected"):
                    out.append(("That address belongs to", f["expected"]))
                if f.get("both"):
                    out.append(("The real owner", "still answers too"))
            elif f["kind"] == "shared":
                taken = ", ".join(ip for ip, _ in (f.get("taken") or [])[:6])
                out.append(("Answers for other clients", taken))
            else:
                shown = ", ".join((f.get("addresses") or [])[:6])
                out.append(("Forged ARP packets for", shown))
            if f.get("blocked"):
                by = names.get(f.get("logged_by"), "a switch")
                times = _count(f.get("times") or 1, "time")
                out.append(("Blocked by ARP inspection", f"{times} on {by}"))
            if f.get("own"):
                out.append(("Its own address", ", ".join(f["own"][:4])))
        return out
    if row["kind"] == "intrusion":
        for x in d["rules"]:
            times = _count(x["hits"], "time")
            out.append(("Rule", f"{x['name']} ({x['sid']}), {times} with {x['host']}"))
        return out
    for x in d["listed"]:
        what = "Domain" if x["kind"] == "domain" else "Address"
        noun = "lookup" if x["kind"] == "domain" else "connection"
        blocked = f", {x['blocked']:,} blocked" if x["blocked"] else ""
        out.append((what, f"{x['value']}: {_count(x['hits'], noun)}{blocked}"))
        if (x.get("crowd") or 0) > 1:
            out.append(("Clients on that address", str(x["crowd"])))
    return out


def _messages(c, row, names, t):
    """What the switches wrote about this client in the last day, newest first."""
    raw = row["mac"].replace(":", "")
    spellings = {
        row["mac"],
        row["mac"].replace(":", "-"),
        ".".join((raw[:4], raw[4:8], raw[8:])),
    }
    likes = " OR ".join(f"LOWER(message) LIKE :m{i}" for i in range(len(spellings)))
    return [
        {
            "at": r.stamp,
            "device": names.get(r.device),
            "port": r.subject,
            "text": f"{r.tag + ': ' if r.tag else ''}{r.message}"[:400],
        }
        for r in run(
            c,
            f"""SELECT stamp,device,subject,tag,message FROM syslog_messages
            WHERE tenant=:t AND site=:s AND stamp>=:cut
            AND kind IN ('client_security','duplicate_address') AND ({likes})
            ORDER BY stamp DESC LIMIT 20""",
            t=row["tenant"],
            s=row["site"],
            cut=t - DAY,
            **{f"m{i}": f"%{v}%" for i, v in enumerate(sorted(spellings))},
        )
    ]


def _traffic(c, row, d, t):
    """The client's newest connections to the listed addresses and lookups of the domains."""
    out = []
    for x in d["listed"]:
        table, column, client = (
            ("firewall_dns", "name", "client")
            if x["kind"] == "domain"
            else ("firewall_flows", "dst", "src")
        )
        what = (
            "'' AS action,blocked,NULL AS dport,NULL AS proto,NULL AS bytes,NULL AS rule"
            if x["kind"] == "domain"
            else "action,0 AS blocked,dport,proto,bytes,rule"
        )
        for ip in d.get("ips") or [row["ip"]]:
            for r in run(
                c,
                f"""SELECT bucket,hits,{what} FROM {table} WHERE tenant=:t AND site=:s
                AND bucket>=:cut AND {column}=:v AND {client}=:i
                ORDER BY bucket DESC LIMIT 20""",
                t=row["tenant"],
                s=row["site"],
                cut=t - DAY,
                v=x["value"],
                i=ip,
            ).mappings():
                out.append(
                    {
                        "at": r["bucket"],
                        "to": x["value"],
                        "port": f"{r['proto']}/{r['dport']}" if r["dport"] else "DNS",
                        "hits": r["hits"],
                        "bytes": r["bytes"],
                        "blocked": bool(r["blocked"] or r["action"] == "block"),
                        "rule": r["rule"],
                    }
                )
    out.sort(key=lambda x: -x["at"])
    return out[:20]


def _alone(c, row, settings, t):
    """What Stratum does about it by itself, in one sentence."""
    if row["auto"]:
        return "Stratum quarantined this client by itself."
    if not settings or row["kind"] not in settings["auto"]:
        return (
            "Stratum does nothing by itself here: automatic quarantine is off for this "
            "kind of threat at this site."
        )
    if row["state"] == "acting":
        return "Stratum is quarantining this client now."
    if row["state"] != "open":
        return ""
    why = _held_back(c, row, settings, t) or _checked(c, row, settings, t)[0]
    if why:
        return "Stratum leaves this one to you. " + why
    return "Stratum will quarantine this client by itself in a moment."


# ---------------------------------------------------------------- decisions


def dismiss(user, aid, data):
    """Not a threat: stop recommending it until it was away for a week."""
    with db.engine.begin() as c:
        row = _one(c, user, aid)
        if row["state"] == "acting":
            raise HTTPException(409, "Stratum is quarantining this client right now.")
        if row["state"] == "held":
            raise HTTPException(
                409, "This client is in quarantine. Release it instead."
            )
        if not _set(
            c,
            row,
            "open",
            state="dismissed",
            decided=now(),
            decided_by=user["name"],
            note=data.note.strip(),
            problem="",
        ):
            raise HTTPException(409, "Somebody already decided about this.")
        _log(c, user, "Quarantine recommendation dismissed", row)
    return {"id": aid}


def watch(user, aid):
    """Recommend it again."""
    with db.engine.begin() as c:
        row = _one(c, user, aid)
        if _set(
            c, row, "dismissed", state="open", decided=None, decided_by=None, note=""
        ):
            _log(c, user, "Quarantine recommended again", row)
    return {"id": aid}


def _log(c, user, action, row):
    log(
        c,
        user["name"],
        action,
        f"{KINDS[row['kind']]} ({client_identity._mask(row['mac'])})",
        row["tenant"],
        row["site"],
    )


def save_settings(user, data):
    """Turn acting without a person on or off for one site."""
    require_admin(user)
    require_clients(user)
    with db.engine.begin() as c:
        quarantine._site(c, user, data.site)
        old = _settings(c, user["tenant"], data.site).get(data.site)
        never = []
        for text in data.never:
            address = ip_text(text) or mac_text(text)
            if not address:
                raise HTTPException(422, f"{text} is not an IP or MAC address")
            if address not in never:
                never.append(address)
        kinds = [k for k in KINDS if k in data.kinds]
        if kinds and approvals.required(c, user["tenant"]):
            raise HTTPException(
                409,
                "Your organization requires a second administrator for every change, so "
                "Stratum cannot act by itself. It still recommends.",
            )
        if kinds and data.method == "vlan" and not (old and old["vlan"]):
            raise HTTPException(
                409, "Set the quarantine VLAN of this site first, or shut the port."
            )
        if kinds and (blind := _blind(c, user["tenant"], data.site, never, now())):
            raise HTTPException(409, blind)
        before = old["auto"] if old else []
        # A kind that is added must not act on what began before. The newest moment
        # counts for all of them, which leaves a little more to people.
        since = old["auto_since"] if old else None
        if set(kinds) - set(before):
            since = now()
        run(
            c,
            """INSERT INTO quarantine_settings(tenant,site,vlan,actor,updated,auto,
            auto_method,auto_hours,auto_limit,auto_since,auto_actor,auto_never)
            VALUES(:t,:s,NULL,:a,:u,:k,:m,:h,:l,:since,:a,:never) ON CONFLICT(tenant,site)
            DO UPDATE SET auto=:k,auto_method=:m,auto_hours=:h,auto_limit=:l,
            auto_since=:since,auto_actor=:a,auto_never=:never""",
            t=user["tenant"],
            s=data.site,
            a=user["name"],
            u=now(),
            k=",".join(kinds),
            m=data.method,
            h=data.hours,
            l=data.limit,
            since=since,
            never=" ".join(never),
        )
        run(
            c,
            """UPDATE quarantine_advice SET problem='' WHERE tenant=:t AND site=:s
            AND state='open' AND tries=0""",
            t=user["tenant"],
            s=data.site,
        )
        log(
            c,
            user["name"],
            "Automatic quarantine changed",
            data.site,
            user["tenant"],
            data.site,
            {
                "before": ", ".join(KINDS[k] for k in before) or "off",
                "after": ", ".join(KINDS[k] for k in kinds) or "off",
                "method": data.method,
                "hours": data.hours,
                "limit": data.limit,
                "never": len(never),
            },
        )
        return _public_settings(
            data.site, _settings(c, user["tenant"], data.site)[data.site]
        )


# ---------------------------------------------------------------- alerts (alerts.py)


def alerts(c, tenant, site, old):
    """key, label, down, words: a client to look at, and one Stratum holds by itself."""
    for row in _rows(
        c,
        """tenant=:t AND site=:s AND (state<>'over' OR decided>=:cut)""",
        t=tenant,
        s=site,
        cut=now() - 7 * DAY,
    ):
        d = json.loads(row["detail"])
        place = quarantine._place(c, tenant, row["mac"], site)
        name = quarantine._about(c, tenant, site, row["mac"], place)[0]
        label = f"{KINDS[row['kind']]}: {name or row['ip'] or row['mac']}"
        where = (
            ", " + " ".join(x for x in (place["device_name"], place["port"]) if x)
            if place
            else ""
        )
        done = {
            "held": " · in quarantine",
            "dismissed": " · dismissed",
        }.get(row["state"], " · over")
        yield (
            f"{row['id']}/found",
            label,
            # Being quarantined: nothing new to say until that is settled.
            row["state"] == "open"
            or row["state"] == "acting"
            and bool(old.get(f"{row['id']}/found")),
            (
                f" · quarantine recommended{where}. {summary(row['kind'], d)}",
                done,
            ),
        )
        if row["auto"]:
            q = quarantine._row(c, row["quarantine"])
            held = bool(q) and q["state"] in ("active", "releasing")
            yield (
                f"{row['id']}/auto",
                label,
                held,
                (
                    f" · Stratum quarantined it by itself{where}. "
                    + summary(row["kind"], d),
                    " · released",
                ),
            )
