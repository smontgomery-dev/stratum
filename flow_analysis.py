"""Flow analysis: top talkers, applications and conversations per interface.

Switches, routers and firewalls send NetFlow, IPFIX or sFlow to the site connector,
which decodes and adds it up (flow_collector.py). This module turns that on per site,
stores the batches connectors deliver, and answers the Flow analysis page. Nothing
here contacts a device, and Stratum never changes a device to make it send flows.

Storage (migration 101). A batch holds the largest conversations of a device for a
five-minute window and the rest summed per application and interface, so interface
and application totals stay complete while the number of rows is bounded. Each batch
is added to a 5-minute row, kept two days, and to an hourly row, kept as long as
Settings › History says. When an hour is over its smaller conversations are summed too.

One device is shown at a time. The same packet crosses several devices, so adding
devices together would count it more than once. Only one connector at a time may
report a device, for the same reason.
"""

from __future__ import annotations

import hashlib
import json
import secrets

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import flow_collector
import history
from db import now, run
from talkers import run_many

FINE, HOUR = 300, 3600
FINE_KEEP = 50 * HOUR  # 5-minute rows, for windows up to 48 hours
KEEP = 300  # conversations an hour keeps on its own
EXPORTERS = 256  # devices per site
ROWS = 1200  # most rows in one batch
TAKEOVER = 600  # another connector may report a device after this silence
STALE = 900
LIMIT = 25
WINDOWS = (1, 6, 24, 48, 168, 720, 2160)
DOCKER_FIX = "sudo sh /opt/stratum-site/install.sh"
WINDOWS_FIX = (
    'netsh advfirewall firewall add rule name="Stratum flow records" dir=in '
    "action=allow protocol=UDP localport={} "
    "remoteip=LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
)
KINDS = {
    "netflow5": "NetFlow v5",
    "netflow9": "NetFlow v9",
    "ipfix": "IPFIX",
    "sflow": "sFlow",
}
PROTOCOLS = {
    0: "Other",
    1: "ICMP",
    2: "IGMP",
    4: "IP in IP",
    6: "TCP",
    17: "UDP",
    41: "IPv6 in IPv4",
    47: "GRE",
    50: "ESP (IPsec)",
    51: "AH (IPsec)",
    58: "ICMPv6",
    88: "EIGRP",
    89: "OSPF",
    103: "PIM",
    112: "VRRP",
    132: "SCTP",
}
# What a port usually is, when the device does not name the application itself.
SERVICES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 37: "Time",
    43: "WHOIS", 49: "TACACS+", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
    80: "HTTP", 88: "Kerberos", 102: "Siemens S7", 110: "POP3", 111: "RPC portmapper",
    119: "NNTP", 123: "NTP", 135: "Windows RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP traps", 179: "BGP", 194: "IRC",
    389: "LDAP", 427: "SLP", 443: "HTTPS", 445: "SMB file sharing", 464: "Kerberos password",
    465: "SMTPS", 500: "IPsec IKE", 502: "Modbus", 514: "Syslog", 515: "LPD printing",
    520: "RIP", 546: "DHCPv6", 547: "DHCPv6", 548: "AFP file sharing", 554: "RTSP video",
    587: "SMTP submission", 623: "IPMI", 631: "IPP printing", 636: "LDAPS", 853: "DNS over TLS",
    860: "iSCSI", 873: "rsync", 902: "VMware ESXi", 989: "FTPS data", 990: "FTPS", 993: "IMAPS",
    995: "POP3S", 1194: "OpenVPN", 1433: "SQL Server", 1434: "SQL Server browser",
    1521: "Oracle database", 1645: "RADIUS", 1646: "RADIUS accounting", 1701: "L2TP",
    1723: "PPTP", 1812: "RADIUS", 1813: "RADIUS accounting", 1883: "MQTT", 1900: "SSDP",
    2049: "NFS", 2055: "NetFlow", 2375: "Docker API", 2376: "Docker API", 3074: "Xbox Live",
    3128: "Web proxy", 3260: "iSCSI", 3268: "Global Catalog", 3269: "Global Catalog TLS",
    3306: "MySQL", 3389: "Remote Desktop", 3478: "STUN and calls", 3479: "Teams audio",
    3480: "Teams video", 3481: "Teams screen sharing", 4500: "IPsec NAT-T", 4739: "IPFIX",
    4789: "VXLAN", 5004: "RTP media", 5005: "RTP media", 5060: "SIP", 5061: "SIP TLS",
    5201: "iPerf", 5222: "XMPP", 5228: "Google push", 5246: "CAPWAP control",
    5247: "CAPWAP data", 5353: "mDNS", 5355: "LLMNR", 5357: "Windows device discovery",
    5432: "PostgreSQL", 5671: "AMQP TLS", 5672: "AMQP", 5900: "VNC", 5938: "TeamViewer",
    5985: "WinRM", 5986: "WinRM TLS", 6343: "sFlow", 6379: "Redis", 6443: "Kubernetes API",
    6514: "Syslog TLS", 6516: "Stratum agents", 7680: "Windows Update sharing",
    8006: "Proxmox VE", 8080: "HTTP (8080)", 8443: "HTTPS (8443)", 8883: "MQTT TLS",
    9000: "TCP/UDP 9000", 9042: "Cassandra", 9092: "Kafka", 9100: "Raw printing",
    9200: "Elasticsearch", 9443: "HTTPS (9443)", 10050: "Zabbix agent", 10051: "Zabbix server",
    10123: "Configuration Manager", 11211: "Memcached", 19302: "Google STUN",
    27017: "MongoDB", 32400: "Plex", 41641: "Tailscale", 51820: "WireGuard",
}  # fmt: skip


# ------------------------------------------------------------------ settings


class FlowSite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    netflow_port: int = Field(default=2055, ge=1, le=65535)
    sflow_port: int = Field(default=6343, ge=1, le=65535)


def config(c, tenant, site):
    """What a site's connectors are told (connector_hub.site_config), or None."""
    row = run(
        c,
        """SELECT netflow_port,sflow_port FROM flow_sites
        WHERE tenant=:t AND site=:s AND enabled=1""",
        t=tenant,
        s=site,
    ).first()
    return row and {"netflow": row.netflow_port, "sflow": row.sflow_port}


def _where(user, site, alias):
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return (
        f"{alias}.tenant=:tenant AND (:scope='' OR {alias}.site=:scope) AND (:site='' OR {alias}.site=:site)",
        {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""},
    )


def save(user, data: FlowSite):
    from tenancy import audit, require_admin

    require_admin(user)
    _where(user, data.site, "s")
    try:
        flow_collector.settings(
            {"netflow": data.netflow_port, "sflow": data.sflow_port}
        )
    except ValueError:
        raise HTTPException(
            422,
            "Choose two different UDP ports that the Stratum Sensor does not use for "
            "syslog, SNMP traps or its agents.",
        ) from None
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(404, "Site unavailable")
        run(
            c,
            """INSERT INTO flow_sites(tenant,site,enabled,netflow_port,sflow_port,changed,actor)
            VALUES(:t,:s,:e,:n,:f,:now,:actor) ON CONFLICT(tenant,site) DO UPDATE SET
            enabled=excluded.enabled,netflow_port=excluded.netflow_port,
            sflow_port=excluded.sflow_port,changed=excluded.changed,actor=excluded.actor""",
            t=user["tenant"],
            s=data.site,
            e=int(data.enabled),
            n=data.netflow_port,
            f=data.sflow_port,
            now=now(),
            actor=user["name"],
        )
        audit(
            c,
            user,
            "turn on flow analysis" if data.enabled else "turn off flow analysis",
            f"{data.site} NetFlow {data.netflow_port}, sFlow {data.sflow_port}",
            data.site,
        )
    return {"ok": True}


def remove(user, uid):
    """Forget a device and its flows. It comes back if it still sends."""
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        x = _exporter(c, user, uid)
        run(c, "DELETE FROM flow_usage WHERE exporter=:i", i=uid)
        run(c, "DELETE FROM flow_interfaces WHERE exporter=:i", i=uid)
        run(c, "DELETE FROM flow_exporters WHERE id=:i", i=uid)
        audit(c, user, "remove flow data", x["address"], x["site"])
    return {"ok": True}


def _exporter(c, user, uid):
    where, params = _where(user, "", "x")
    row = (
        run(
            c,
            f"SELECT x.* FROM flow_exporters x WHERE x.id=:i AND {where}",
            i=uid,
            **params,
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Device unavailable")
    return dict(row)


# ------------------------------------------------------------------ intake


def accept_from_site(c, remote, payload, allowed):
    """Batches and listener status from a connector's exchange. A batch that does
    not fit is dropped, because a refusal would make the connector send it again."""
    if not isinstance(payload, dict):
        return
    status = payload.get("status")
    if isinstance(status, dict):
        text = json.dumps(status)
        if len(text) <= 8000:
            run(
                c,
                """INSERT INTO flow_receivers(connector,status,updated) VALUES(:i,:s,:t)
                ON CONFLICT(connector) DO UPDATE SET status=excluded.status,updated=excluded.updated""",
                i=remote["id"],
                s=text,
                t=now(),
            )
    batches = payload.get("batches")
    if not isinstance(batches, list) or not batches:
        return
    if config(c, remote["tenant"], remote["site"]) is None:
        return  # turned off while the batch was on its way
    clock = payload.get("clock")
    skew = now() - clock if type(clock) is int else 0
    if abs(skew) < 30:
        skew = 0  # the exchange itself takes a moment
    for batch in batches[: flow_collector.EXPORTERS]:
        if isinstance(batch, dict):
            address = batch.get("address")
            if isinstance(address, str) and allowed(remote, address):
                store(c, remote, batch, skew)
    if secrets.randbelow(200) == 0:
        prune(c)


def _count(value, top=2**53):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return min(value, top)


def _text(value, limit):
    return value[:limit].replace("\x00", "") if isinstance(value, str) else ""


def _row(raw):
    """A connector's row as a key and its counters, or None."""
    if not isinstance(raw, list) or len(raw) != 12:
        return None
    client, server, proto, port, app, up, in_if, out_if, echo, size, packets, flows = raw  # fmt: skip
    if not (isinstance(client, str) and isinstance(server, str)):
        return None
    if len(client) > 45 or len(server) > 45 or bool(client) != bool(server):
        return None
    numbers = (proto, port, in_if, out_if)
    if any(type(n) is not int or n < 0 for n in numbers):
        return None
    if proto > 255 or port > 65535 or max(in_if, out_if) >= 2**32:
        return None
    return (
        (client, server, proto, port, _text(app, 60), int(bool(up)), in_if, out_if, int(bool(echo))),
        (_count(size), _count(packets), _count(flows)),
    )  # fmt: skip


COLUMNS = ("client", "server", "proto", "port", "app", "up", "in_if", "out_if", "echo")
ADD = """INSERT INTO flow_usage(exporter,step,bucket,client,server,proto,port,app,up,in_if,out_if,echo,bytes,packets,flows)
    VALUES(:exporter,:step,:bucket,:client,:server,:proto,:port,:app,:up,:in_if,:out_if,:echo,:bytes,:packets,:flows)
    ON CONFLICT(exporter,step,bucket,client,server,proto,port,app,up,in_if,out_if,echo) DO UPDATE SET
    bytes=flow_usage.bytes+excluded.bytes,packets=flow_usage.packets+excluded.packets,
    flows=flow_usage.flows+excluded.flows"""


def _add(c, exporter, step, bucket, rows):
    run_many(
        c,
        ADD,
        [
            {
                "exporter": exporter,
                "step": step,
                "bucket": bucket,
                **dict(zip(COLUMNS, key, strict=True)),
                "bytes": counts[0],
                "packets": counts[1],
                "flows": counts[2],
            }
            for key, counts in rows
        ],
    )


def store(c, remote, batch, skew=0):
    """Add one batch. skew: how far the connector's clock is behind. False when it was seen before or belongs to another connector."""
    t = now()
    uid, bucket, listed = batch.get("id"), batch.get("bucket"), batch.get("rows")
    if not isinstance(uid, str) or not 0 < len(uid) <= 32:
        return False
    if type(bucket) is not int or not isinstance(listed, list) or len(listed) > ROWS:
        return False
    bucket = min(bucket + skew, t)
    seen = min(_count(batch.get("seen")) + skew, t)
    bucket -= bucket % FINE
    kind = batch.get("kind")
    if kind not in KINDS or bucket < t - FINE_KEEP:
        return False
    tenant, site, address = remote["tenant"], remote["site"], batch["address"]
    x = run(
        c,
        "SELECT id,via,last_seen,last_batch,hour FROM flow_exporters WHERE tenant=:t AND site=:s AND address=:a",
        t=tenant,
        s=site,
        a=address,
    ).first()
    if x and x.last_batch == uid:
        return False
    if x and x.via != remote["id"] and t - x.last_seen < TAKEOVER:
        return False
    if x is None:
        held = run(
            c,
            "SELECT COUNT(*) FROM flow_exporters WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        ).scalar()
        if held >= EXPORTERS:
            return False
        # The same id on the fallback database and on the main one (dbfailover.py).
        name = json.dumps([tenant, site, address])
        exporter = hashlib.sha256(name.encode()).hexdigest()[:24]
        if run(c, "SELECT 1 FROM flow_exporters WHERE id=:i", i=exporter).first():
            exporter = secrets.token_hex(12)  # a site that was renamed holds it
        run(
            c,
            """INSERT INTO flow_exporters(id,tenant,site,address,kind,via,first_seen,last_seen)
            VALUES(:i,:t,:s,:a,:k,:v,:now,:seen)""",
            i=exporter,
            t=tenant,
            s=site,
            a=address,
            k=kind,
            v=remote["id"],
            now=t,
            seen=seen,
        )
        before = 0
    else:
        exporter, before = x.id, x.hour
    merged: dict = {}
    for raw in listed:
        if row := _row(raw):
            held = merged.setdefault(row[0], [0, 0, 0])
            for i, n in enumerate(row[1]):
                held[i] += n
    rows = sorted(merged.items())
    hour = bucket - bucket % HOUR
    _add(c, exporter, FINE, bucket, rows)
    _add(c, exporter, HOUR, hour, rows)
    if before and hour > before:
        trim(c, exporter, before)
    agent = batch.get("agent")
    run(
        c,
        """UPDATE flow_exporters SET agent=:agent,kind=:kind,via=:via,
        last_seen=CASE WHEN last_seen>:seen THEN last_seen ELSE :seen END,
        packets=packets+:packets,records=records+:records,lost=lost+:lost,
        sampling=:sampling,last_batch=:batch,hour=:hour WHERE id=:i""",
        agent=_text(agent, 45) or None,
        kind=kind,
        via=remote["id"],
        seen=seen,
        packets=_count(batch.get("packets")),
        records=_count(batch.get("records")),
        lost=_count(batch.get("lost")),
        sampling=max(1, _count(batch.get("sampling"), 2**24)),
        batch=uid,
        hour=max(hour, before),
        i=exporter,
    )
    names = batch.get("names")
    if isinstance(names, dict):
        run_many(
            c,
            """INSERT INTO flow_interfaces(exporter,ifindex,name,alias) VALUES(:x,:i,:n,:a)
            ON CONFLICT(exporter,ifindex) DO UPDATE SET name=excluded.name,alias=excluded.alias""",
            [
                {"x": exporter, "i": int(i), "n": _text(v[0], 80), "a": _text(v[1], 120)}
                for i, v in list(names.items())[:500]
                if i.isdecimal() and len(i) < 11 and isinstance(v, list) and len(v) == 2
            ],
        )  # fmt: skip
    return True


def trim(c, exporter, hour):
    """Sum an hour's smaller conversations once it is over."""
    where = "exporter=:x AND step=3600 AND bucket=:b AND client<>''"
    small = run(
        c,
        f"""SELECT {",".join(COLUMNS)},bytes,packets,flows FROM flow_usage WHERE {where}
        ORDER BY bytes DESC,{",".join(COLUMNS)} LIMIT 1000000 OFFSET {KEEP}""",
        x=exporter,
        b=hour,
    ).all()
    if not small:
        return
    match = " AND ".join(f"{name}=:{name}" for name in COLUMNS)
    run_many(
        c,
        f"DELETE FROM flow_usage WHERE exporter=:x AND step=3600 AND bucket=:b AND {match}",
        [
            {"x": exporter, "b": hour, **dict(zip(COLUMNS, r[:9], strict=True))}
            for r in small
        ],
    )
    rest: dict = {}
    for r in small:
        port = r.port if r.port < 1024 or r.port in flow_collector.SERVICES else 0
        key = ("", "", r.proto, port, r.app, r.up, r.in_if, r.out_if, r.echo)
        held = rest.setdefault(key, [0, 0, 0])
        for i, n in enumerate((r.bytes, r.packets, r.flows)):
            held[i] += int(n)
    _add(c, exporter, HOUR, hour, sorted(rest.items()))


def prune(c):
    t = now()
    for step, keep in ((FINE, FINE_KEEP), (HOUR, history.seconds("flows"))):
        run(
            c,
            "DELETE FROM flow_usage WHERE step=:s AND bucket<:cut",
            s=step,
            cut=t - keep,
        )
    run(
        c,
        "DELETE FROM flow_interfaces WHERE exporter IN (SELECT id FROM flow_exporters WHERE last_seen<:cut)",
        cut=t - history.seconds("flows"),
    )
    run(
        c,
        "DELETE FROM flow_exporters WHERE last_seen<:cut",
        cut=t - history.seconds("flows"),
    )


# ------------------------------------------------------------------ names


def derived(platform, index):
    """The interface an ifIndex stands for where the vendor's numbering is fixed.
    Shown only when the device's own port list has that name."""
    if platform == "nxos":
        kind = index >> 24
        if kind == 0x1A:
            slot, port = (index >> 19 & 31) + 1, (index >> 12 & 127) + 1
            return f"Ethernet{slot}/{port}"
        if kind == 0x16:
            return f"port-channel{(index & 0xFFFFFF) + 1}"
        if index == 0x05000000:
            return "mgmt0"
    if platform == "eos":
        if index >= 1_000_000:
            return f"Port-Channel{index - 1_000_000}" if index < 2_000_000 else None
        if index == 999001:
            return "Management1"
        return f"Ethernet{index}" if index < 1000 else f"Ethernet{index // 1000}/{index % 1000}"  # fmt: skip
    return None


SHORT = {
    "ethernet": "eth",
    "et": "eth",
    "portchannel": "po",
    "management": "ma",
    "gigabitethernet": "gi",
    "tengigabitethernet": "te",
}


def _plain(name):
    text = "".join(ch for ch in str(name).lower() if ch not in " -_")
    head = text.rstrip("0123456789/.:")
    return SHORT.get(head, head) + text[len(head) :]


def device_of(c, x):
    """The monitored device that sends these flows, found by its address."""
    row = run(
        c,
        """SELECT id,name,platform,latest FROM devices WHERE tenant=:t AND site=:s
        AND address IN (:a,:b) ORDER BY CASE WHEN address=:a THEN 0 ELSE 1 END LIMIT 1""",
        t=x["tenant"],
        s=x["site"],
        a=x["address"],
        b=x["agent"] or x["address"],
    ).first()
    if not row:
        return None
    try:
        ports = json.loads(row.latest or "{}").get("ports") or []
    except (ValueError, AttributeError):
        ports = []
    ports = [p for p in ports if isinstance(p, dict) and p.get("port")]
    return {"id": row.id, "name": row.name, "platform": row.platform, "ports": ports}


def interface_names(c, x, device, used):
    """{ifIndex: {"name", "alias", "speed"}} for the interfaces in use."""
    ports = device["ports"] if device else []
    by_index = {p["if_index"]: p for p in ports if type(p.get("if_index")) is int}
    by_name = {_plain(p["port"]): p for p in ports}
    sent = {
        int(r.ifindex): r
        for r in run(
            c,
            "SELECT ifindex,name,alias FROM flow_interfaces WHERE exporter=:x",
            x=x["id"],
        )
    }
    out = {}
    for i in used:
        port, name, alias = by_index.get(i), "", ""
        if i in sent:
            name, alias = sent[i].name, sent[i].alias
            port = port or by_name.get(_plain(name))
        elif port is None and device:
            port = by_name.get(_plain(derived(device["platform"], i) or "?"))
        if port:
            name = port["port"]
            alias = port.get("description") or alias
        out[i] = {
            "name": name or f"Interface {i}",
            "alias": alias if alias != name else "",
            "known": bool(name),
        }
    return out


def host_names(c, tenant, site, wanted):
    """{address: name} from what Stratum already knows, best source first."""
    wanted = sorted({a for a in wanted if a})[:200]
    if not wanted:
        return {}
    params = {f"a{i}": a for i, a in enumerate(wanted)}
    listed = ",".join(f":a{i}" for i in range(len(wanted)))
    found: dict[str, str] = {}
    for sql in (
        f"SELECT address,name FROM devices WHERE tenant=:t AND site=:s AND address IN ({listed})",
        f"""SELECT i.ip,a.name FROM client_identities i JOIN client_aliases a
        ON a.tenant=i.tenant AND a.site=i.site AND a.mac=i.mac
        WHERE i.tenant=:t AND i.site=:s AND i.ip IN ({listed}) ORDER BY i.last_seen DESC""",
        f"""SELECT ip,hostname FROM client_identities WHERE tenant=:t AND site=:s
        AND hostname IS NOT NULL AND ip IN ({listed}) ORDER BY last_seen DESC""",
        f"""SELECT ip,hostname FROM firewall_leases WHERE tenant=:t AND site=:s
        AND hostname IS NOT NULL AND ip IN ({listed}) ORDER BY last_seen DESC""",
        f"""SELECT ip,name FROM client_dns_names WHERE tenant=:t AND site=:s
        AND ip IN ({listed}) ORDER BY LENGTH(name),name""",
        f"SELECT address,name FROM firewall_names WHERE tenant=:t AND site=:s AND address IN ({listed})",
    ):
        for address, name in run(c, sql, t=tenant, s=site, **params):
            if name:
                found.setdefault(address, name)
    return found


def service_name(app, proto, port):
    if app:
        return app
    label = PROTOCOLS.get(proto, f"IP protocol {proto}")
    if proto not in (6, 17, 132):
        return label
    if not port:
        return f"Other {label}"
    # Web traffic over UDP is QUIC.
    if proto == 17 and port in (80, 443):
        return "QUIC (HTTP/3)"
    return SERVICES.get(port) or f"{label} {port}"


# ------------------------------------------------------------------ console


def _receivers(c, user, site):
    """What each connector says about its flow ports, in one sentence per site."""
    from connectors import OFFLINE_SECONDS

    where, params = _where(user, site, "k")
    out: dict[str, list] = {}
    for r in run(
        c,
        f"""SELECT k.id,k.site,k.name,k.lan_address,k.session_id,k.last_seen,k.connected_at,k.runtime_kind,
        f.enabled,f.netflow_port,f.sflow_port,f.changed,r.status,r.updated
        FROM site_connectors k LEFT JOIN flow_sites f ON f.tenant=k.tenant AND f.site=k.site
        LEFT JOIN flow_receivers r ON r.connector=k.id
        WHERE {where} AND k.revoked IS NULL AND k.certificate IS NOT NULL
        ORDER BY k.site,k.priority,k.id""",
        **params,
    ).mappings():
        try:
            status = json.loads(r["status"] or "{}")
        except ValueError:
            status = {}
        online = bool(
            r["session_id"] and (r["last_seen"] or 0) > now() - OFFLINE_SECONDS
        )
        fresh = bool(r["updated"]) and r["updated"] >= max(
            r["connected_at"] or 0, r["changed"] or 0
        )
        state, text = "off", ""
        ports: dict = {}
        if r["enabled"]:
            wanted = {"netflow": r["netflow_port"], "sflow": r["sflow_port"]}
            state, text, ports = _receiver(r, status, online, fresh, wanted)
        out.setdefault(r["site"], []).append(
            {
                "id": r["id"],
                "name": r["name"],
                "address": r["lan_address"],
                "online": online,
                "state": state,
                "text": text,
                "ports": ports,
                "waiting": [a for a in status.get("waiting") or [] if isinstance(a, str)][:20]
                if fresh
                else [],
                "refused": {
                    str(k)[:40]: v
                    for k, v in (status.get("refused") or {}).items()
                    if type(v) is int
                }
                if fresh
                else {},
            }
        )  # fmt: skip
    return out


def _receiver(row, status, online, fresh, wanted):
    """(state, sentence, open ports) for one connector."""
    names = {"netflow": "NetFlow", "sflow": "sFlow"}
    if not online:
        return "offline", "The Stratum Sensor is offline.", {}
    if not fresh:
        waited = now() - max(row["changed"] or 0, row["connected_at"] or 0)
        if waited < 90:
            return "pending", "Waiting for the Stratum Sensor to open its ports.", {}
        return (
            "unsupported",
            "This Stratum Sensor has not reported on flow records. Update it to the current version.",
            {},
        )
    ports = {
        k: v
        for k, v in (status.get("ports") or {}).items()
        if k in names and (v is None or type(v) is int)
    }
    if status.get("docker") and any(v is None for v in ports.values()):
        closed = " and ".join(names[k] for k, v in ports.items() if v is None)
        text = (
            f"The Stratum Sensor's Docker host does not publish a port for {closed}. "
            f"Run this there: {DOCKER_FIX}"
        )
        return "host", text, {k: v for k, v in ports.items() if v}
    failed = status.get("failed") or {}
    if failed:
        return "failed", ". ".join(str(v)[:160] for v in failed.values()) + ".", ports
    blocked = [
        k for k, v in (status.get("windows_firewall") or {}).items() if v is False
    ]
    if blocked:
        numbers = ",".join(str(wanted[k]) for k in names if k in blocked)
        text = (
            "Windows Firewall on the Stratum Sensor's computer keeps flow records out. "
            f"Run this there as administrator: {WINDOWS_FIX.format(numbers)}"
        )
        return "blocked", text, ports
    if not ports:
        return "pending", "The Stratum Sensor is opening its ports.", {}
    text = " and ".join(f"{names[k]} on UDP {ports[k]}" for k in names if k in ports)
    return "ready", f"Listening for {text}.", ports


def listing(user, site=""):
    """Sites, their connectors, and the devices that send flows."""
    where, params = _where(user, site, "x")
    with db.engine.connect() as c:
        receivers = _receivers(c, user, site)
        sites = [
            {
                "site": r.name,
                "enabled": bool(r.enabled),
                "netflow_port": r.netflow_port or flow_collector.PORTS["netflow"],
                "sflow_port": r.sflow_port or flow_collector.PORTS["sflow"],
                "connectors": receivers.get(r.name, []),
            }
            for r in run(
                c,
                """SELECT s.name,f.enabled,f.netflow_port,f.sflow_port FROM sites s
                LEFT JOIN flow_sites f ON f.tenant=s.tenant AND f.site=s.name
                WHERE s.tenant=:tenant AND (:scope='' OR s.name=:scope)
                AND (:site='' OR s.name=:site) ORDER BY s.name""",
                **params,
            )
        ]
        t = now()
        volume = {
            r.exporter: int(r.bytes)
            for r in run(
                c,
                f"""SELECT u.exporter,SUM(u.bytes) AS bytes FROM flow_usage u
                JOIN flow_exporters x ON x.id=u.exporter WHERE {where}
                AND u.step=3600 AND u.bucket>=:since AND u.echo=0 GROUP BY u.exporter""",
                since=t - t % HOUR - 23 * HOUR,
                **params,
            )
        }
        exporters = []
        for x in run(
            c,
            f"SELECT x.* FROM flow_exporters x WHERE {where} ORDER BY x.site,x.address",
            **params,
        ).mappings():
            device = device_of(c, x)
            exporters.append(
                {
                    "id": x["id"],
                    "site": x["site"],
                    "address": x["address"],
                    "device": device["id"] if device else None,
                    "name": device["name"] if device else x["address"],
                    "platform": device["platform"] if device else None,
                    "kind": KINDS.get(x["kind"], x["kind"]),
                    "sampling": x["sampling"],
                    "first_seen": x["first_seen"],
                    "last_seen": x["last_seen"],
                    "stale": t - x["last_seen"] > STALE,
                    "packets": x["packets"],
                    "lost": x["lost"],
                    "bytes": volume.get(x["id"], 0),
                }
            )
    exporters.sort(key=lambda e: -e["bytes"])
    return {
        "sites": sites,
        "exporters": exporters,
        "days": int(history.days("flows")),
        "generated": t,
    }


def _application(value):
    """The filter "app:NAME" or "PROTO/PORT" as SQL and its parameters."""
    if not value:
        return "", {}
    if value.startswith("app:") and 4 < len(value) <= 64:
        return " AND u.app=:app", {"app": value[4:]}
    proto, slash, port = value.partition("/")
    if slash and proto.isdecimal() and port.isdecimal() and len(value) < 10:
        return (
            " AND u.app='' AND u.proto=:proto AND u.port=:port",
            {"proto": int(proto), "port": int(port)},
        )
    raise HTTPException(422, "Unknown application")


def summary(user, exporter, interface=0, hours=1, host="", app=""):
    """Talkers, applications and conversations of one device, or of one interface."""
    hours = max(1, min(int(hours), 24 * 1830))
    if host:
        from tenancy import require_clients

        require_clients(user)
        if len(host) > 45:
            raise HTTPException(422, "Unknown address")
    if not 0 <= interface < 2**32:
        raise HTTPException(422, "Unknown interface")
    picked, params = _application(app)
    t = now()
    step = FINE if hours <= 48 else HOUR
    width = step * max(1, -(-hours * 3600 // step // 96))
    since = t - hours * 3600
    since -= since % width
    params.update(step=step, since=since, limit=LIMIT)
    with db.engine.connect() as c:
        x = _exporter(c, user, exporter)
        params["x"] = x["id"]
        base = "u.exporter=:x AND u.step=:step AND u.bucket>=:since" + picked
        if host:
            base += " AND (u.client=:host OR u.server=:host)"
            params["host"] = host
        # A row marked as echo was also counted on the way in: it belongs to its
        # outgoing interface, but not to the device's total again.
        scope = base + " AND u.echo=0"
        if interface:
            scope = base + " AND (u.in_if=:i OR u.out_if=:i)"
            params["i"] = interface

        def rows(sql, **more):
            used = {k: v for k, v in {**params, **more}.items() if f":{k}" in sql}
            return [dict(r) for r in run(c, sql, **used).mappings()]

        applications = rows(
            f"""SELECT u.app,CASE WHEN u.app='' THEN u.proto ELSE 0 END AS proto,
            CASE WHEN u.app='' THEN u.port ELSE 0 END AS port,SUM(u.bytes) AS bytes,
            SUM(u.packets) AS packets,SUM(u.flows) AS flows FROM flow_usage u WHERE {scope}
            GROUP BY 1,2,3 ORDER BY SUM(u.bytes) DESC,1,2,3 LIMIT :limit"""
        )
        into = "u.in_if=:i" if interface else "u.up=0"
        timeline = rows(
            f"""SELECT u.bucket-u.bucket%{width} AS bucket,
            SUM(CASE WHEN {into} THEN u.bytes ELSE 0 END) AS rx,
            SUM(CASE WHEN {into} THEN 0 ELSE u.bytes END) AS tx,SUM(u.packets) AS packets,
            SUM(u.flows) AS flows FROM flow_usage u WHERE {scope} GROUP BY 1 ORDER BY 1"""
        )
        interfaces: dict[int, dict] = {}
        for column, side, extra in (
            ("in_if", "rx", " AND u.echo=0"),
            ("out_if", "tx", ""),
        ):
            for r in rows(
                f"""SELECT u.{column} AS i,SUM(u.bytes) AS bytes FROM flow_usage u
                WHERE {base}{extra} AND u.{column}<>0 GROUP BY u.{column}"""
            ):
                entry = interfaces.setdefault(int(r["i"]), {"rx": 0, "tx": 0})
                entry[side] = int(r["bytes"])
        if interface:
            interfaces.setdefault(interface, {"rx": 0, "tx": 0})
        talkers: list[dict] = []
        conversations: list[dict] = []
        if not user.get("monitor_only"):
            talkers = rows(
                f"""SELECT h.address,SUM(h.sent) AS sent,SUM(h.received) AS received,
                SUM(h.flows) AS flows FROM (
                SELECT u.client AS address,CASE WHEN u.up=1 THEN u.bytes ELSE 0 END AS sent,
                CASE WHEN u.up=1 THEN 0 ELSE u.bytes END AS received,u.flows AS flows
                FROM flow_usage u WHERE {scope} AND u.client<>''
                UNION ALL
                SELECT u.server,CASE WHEN u.up=1 THEN 0 ELSE u.bytes END,
                CASE WHEN u.up=1 THEN u.bytes ELSE 0 END,u.flows
                FROM flow_usage u WHERE {scope} AND u.client<>'') h
                GROUP BY h.address ORDER BY SUM(h.sent)+SUM(h.received) DESC,h.address LIMIT :limit"""
            )
            conversations = rows(
                f"""SELECT u.client,u.server,u.proto,u.port,u.app,
                SUM(CASE WHEN u.up=1 THEN u.bytes ELSE 0 END) AS sent,
                SUM(CASE WHEN u.up=1 THEN 0 ELSE u.bytes END) AS received,
                SUM(u.packets) AS packets,SUM(u.flows) AS flows,MAX(u.bucket) AS last
                FROM flow_usage u WHERE {scope} AND u.client<>''
                GROUP BY u.client,u.server,u.proto,u.port,u.app
                ORDER BY SUM(u.bytes) DESC,u.client,u.server,u.port LIMIT :limit"""
            )
        device = device_of(c, x)
        named = interface_names(c, x, device, interfaces)
        hosts = {h["address"] for h in talkers} | {host}
        hosts |= {h for v in conversations for h in (v["client"], v["server"])}
        names = host_names(c, x["tenant"], x["site"], hosts)
        smaller = rows(
            f"SELECT SUM(u.bytes) AS bytes FROM flow_usage u WHERE {scope} AND u.client=''"
        )[0]["bytes"]
    for group in (applications, talkers, conversations, timeline):
        for r in group:
            for k in ("bytes", "sent", "received", "rx", "tx", "packets", "flows"):
                if k in r:
                    r[k] = int(r[k] or 0)
    for r in applications + conversations:
        r["name"] = service_name(r["app"], r["proto"], r["port"])
        r["key"] = f"app:{r['app']}" if r["app"] else f"{r['proto']}/{r['port']}"
        r["protocol"] = (
            "" if r["app"] and not r["proto"] else PROTOCOLS.get(r["proto"], "")
        )
    end = max(x["last_seen"], since)
    for r in timeline:
        r["bucket"] = int(r["bucket"])
        # The newest bar is still filling: its rate is over the time it covers.
        r["seconds"] = max(60, min(width, end - r["bucket"]))
    listed = [
        {"index": i, **named[i], **v, "bytes": v["rx"] + v["tx"]}
        for i, v in interfaces.items()
    ]
    listed.sort(key=lambda r: (-r["bytes"], r["index"]))
    total = sum(r["rx"] + r["tx"] for r in timeline)
    return {
        "exporter": {
            "id": x["id"],
            "site": x["site"],
            "address": x["address"],
            "device": device["id"] if device else None,
            "name": device["name"] if device else x["address"],
            "kind": KINDS.get(x["kind"], x["kind"]),
            "sampling": x["sampling"],
            "last_seen": x["last_seen"],
            "stale": t - x["last_seen"] > STALE,
        },
        "hours": hours,
        "since": since,
        "until": t,
        "width": width,
        "interface": interface,
        "total": {
            "bytes": total,
            "rx": sum(r["rx"] for r in timeline),
            "tx": sum(r["tx"] for r in timeline),
            "packets": sum(r["packets"] for r in timeline),
            "flows": sum(r["flows"] for r in timeline),
            "smaller": int(smaller or 0),
        },
        "timeline": timeline,
        "interfaces": listed[:200],
        "applications": applications,
        "talkers": talkers,
        "conversations": conversations,
        "names": names,
        "clients_hidden": bool(user.get("monitor_only")),
        "generated": t,
    }
