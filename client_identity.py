"""Who a client is: DHCP leases, DNS names and DHCP fingerprints.

Clients (siteclients.js) list what switches and controllers see: a MAC on a port
or a station on an AP, often without an IP address or a name. This module adds
what the site's DHCP and DNS servers know, so the list can show every client's
IP address and host name and a likely device type, and so one client can be
opened in a drill-down (``detail``).

Sources
-------
- The DHCP/DNS role of the Windows connector MSI (``dhcp_role.py``) on a
  Windows DHCP or DNS server. It reads leases, the vendor and user class each
  client sent (the DHCP audit log) and A records, and pushes them to the site
  connector on its own network, which relays them in its hub exchange
  (``message["dhcp"]``, handled by ``exchange``). An administrator creates a
  one-time setup code (``add``); the agent pairs through the connector and gets
  a secret that the hub stores only as a SHA-256 hash and hands to the site's
  connectors as that hash, so they can check the agent themselves.
- Relayed DHCP packets (``stratum-dhcp-packet`` records): a connector that
  receives a copy of client DHCP requests (an extra ``ip helper-address``)
  forwards them base64-encoded. ``packet`` reads option 55 (the parameter
  request list), 60 (vendor class), 12 (host name) and 81 (FQDN). Packets are
  only read, never answered.

Fingerprints (``fingerprint``) are rules over the vendor class, the parameter
request list, the host name and the MAC address. They name a likely operating
system or device type with a confidence and the evidence, never a certainty.

Nothing here writes to a device. Raw packets and raw agent messages are never
stored or logged.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import secrets
import struct
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, ValidationError, field_validator

import db
from db import now, run

LEASE_LIMIT = 20000  # leases in one report
NAME_LIMIT = 50000  # DNS names in one report
NAME_DAYS = 3  # a DNS name not reported again for this long is dropped
IDENTITY_DAYS = 30  # a client not seen for this long is dropped
PAIR_HOURS = 24  # a setup code works this long
QUIET = 900  # an agent that reported this long ago shows as quiet (it reports every 2 minutes)
SILENT = 1800  # and raises the "agent" alert after this long
REPORTS_PER_EXCHANGE = 200

_MAC = re.compile(r"^[0-9a-f]{12}$")
_HOSTNAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}$")


# ------------------------------------------------------------------ values


def mac_text(value) -> str | None:
    """aa:bb:cc:dd:ee:ff from any common MAC spelling (Windows uses dashes)."""
    flat = re.sub(r"[^0-9a-f]", "", str(value or "").lower())
    if not _MAC.match(flat) or flat in ("000000000000", "ffffffffffff"):
        return None
    return ":".join(flat[i : i + 2] for i in range(0, 12, 2))


def randomized(mac: str | None) -> bool:
    """A locally administered (private, randomized) unicast MAC."""
    try:
        first = int((mac or "")[:2], 16)
    except ValueError:
        return False
    return bool(first & 0x02) and not first & 0x01


def ip_text(value) -> str | None:
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        return None
    return str(ip)


def host_text(value) -> str | None:
    """A host name as a DHCP client or DNS server reports it, or None."""
    name = str(value or "").strip().rstrip(".")
    if not name or not _HOSTNAME.match(name) or ".." in name:
        return None
    return name.lower() if "." in name else name


def _printable(value, limit=120) -> str | None:
    text = "".join(ch for ch in str(value or "") if 32 <= ord(ch) < 127).strip()
    return text[:limit] or None


def _prl(value) -> str | None:
    """Option 55 as '1,3,6,15', from a list or a string."""
    if value is None:
        return None
    items = (
        value if isinstance(value, (list, tuple)) else re.split(r"[,\s]+", str(value))
    )
    codes = []
    for item in items:
        try:
            code = int(item)
        except (TypeError, ValueError):
            continue
        if 0 < code < 255:
            codes.append(str(code))
    return ",".join(codes[:64]) or None


# ------------------------------------------------------------------ fingerprints

# (pattern over option 60, operating system, category, confidence). The first match wins.
VENDOR_CLASSES = (
    (r"^MSFT 5\.0", "Windows", "computer", 75),
    (r"^MSFT 98", "Windows 98/ME", "computer", 75),
    (r"^android-dhcp-(\d+)", "Android {0}", "phone", 85),
    (r"^HUAWEI:android", "Android (Huawei)", "phone", 80),
    (r"^dhcpcd-[\d.]+:Linux.*android", "Android", "phone", 75),
    (r"^dhcpcd-5\.", "Android", "phone", 55),
    (r"^dhcpcd", "Linux (dhcpcd)", "computer", 55),
    (r"^udhcpc?\b", "Embedded Linux (BusyBox)", "iot", 60),
    (r"^Cisco Systems, Inc\. IP Phone", "Cisco IP phone", "phone-voip", 90),
    (r"^Cisco AP", "Cisco access point", "network", 90),
    (r"^Cisco", "Cisco device", "network", 60),
    (r"^Aruba ?AP", "Aruba access point", "network", 90),
    (r"^ubnt", "Ubiquiti device", "network", 80),
    (r"^Polycom", "Polycom phone", "phone-voip", 90),
    (r"^Yealink", "Yealink phone", "phone-voip", 90),
    (r"^AVAYA", "Avaya phone", "phone-voip", 85),
    (r"^Mitel", "Mitel phone", "phone-voip", 85),
    (
        r"^(?:Hewlett-Packard JetDirect|HP LaserJet|HP Printer)",
        "HP printer",
        "printer",
        85,
    ),
    (r"^(?:PXEClient|iPXE)", "Network boot (PXE)", "computer", 60),
    (r"^AAPLBSDPC", "macOS", "computer", 80),
    (r"^Linux", "Linux", "computer", 50),
)

# (prefix of option 55, operating system, category, confidence). Longest prefix wins.
PARAMETER_LISTS = (
    ("1,3,6,15,31,33,43,44,46,47,119,121,249,252", "Windows 10 or 11", "computer", 80),
    ("1,3,6,15,31,33,43,44,46,47,121,249,252", "Windows 10 or 11", "computer", 75),
    ("1,15,3,6,44,46,47,31,33,121,249,43,252", "Windows 8", "computer", 70),
    ("1,15,3,6,44,46,47,31,33,121,249,43", "Windows 7", "computer", 70),
    ("1,15,3,6,44,46,47,31,33,249,43", "Windows Vista", "computer", 65),
    ("1,121,3,6,15,108,114,119,252,95,44,46", "macOS", "computer", 80),
    ("1,121,3,6,15,119,252,95,44,46", "macOS", "computer", 75),
    ("1,121,3,6,15,108,114,119,252", "iOS or iPadOS", "phone", 75),
    ("1,121,3,6,15,119,252", "iOS or iPadOS", "phone", 70),
    ("1,3,6,15,26,28,51,58,59,43", "Android", "phone", 75),
    ("1,3,6,28,33,121", "Linux (systemd-networkd)", "computer", 50),
    ("1,28,2,3,15,6,119,12,44,47,26,121,42", "Linux (dhclient)", "computer", 70),
    ("1,28,2,3,15,6,12", "Linux (dhclient)", "computer", 60),
    ("1,3,6,12,15,28,42", "Linux", "computer", 45),
    ("1,3,6,12,15,28,40,41,42", "Linux", "computer", 45),
    ("1,3,6,15,119,95,252,44,46,101", "macOS (older)", "computer", 65),
    ("1,3,6,12,15,28,42,125", "Chrome OS or Linux", "computer", 45),
    ("1,3,28,6", "Embedded device", "iot", 35),
    ("1,3,6,15,28,33", "Embedded device", "iot", 35),
)

# (pattern over the host name, operating system, category, confidence).
HOSTNAMES = (
    (r"^iPhone", "iOS", "phone", 55),
    (r"^iPad", "iPadOS", "tablet", 55),
    (r"^(?:Mac(?:Book|-mini|mini|Pro|Studio)|iMac)", "macOS", "computer", 55),
    (r"^(?:DESKTOP|LAPTOP|WIN|PC)-[A-Z0-9]{5,}", "Windows", "computer", 50),
    (r"^android-[0-9a-f]{8,}", "Android", "phone", 55),
    (r"^Galaxy", "Android (Samsung)", "phone", 50),
    (r"^Pixel", "Android (Google)", "phone", 50),
    (r"^SEP[0-9A-Fa-f]{12}$", "Cisco IP phone", "phone-voip", 80),
    (r"^(?:NPI[0-9A-F]{6}|HP[0-9A-F]{6})", "HP printer", "printer", 60),
    (r"^BR[NW][0-9A-Fa-f]{12}", "Brother printer", "printer", 70),
    (r"^(?:EPSON|ET[0-9A-F]{12})", "Epson printer", "printer", 55),
    (r"^Chromecast", "Google Chromecast", "media", 70),
    (r"^Roku", "Roku", "media", 70),
    (r"^(?:amazon-|echo-|Echo)", "Amazon device", "iot", 50),
    (r"^ESP[_-]", "ESP8266/ESP32 module", "iot", 60),
    (r"^(?:Sonos|SonosZP)", "Sonos speaker", "media", 70),
    (r"^(?:XBOX|Xbox)", "Xbox", "media", 60),
    (r"^(?:PS4|PS5)", "PlayStation", "media", 60),
)

CATEGORIES = {
    "computer": "Computer",
    "phone": "Phone",
    "tablet": "Tablet",
    "phone-voip": "IP phone",
    "printer": "Printer",
    "network": "Network device",
    "media": "Media device",
    "iot": "IoT device",
}


def fingerprint(vendor_class=None, prl=None, hostname=None, mac=None) -> dict:
    """The likeliest operating system or device type, with confidence and evidence."""
    candidates: list[tuple[int, str, str]] = []
    evidence: list[str] = []
    vendor = _printable(vendor_class)
    if vendor:
        for pattern, label, category, score in VENDOR_CLASSES:
            match = re.search(pattern, vendor, re.IGNORECASE)
            if match:
                name = label.format(*match.groups())
                candidates.append((score, name, category))
                evidence.append(f"DHCP vendor class “{vendor}” → {name}")
                break
    request = _prl(prl)
    if request:
        best = None
        for prefix, label, category, score in PARAMETER_LISTS:
            if (request == prefix or request.startswith(prefix + ",")) and (
                best is None or len(prefix) > len(best[0])
            ):
                best = (prefix, label, category, score)
        if best:
            exact = request == best[0]
            score = best[3] if exact else best[3] - 10
            candidates.append((score, best[1], best[2]))
            evidence.append(
                f"DHCP options requested ({request}) "
                f"{'match' if exact else 'start like'} {best[1]}"
            )
    name = _printable(hostname, 253)
    if name:
        for pattern, label, category, score in HOSTNAMES:
            if re.search(pattern, name):
                candidates.append((score, label, category))
                evidence.append(f"Host name “{name}” looks like {label}")
                break
    if mac and randomized(mac):
        evidence.append(
            "Private (randomized) MAC address: usually a phone, tablet or laptop "
            "with Wi-Fi privacy turned on"
        )
        if not candidates:
            candidates.append((30, "Phone, tablet or laptop", "phone"))
    if not candidates:
        return {"os": None, "category": None, "confidence": 0, "evidence": evidence}
    candidates.sort(key=lambda c: -c[0])
    score, label, category = candidates[0]
    # Agreement between two independent signals raises confidence; a different
    # family from a second signal lowers it.
    family = label.split()[0].lower()
    for other, other_label, _ in candidates[1:]:
        if other_label.split()[0].lower() == family:
            score = min(95, score + 10)
            # Prefer the more specific name (Windows 10 or 11 over Windows).
            if len(other_label) > len(label) and other_label.lower().startswith(
                label.lower()
            ):
                label = other_label
        elif other >= 50:
            score = max(20, score - 15)
    return {
        "os": label,
        "category": category,
        "confidence": score,
        "evidence": evidence,
    }


# ------------------------------------------------------------------ DHCP packets


def packet(data: bytes) -> dict | None:
    """Read a client's DHCP DISCOVER/REQUEST/INFORM. None for anything else."""
    if len(data) < 240 or data[0] != 1 or data[1] != 1 or data[2] != 6:
        return None
    if data[236:240] != b"\x63\x82\x53\x63":
        return None
    mac = mac_text(data[28:34].hex())
    if not mac:
        return None
    ciaddr = ip_text(".".join(str(b) for b in data[12:16]))
    options: dict[int, bytes] = {}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            return None
        size = data[i + 1]
        value = data[i + 2 : i + 2 + size]
        if len(value) != size:
            return None
        options[code] = options.get(code, b"") + value  # RFC 3396 concatenation
        i += 2 + size
    kind = options.get(53, b"\x00")[0:1]
    if kind not in (b"\x01", b"\x03", b"\x08"):  # DISCOVER, REQUEST, INFORM
        return None
    hostname = host_text(options.get(12, b"").decode("ascii", "replace"))
    fqdn = options.get(81)
    if not hostname and fqdn and len(fqdn) > 3:
        name = fqdn[3:]
        if fqdn[0] & 0x04:  # canonical wire format
            labels, j = [], 0
            while j < len(name) and name[j]:
                labels.append(name[j + 1 : j + 1 + name[j]].decode("ascii", "replace"))
                j += 1 + name[j]
            hostname = host_text(".".join(labels))
        else:
            hostname = host_text(name.decode("ascii", "replace"))
    requested = options.get(50)
    ip = ciaddr or (
        ip_text(".".join(str(b) for b in requested))
        if requested and len(requested) == 4
        else None
    )
    return {
        "mac": mac,
        "ip": ip,
        "hostname": hostname,
        "vendor_class": _printable(options.get(60, b"").decode("latin-1")),
        "user_class": _printable(options.get(77, b"").decode("latin-1")),
        "prl": _prl(list(options.get(55, b""))),
        "message": {b"\x01": "discover", b"\x03": "request", b"\x08": "inform"}[kind],
        # The DHCP server whose offer the client accepts (option 54, lan_threats.py).
        "server": ip_text(".".join(str(b) for b in chosen))
        if kind == b"\x03" and len(chosen := options.get(54, b"")) == 4
        else None,
    }


def make_packet(
    mac, *, kind=1, hostname=None, prl=(), vendor=None, requested=None, server=None
):
    """A minimal client DHCP packet, for tests and the lab."""
    head = struct.pack("!BBBBIHH", 1, 1, 6, 0, 0x1234, 0, 0x8000)
    head += b"\x00" * 16 + bytes.fromhex(mac.replace(":", "")) + b"\x00" * 10
    head += b"\x00" * 192 + b"\x63\x82\x53\x63"
    opts = bytes([53, 1, kind])
    if hostname:
        opts += bytes([12, len(hostname)]) + hostname.encode()
    if prl:
        opts += bytes([55, len(prl), *prl])
    if vendor:
        opts += bytes([60, len(vendor)]) + vendor.encode()
    if requested:
        opts += bytes([50, 4, *map(int, requested.split("."))])
    if server:
        opts += bytes([54, 4, *map(int, server.split("."))])
    return head + opts + b"\xff"


# ------------------------------------------------------------------ registry


class Server(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=64, pattern=r"^[\w .()/-]{1,64}$")


def _scope(user, site):
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")


def _digest(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _connectors(c, tenant, site) -> list[dict]:
    """The site's connectors with their LAN address and agent-link certificate
    fingerprint (the TLS certificate their receiver reports), best first."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    rows = run(
        c,
        """SELECT s.id,s.name,s.lan_address,s.last_seen,r.status FROM site_connectors s
        LEFT JOIN syslog_receivers r ON r.name=s.id
        WHERE s.tenant=:t AND s.site=:s AND s.lan_address IS NOT NULL AND s.revoked IS NULL
        ORDER BY s.last_seen DESC""",
        t=tenant,
        s=site,
    ).mappings()
    out = []
    for r in rows:
        try:
            pem = json.loads(r["status"] or "{}").get("certificate")
            der = x509.load_pem_x509_certificate(pem.encode()).public_bytes(
                Encoding.DER
            )
            fp = hashlib.sha256(der).hexdigest()
        except Exception:  # noqa: BLE001 - no receiver status yet
            fp = None
        out.append(
            {
                "id": r["id"],
                "name": r["name"],
                "address": r["lan_address"],
                "fingerprint": fp,
            }
        )
    return out


def _setup(c, tenant, site, code) -> dict:
    import connector_release
    import dhcp_role

    found = _connectors(c, tenant, site)
    pins = {x["fingerprint"] for x in found if x["fingerprint"]}
    # One pinned fingerprint only when every connector shares it; otherwise the
    # agent pins the one it reaches first.
    pin = (
        pins.pop() if len(pins) == 1 and all(x["fingerprint"] for x in found) else None
    )
    return {
        "code": code,
        "setup": dhcp_role.setup_code(
            code,
            [x["address"] for x in found],
            pin,
            site,
            connector_release.public_key(),
            [x["fingerprint"] for x in found if x["fingerprint"]],
        )
        if found
        else None,
        "connectors": [{k: x[k] for k in ("name", "address")} for x in found],
    }


def _new_code() -> str:
    return "-".join(secrets.token_hex(3).upper() for _ in range(4))


def add(user, data: Server):
    """A DHCP/DNS agent slot at a site, with a one-time setup code."""
    from tenancy import audit, require_admin

    require_admin(user)
    _scope(user, data.site)
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(404, "Site unavailable")
        uid = secrets.token_hex(12)
        code = _new_code()
        run(
            c,
            """INSERT INTO dhcp_servers(id,tenant,site,name,address,token_hash,token_hint,created,actor,pair_expires)
            VALUES(:i,:t,:s,:n,'',:h,:hint,:now,:actor,:exp)""",
            i=uid,
            t=user["tenant"],
            s=data.site,
            n=data.name.strip(),
            h=_digest("pair:" + code),
            hint=code[-4:],
            now=now(),
            actor=user["name"],
            exp=now() + PAIR_HOURS * 3600,
        )
        audit(c, user, "add DHCP/DNS agent", data.name, data.site)
        return {"id": uid, **_setup(c, user["tenant"], data.site, code)}


def _owned(c, user, uid):
    row = run(
        c,
        """SELECT id,site,name,address FROM dhcp_servers WHERE id=:i AND tenant=:t
        AND (:scope='' OR site=:scope)""",
        i=uid,
        t=user["tenant"],
        scope=user["scope"] or "",
    ).first()
    if not row:
        raise HTTPException(404, "DHCP/DNS agent unavailable")
    return row


def new_code(user, uid):
    """A new setup code. The agent's current secret stops working at once."""
    from tenancy import audit, require_admin

    require_admin(user)
    code = _new_code()
    with db.engine.begin() as c:
        row = _owned(c, user, uid)
        run(
            c,
            """UPDATE dhcp_servers SET token_hash=:h,token_hint=:hint,pair_expires=:exp,
            paired=NULL WHERE id=:i""",
            h=_digest("pair:" + code),
            hint=code[-4:],
            exp=now() + PAIR_HOURS * 3600,
            i=uid,
        )
        audit(c, user, "new DHCP/DNS agent setup code", row.name, row.site)
        return {"id": uid, **_setup(c, user["tenant"], row.site, code)}


def remove(user, uid):
    from tenancy import audit, require_admin

    require_admin(user)
    import dns_lookups

    with db.engine.begin() as c:
        row = _owned(c, user, uid)
        run(c, "DELETE FROM client_dns_names WHERE server=:i", i=uid)
        run(c, "DELETE FROM client_identities WHERE source=:i", i=uid)
        run(c, "DELETE FROM dhcp_usage WHERE server=:i", i=uid)
        run(c, "DELETE FROM dhcp_scopes WHERE server=:i", i=uid)
        dns_lookups.drop(c, uid)
        run(c, "DELETE FROM dhcp_servers WHERE id=:i", i=uid)
        audit(c, user, "remove DHCP/DNS agent", row.name, row.site)
    return True


def _where(user, site, alias):
    _scope(user, site)
    return (
        f"{alias}.tenant=:tenant AND (:scope='' OR {alias}.site=:scope) AND (:site='' OR {alias}.site=:site)",
        {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""},
    )


def agent_state(current, paired, t) -> str | None:
    """What a paired agent does. One that just paired has not gone quiet: its first
    report follows after it read its server. None for an agent that is not paired."""
    if not paired:
        return None
    if current:
        return "reporting"
    return "starting" if paired > t - QUIET else "quiet"


def listing(user, site=""):
    from tenancy import require_admin

    require_admin(user)
    where, params = _where(user, site, "d")
    t = now()
    with db.engine.connect() as c:
        rows = run(
            c,
            f"""SELECT d.id,d.site,d.name,d.address,d.hostname,d.created,d.actor,d.last_seen,
            d.agent,d.leases,d.names,d.scopes,d.problem,d.paired,d.pair_expires,d.dns_role,d.lookups,
            d.code_version,d.outer_version,d.outer_updater,d.outer_state,d.outer_problem,
            d.outer_rejected,d.outer_offered,d.outer_offered_at,d.outer_requested,
            r.updates AS policy,s.name AS connector FROM dhcp_servers d
            LEFT JOIN remote_sites r ON r.tenant=d.tenant AND r.site=d.site LEFT JOIN site_connectors s ON s.id=d.connector
            WHERE {where} ORDER BY d.site,d.name""",
            **params,
        ).mappings()
        servers = []
        for r in rows:
            item = dict(r)
            item["scopes"] = json.loads(item["scopes"] or "[]")
            item["current"] = bool(r["last_seen"] and r["last_seen"] > t - QUIET)
            item["state"] = agent_state(item["current"], r["paired"], t) or (
                "waiting" if (r["pair_expires"] or 0) > t else "expired"
            )
            servers.append(item)
        import connector_release
        import connector_rollout
        import connector_updates
        import outer_release

        # An agent is named like a connector (connectors.versions). It is current when it runs the release Stratum offers.
        target = connector_release.version(2)
        stages = connector_rollout.notes(c, user["tenant"], t)
        named = connector_updates.labels(
            c, [x["code_version"] for x in servers if x["code_version"] != "installed"]
        )
        for item in servers:
            code = item.pop("code_version")
            item["version"] = (
                connector_release.label() if code == target else named.get(code)
            )
            item["update"] = (
                None
                if not code or not item["paired"] or not connector_release.enabled()
                else "current"
                if code == target
                else "updating"
            )
            # Then the Windows app around that code (outer_release.py).
            around = (
                outer_release.describe(
                    SimpleNamespace(**item),
                    "windows",
                    item["policy"] or "auto",
                    t,
                    agent=True,
                )
                if item["paired"]
                else None
            )
            automatic = (item["policy"] or "auto") == "auto"
            for key in [k for k in item if k.startswith("outer_") or k == "policy"]:
                item.pop(key)
            item["update_note"] = None
            if around and item["update"] == "current":
                item["update"], item["update_note"] = around
            # At an automatic site it waits for the test group like the connector does.
            if automatic and item["update"] in ("queued", "updating"):
                item["update_note"] = (
                    stages.get("windows" if around else "code") or item["update_note"]
                )
    import dhcp_role

    return {
        "servers": servers,
        "agent_version": dhcp_role.VERSION,
        "release": connector_release.label(),
        "port": dhcp_role.PORT,
    }


def agent_alerts(c, tenant, site):
    """key, label, down, words for each paired agent of a site (alert rule "agent"):
    one that stopped reporting, and one that reports but cannot read its server."""
    t = now()
    for r in run(
        c,
        """SELECT id,name,last_seen,paired,problem FROM dhcp_servers
        WHERE tenant=:t AND site=:s AND paired IS NOT NULL""",
        t=tenant,
        s=site,
    ):
        label = f"DHCP/DNS agent {r.name}"
        heard = max(r.last_seen or 0, r.paired or 0)
        silent = heard < t - SILENT
        yield (
            r.id,
            label,
            silent,
            (
                (
                    f" · has not reported for {max(1, int((t - heard) // 60))} minutes. "
                    "Check the server, the Stratum DHCP/DNS Agent service on it and the Stratum Sensor"
                ),
                " · reporting again",
            ),
        )
        yield (
            r.id + "/read",
            label,
            bool(r.problem) and not silent,
            (f" · {_printable(r.problem, 200)}", " · reads its server again"),
        )


# ------------------------------------------------------------------ intake


class Lease(BaseModel):
    ip: str = Field(max_length=45)
    mac: str = Field(max_length=64)
    hostname: str | None = Field(default=None, max_length=255)
    state: str | None = Field(default=None, max_length=32)
    expires: int | None = None
    scope: str | None = Field(default=None, max_length=45)
    vendor_class: str | None = Field(default=None, max_length=255)
    user_class: str | None = Field(default=None, max_length=255)


class Name(BaseModel):
    name: str = Field(max_length=255)
    ip: str = Field(max_length=45)


class Report(BaseModel):
    agent: str = Field(default="", max_length=32)
    scopes: list[str] = Field(default_factory=list, max_length=4096)
    # Scopes with their range and usage (ipam.ScopeReport), checked one by one there.
    details: list[dict] = Field(default_factory=list, max_length=4096)
    complete: bool = False
    leases: list[Lease] = Field(default_factory=list, max_length=LEASE_LIMIT)
    names: list[Name] = Field(default_factory=list, max_length=NAME_LIMIT)
    problem: str | None = Field(default=None, max_length=300)
    # The report that opens a run: it says what the agent could not read, also
    # when that is nothing any more and the server has no scope (a DNS server).
    head: bool = False
    # {"dhcp": bool, "dns": bool}: the Windows roles on the agent's own server. A role
    # it could not check, and every role of an older agent, is missing.
    roles: dict[Literal["dhcp", "dns"], bool] = Field(default_factory=dict)
    # DNS lookups of clients (dns_watch.Tally.take), checked row by row in dns_lookups.
    lookups: list[list] = Field(default_factory=list, max_length=20_000)
    answers: dict[str, list] = Field(default_factory=dict, max_length=20_000)
    batch: str | None = Field(default=None, max_length=32)
    watch: dict | None = None

    @field_validator("scopes")
    @classmethod
    def _scopes(cls, value):
        return [s for s in (ip_text(v) for v in value) if s][:4096]


def _agents(c, tenant, site) -> dict:
    rows = run(
        c,
        """SELECT id,token_hash FROM dhcp_servers WHERE tenant=:t AND site=:s
        AND paired IS NOT NULL ORDER BY id""",
        t=tenant,
        s=site,
    ).all()
    listing = [{"id": r.id, "hash": r.token_hash} for r in rows]
    # Where the site's connectors are now, for the agents (dhcp_role.follow): a
    # connector that got another address or a second connector needs no new code.
    found = _connectors(c, tenant, site) if listing else []
    link = {
        "a": [x["address"] for x in found][:8],
        "p": sorted({x["fingerprint"] for x in found if x["fingerprint"]})[:8],
    }
    import dns_lookups

    # The agents that should also read which client asks for which name.
    link["q"] = dns_lookups.agents(c, tenant, site)
    digest = _digest(json.dumps([listing, link], separators=(",", ":")))
    return {"digest": digest, "list": listing, "link": link}


def _roles(data: Report) -> dict:
    """Which roles this report confirms (True) or rules out (False) on the agent's own
    server. An older agent does not name them, but only a server with the role has
    scopes, or zones with names."""
    found: dict = dict(data.roles)
    if data.complete or data.scopes:
        found.setdefault("dhcp", True)
    elif data.head and not data.problem:
        found.setdefault("dhcp", False)
    if data.names:
        found.setdefault("dns", True)
    return found


def _address(remote, value) -> str:
    """Where an agent is. One on the connector's own computer can reach it over
    loopback, and is then at the connector's address."""
    try:
        if ipaddress.ip_address(str(value or "").strip()).is_loopback:
            value = remote.get("lan_address")
    except ValueError:
        pass
    return ip_text(value) or ""


def exchange(c, remote, payload) -> dict:
    """message["dhcp"] from a site connector (dhcp_role.Listener.outgoing): agent
    reports and pairings. Returns jobs["dhcp"]."""
    if not isinstance(payload, dict):
        return {}
    tenant, site = remote["tenant"], remote["site"]
    reply: dict = {}
    t = now()
    paired = []
    for item in (payload.get("pair") or [])[:10]:
        if not isinstance(item, dict):
            continue
        nonce = str(item.get("nonce") or "")[:32]
        code = str(item.get("code") or "").strip().upper()[:64]
        row = run(
            c,
            """SELECT id,name FROM dhcp_servers WHERE tenant=:t AND site=:s AND token_hash=:h
            AND paired IS NULL AND pair_expires>:now""",
            t=tenant,
            s=site,
            h=_digest("pair:" + code),
            now=t,
        ).first()
        if not row:
            paired.append(
                {
                    "nonce": nonce,
                    "error": "Stratum did not accept this setup code. It may be used, "
                    "expired (codes last 24 hours) or for another site. Create a new one "
                    "under Sites › Stratum Sensors.",
                }
            )
            continue
        secret = secrets.token_urlsafe(32)
        address = _address(remote, item.get("address"))
        run(
            c,
            """UPDATE dhcp_servers SET token_hash=:h,token_hint=:hint,paired=:now,pair_expires=NULL,
            connector=:conn,address=:a,hostname=:host,agent=:v,problem=NULL,dhcp_role=NULL,dns_role=NULL WHERE id=:i""",
            h=_digest(secret),
            hint=secret[-4:],
            now=t,
            conn=remote["id"],
            a=address,
            host=_printable(item.get("host"), 64),
            v=_printable(item.get("agent"), 32),
            i=row.id,
        )
        paired.append(
            {"nonce": nonce, "id": row.id, "secret": secret, "name": row.name}
        )
    if paired:
        reply["paired"] = paired
    reports = payload.get("reports") or []
    if reports:
        known = {
            r.id: dict(r._mapping)
            for r in run(
                c,
                """SELECT id,tenant,site,name FROM dhcp_servers WHERE tenant=:t AND site=:s
                AND paired IS NOT NULL""",
                t=tenant,
                s=site,
            )
        }
        import dns_lookups

        merged: dict[str, Report] = {}
        where: dict[str, str] = {}
        for item in reports[:REPORTS_PER_EXCHANGE]:
            if not isinstance(item, dict) or item.get("id") not in known:
                continue
            agent = item["id"]
            try:
                part = Report.model_validate(
                    {
                        k: v
                        for k, v in item.items()
                        if k not in ("id", "address", "head")
                    }
                )
            except ValidationError:
                continue
            held = merged.setdefault(agent, Report(agent=part.agent))
            held.leases.extend(part.leases)
            held.names.extend(part.names)
            held.details.extend(part.details)
            held.roles.update(part.roles)
            if part.lookups and dns_lookups.fresh(c, agent, part.batch):
                held.lookups.extend(part.lookups)
                for name, ips in part.answers.items():
                    held.answers.setdefault(name, ips)
            if part.watch:
                held.watch = part.watch
            if part.complete:
                held.complete = True
            if part.scopes or part.problem is not None or "problem" in item:
                held.scopes = part.scopes or held.scopes
                held.problem = part.problem
                held.head = True
            where[agent] = _address(remote, item.get("address"))
        for agent, data in merged.items():
            ingest(c, known[agent], data, remote["id"], where[agent])
    _running(c, tenant, site, payload.get("agents_seen"))
    agents = _agents(c, tenant, site)
    if payload.get("digest") != agents["digest"] or paired:
        reply["agents"] = agents
    import outer_release

    outer = outer_release.for_agents(c, remote, payload.get("agents_seen"))
    if outer:
        reply["outer"] = outer
    if "release" in payload and payload["release"] is None and agents["list"]:
        # A connector on the code it was installed with has no release to hand to
        # its agents: give it ours, so they update like every other agent. At a
        # site set to manual updates only when the connector runs that release
        # itself: its agents never get ahead of what an administrator installed.
        import connector_release

        if connector_release.enabled() and _follows(c, remote):
            reply["release"] = connector_release.current(2)
    return {"dhcp": reply} if reply else {}


def _follows(c, remote):
    import connector_release
    import connector_rollout

    row = run(
        c,
        """SELECT r.updates,s.code_version FROM site_connectors s
        LEFT JOIN remote_sites r ON r.tenant=s.tenant AND r.site=s.site WHERE s.id=:i""",
        i=remote["id"],
    ).first()
    wanted = connector_release.version(2)
    if row is None or row.updates == "test" or row.code_version == wanted:
        return True
    return row.updates != "manual" and connector_rollout.allowed(
        c, remote["tenant"], "code", wanted
    )


_CODE = re.compile(r"^(?:[0-9a-f]{64}|installed)$")


def _running(c, tenant, site, seen):
    """Keep which release each agent runs, from what its connector saw in its hello."""
    if not isinstance(seen, dict) or not seen:
        return
    rows = run(
        c,
        """SELECT id,code_version FROM dhcp_servers WHERE tenant=:t AND site=:s
        AND paired IS NOT NULL""",
        t=tenant,
        s=site,
    ).all()
    for r in rows:
        item = seen.get(r.id)
        code = item.get("release") if isinstance(item, dict) else None
        if isinstance(code, str) and _CODE.match(code) and code != r.code_version:
            run(
                c,
                "UPDATE dhcp_servers SET code_version=:v WHERE id=:i",
                v=code,
                i=r.id,
            )


def ingest(c, server, data: Report, connector: str, address: str = "") -> dict:
    t = now()
    leases = []
    for lease in data.leases:
        mac = mac_text(lease.mac)
        ip = ip_text(lease.ip)
        if not mac or not ip:
            continue
        leases.append(
            {
                "mac": mac,
                "ip": ip,
                "hostname": host_text(lease.hostname),
                "state": _printable(lease.state, 32),
                "expires": lease.expires
                if lease.expires and 0 < lease.expires < 2**40
                else None,
                "scope": ip_text(lease.scope),
                "vendor_class": _printable(lease.vendor_class),
                "user_class": _printable(lease.user_class),
            }
        )
    stored = store(c, server["tenant"], server["site"], server["id"], leases, t)
    seen = set()
    rows = []
    for item in data.names:
        name, ip = host_text(item.name), ip_text(item.ip)
        if name and ip and (ip, name) not in seen:
            seen.add((ip, name))
            rows.append({"ip": ip, "name": name})
    if rows:
        _names(c, server["tenant"], server["site"], server["id"], rows, t)
    if data.lookups or data.watch:
        import dns_lookups

        dns_lookups.take(c, server, data.lookups, data.answers, address)
        dns_lookups.state(c, server["id"], data.watch, t)
    if data.details or data.complete:
        import ipam

        ipam.take_scopes(c, server, data.details, data.scopes, data.complete, t)
    fields = {
        "t": t,
        "conn": connector,
        "a": _printable(data.agent, 32),
        "addr": address,
        "i": server["id"],
    }
    sets = "last_seen=:t,via='connector',connector=:conn,agent=COALESCE(:a,agent),address=COALESCE(NULLIF(:addr,''),address)"
    if data.head or data.scopes or data.problem is not None:
        sets += ",scopes=:sc,problem=:p"
        fields.update(sc=json.dumps(data.scopes[:200]), p=_printable(data.problem, 300))
    for role, on in _roles(data).items():
        sets += f",{role}_role=:{role}"
        fields[role] = t if on else None
    run(c, f"UPDATE dhcp_servers SET {sets} WHERE id=:i", **fields)
    run(
        c,
        """UPDATE dhcp_servers SET
        leases=(SELECT COUNT(*) FROM client_identities WHERE source=:i),
        names=(SELECT COUNT(*) FROM client_dns_names WHERE server=:i) WHERE id=:i""",
        i=server["id"],
    )
    if secrets.randbelow(100) == 0:
        prune(c)
    return {"leases": stored, "names": len(rows)}


def _chunks(items: list, size=500) -> Iterable[list]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


def store(c, tenant, site, source, leases: list[dict], t) -> int:
    """Upsert identities by MAC. Fields a source does not report keep their value."""
    if not leases:
        return 0
    known: dict[str, dict] = {}
    for part in _chunks([x["mac"] for x in leases]):
        params = {f"m{i}": m for i, m in enumerate(part)}
        for r in run(
            c,
            f"""SELECT * FROM client_identities WHERE tenant=:t AND site=:s
            AND mac IN ({",".join(":" + k for k in params)})""",
            t=tenant,
            s=site,
            **params,
        ).mappings():
            known[r["mac"]] = dict(r)
    inserts, updates = [], []
    for lease in {x["mac"]: x for x in leases}.values():
        old = known.get(lease["mac"])
        row = dict(old or {"first_seen": t})
        for key in (
            "ip",
            "hostname",
            "vendor_class",
            "user_class",
            "prl",
            "state",
            "scope",
            "expires",
        ):
            if lease.get(key) is not None:
                row[key] = lease[key]
            row.setdefault(key, None)
        found = fingerprint(
            row["vendor_class"], row["prl"], row["hostname"], lease["mac"]
        )
        row.update(
            tenant=tenant,
            site=site,
            mac=lease["mac"],
            os=found["os"],
            category=found["category"],
            confidence=found["confidence"],
            evidence=json.dumps(found["evidence"]),
            # A relayed packet adds detail; the agent that leases the address
            # stays the source.
            source=old["source"]
            if old and source == "packet" and old.get("source") not in (None, "packet")
            else source,
            last_seen=t,
        )
        (updates if old else inserts).append(row)
    columns = [
        "tenant",
        "site",
        "mac",
        "ip",
        "hostname",
        "vendor_class",
        "user_class",
        "prl",
        "os",
        "category",
        "confidence",
        "evidence",
        "state",
        "scope",
        "expires",
        "source",
        "first_seen",
        "last_seen",
    ]
    from sqlalchemy import text

    if inserts:
        c.execute(
            text(
                f"INSERT INTO client_identities({','.join(columns)}) VALUES({','.join(':' + k for k in columns)})"
            ),
            [{k: r[k] for k in columns} for r in inserts],
        )
    if updates:
        sets = ",".join(
            f"{k}=:{k}"
            for k in columns
            if k not in ("tenant", "site", "mac", "first_seen")
        )
        c.execute(
            text(
                f"UPDATE client_identities SET {sets} WHERE tenant=:tenant AND site=:site AND mac=:mac"
            ),
            [{k: r[k] for k in columns} for r in updates],
        )
    return len(inserts) + len(updates)


def _names(c, tenant, site, server, rows, t) -> int:
    from sqlalchemy import text

    existing = {
        (r.ip, r.name)
        for r in run(
            c,
            "SELECT ip,name FROM client_dns_names WHERE tenant=:t AND site=:s AND server=:v",
            t=tenant,
            s=site,
            v=server,
        )
    }
    old = [dict(r, t=t, v=server) for r in rows if (r["ip"], r["name"]) in existing]
    new = [
        dict(r, tenant=tenant, site=site, v=server, t=t)
        for r in rows
        if (r["ip"], r["name"]) not in existing
    ]
    if old:
        c.execute(
            text(
                "UPDATE client_dns_names SET last_seen=:t WHERE server=:v AND ip=:ip AND name=:name"
            ),
            old,
        )
    if new:
        # Another server at the site may already hold the same name for this IP.
        for row in new:
            run(
                c,
                "DELETE FROM client_dns_names WHERE tenant=:tenant AND site=:site AND ip=:ip AND name=:name",
                **{k: row[k] for k in ("tenant", "site", "ip", "name")},
            )
        c.execute(
            text(
                """INSERT INTO client_dns_names(tenant,site,ip,name,server,last_seen)
                VALUES(:tenant,:site,:ip,:name,:v,:t)"""
            ),
            new,
        )
    return len(rows)


_PACKET = re.compile(
    r"^<\d{1,3}>1 \S+ \S+ stratum-dhcp-packet \S+ \S+ (?:-|\[.*?\]) ?(.*)$", re.DOTALL
)


def split(c, remote, records):
    """Take relayed client DHCP packets out of a connector's syslog batch. Returns
    the rest for the switch syslog store."""
    packets, rest = [], []
    for record in records:
        raw = record.get("raw") if isinstance(record, dict) else None
        match = (
            _PACKET.match(raw)
            if isinstance(raw, str) and "stratum-dhcp-packet" in raw[:120]
            else None
        )
        if not match:
            rest.append(record)
            continue
        try:
            found = packet(base64.b64decode(match[1].strip(), validate=True)[:1500])
        except ValueError:
            found = None
        if found:
            packets.append(found)
    if len(rest) == len(records):
        return records
    if packets:
        import lan_threats  # it reads the identities kept here

        store(c, remote["tenant"], remote["site"], "packet", packets, now())
        lan_threats.heard(c, remote["tenant"], remote["site"], packets)
    return rest


def prune(c):
    t = now()
    run(
        c,
        "DELETE FROM client_dns_names WHERE last_seen<:cut",
        cut=t - NAME_DAYS * 86400,
    )
    run(
        c,
        "DELETE FROM client_identities WHERE last_seen<:cut",
        cut=t - IDENTITY_DAYS * 86400,
    )


# ------------------------------------------------------------------ reads


def _mask(mac):
    return "••:••:••:" + mac[-8:] if mac else None


def identities(user, site=""):
    """DHCP identities for the Clients page: IP, host name, DNS name and device type.

    Viewers get shortened MACs (rows are matched by IP for them)."""
    from tenancy import require_clients

    require_clients(user)
    admin = user["role"] == "admin"
    where, params = _where(user, site, "i")
    with db.engine.connect() as c:
        try:
            rows = (
                run(
                    c,
                    f"""SELECT i.site,i.mac,i.ip,i.hostname,i.os,i.category,i.confidence,i.state,
                i.expires,i.source,i.last_seen FROM client_identities i WHERE {where}
                ORDER BY i.last_seen DESC LIMIT 20000""",
                    **params,
                )
                .mappings()
                .all()
            )
            dns: dict[tuple, str] = {}
            for r in run(
                c,
                f"SELECT n.site,n.ip,n.name FROM client_dns_names n WHERE {where.replace('i.', 'n.')}",
                **params,
            ):
                key = (r.site, r.ip)
                # The shortest name is usually the host's own (not an alias).
                if key not in dns or len(r.name) < len(dns[key]):
                    dns[key] = r.name
            servers = run(
                c,
                f"SELECT COUNT(*) FROM dhcp_servers d WHERE {where.replace('i.', 'd.')} AND d.paired IS NOT NULL",
                **params,
            ).scalar()
        except Exception:  # noqa: BLE001 - before migration 065
            return {"identities": [], "servers": 0, "aliases": []}
        aliases = _aliases(c, where.replace("i.", "a."), params)
    t = now()
    out = []
    for r in rows:
        item = dict(r)
        item["dns"] = dns.get((r["site"], r["ip"])) if r["ip"] else None
        item["active"] = bool(
            (r["state"] or "").lower().startswith("active")
            and (not r["expires"] or r["expires"] > t)
        ) or (r["source"] == "packet" and r["last_seen"] > t - 86400)
        item["randomized"] = randomized(r["mac"])
        if not admin:
            item["mac"] = _mask(r["mac"])
        out.append(item)
    if not admin:
        for a in aliases:
            a["mac"] = _mask(a["mac"])
    return {"identities": out, "servers": servers or 0, "aliases": aliases}


# ------------------------------------------------------------ nicknames
# A nickname is an administrator's own name for a client (like a UniFi client alias),
# kept per site and MAC address. It never replaces what a switch, controller or DHCP
# server reports: the Clients page shows both and matches either in its search.

NICKNAME_MAX = 64


def _aliases(c, where, params) -> list[dict]:
    try:
        return [
            dict(r)
            for r in run(
                c,
                f"SELECT a.site,a.mac,a.name FROM client_aliases a WHERE {where} LIMIT 20000",
                **params,
            ).mappings()
        ]
    except Exception:  # noqa: BLE001 - before migration 076
        if c.in_transaction():
            c.rollback()
        return []


class Nickname(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    mac: str = Field(min_length=1, max_length=64)
    name: str = Field(default="", max_length=200)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = " ".join(str(value or "").split())
        if len(value) > NICKNAME_MAX:
            raise ValueError(f"Keep the nickname to {NICKNAME_MAX} characters")
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("The nickname has characters that cannot be shown")
        return value


def set_nickname(user, data: Nickname) -> dict:
    """Give a client a nickname, or clear it with an empty name. Administrators of the
    client's site only; the client is addressed by its full MAC address."""
    from tenancy import audit, require_admin

    require_admin(user)
    _scope(user, data.site)
    mac = mac_text(data.mac)
    if not mac:
        raise HTTPException(422, "Give the client's full MAC address")
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(404, "Site not found")
        before = run(
            c,
            "SELECT name FROM client_aliases WHERE tenant=:t AND site=:s AND mac=:m",
            t=user["tenant"],
            s=data.site,
            m=mac,
        ).scalar()
        if data.name == (before or ""):
            return {"site": data.site, "mac": mac, "name": data.name or None}
        run(
            c,
            "DELETE FROM client_aliases WHERE tenant=:t AND site=:s AND mac=:m",
            t=user["tenant"],
            s=data.site,
            m=mac,
        )
        if data.name:
            run(
                c,
                """INSERT INTO client_aliases(tenant,site,mac,name,updated,actor)
                VALUES(:t,:s,:m,:n,:u,:a)""",
                t=user["tenant"],
                s=data.site,
                m=mac,
                n=data.name,
                u=now(),
                a=user["name"],
            )
        # The audit names the client by nickname and shortened MAC, never the full address.
        audit(
            c,
            user,
            "set client nickname" if data.name else "clear client nickname",
            f"{data.name or before} ({_mask(mac)})",
            data.site,
        )
    return {"site": data.site, "mac": mac, "name": data.name or None}


def detail(user, site, mac=None, ip=None):
    """Everything Stratum knows about one client, for the Clients drill-down."""
    from tenancy import require_clients

    require_clients(user)
    admin = user["role"] == "admin"
    if not site:
        raise HTTPException(422, "Choose the client's site")
    _scope(user, site)
    mac = mac_text(mac) if mac else None
    if mac and not admin:
        mac = None  # viewers address a client by IP only
    ip = ip_text(ip) if ip else None
    if not mac and not ip:
        raise HTTPException(422, "Give the client's MAC or IP address")
    params = {"t": user["tenant"], "s": site}
    t = now()
    out: dict = {"site": site, "mac": mac if admin else _mask(mac), "ip": ip}
    with db.engine.connect() as c:

        def rows(sql, **kw):
            try:
                return [dict(r) for r in run(c, sql, **params, **kw).mappings()]
            except Exception:  # noqa: BLE001 - a table from a later migration may be missing
                if c.in_transaction():
                    c.rollback()
                return []

        found = rows(
            "SELECT * FROM client_identities WHERE tenant=:t AND site=:s AND "
            + ("mac=:m" if mac else "ip=:ip ORDER BY last_seen DESC LIMIT 1"),
            m=mac,
            ip=ip,
        )
        identity = found[0] if found else None
        if identity:
            ip = ip or identity["ip"]
            mac = mac or (identity["mac"] if admin else None)
            server = rows(
                "SELECT name,address FROM dhcp_servers WHERE tenant=:t AND site=:s AND id=:i",
                i=identity["source"],
            )
            identity["evidence"] = json.loads(identity["evidence"] or "[]")
            identity["server"] = (
                server[0]["name"]
                if server
                else "DHCP packets"
                if identity["source"] == "packet"
                else None
            )
            identity["category_label"] = CATEGORIES.get(identity["category"] or "")
            identity.pop("tenant", None)
            if not admin:
                identity["mac"] = _mask(identity["mac"])
        else:
            guess = fingerprint(mac=mac) if mac else None
            if guess and guess["os"]:
                identity = {
                    **guess,
                    "category_label": CATEGORIES.get(guess["category"]),
                }
        out["identity"] = identity
        out["ip"] = ip
        nick = (
            rows(
                "SELECT name FROM client_aliases WHERE tenant=:t AND site=:s AND mac=:m",
                m=mac,
            )
            if mac
            else []
        )
        out["nickname"] = nick[0]["name"] if nick else None
        out["randomized"] = randomized(mac) if mac else None
        out["dns"] = (
            [
                r["name"]
                for r in rows(
                    "SELECT name FROM client_dns_names WHERE tenant=:t AND site=:s AND ip=:ip ORDER BY name",
                    ip=ip,
                )
            ]
            if ip
            else []
        )
        out["firewall_leases"] = (
            rows(
                """SELECT l.ip,l.hostname,l.first_seen,l.last_seen,l.state,f.name AS firewall
            FROM firewall_leases l LEFT JOIN firewalls f ON f.id=l.firewall
            WHERE l.tenant=:t AND l.site=:s AND l.mac=:m ORDER BY l.last_seen DESC""",
                m=mac,
            )
            if mac
            else []
        )
        since = t - 86400
        since -= since % 600
        if ip:
            totals = rows(
                """SELECT action,SUM(hits) AS hits,SUM(bytes) AS bytes,COUNT(DISTINCT dst) AS destinations
                FROM firewall_flows WHERE tenant=:t AND site=:s AND src=:ip AND bucket>=:since
                GROUP BY action""",
                ip=ip,
                since=since,
            )
            destinations = rows(
                """SELECT dst AS address,dport AS port,proto,action,SUM(hits) AS hits,SUM(bytes) AS bytes
                FROM firewall_flows WHERE tenant=:t AND site=:s AND src=:ip AND bucket>=:since
                GROUP BY dst,dport,proto,action ORDER BY SUM(bytes) DESC,SUM(hits) DESC LIMIT 15""",
                ip=ip,
                since=since,
            )
            names = (
                {
                    r["address"]: r["name"]
                    for r in rows(
                        "SELECT address,name FROM firewall_names WHERE tenant=:t AND site=:s"
                    )
                }
                if destinations
                else {}
            )
            for d in destinations:
                d["name"] = names.get(d["address"])
            lookups = rows(
                """SELECT name,qtype,blocked,SUM(hits) AS hits FROM firewall_dns
                WHERE tenant=:t AND site=:s AND client=:ip AND bucket>=:since
                GROUP BY name,qtype,blocked ORDER BY SUM(hits) DESC LIMIT 15""",
                ip=ip,
                since=since,
            )
            out["traffic"] = {
                "hours": 24,
                "totals": totals,
                "destinations": destinations,
            }
            out["lookups"] = lookups
        else:
            out["traffic"] = {"hours": 24, "totals": [], "destinations": []}
            out["lookups"] = []
        # What the client asked a DNS server with an agent. Personal, so not for viewers.
        if admin:
            import dns_lookups

            out["dns_lookups"] = dns_lookups.of_client(
                c, user["tenant"], site, ip, mac, since
            )
    out["suspicious"] = _suspicious(user, site, mac, ip)
    out["generated"] = t
    return out


def _suspicious(user, site, mac, ip):
    """Open Security › Suspicious clients findings that name this client."""
    if not mac and not ip:
        return []
    try:
        import suspicious

        found = suspicious.evaluate(user, site)["findings"]
    except Exception:  # noqa: BLE001 - the drill-down still opens without it
        return []
    out = []
    for f in found:
        macs = {str(m).lower() for m in f.get("macs") or []}
        ips = set(f.get("ips") or [])
        clients = f.get("clients") or []
        if (
            mac
            and (
                mac in macs
                or any(str(x.get("mac", "")).lower() == mac for x in clients)
            )
        ) or (ip and ip in ips):
            out.append(
                {
                    "id": f.get("id"),
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "expected": bool(f.get("expected")),
                    "where": " · ".join(
                        x for x in (f.get("device_name"), f.get("port")) if x
                    )
                    or None,
                }
            )
    return out[:10]
