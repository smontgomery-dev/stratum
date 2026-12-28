"""The LAN address each site connector reports, so Switch setup aims syslog and SNMP at it.

Switches send logs and traps to the connector on the site network. The hub never receives
them and opens no port for them. The address comes from the connector, never from a form.
"""

import ipaddress
from types import ModuleType

import connector_log
from db import run
from tenancy import ranges

syslog_intake: ModuleType | None
try:
    # SNMPv3 credentials are stored and delivered by the syslog intake (claude/syslog-logging).
    import syslog_intake
except ImportError:  # pragma: no cover - until that branch is merged
    syslog_intake = None


def record(c, remote, message):
    """Keep the connector's reported address only when it sits inside the site's networks."""
    lan = message.get("lan")
    address = None
    if isinstance(lan, str) and len(lan) <= 15:
        try:
            ip = ipaddress.IPv4Address(lan)
            if any(ip in n for n in ranges(remote.get("networks") or "")):
                address = str(ip)
        except ValueError:
            pass
    if "lan_address" in remote and remote["lan_address"] == address:
        return
    run(
        c,
        "UPDATE site_connectors SET lan_address=:a WHERE id=:i",
        a=address,
        i=remote["id"],
    )
    if remote.get("lan_address") and address:
        words = f"Its address changed from {remote['lan_address']} to {address}"
        connector_log.note(c, remote["id"], "address", words)


def collectors(c, tenant, site):
    """LAN addresses reported by the site's connectors, preferred connector first."""
    return [
        r.lan_address
        for r in run(
            c,
            """SELECT lan_address FROM site_connectors WHERE tenant=:t AND site=:s
            AND revoked IS NULL AND session_id IS NOT NULL AND lan_address IS NOT NULL
            ORDER BY priority,last_seen DESC,id""",
            t=tenant,
            s=site,
        )
    ]


def snmp(c, tenant, site):
    """The site's SNMPv3 credential, created on first use, or None before the intake exists."""
    if syslog_intake is None:
        return None
    return syslog_intake.ensure_snmp(c, tenant, site)
