"""Which devices this server trusts at a site with a connector.

The server signs in to those devices itself (site_relay.py), so it, and not the
connector, decides whether a device's certificate or SSH host key is the right one.
Most devices are trusted one by one: an administrator confirms the fingerprint and it
is kept with the device. This module holds what applies to a whole site: private
certificate authorities (PEM) and SSH host keys (known_hosts).

Connectors used to keep these as files. The first connector of a site to open its relay
link hands them over, once, also when it has none. After that nothing a connector says
changes them, or a compromised one could vouch for a device of its own.
"""

import ssl

import asyncssh
from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import tenancy
from connector_link import TRUST_LIMIT
from db import now, run


class Trust(BaseModel):
    site: str = Field(min_length=1, max_length=80)
    ca: str = Field(default="", max_length=TRUST_LIMIT)
    hosts: str = Field(default="", max_length=TRUST_LIMIT)


def _authorities(text):
    """How many certificates a PEM text holds. ValueError when it is not one."""
    if not text.strip():
        return 0
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=text)
    except (ssl.SSLError, ValueError, TypeError) as exc:  # TypeError: not only ASCII
        raise ValueError("ca") from exc
    count = context.cert_store_stats()["x509"]
    if not count:
        raise ValueError("ca")
    return count


def _keys(text):
    """How many host keys a known_hosts text holds. ValueError when a line is not one."""
    lines = [
        line
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    try:
        asyncssh.import_known_hosts(text)
        for line in lines:
            parts = line.split()
            at = 2 if parts[0].startswith("@") else 1
            asyncssh.import_public_key(" ".join(parts[at : at + 2]))
    except (ValueError, IndexError, asyncssh.KeyImportError) as exc:
        raise ValueError("hosts") from exc
    return len(lines)


def _put(c, tenant, site, ca, hosts, source, replace):
    then = (
        """DO UPDATE SET ca=excluded.ca,hosts=excluded.hosts,source=excluded.source,
        updated=excluded.updated"""
        if replace
        else "DO NOTHING"
    )
    return run(
        c,
        f"""INSERT INTO site_trust(tenant,site,ca,hosts,source,updated)
        VALUES(:t,:s,:ca,:hosts,:source,:now) ON CONFLICT(tenant,site) {then}""",
        t=tenant,
        s=site,
        ca=ca,
        hosts=hosts,
        source=source,
        now=now(),
    ).rowcount


def held(c, tenant, site) -> dict:
    row = run(
        c,
        "SELECT ca,hosts FROM site_trust WHERE tenant=:t AND site=:s",
        t=tenant,
        s=site,
    ).first()
    return {"ca": row.ca, "hosts": row.hosts} if row else {}


def take_over(uid, files):
    """The trust files of a connector, for a site that has none recorded yet."""
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT name,tenant,site FROM site_connectors WHERE id=:i
            AND revoked IS NULL""",
            i=uid,
        ).first()
        if not row or held(c, row.tenant, row.site):
            return False
        kept, counts = {}, {}
        for key, check in (("ca", _authorities), ("hosts", _keys)):
            text = files.get(key)
            text = text if isinstance(text, str) and len(text) <= TRUST_LIMIT else ""
            try:
                counts[key] = check(text)
            except ValueError:
                text, counts[key] = "", 0
            kept[key] = text
        if not _put(c, row.tenant, row.site, **kept, source="connector", replace=False):
            return False
        if any(counts.values()):
            tenancy.log(
                c,
                "Connector " + row.name,
                "take over device trust",
                f"{counts['ca']} certificate authorities, {counts['hosts']} SSH host keys",
                row.tenant,
                row.site,
            )
        return True


def view(user, site):
    tenancy.require_admin(user, organization=True)
    with db.engine.connect() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=site,
        ).first():
            raise HTTPException(404, "Site unavailable.")
        row = run(
            c,
            """SELECT ca,hosts,source,updated FROM site_trust
            WHERE tenant=:t AND site=:s""",
            t=user["tenant"],
            s=site,
        ).first()
    if not row:
        return {"ca": "", "hosts": "", "source": None, "updated": None}
    return dict(row._mapping)


def save(user, data):
    tenancy.require_admin(user, organization=True)
    try:
        counts = _authorities(data.ca), _keys(data.hosts)
    except ValueError as exc:
        raise HTTPException(
            422,
            "Paste the certificate authorities as PEM, from BEGIN to END CERTIFICATE."
            if str(exc) == "ca"
            else "Paste one SSH host key per line: address, key type, key.",
        ) from None
    with db.engine.begin() as c:
        if not run(
            c,
            "SELECT 1 FROM sites WHERE tenant=:t AND name=:s",
            t=user["tenant"],
            s=data.site,
        ).first():
            raise HTTPException(404, "Site unavailable.")
        _put(
            c,
            user["tenant"],
            data.site,
            data.ca.strip() and data.ca.strip() + "\n",
            data.hosts.strip() and data.hosts.strip() + "\n",
            user["name"],
            True,
        )
        tenancy.audit(
            c,
            user,
            "change device trust",
            f"{counts[0]} certificate authorities, {counts[1]} SSH host keys",
            data.site,
        )
    return {"saved": True}
