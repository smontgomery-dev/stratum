"""One private inference server for Stratum. Sites explicitly opt in.

Central mode owns the destination once set up. A disconnected central server
never revives a legacy organization endpoint. Probes use synthetic input only.
"""

import secrets
import time
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

import db
import lan_provider
from db import now, run, vault
from tenancy import audit, require_admin

TRANSPORT = None  # isolated provider tests only


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str | None = Field(None, max_length=64)


class Server(Input):
    url: str = Field(min_length=1, max_length=300)
    api: Literal["ollama", "openai", "openwebui"]
    model: str = Field("", max_length=200)
    timeout: int = Field(120, ge=10, le=600)
    api_key: SecretStr | None = Field(None, max_length=500)
    ca: str | None = Field(None, max_length=20000)


class Pause(Input):
    paused: bool


def current(c):
    row = run(c, "SELECT * FROM lan_ai WHERE id=1").mappings().first()
    return dict(row) if row else None


def _locked(c):
    # Serialize changes with site opt-ins, including concurrent first saves.
    if c.dialect.name == "postgresql":
        run(c, "SELECT pg_advisory_xact_lock(712349)")
    else:
        run(c, "UPDATE lan_ai SET enabled=enabled WHERE id=1")
    return current(c)


def _check(old, revision):
    if revision != (old["revision"] if old and old["url"] else None):
        raise HTTPException(
            409, "The AI server changed. Reload settings and try again."
        )


def settings(user):
    require_admin(user, platform=True)
    with db.engine.connect() as c:
        row = current(c)
        count = run(c, "SELECT COUNT(*) FROM ai_sites WHERE enabled=1").scalar()
    info = None
    if row and row["url"]:
        info = {
            k: row[k]
            for k in ("api", "url", "model", "timeout", "actor", "updated", "revision")
        }
        info.update(
            enabled=bool(row["enabled"]),
            has_key=bool(row["secret"]),
            has_ca=bool(row["ca"]),
        )
    return {
        "connection": info,
        "active_sites": count if row else 0,
        "legacy_sites": 0 if row else count,
    }


def _candidate(user, data: Server, *, discover=False):
    require_admin(user, platform=True)
    with db.engine.connect() as c:
        old = current(c)
    _check(old, data.revision)
    url = lan_provider.normalize_url(data.url, data.api)
    model = data.model.strip()
    if (not model and not discover) or not model.isprintable():
        raise HTTPException(422, "Enter a model name")
    if model.lower().endswith(("-cloud", ":cloud")):
        raise HTTPException(422, "Choose a local model rather than a cloud model")
    same = bool(old and old["url"] == url and old["api"] == data.api)
    secret = old["secret"] if same else None
    if data.api_key is not None:
        value = data.api_key.get_secret_value().strip()
        if value and (not value.isascii() or not value.isprintable() or " " in value):
            raise HTTPException(422, "Enter a valid API key")
        secret = vault().encrypt(value.encode()).decode() if value else None
    ca = old["ca"] if same else None
    if data.ca is not None:
        ca = data.ca.strip() or None
    if ca:
        if "PRIVATE KEY" in ca:
            raise HTTPException(422, "Use a CA certificate without a private key")
        lan_provider.validate_ca(ca)
    return {
        "url": url,
        "api": data.api,
        "model": model,
        "timeout": data.timeout,
        "secret": secret,
        "ca": ca,
    }


def _request(conn):
    # Keep credentials out of the public settings, queue and audit log.
    key = (
        vault().decrypt(conn["secret"].encode()).decode() if conn.get("secret") else ""
    )
    out = {k: conn[k] for k in ("url", "api", "model", "timeout", "ca")}
    return dict(out, api_key=key)


def probe(user, data: Server, *, discover=False):
    conn = _candidate(user, data, discover=discover)
    start = time.monotonic()
    action = (
        "Stratum Intelligence model discovery"
        if discover
        else "Stratum Intelligence synthetic test"
    )
    ok = False
    result: dict[str, object] = {}
    try:
        candidate = _request(conn)
        if discover:
            candidate["timeout"] = min(12, conn["timeout"])
            result["models"] = lan_provider.models(candidate, transport=TRANSPORT)
        else:
            candidate["timeout"] = min(60, conn["timeout"])
            lan_provider.chat(
                candidate,
                [
                    {
                        "role": "user",
                        "content": "This is a connectivity check. Reply with OK.",
                    }
                ],
                transport=TRANSPORT,
            )
            result["ok"] = True
        ok = True
        return dict(result, elapsed_ms=round(1000 * (time.monotonic() - start)))
    finally:
        with db.engine.begin() as c:
            audit(c, user, action + (" passed" if ok else " failed"), conn["api"])


def _reset_sites(c):
    run(c, "UPDATE ai_sites SET enabled=0, due=NULL, schedule='off', configs=0")


def save(user, data: Server):
    conn = _candidate(user, data)
    with db.engine.begin() as c:
        old = _locked(c)
        _check(old, data.revision)
        if not old or old["url"] != conn["url"] or old["api"] != conn["api"]:
            _reset_sites(c)
        run(c, "DELETE FROM lan_ai WHERE id=1")
        run(
            c,
            """INSERT INTO lan_ai(id,url,api,model,secret,ca,timeout,enabled,revision,updated,actor)
        VALUES(1,:url,:api,:model,:secret,:ca,:timeout,1,:revision,:updated,:actor)""",
            **conn,
            revision=secrets.token_hex(16),
            updated=now(),
            actor=user["name"],
        )
        audit(c, user, "Local AI server saved", conn["api"])
    return settings(user)


def manage(user, data: Input):
    require_admin(user, platform=True)
    with db.engine.begin() as c:
        old = _locked(c)
        _check(old, data.revision)
        if not old or not old["url"]:
            raise HTTPException(409, "Save a local AI server first")
        if isinstance(data, Pause):
            run(
                c,
                """UPDATE lan_ai SET enabled=:e,revision=:rev,updated=:u,actor=:a WHERE id=1""",
                e=int(not data.paused),
                rev=secrets.token_hex(16),
                u=now(),
                a=user["name"],
            )
            action = "paused" if data.paused else "resumed"
        else:
            _reset_sites(c)
            # Keep an empty marker so legacy destinations cannot silently reactivate.
            run(
                c,
                """UPDATE lan_ai SET enabled=0,url='',model='',secret=NULL,ca=NULL,
                revision=:rev,updated=:u,actor=:a WHERE id=1""",
                rev=secrets.token_hex(16),
                u=now(),
                a=user["name"],
            )
            action = "removed"
        audit(c, user, "Local AI server " + action, old["api"])
    return settings(user)


def complete(tenant, site, revision, messages, *, configs=False):
    """Only internal, approved AI workloads call this. Never a generic HTTP proxy."""
    with db.engine.connect() as c:
        conn = current(c)
        policy = run(
            c,
            "SELECT enabled,configs FROM ai_sites WHERE tenant=:t AND site=:s",
            t=tenant,
            s=site,
        ).first()
    if not conn or not conn["enabled"] or conn["revision"] != revision:
        raise HTTPException(
            409, "The local AI server changed or was paused. Request a new report."
        )
    if not policy or not policy.enabled or (configs and not policy.configs):
        raise HTTPException(
            409, "The site's data permissions changed. Request a new report."
        )
    return lan_provider.chat(_request(conn), messages, transport=TRANSPORT)
