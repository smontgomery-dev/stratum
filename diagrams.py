"""Hand corrections to a site's network diagram: where devices sit, links people drew
because LLDP or CDP misses them, and reported links people hid because they are wrong.

The browser draws the diagram from neighbor reports (diagram.js). This keeps only what
an administrator changed, one record per site. Nothing here is sent to a device."""

import json
from typing import Annotated

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy.exc import IntegrityError

import db
from db import now, run

LIMIT = 40000  # diagram units from the origin
Coordinate = Annotated[int, Field(ge=-LIMIT, le=LIMIT)]
CHANGED = "Someone else changed this diagram. Reload it and make your changes again."


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Spot(Strict):
    x: Coordinate
    y: Coordinate


class End(Strict):
    device: str = Field(min_length=1, max_length=80)
    port: str | None = Field(default=None, max_length=120)

    @field_validator("port")
    @classmethod
    def _port(cls, value):
        value = (value or "").strip()
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("The port name has characters that cannot be shown")
        return value or None


class Cable(Strict):
    a: End
    b: End

    @model_validator(mode="after")
    def _two_devices(self):
        if self.a.device == self.b.device:
            raise ValueError("A link needs two different devices")
        return self


class Layout(Strict):
    # Keys are device ids, or "aps:", "clients:" or "vs:" (virtual switches of a
    # virtualization host) and a device id for the tile that belongs to it.
    nodes: dict[Annotated[str, Field(max_length=90)], Spot] = Field(
        default_factory=dict, max_length=4000
    )
    added: list[Cable] = Field(default_factory=list, max_length=500)
    hidden: list[Cable] = Field(default_factory=list, max_length=1000)


class Change(Strict):
    site: str = Field(min_length=1, max_length=80)
    revision: int = Field(ge=0)
    layout: Layout


def _site(c, user, site):
    """404 for a site outside the user's organization or site access."""
    if (user["scope"] and site != user["scope"]) or not run(
        c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site
    ).first():
        raise HTTPException(404, "Site not found")


def _owner(key: str) -> str:
    """The device a drawn tile belongs to."""
    return key.removeprefix("aps:").removeprefix("clients:").removeprefix("vs:")


def _known(c, user, site, layout: dict) -> dict:
    """Leave out devices that were removed or moved to another site."""
    ids = {
        str(r[0])
        for r in run(
            c,
            "SELECT id FROM devices WHERE tenant=:t AND site=:s",
            t=user["tenant"],
            s=site,
        )
    }
    return {
        "nodes": {k: v for k, v in layout["nodes"].items() if _owner(k) in ids},
        **{
            kind: [
                link
                for link in layout[kind]
                if link["a"]["device"] in ids and link["b"]["device"] in ids
            ]
            for kind in ("added", "hidden")
        },
    }


def read(user, site: str) -> dict:
    with db.engine.connect() as c:
        _site(c, user, site)
        row = (
            run(
                c,
                """SELECT revision,layout,updated,actor FROM site_diagrams
                WHERE tenant=:t AND site=:s""",
                t=user["tenant"],
                s=site,
            )
            .mappings()
            .first()
        )
        layout = json.loads(row["layout"]) if row else Layout().model_dump()
        return {
            "site": site,
            "revision": row["revision"] if row else 0,
            "layout": _known(c, user, site, layout),
            "updated": row["updated"] if row else None,
            "actor": row["actor"] if row else None,
        }


def save(user, data: Change) -> dict:
    """Replace the site's corrections. An empty layout returns it to automatic."""
    from tenancy import audit, require_admin

    require_admin(user)
    try:
        with db.engine.begin() as c:
            _site(c, user, data.site)
            layout = _known(c, user, data.site, data.layout.model_dump())
            values = {
                "t": user["tenant"],
                "s": data.site,
                "n": data.revision + 1,
                "l": json.dumps(layout, separators=(",", ":")),
                "u": now(),
                "a": user["name"],
            }
            if data.revision:
                # Two people editing at once: the second save is told, never merged.
                if not run(
                    c,
                    """UPDATE site_diagrams SET revision=:n,layout=:l,updated=:u,actor=:a
                    WHERE tenant=:t AND site=:s AND revision=:r""",
                    r=data.revision,
                    **values,
                ).rowcount:
                    raise HTTPException(409, CHANGED)
            else:
                run(
                    c,
                    """INSERT INTO site_diagrams(tenant,site,revision,layout,updated,actor)
                    VALUES(:t,:s,:n,:l,:u,:a)""",
                    **values,
                )
            empty = not any(layout.values())
            audit(
                c,
                user,
                "reset network diagram" if empty else "edit network diagram",
                data.site
                if empty
                else f"{data.site}: {len(layout['nodes'])} placed, "
                f"{len(layout['added'])} links added, {len(layout['hidden'])} hidden",
                data.site,
            )
    except IntegrityError:
        raise HTTPException(409, CHANGED) from None
    return read(user, data.site)
