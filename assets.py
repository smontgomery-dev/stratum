"""Administration > Lifecycle: when hardware loses vendor support, and which warranty or
support contract covers it.

Dates come from three places and the page always says which:

- ``lifecycle.HARDWARE``: end-of-support dates copied from the vendors' own notices.
- ``hardware_dates``: dates an administrator typed for a model. They win for that model.
- ``device_assets`` and ``support_contracts``: warranties per device, and contracts that
  cover many devices.

A warranty and a contract belong to a serial number. When a device reports another serial
than the one it had when somebody entered them, the hardware was swapped: coverage is
shown as "check" and never as covered until an administrator saves it again.

Days are UTC dates. Nothing here talks to a device or a vendor.
"""

from __future__ import annotations

import csv
import datetime
import io
import re
import secrets
from collections import Counter, defaultdict
from typing import Annotated

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

import db
import lifecycle
import platforms
from db import now, run

SOON = 90  # days before a warranty ends
ROWS = 5000  # rows of one import
EVERY = 3600  # seconds between two looks at the dates by the alert rule
MANY = 3  # the first alerts of a new rule become one summary above this

# Not hardware: a cloud account or console software that only lists other devices.
CONSOLES = frozenset({"meraki", "unifi"})


def today():
    return datetime.datetime.now(datetime.UTC).date()


def _date(value):
    return datetime.date.fromisoformat(value)


def model_key(model):
    """How a model is stored and compared: upper case, single spaces."""
    return " ".join(str(model or "").upper().split())[:120]


def _clean(value, limit=160):
    return " ".join(str(value or "").split())[:limit] or None


def _iso(value):
    """A date from the browser's date field: YYYY-MM-DD, or None when empty."""
    text = str(value or "").strip()
    if not text:
        return None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise ValueError("Give dates as YYYY-MM-DD")
    day = _date(text)
    if not 1990 <= day.year <= 2100:
        raise ValueError("Give a year from 1990 to 2100")
    return text


# ------------------------------------------------------------------ what is sent


class Asset(BaseModel):
    purchased: str | None = None
    warranty_end: str | None = None
    warranty: str = Field(default="", max_length=160)
    note: str = Field(default="", max_length=500)

    _dates = field_validator("purchased", "warranty_end")(_iso)


class ModelDates(BaseModel):
    model: str = Field(min_length=1, max_length=120)
    sale: str | None = None
    security: str | None = None
    support: str | None = None
    source: str = Field(default="", max_length=500)

    _dates = field_validator("sale", "security", "support")(_iso)

    @field_validator("source")
    @classmethod
    def link(cls, value):
        value = value.strip()
        if value and not re.fullmatch(r"https?://[^\s\"'<>]+", value):
            raise ValueError("The source must be a web address (https://…)")
        return value


class Contract(BaseModel):
    id: str = Field(default="", max_length=40)
    name: str = Field(min_length=1, max_length=120)
    vendor: str = Field(default="", max_length=120)
    number: str = Field(default="", max_length=120)
    note: str = Field(default="", max_length=500)
    starts: str | None = None
    ends: str
    renews: bool = False
    notice: int = Field(default=90, ge=1, le=730)
    devices: list[Annotated[str, Field(max_length=64)]] = Field(max_length=ROWS)

    _dates = field_validator("starts", "ends")(_iso)


class Import(BaseModel):
    text: str = Field(max_length=2_000_000)
    order: str = Field(default="", pattern="^(|mdy|dmy)$")
    apply: bool = False


# ------------------------------------------------------------------ reading


WHERE = (
    "d.tenant=:tenant AND (:scope='' OR d.site=:scope) AND (:site='' OR d.site=:site)"
)


def _params(user, site=""):
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return {"tenant": user["tenant"], "scope": user["scope"] or "", "site": site or ""}


def _devices(c, params, uid=""):
    """Devices with their identity. The database cuts it from the snapshot, which can
    hold hundreds of ports."""
    if c.dialect.name == "postgresql":
        fields = """j.model,j.serial,j.release FROM devices d CROSS JOIN LATERAL
            json_to_record(CAST(COALESCE(d.latest,'{}') AS json))
            AS j(model text, serial text, release text)"""
    else:
        fields = ",".join(
            f"CAST(json_extract(d.latest,'$.{k}') AS TEXT) AS {k}"
            for k in ("model", "serial", "release")
        )
        fields += " FROM devices d"
    return [
        dict(r)
        for r in run(
            c,
            f"""SELECT d.id,d.name,d.site,d.platform,{fields}
            WHERE {WHERE} AND (:uid='' OR d.id=:uid) ORDER BY d.site,d.name""",
            uid=uid,
            **params,
        ).mappings()
        if r["platform"] not in CONSOLES
    ]


def _typed_dates(c, tenant):
    return {
        r["model"]: dict(r)
        for r in run(
            c, "SELECT * FROM hardware_dates WHERE tenant=:t", t=tenant
        ).mappings()
    }


def dates_of(model, typed):
    """The dates of a model: what an administrator typed wins over the vendor list."""
    mine = typed.get(model_key(model))
    if mine:
        return {
            "name": model,
            **{k: mine[k] for k in ("sale", "security", "support", "source")},
            "typed": True,
        }
    listed = lifecycle.hardware(model)
    return {**listed, "typed": False} if listed else None


def _left(day, at):
    return (_date(day) - at).days


def ends_state(end, notice, at):
    left = _left(end, at)
    return "ended" if left < 0 else "soon" if left <= notice else "ok"


def contract_state(row, at):
    if row["starts"] and at < _date(row["starts"]):
        return "planned"
    state = ends_state(row["ends"], row["notice"], at)
    # A contract that renews itself has not lapsed, but its new end date is not known.
    return "check" if state == "ended" and row["renews"] else state


def _swapped(entered, reported):
    return bool(entered and reported and entered.upper() != reported.upper())


def _contracts(c, params):
    return [
        dict(r)
        for r in run(
            c,
            "SELECT * FROM support_contracts WHERE tenant=:t ORDER BY ends,name",
            t=params["tenant"],
        ).mappings()
    ]


def _coverage(asset, contracts, at):
    """covered, soon, ended, check or none, for the warranty and contracts together."""
    if not asset["warranty_end"] and not contracts:
        return "none"
    states = [x["check"] and "check" or x["state"] for x in contracts]
    if asset["warranty_end"]:
        states.append("check" if asset["check"] else asset["state"])
    for best, name in (("ok", "covered"), ("soon", "soon"), ("check", "check")):
        if best in states:
            return name
    return "planned" if "planned" in states else "ended"


def _read(c, params, at, uid=""):
    """Every device with its dates, and the contracts."""
    devices = _devices(c, params, uid)
    typed = _typed_dates(c, params["tenant"])
    contracts = _contracts(c, params)
    by_id = {x["id"]: x for x in contracts}
    entered = {
        r["device"]: r
        for r in run(
            c,
            f"SELECT a.* FROM device_assets a JOIN devices d ON d.id=a.device WHERE {WHERE}",
            **params,
        ).mappings()
    }
    members: dict[str, list] = defaultdict(list)
    for r in run(
        c,
        f"SELECT m.* FROM contract_devices m JOIN devices d ON d.id=m.device WHERE {WHERE}",
        **params,
    ).mappings():
        if r["contract"] in by_id:
            members[r["device"]].append(r)
    for x in contracts:
        x["state"] = contract_state(x, at)
        x["renews"] = bool(x["renews"])
    for d in devices:
        d["hardware"] = dates_of(d["model"], typed)
        d["hardware_state"] = lifecycle.hardware_state(d["hardware"], at)
        d["software"] = lifecycle.status(d["platform"], d["release"], at)
        a = entered.get(d["id"])
        end = a["warranty_end"] if a else None
        d["asset"] = {
            "purchased": a["purchased"] if a else None,
            "warranty": a["warranty"] if a else None,
            "warranty_end": end,
            "note": a["note"] if a else None,
            "state": ends_state(end, SOON, at) if end else None,
            "check": bool(end) and _swapped(a["serial"] if a else None, d["serial"]),
            "serial": a["serial"] if a else None,
        }
        d["contracts"] = [
            {
                "id": m["contract"],
                "name": by_id[m["contract"]]["name"],
                "ends": by_id[m["contract"]]["ends"],
                "state": by_id[m["contract"]]["state"],
                "check": _swapped(m["serial"], d["serial"]),
                "serial": m["serial"],
            }
            for m in members[d["id"]]
        ]
        d["coverage"] = _coverage(d["asset"], d["contracts"], at)
        d["attention"] = (
            d["hardware_state"] in ("ended", "security_ended", "ending")
            or (d["software"] or {}).get("state") == "security_ended"
            or d["coverage"] in ("soon", "ended", "check")
        )
    return devices, contracts


def _plural(n, one, many=""):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def milestones(devices, contracts, at):
    """Every date that matters for these devices: contracts, warranties that end on the
    same day, and models that lose support. Used by the page and by the alert rule."""
    out = []
    covers: Counter = Counter()
    warranties: dict[str, list] = defaultdict(list)
    models: dict[tuple, list] = defaultdict(list)
    for d in devices:
        for x in d["contracts"]:
            covers[x["id"]] += 1
        a = d["asset"]
        if a["warranty_end"] and not a["check"]:
            warranties[a["warranty_end"]].append(d)
        h = d["hardware"]
        if h:
            for what in ("security", "support"):
                if h[what] and not (what == "security" and h[what] == h["support"]):
                    models[model_key(d["model"]), what, h[what]].append(d)
    for x in contracts:
        n = covers[x["id"]]
        if n:
            out.append(
                {
                    "kind": "contract",
                    "id": x["id"],
                    "date": x["ends"],
                    "title": x["name"],
                    "devices": n,
                    "renews": x["renews"],
                    "stages": [x["notice"], -1],
                    "words": ("renews itself", "was due to renew")
                    if x["renews"]
                    else ("ends", "ended"),
                }
            )
    for day, found in warranties.items():
        title = (
            found[0]["name"]
            if len(found) == 1
            else _plural(len(found), "device") + " under warranty"
        )
        out.append(
            {
                "kind": "warranty",
                "id": day,
                "date": day,
                "title": title,
                "devices": len(found),
                "device": found[0]["id"] if len(found) == 1 else None,
                "stages": [SOON, -1],
                "words": ("warranty ends", "warranty ended"),
            }
        )
    for (_, what, day), found in models.items():
        said = "security fixes" if what == "security" else "vendor support"
        out.append(
            {
                "kind": what,
                "id": model_key(found[0]["model"]),
                "date": day,
                "title": found[0]["model"],
                "devices": len(found),
                "stages": [lifecycle.ENDING, SOON, -1],
                "words": (f"{said} ends", f"{said} ended")
                if what == "support"
                else (f"{said} end", f"{said} ended"),
            }
        )
    for x in out:
        x["days"] = _left(x["date"], at)
    return sorted(out, key=lambda x: (x["date"], x["kind"], str(x["title"])))


def overview(user, site=""):
    params, at = _params(user, site), today()
    with db.engine.connect() as c:
        devices, contracts = _read(c, params, at)
        sites = [
            r.name
            for r in run(
                c,
                "SELECT name FROM sites WHERE tenant=:tenant AND (:scope='' OR name=:scope) ORDER BY name",
                tenant=params["tenant"],
                scope=params["scope"],
            )
        ]
    admin = user["role"] == "admin"
    counted = Counter(x["id"] for d in devices for x in d["contracts"])
    swapped = Counter(x["id"] for d in devices for x in d["contracts"] if x["check"])
    narrowed = bool(params["scope"] or params["site"])
    shown = []
    for x in contracts:
        # Someone limited to a site sees only the contracts that cover something there.
        if narrowed and not counted[x["id"]]:
            continue
        shown.append(
            {
                **{
                    k: x[k]
                    for k in (
                        "id",
                        "name",
                        "vendor",
                        "note",
                        "starts",
                        "ends",
                        "renews",
                        "notice",
                        "state",
                    )
                },
                "number": x["number"] if admin else None,
                "devices": counted[x["id"]],
                "swapped": swapped[x["id"]],
            }
        )
    groups: dict[str, dict] = {}
    for d in devices:
        key = model_key(d["model"])
        if key:
            g = groups.setdefault(
                key,
                {
                    "model": d["model"],
                    "vendor": platforms.REGISTRY[d["platform"]].vendor
                    if d["platform"] in platforms.REGISTRY
                    else None,
                    "devices": 0,
                    "dates": d["hardware"],
                    "state": d["hardware_state"],
                },
            )
            g["devices"] += 1
    return {
        "today": at.isoformat(),
        "reviewed": lifecycle.HARDWARE_REVIEWED,
        "soon": SOON,
        "ending": lifecycle.ENDING,
        "sites": sites,
        "devices": devices,
        "contracts": shown,
        "models": sorted(groups.values(), key=lambda g: g["model"]),
        "coming": [
            {k: v for k, v in x.items() if k != "stages"}
            for x in milestones(devices, contracts, at)
            if 0 <= x["days"] <= 365
        ],
    }


def one(user, uid):
    """The dates of one device, for its page."""
    with db.engine.connect() as c:
        devices, _ = _read(c, _params(user), today(), uid)
    if not devices:
        raise HTTPException(404, "Device unavailable")
    return devices[0]


# ------------------------------------------------------------------ changes


def _device(c, user, uid):
    found = _devices(c, _params(user), uid)
    if not found:
        raise HTTPException(404, "Device unavailable")
    return found[0]


def _asset(c, uid):
    row = (
        run(
            c,
            "SELECT purchased,warranty,warranty_end,note FROM device_assets WHERE device=:i",
            i=uid,
        )
        .mappings()
        .first()
    )
    return dict(row) if row else {}


def _store(c, user, d, new):
    """Write one device's dates. All empty removes the row."""
    from tenancy import audit, changes

    if new["warranty_end"] and new["warranty_end"] < (new["purchased"] or ""):
        raise HTTPException(422, f"{d['name']}: the warranty ends before purchase")
    old = _asset(c, d["id"])
    run(c, "DELETE FROM device_assets WHERE device=:i", i=d["id"])
    if any(new.values()):
        run(
            c,
            """INSERT INTO device_assets(device,purchased,warranty,warranty_end,note,serial,updated,actor)
            VALUES(:i,:purchased,:warranty,:warranty_end,:note,:serial,:n,:a)""",
            i=d["id"],
            serial=_clean(d["serial"], 80),
            n=now(),
            a=user["name"],
            **new,
        )
    audit(
        c,
        user,
        "save warranty" if any(new.values()) else "clear warranty",
        d["name"],
        d["site"],
        detail=changes(old, new),
    )


def save_device(user, uid, data: Asset):
    from tenancy import require_admin

    require_admin(user)
    with db.engine.begin() as c:
        d = _device(c, user, uid)
        _store(
            c,
            user,
            d,
            {
                "purchased": data.purchased,
                "warranty": _clean(data.warranty),
                "warranty_end": data.warranty_end,
                "note": _clean(data.note, 500),
            },
        )
    return True


def save_model(user, data: ModelDates):
    """Dates for every device of a model in the organization. No dates removes them, and
    the vendor list counts again."""
    from tenancy import audit, changes, require_admin

    require_admin(user, organization=True)
    model = model_key(data.model)
    new = {k: getattr(data, k) for k in ("sale", "security", "support")}
    if not model:
        raise HTTPException(422, "Give the model")
    if any(new.values()) and not (data.support or data.security):
        raise HTTPException(422, "Give the end of support")
    if data.security and data.support and data.security > data.support:
        raise HTTPException(422, "Security fixes cannot end after support")
    with db.engine.begin() as c:
        old = _typed_dates(c, user["tenant"]).get(model, {})
        run(
            c,
            "DELETE FROM hardware_dates WHERE tenant=:t AND model=:m",
            t=user["tenant"],
            m=model,
        )
        if any(new.values()):
            run(
                c,
                """INSERT INTO hardware_dates(tenant,model,sale,security,support,source,updated,actor)
                VALUES(:t,:m,:sale,:security,:support,:source,:n,:a)""",
                t=user["tenant"],
                m=model,
                source=data.source or None,
                n=now(),
                a=user["name"],
                **new,
            )
        audit(
            c,
            user,
            "save model dates" if any(new.values()) else "clear model dates",
            model,
            detail=changes({k: old.get(k) for k in new}, new),
        )
    return True


def _attach(c, contract, devices):
    """Put devices on a contract under the serial they report now."""
    for d in devices:
        run(
            c,
            """INSERT INTO contract_devices(contract,device,serial) VALUES(:x,:d,:s)
            ON CONFLICT(contract,device) DO UPDATE SET serial=:s""",
            x=contract,
            d=d["id"],
            s=_clean(d["serial"], 80),
        )


def save_contract(user, data: Contract):
    from tenancy import audit, changes, require_admin

    require_admin(user, organization=True)
    name = _clean(data.name, 120)
    if not name:
        raise HTTPException(422, "Give the contract a name")
    if not data.ends:
        raise HTTPException(422, "Give the date the contract ends")
    if data.starts and data.ends < data.starts:
        raise HTTPException(422, "The contract ends before it starts")
    fields = {
        "name": name,
        "vendor": _clean(data.vendor, 120),
        "number": _clean(data.number, 120),
        "note": _clean(data.note, 500),
        "starts": data.starts,
        "ends": data.ends,
        "renews": int(data.renews),
        "notice": data.notice,
    }
    with db.engine.begin() as c:
        known = {d["id"]: d for d in _devices(c, _params(user))}
        if set(data.devices) - known.keys():
            raise HTTPException(404, "Device unavailable")
        old = (
            run(
                c,
                "SELECT * FROM support_contracts WHERE id=:i AND tenant=:t",
                i=data.id,
                t=user["tenant"],
            )
            .mappings()
            .first()
        )
        if data.id and not old:
            raise HTTPException(404, "Contract unavailable")
        if run(
            c,
            "SELECT 1 FROM support_contracts WHERE tenant=:t AND name=:n AND id<>:i",
            t=user["tenant"],
            n=name,
            i=data.id,
        ).first():
            raise HTTPException(409, f"There is already a contract named {name}")
        uid = data.id or secrets.token_hex(12)
        sql = (
            """UPDATE support_contracts SET name=:name,vendor=:vendor,number=:number,note=:note,
            starts=:starts,ends=:ends,renews=:renews,notice=:notice,updated=:n,actor=:a WHERE id=:i AND tenant=:t"""
            if old
            else """INSERT INTO support_contracts(id,tenant,name,vendor,number,note,starts,ends,renews,notice,updated,actor)
            VALUES(:i,:t,:name,:vendor,:number,:note,:starts,:ends,:renews,:notice,:n,:a)"""
        )
        run(c, sql, i=uid, t=user["tenant"], n=now(), a=user["name"], **fields)
        before = {
            r.device
            for r in run(
                c, "SELECT device FROM contract_devices WHERE contract=:i", i=uid
            )
        }
        run(c, "DELETE FROM contract_devices WHERE contract=:i", i=uid)
        _attach(c, uid, [known[i] for i in dict.fromkeys(data.devices)])
        audit(
            c,
            user,
            "save support contract",
            name,
            detail=changes(
                {**{k: old[k] for k in fields}, "devices": len(before)} if old else {},
                {**fields, "devices": len(set(data.devices))},
            ),
        )
    return {"id": uid}


def remove_contract(user, uid):
    from tenancy import audit, require_admin

    require_admin(user, organization=True)
    with db.engine.begin() as c:
        name = run(
            c,
            "SELECT name FROM support_contracts WHERE id=:i AND tenant=:t",
            i=uid,
            t=user["tenant"],
        ).scalar()
        if not name:
            raise HTTPException(404, "Contract unavailable")
        run(c, "DELETE FROM contract_devices WHERE contract=:i", i=uid)
        run(c, "DELETE FROM support_contracts WHERE id=:i", i=uid)
        audit(c, user, "remove support contract", name)
    return True


# ------------------------------------------------------------------ CSV import


COLUMNS = {
    "serial": ("serial", "serial number", "serialnumber", "sn"),
    "device": ("device", "name", "device name", "hostname"),
    "purchased": ("purchased", "purchase date", "bought"),
    "warranty_end": (
        "warranty end",
        "warranty ends",
        "warranty end date",
        "warranty expiration",
        "warranty expires",
    ),
    "warranty": ("warranty", "warranty type"),
    "contract": ("contract", "contract name", "contract number", "support contract"),
    "note": ("note", "notes"),
}
_SLASHED = re.compile(r"(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{4})")
_WORDY = ("%d %b %Y", "%d %B %Y", "%b %d %Y", "%B %d %Y")


def _any_date(text, order):
    """A date as spreadsheets write it. Which number is the month is never guessed."""
    text = text.strip()
    if m := _SLASHED.fullmatch(text):
        a, b, year = map(int, m.groups())
        month, day = (a, b) if order == "mdy" else (b, a)
        return _iso(f"{year:04d}-{month:02d}-{day:02d}")
    plain = " ".join(text.replace(",", " ").replace("-", " ").split())
    for form in _WORDY:
        try:
            return _iso(datetime.datetime.strptime(plain, form).date().isoformat())
        except ValueError:
            continue
    return _iso(text)


def _order(values):
    """mdy or dmy when some date in the file proves it, "" when both fit."""
    first = second = False
    for m in filter(None, (_SLASHED.fullmatch(v.strip()) for v in values)):
        first |= int(m[1]) > 12
        second |= int(m[2]) > 12
    if first and second:
        raise HTTPException(
            422, "The file mixes day-first and month-first dates. Use YYYY-MM-DD."
        )
    return "dmy" if first else "mdy" if second else ""


def _table(text):
    text = text.lstrip("\ufeff")
    head = text.split("\n", 1)[0]
    mark = max(",;\t", key=head.count)
    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=mark))
    except csv.Error as exc:
        raise HTTPException(422, "This is not a CSV file") from exc
    if not rows:
        raise HTTPException(422, "The file is empty")
    names = [" ".join(h.lower().replace("_", " ").split()) for h in rows[0]]
    where = {
        key: next((i for i, h in enumerate(names) if h in known), None)
        for key, known in COLUMNS.items()
    }
    if where["serial"] is None and where["device"] is None:
        raise HTTPException(
            422, 'The first row must name the columns, with "Serial" or "Device"'
        )
    if all(where[k] is None for k in COLUMNS if k not in ("serial", "device")):
        raise HTTPException(
            422, 'Nothing to import: add a column such as "Warranty end" or "Contract"'
        )
    body = [(n, r) for n, r in enumerate(rows[1:], 2) if any(x.strip() for x in r)]
    if len(body) > ROWS:
        raise HTTPException(422, f"Import at most {ROWS:,} rows at a time")

    def cell(row, key):
        i = where[key]
        value = row[i].strip() if i is not None and i < len(row) else ""
        # The export puts ' before text a spreadsheet would run as a formula.
        return value[1:] if re.match(r"'[=+\-@]", value) else value

    return [{**{key: cell(r, key) for key in COLUMNS}, "line": n} for n, r in body]


def load(user, data: Import):
    """Read warranties and contract membership from a CSV file. Without ``apply`` it only
    says what would happen. Empty cells leave what is stored alone."""
    from tenancy import audit, require_admin

    require_admin(user)
    rows = _table(data.text)
    dated = [r[k] for r in rows for k in ("purchased", "warranty_end")]
    order = _order(dated)
    if not order and any(_SLASHED.fullmatch(v) for v in dated):
        order = data.order
        if not order:
            return {"ask_order": True, "ready": 0, "problems": [], "applied": False}
    with db.engine.begin() as c:
        by_serial, by_name = defaultdict(list), defaultdict(list)
        for d in _devices(c, _params(user)):
            by_name[d["name"].lower()].append(d)
            if d["serial"]:
                by_serial[d["serial"].upper()].append(d)
        contracts = defaultdict(list)
        for x in _contracts(c, _params(user)):
            contracts[x["name"].lower()].append(x)
            if x["number"] and x["number"].lower() != x["name"].lower():
                contracts[x["number"].lower()].append(x)
        problems, ready, seen = [], [], set()
        for r in rows:
            label = r["serial"] or r["device"]
            try:
                found = (
                    by_serial[r["serial"].upper()]
                    if r["serial"]
                    else by_name[r["device"].lower()]
                )
                if not found:
                    raise ValueError("No device in Stratum matches")
                if len(found) > 1:
                    raise ValueError("Several devices match")
                d = found[0]
                if d["id"] in seen:
                    raise ValueError("This device is in the file twice")
                old = _asset(c, d["id"])
                new = {
                    "purchased": _any_date(r["purchased"], order)
                    or old.get("purchased"),
                    "warranty_end": _any_date(r["warranty_end"], order)
                    or old.get("warranty_end"),
                    "warranty": _clean(r["warranty"]) or old.get("warranty"),
                    "note": _clean(r["note"], 500) or old.get("note"),
                }
                if (new["warranty_end"] or "9") < (new["purchased"] or ""):
                    raise ValueError("The warranty ends before purchase")
                contract = None
                if r["contract"]:
                    if user["scope"]:
                        raise ValueError(
                            "Only organization administrators can change contracts"
                        )
                    match = contracts[r["contract"].lower()]
                    if len(match) != 1:
                        raise ValueError(
                            f"Add the contract {r['contract']} first"
                            if not match
                            else f"Several contracts match {r['contract']}"
                        )
                    contract = match[0]
                typed = any(
                    r[k] for k in ("purchased", "warranty_end", "warranty", "note")
                )
                if not typed and not contract:
                    raise ValueError("The row has no dates and no contract")
                seen.add(d["id"])
                ready.append((d, new if typed else None, contract))
            except ValueError as exc:
                problems.append(
                    {"line": r["line"], "device": label[:80], "why": str(exc)}
                )
        if data.apply:
            joined: Counter = Counter()
            for d, wanted, contract in ready:
                if wanted:
                    _store(c, user, d, wanted)
                if contract:
                    _attach(c, contract["id"], [d])
                    joined[contract["name"]] += 1
            for name, n in joined.items():
                audit(
                    c, user, "add devices to support contract", f"{name}: {n} imported"
                )
    return {
        "ask_order": False,
        "ready": len(ready),
        "warranties": sum(bool(new) for _, new, _ in ready),
        "contracts": sum(bool(x) for *_, x in ready),
        "problems": problems[:200],
        "more_problems": max(0, len(problems) - 200),
        "applied": data.apply,
    }


# ------------------------------------------------------------------ alerts


def alert_text(x):
    said = x["words"][x["days"] < 0]
    many = _plural(x["devices"], "device")
    if x["kind"] == "warranty":
        return f"{x['title'] if x['devices'] == 1 else many} · {said} {x['date']}"
    title = f"Contract {x['title']}" if x["kind"] == "contract" else x["title"]
    return f"{title} · {said} {x['date']} ({many})"


def alerts(c, tenant, site, old):
    """(messages, state) for one site's rule. Every stage of a date is told once: a year,
    90 days and the day after for support, the notice and the day after for a contract.
    What was told is remembered, so a poll without a model does not repeat it."""
    at = today()
    devices, contracts = _read(c, {"tenant": tenant, "scope": "", "site": site}, at)
    # A device that was marked offline is ignored (offline.py). Its dates stay on the page.
    away = set(
        run(
            c,
            "SELECT id FROM devices WHERE tenant=:t AND offline_at IS NOT NULL",
            t=tenant,
        ).scalars()
    )
    devices = [d for d in devices if d["id"] not in away]
    state, messages = dict(old), []
    for x in milestones(devices, contracts, at):
        passed = [s for s in x["stages"] if x["days"] <= s]
        keys = [f"{x['kind']}/{x['id']}/{x['date']}/{s}" for s in passed]
        if keys and keys[-1] not in state:
            messages.append(alert_text(x))
        state.update(dict.fromkeys(keys, True))
    if "started" not in old and len(messages) > MANY:
        n = _plural(len(messages), "lifecycle date")
        first = f"{n} already passed or near: {messages[0]}, and others."
        messages = [f"{first} See Administration › Lifecycle"]
    state["started"] = True
    return messages, state


def reader(c, tenant):
    """model -> dates, for the recommendations."""
    typed = _typed_dates(c, tenant)
    return lambda model: dates_of(model, typed)
