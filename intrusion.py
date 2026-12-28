"""Security › Intrusion detection: detection rules on what a firewall sends.

Two things are compared, and either is enough. Neither needs decryption or a setting here:
- The firewall's logs (firewall_logs.py). They name the sites and addresses that clients
  asked for. intrusion_logs.py compares those with the rules that look at nothing else.
- A copy of the traffic. Suricata runs next to a site connector (packet_probe.Engine) and
  compares any mirror that reaches it with all rules. Encrypted connections show the name
  of the site and how they begin. With Security › Decrypted traffic it sees all of it.

This module downloads the free Emerging Threats Open rules at the first start and once a
day, keeps an organization's own rules, hands both to the connectors, stores the matches
and answers the page.

Logs and mirrors are copies, so nothing is blocked here. A serious match can raise an
alert (alerts.py) and recommends the client for quarantine (auto_quarantine.py). A person
decides.

A match arrives as a rule number, a client, a site name, a port and a count. The content
that matched never leaves the site. Everything here is for administrators.

Most of them have never seen a detection rule. A preset per site decides which matches
count, and the page shows findings: what one client did, in plain words, with steps
(intrusion_words.py). All rules always run, so another preset needs no restart and also
applies to what was found before.
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import io
import json
import logging
import re
import secrets
import tarfile
import threading
from typing import Annotated, Literal

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import db
import decrypted
import flow_analysis
import history
import intake
import intrusion_logs
import intrusion_words
import packet_probe
import port_mirror
import threat_feeds
from db import now, run
from talkers import run_many

LOG = logging.getLogger(__name__)
DAY = 86400
SOURCE = "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz"
EVERY = DAY
RETRY = 3600
FIRST = 300  # the same while there are no rules at all
DOWNLOAD = 64 * 1024 * 1024
UNPACKED = 256 * 1024 * 1024
FEWEST = 5000  # fewer rules than this is a broken download, not an update
OWN = (1_000_000, 1_999_999)  # numbers for an organization's own rules
OWN_MOST = 200
MATCHES = 5000  # per site
GAP = 300  # seconds without detection worth telling
ALARM = 900  # and worth an alert
QUIET = DAY  # nothing from the firewall for this long raises the alert too
FLOWING = 900  # seconds without a log line until the page stops saying "now"
AUTO = "Stratum"  # turned on by itself, when a firewall or a connector was there
STEP = 600  # seconds of one row of intrusion_activity
KEPT = 2 * DAY  # and how long they stay
LOST = 0.01  # share of packets the engine may miss before the page says so
MUSCLE = "Give it at least 4 processor cores and 8 GB of memory, then run the line for intrusion detection there again."  # fmt: skip
STALE = 3 * DAY  # rules this old are said
MANY = 5  # clients with an alert of their own per rule; one more alert has the rest
IDS = "sudo STRATUM_IDS=1 sh /opt/stratum-site/install.sh"
SEVERITIES = ("high", "medium", "low")
Severity = Literal["high", "medium", "low"]
PRESETS = intrusion_words.PRESETS
Preset = Literal["clear", "recommended", "all"]
FINDINGS = 200  # on the page
RULES = 12  # and rules of each
SIDS = 100  # marked as normal at once

# Rule files left out: remarks, not detections, and old rules. Ideas for a hunt run, and
# only the preset Everything shows them (intrusion_words.HINTS).
SKIPPED = {"info", "games", "deleted", "retired", "chat", "p2p", "inappropriate", "icmp", "ja3"}  # fmt: skip
# Keywords that run code or touch files on the connector's computer.
REFUSED = re.compile(
    r"[(;]\s*(lua|luajit|luaxform|filestore|dataset|datarep|iprep|replace)\s*[:;]",
    re.IGNORECASE,
)
SID = re.compile(r"\bsid:\s*(\d{1,10})\s*;")
NAME = re.compile(r'\bmsg:\s*"((?:[^"\\]|\\.)*)"\s*;')


# ------------------------------------------------------------------ the shared rules


def chosen(data):
    """The rules worth running, out of the downloaded archive. ValueError if it is odd."""
    rules, total = {}, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for item in archive:
                name = item.name.rpartition("/")[2]
                if not item.isfile() or not name.endswith(".rules"):
                    continue
                total += item.size
                if total > UNPACKED:
                    raise ValueError("The rules are larger than the limit")
                if name.removeprefix("emerging-").removesuffix(".rules") in SKIPPED:
                    continue
                source = archive.extractfile(item)
                text = source.read().decode("utf-8", "replace") if source else ""
                for line in text.splitlines():
                    parts = line.split(None, 2)
                    if len(parts) < 3 or parts[0] != "alert":
                        continue
                    if REFUSED.search(line):
                        continue
                    if number := SID.search(line):
                        rules[int(number[1])] = line.strip()
    except (tarfile.TarError, EOFError, OSError) as problem:
        raise ValueError("The rules could not be unpacked") from problem
    if len(rules) < FEWEST:
        raise ValueError(f"Only {len(rules)} rules arrived")
    return "\n".join(rules[k] for k in sorted(rules)) + "\n", len(rules)


def _download(transport=None):
    with (
        httpx.Client(
            timeout=httpx.Timeout(120.0, connect=10.0),
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": "Stratum detection rules"},
        ) as client,
        client.stream("GET", SOURCE) as response,
    ):
        response.raise_for_status()
        data = bytearray()
        for block in response.iter_bytes():
            data += block
            if len(data) > DOWNLOAD:
                raise ValueError("The download is larger than the limit")
        return bytes(data)


def refresh(transport=None):
    """Download the rules at the first start, and when a day has passed. One server of a
    cluster does it. Returns True when they changed."""
    t = now()
    with db.engine.begin() as c:
        run(c, "INSERT INTO intrusion_rules(id) VALUES(1) ON CONFLICT(id) DO NOTHING")
        mine = run(
            c,
            """UPDATE intrusion_rules SET claimed=:t WHERE id=1
            AND (claimed IS NULL OR claimed<CASE WHEN sha256 IS NULL THEN :first ELSE :retry END)
            AND (checked IS NULL OR checked<:due)""",
            t=t,
            first=t - FIRST,
            retry=t - RETRY,
            due=t - EVERY,
        ).rowcount
    if not mine:
        return False
    try:
        text, count = chosen(_download(transport))
        with db.engine.connect() as c:
            before = run(c, "SELECT count FROM intrusion_rules WHERE id=1").scalar()
        if before and count < before * 0.6:
            raise ValueError(
                f"Only {count:,} rules arrived, and there were {before:,}. Keeping those"
            )
        # Without a time in it, the same rules give the same file.
        packed = gzip.compress(text.encode(), 9, mtime=0)
        if len(packed) > packet_probe.RULES:
            raise ValueError("The rules are larger than the limit")
    except (httpx.HTTPError, ValueError) as problem:
        why = (
            f"HTTP {problem.response.status_code}"
            if isinstance(problem, httpx.HTTPStatusError)
            else str(problem)
            if isinstance(problem, ValueError)
            else type(problem).__name__
        )
        with db.engine.begin() as c:
            run(c, "UPDATE intrusion_rules SET error=:e WHERE id=1", e=why[:200])
        LOG.warning("The detection rules could not be downloaded: %s", why)
        return False
    sha = hashlib.sha256(packed).hexdigest()
    with db.engine.begin() as c:
        run(c, "UPDATE intrusion_rules SET checked=:t,error=NULL WHERE id=1", t=t)
        return bool(
            run(
                c,
                """UPDATE intrusion_rules SET sha256=:s,size=:n,count=:k,body=:b,changed=:t
                WHERE id=1 AND (sha256 IS NULL OR sha256<>:s)""",
                s=sha,
                n=len(packed),
                k=count,
                b=base64.b64encode(packed).decode(),
                t=t,
            ).rowcount
        )


async def worker():
    while True:
        try:
            if threat_feeds.enabled():
                await asyncio.to_thread(refresh)
                await asyncio.to_thread(_prepare)
        except Exception:
            LOG.exception("Downloading the detection rules failed.")
        await asyncio.sleep(30)


def _prepare():
    """Read the rules now, not when the first match or log line arrives."""
    with db.engine.connect() as c:
        _catalog(c)


def file(sha):
    """The packed rules with this checksum, or None (connector_hub.rules_stream)."""
    with db.engine.connect() as c:
        body = run(
            c, "SELECT body FROM intrusion_rules WHERE id=1 AND sha256=:s", s=sha
        ).scalar()
    return base64.b64decode(body) if body else None


_known: dict = {"sha": None, "rules": {}, "index": None}
_mine: dict = {}  # {tenant: (own rules, their index)}
_lock = threading.Lock()


def _catalog(c):
    """{number: (name, (severity, grade, topic))} of the shared rules."""
    sha = run(c, "SELECT sha256 FROM intrusion_rules WHERE id=1").scalar()
    with _lock:
        if sha != _known["sha"]:
            body = run(c, "SELECT body FROM intrusion_rules WHERE id=1").scalar()
            text = gzip.decompress(base64.b64decode(body)).decode() if body else ""
            rules = {}
            for line in text.splitlines():
                number, name = SID.search(line), NAME.search(line)
                if number and name:
                    about = (
                        intrusion_words.severity(line),
                        intrusion_words.grade(line),
                        intrusion_words.topic(line),
                    )
                    rules[int(number[1])] = (_plain(name[1]), about)
            rank = lambda line: rules.get(int(SID.search(line)[1]), ("", (0, 9)))[1][1]  # type: ignore[index]
            index = intrusion_logs.Index(text, rank) if text else None
            _known.update(sha=sha, rules=rules, index=index)
        return _known["rules"]


def _indexes(c, tenant):
    """What intrusion_logs compares log lines with: the shared rules and the own ones."""
    _catalog(c)
    text = _custom(c, tenant)
    held = _mine.get(tenant)
    if held is None or held[0] != text:
        held = _mine[tenant] = (text, intrusion_logs.Index(text, lambda line: 0))
    return [x for x in (_known["index"], held[1]) if x is not None]


def _plain(name):
    return re.sub(r"\\(.)", r"\1", name)[:200]


# ------------------------------------------------------------------ the site's side


def _own(c, tenant):
    return (
        run(
            c,
            """SELECT sid,name,body,severity,enabled,changed,actor FROM intrusion_custom
            WHERE tenant=:t ORDER BY sid""",
            t=tenant,
        )
        .mappings()
        .all()
    )


def _custom(c, tenant):
    return "".join(
        f"{r['body']} sid:{r['sid']}; rev:1;)\n" for r in _own(c, tenant) if r["enabled"]
    )  # fmt: skip


def _begin(c, where):
    """This site's row. A site that nobody turned on or off starts by itself."""
    find = "SELECT * FROM intrusion_sites WHERE tenant=:t AND site=:s"
    row = run(c, find, **where).first()
    if row is None and threat_feeds.enabled():
        run(
            c,
            """INSERT INTO intrusion_sites(tenant,site,enabled,changed,actor)
            VALUES(:t,:s,1,:n,:a) ON CONFLICT(tenant,site) DO NOTHING""",
            n=now(),
            a=AUTO,
            **where,
        )
        row = run(c, find, **where).first()
    return row


def attach(c, where):
    """Have a connector of the site read whatever a mirror sends to it."""
    on = _begin(c, where)
    decrypted.attach(c, where, bool(on and on.enabled and on.mirror))


def _active(c, where, **counts):
    run(
        c,
        """INSERT INTO intrusion_activity(tenant,site,bucket,lines,names,flows,amount)
        VALUES(:t,:s,:b,:lines,:names,:flows,:amount) ON CONFLICT(tenant,site,bucket)
        DO UPDATE SET lines=intrusion_activity.lines+excluded.lines,
        names=intrusion_activity.names+excluded.names,
        flows=intrusion_activity.flows+excluded.flows,
        amount=intrusion_activity.amount+excluded.amount""",
        b=now() // STEP * STEP,
        **{"lines": 0, "names": 0, "flows": 0, "amount": 0, **counts},
        **where,
    )


def logs(c, where, seen):
    """Compare what one report of a firewall's log lines names (firewall_logs.ingest)."""
    on = _begin(c, where)
    if on is None or not on.enabled or not seen.lines:
        return
    named = seen.named()
    run(
        c,
        """UPDATE intrusion_sites SET lines_at=:n,names_at=CASE WHEN :k>0 THEN :n
        ELSE names_at END WHERE tenant=:t AND site=:s""",
        n=now(),
        k=named,
        **where,
    )
    _active(c, where, lines=seen.lines, names=named)
    found = {}
    for index in _indexes(c, where["t"]):
        for match in seen.matches(index):
            found[tuple(match[:4])] = match
    newest = sorted(found.values(), key=lambda m: -m[5])
    store(c, where, newest[: packet_probe.MATCHES])


def counted(c, where, engine, before):
    """Add what the engine looked at since its last report. True when packets came."""
    # It counts from its start, so a smaller number is a new start.
    new = {
        k: engine[k] - before.get(k, 0) if engine[k] >= before.get(k, 0) else engine[k]
        for k in ("packets", "flows", "amount")
    }
    if not new["packets"]:
        return False
    _active(c, where, flows=new["flows"], amount=new["amount"])
    return True


def config(c, tenant, site):
    """What decrypted.config adds for the connector that reads the copy, or None."""
    if not run(
        c,
        """SELECT 1 FROM intrusion_sites WHERE tenant=:t AND site=:s AND enabled=1
        AND mirror=1""",
        t=tenant,
        s=site,
    ).first():
        return None
    row = run(c, "SELECT sha256,size FROM intrusion_rules WHERE id=1").first()
    if row is None or not row.sha256:
        return None  # downloaded within a minute
    return {"sha256": row.sha256, "size": row.size, "custom": _custom(c, tenant)}


# What the engine looked at since it started (packet_probe._taken).
TAKEN = ("packets", "amount", "flows", "web", "tls", "names")


def _engine(raw):
    """What the engine at the site says about itself, or None."""
    if not isinstance(raw, dict) or raw.get("code") not in packet_probe.ENGINE_CODES:
        return None
    out: dict = {"code": raw["code"]}
    out["why"] = raw["why"] if raw.get("why") in packet_probe.ENGINE_WHYS else ""
    for key in (
        "loaded",
        "failed",
        "missed",
        "tries",
        "up",
        "checked",
        "seen",
        "lost",
        "more",
        "memory",
        *TAKEN,
    ):
        value = raw.get(key)
        out[key] = value if type(value) is int and 0 <= value < 2**53 else 0
    sha = raw.get("rules")
    out["rules"] = sha if isinstance(sha, str) and len(sha) == 64 else ""
    problems = raw.get("problems")
    out["problems"] = [
        [p[0], re.sub(r"[^\x20-\x7e]", "", p[1])[:300]]
        for p in (problems if isinstance(problems, list) else [])[:50]
        if isinstance(p, list) and len(p) == 2 and type(p[0]) is int and isinstance(p[1], str)
    ]  # fmt: skip
    return out


def report(c, where, engine):
    """Keep when the engine last worked, and write down each time it did not."""
    on = run(
        c,
        """SELECT worked,why FROM intrusion_sites WHERE tenant=:t AND site=:s
        AND enabled=1""",
        **where,
    ).first()
    if on is None:
        return
    t = now()
    if engine is None or engine["code"] != "running":
        why = "reader" if engine is None else engine["why"] or engine["code"]
        # A failed engine that starts again still failed.
        if why == "starting" and on.why:
            return
        if why != on.why:
            run(
                c,
                "UPDATE intrusion_sites SET why=:w WHERE tenant=:t AND site=:s",
                w=why,
                **where,
            )
        return
    # It may have worked all along while the connector could not say so.
    since = t - engine["up"]
    if on.worked is not None and since - on.worked > GAP:
        run(
            c,
            """INSERT INTO intrusion_gaps(tenant,site,began,ended,why)
            VALUES(:t,:s,:b,:e,:w) ON CONFLICT(tenant,site,began) DO NOTHING""",
            b=on.worked,
            e=since,
            w=on.why or "connector",
            **where,
        )
    run(
        c,
        "UPDATE intrusion_sites SET worked=:n,why=NULL WHERE tenant=:t AND site=:s",
        n=t,
        **where,
    )


def store(c, where, raw, skew=0):
    """Add the matches of one report (decrypted.store checked that it is new)."""
    if not isinstance(raw, list) or len(raw) > packet_probe.MATCHES:
        return
    if not run(
        c,
        "SELECT 1 FROM intrusion_sites WHERE tenant=:t AND site=:s AND enabled=1",
        **where,
    ).first():
        return
    t, kept = now(), {}
    for item in raw:
        if not isinstance(item, list) or len(item) != 6:
            continue
        sid, client, host, port, hits, last = item
        if type(sid) is not int or not 0 < sid < 2**31 or type(port) is not int:
            continue
        if not client or not decrypted._address(client) or not decrypted._host(host):
            continue
        if not 0 <= port < 65536:
            continue
        key = (sid, client, host, port)
        before = kept.get(key, (0, 0))
        kept[key] = (
            before[0] + max(1, decrypted._count(hits)),
            max(before[1], decrypted._count(last)),
        )
    if not kept:
        return
    shared = _catalog(c)
    own = {
        r["sid"]: (r["name"], (r["severity"], 1, f"own:{r['sid']}"))
        for r in _own(c, where["t"])
    }
    rows = []
    for (sid, client, host, port), (hits, last) in sorted(kept.items()):
        about = own.get(sid) if OWN[0] <= sid <= OWN[1] else shared.get(sid)
        if sid == packet_probe.TRIAL:
            about = ("Test page opened: detection works from the firewall to here", ("low", 1, "test"))  # fmt: skip
        if about is None:
            if OWN[0] <= sid <= OWN[1]:
                continue  # deleted while the report was on its way
            about = (f"Rule {sid}", ("low", PRESETS["all"], "other"))
        level, first, topic = about[1]
        if sid in shared:
            level, first, topic = intrusion_words.seen(
                about[1], bool(threat_feeds._public_ip(client))
            )
        rows.append(
            {
                **where,
                "sid": sid,
                "client": client,
                "host": host,
                "port": port,
                "name": about[0],
                "severity": level,
                "grade": first,
                "topic": topic,
                "seen": max(t - decrypted.OLDEST, min(last + skew, t)),
                "hits": hits,
            }
        )
    run_many(
        c,
        """INSERT INTO intrusion_matches(tenant,site,sid,client,host,port,name,severity,grade,topic,first_seen,last_seen,hits)
        VALUES(:t,:s,:sid,:client,:host,:port,:name,:severity,:grade,:topic,:seen,:seen,:hits)
        ON CONFLICT(tenant,site,sid,client,host,port) DO UPDATE SET
        name=excluded.name,severity=excluded.severity,grade=excluded.grade,
        topic=excluded.topic,
        last_seen=CASE WHEN intrusion_matches.last_seen>excluded.last_seen
        THEN intrusion_matches.last_seen ELSE excluded.last_seen END,
        hits=intrusion_matches.hits+excluded.hits""",
        rows,
    )


def prune(c):
    run(c, "DELETE FROM intrusion_activity WHERE bucket<:cut", cut=now() - KEPT)
    run(
        c,
        "DELETE FROM intrusion_gaps WHERE ended<:cut",
        cut=now() - history.seconds("decrypted"),
    )
    run(
        c,
        "DELETE FROM intrusion_matches WHERE last_seen<:cut",
        cut=now() - history.seconds("decrypted"),
    )
    for r in run(
        c,
        """SELECT tenant,site,COUNT(*) AS n FROM intrusion_matches GROUP BY tenant,site
        HAVING COUNT(*)>:n""",
        n=MATCHES,
    ).all():
        # The least serious go first, and of those the oldest.
        over = r.n - MATCHES
        where = {"t": r.tenant, "s": r.site}
        for level in reversed(SEVERITIES):
            if over <= 0:
                break
            until = run(
                c,
                """SELECT last_seen FROM intrusion_matches WHERE tenant=:t AND site=:s
                AND severity=:v ORDER BY last_seen LIMIT 1 OFFSET :n""",
                n=over - 1,
                v=level,
                **where,
            ).scalar()
            over -= run(
                c,
                """DELETE FROM intrusion_matches WHERE tenant=:t AND site=:s
                AND severity=:v AND (:o=0 OR last_seen<=:o)""",
                o=until or 0,
                v=level,
                **where,
            ).rowcount


# ------------------------------------------------------------------ settings


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    enabled: bool
    # Left out: as it was, and recommended for a site that is new.
    preset: Preset | None = None
    # Also compare a copy of the traffic that a mirror sends. Left out: as it was.
    mirror: bool | None = None
    # Also send alerts, the way this site sends its other ones.
    alert: bool = False


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Empty for a new rule.
    sid: int | None = None
    text: str = Field(min_length=10, max_length=4000)
    severity: Severity = "medium"
    enabled: bool = True


class Ignore(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sids: list[Annotated[int, Field(gt=0, lt=2**31)]] = Field(min_length=1, max_length=SIDS)  # fmt: skip
    # Empty for every site, and for every client.
    site: str = Field("", max_length=80)
    client: str = Field("", max_length=64)
    note: str = Field("", max_length=300)


class Handled(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    client: str = Field(min_length=1, max_length=64)
    topic: str = Field(min_length=1, max_length=40)
    # False opens it again.
    handled: bool = True


def save(user, data: Setup):
    from tenancy import audit

    with db.engine.begin() as c:
        where = decrypted._site(c, user, data.site)
        before = run(
            c,
            "SELECT enabled,preset,mirror,actor FROM intrusion_sites WHERE tenant=:t AND site=:s",
            **where,
        ).first()
        preset = PRESETS[data.preset] if data.preset else None
        old = before.preset if before else PRESETS["recommended"]
        copied = bool(before.mirror) if before else True
        if data.mirror is not None and data.mirror != copied:
            word = "compare" if data.mirror else "do not compare"
            audit(
                c, user, f"{word} a copy of the traffic with detection rules",
                data.site, data.site,
            )  # fmt: skip
            copied = data.mirror
        if before and bool(before.enabled) == data.enabled:
            # Only the preset: the engine goes on, and so does what it reported.
            run(
                c,
                """UPDATE intrusion_sites SET preset=:p,
                changed=CASE WHEN actor=:auto THEN :n ELSE changed END,
                actor=CASE WHEN actor=:auto THEN :a ELSE actor END
                WHERE tenant=:t AND site=:s""",
                p=preset or old,
                auto=AUTO,
                n=now(),
                a=user["name"],
                **where,
            )
        else:
            run(
                c,
                """INSERT INTO intrusion_sites(tenant,site,enabled,changed,actor,preset)
                VALUES(:t,:s,:e,:n,:a,:p) ON CONFLICT(tenant,site) DO UPDATE SET
                enabled=excluded.enabled,changed=excluded.changed,actor=excluded.actor,
                preset=excluded.preset,worked=NULL,why=NULL""",
                e=int(data.enabled),
                n=now(),
                a=user["name"],
                p=preset or old,
                **where,
            )
            word = "on" if data.enabled else "off"
            audit(c, user, f"turn {word} intrusion detection", data.site, data.site)
        if preset and preset != old:
            audit(
                c, user, f"use the {data.preset} preset of intrusion detection",
                data.site, data.site,
            )  # fmt: skip
        run(
            c,
            """UPDATE intrusion_sites SET mirror=:m,
            worked=CASE WHEN :m=1 THEN worked END,why=CASE WHEN :m=1 THEN why END
            WHERE tenant=:t AND site=:s""",
            m=int(copied),
            **where,
        )
        attach(c, where)
        ways = _ways(c, user["tenant"], data.site)
    if data.alert and data.enabled and ways["ready"] and not ways["on"]:
        import alerts

        alerts.save(
            user,
            alerts.Rule(site=data.site, kind="intrusion", channels=set(ways["ready"])),
        )
    return {"ok": True}


def _ways(c, tenant, site):
    """Where this site's serious matches go ("on"), and where they could go because its
    other alerts already do ("ready")."""
    on, used = [], set()
    for r in run(
        c, "SELECT kind,channels FROM alert_rules WHERE tenant=:t AND site=:s", t=tenant, s=site
    ):  # fmt: skip
        if r.kind == "intrusion":
            on = json.loads(r.channels)
        else:
            used.update(json.loads(r.channels))
    import alert_channels

    ready = sorted(x for x in used if alert_channels.usable(c, tenant, site, x))
    return {"on": sorted(on), "ready": ready}


def _whole(user):
    """Rules belong to the organization, not to one site."""
    from tenancy import require_admin

    require_admin(user)
    if user["scope"]:
        raise HTTPException(
            403, "Detection rules are for administrators of the whole organization."
        )


def tidy(text):
    """(name, the rule without its number and closing bracket). 422 when it is no rule.
    The engine at the site has the last word and reports what it does not accept."""
    line = re.sub(r"\\\s*\n\s*", " ", text.strip())
    if re.search(r"[^\x20-\x7e]", line):
        raise HTTPException(
            422, "Use one rule, on one line, with plain characters. Write others as |C3 A9|."
        )  # fmt: skip
    if not line.startswith("alert "):
        raise HTTPException(
            422, "A rule starts with alert. This traffic is a copy, so it cannot be blocked."
        )  # fmt: skip
    if not re.fullmatch(r"alert \S+ .+ (->|<>) .+\(.+;\s*\)", line):
        raise HTTPException(
            422, 'A rule looks like: alert http any any -> any any (msg:"Name"; http.uri; content:"/x";)'
        )  # fmt: skip
    if REFUSED.search(line):
        raise HTTPException(
            422, "Rules that run scripts or write files are not accepted."
        )
    name = NAME.search(line)
    if not name or not name[1].strip():
        raise HTTPException(422, 'Give the rule a name: msg:"...";')
    line = re.sub(r"\s*\b(?:sid|rev|gid):\s*\d+\s*;", "", line)
    return _plain(name[1]).strip(), line.removesuffix(")").rstrip()


def save_rule(user, data: Rule):
    from tenancy import audit

    _whole(user)
    name, body = tidy(data.text)
    values = {
        "t": user["tenant"], "name": name, "body": body, "v": data.severity,
        "e": int(data.enabled), "n": now(), "a": user["name"],
    }  # fmt: skip
    with db.engine.begin() as c:
        if data.sid is not None:
            if not run(
                c,
                """UPDATE intrusion_custom SET name=:name,body=:body,severity=:v,enabled=:e,
                changed=:n,actor=:a WHERE sid=:sid AND tenant=:t""",
                sid=data.sid,
                **values,
            ).rowcount:
                raise HTTPException(404, "Rule unavailable")
            audit(c, user, "change detection rule", name)
            return {"sid": data.sid}
        rows = _own(c, user["tenant"])
        if len(rows) >= OWN_MOST:
            raise HTTPException(409, f"At most {OWN_MOST} rules of your own.")
        if sum(len(r["body"]) + 32 for r in rows) + len(body) + 32 > packet_probe.CUSTOM:  # fmt: skip
            raise HTTPException(409, "Your rules are too long together.")
        for _ in range(5):
            sid = 1 + (
                run(c, "SELECT MAX(sid) FROM intrusion_custom").scalar() or OWN[0]
            )
            if sid > OWN[1]:
                raise HTTPException(409, "No rule numbers are left.")
            if run(
                c,
                """INSERT INTO intrusion_custom(sid,tenant,name,body,severity,enabled,changed,actor)
                VALUES(:sid,:t,:name,:body,:v,:e,:n,:a) ON CONFLICT(sid) DO NOTHING""",
                sid=sid,
                **values,
            ).rowcount:
                audit(c, user, "add detection rule", name)
                return {"sid": sid}
    raise HTTPException(409, "Try again.")


def delete_rule(user, sid):
    from tenancy import audit

    _whole(user)
    with db.engine.begin() as c:
        where = {"t": user["tenant"], "sid": sid}
        name = run(
            c, "SELECT name FROM intrusion_custom WHERE tenant=:t AND sid=:sid", **where
        ).scalar()
        if name is None:
            raise HTTPException(404, "Rule unavailable")
        # Its number is used again one day: what it found goes with it.
        for table in ("intrusion_custom", "intrusion_matches", "intrusion_ignored"):
            run(c, f"DELETE FROM {table} WHERE tenant=:t AND sid=:sid", **where)
        audit(c, user, "delete detection rule", name)
    return {"ok": True}


def ignore(user, data: Ignore):
    from tenancy import audit, require_admin, scope

    require_admin(user)
    if not decrypted._address(data.client):
        raise HTTPException(422, "Unknown client")
    with db.engine.begin() as c:
        if data.site:
            decrypted._site(c, user, data.site)
        elif user["scope"]:
            raise HTTPException(403, "Choose your site")
        for sid in dict.fromkeys(data.sids):
            name = run(
                c,
                """SELECT name FROM intrusion_matches WHERE tenant=:tenant AND sid=:sid
                AND (:scope='' OR site=:scope) ORDER BY last_seen DESC LIMIT 1""",
                sid=sid,
                **scope(user),
            ).scalar()
            if name is None:
                raise HTTPException(404, "Rule unavailable")
            run(
                c,
                """INSERT INTO intrusion_ignored(id,tenant,sid,site,client,name,note,created,actor)
                VALUES(:id,:t,:sid,:s,:client,:name,:note,:n,:a)
                ON CONFLICT(tenant,sid,site,client) DO NOTHING""",
                id=secrets.token_hex(12),
                t=user["tenant"],
                sid=sid,
                s=data.site,
                client=data.client,
                name=name,
                note=data.note.strip(),
                n=now(),
                a=user["name"],
            )
            audit(
                c,
                user,
                "ignore detection rule",
                f"{name} · {data.client or 'every client'} · {data.site or 'every site'}",
                data.site,
            )
    return {"ok": True}


def handle(user, data: Handled):
    """An administrator dealt with a finding. It comes back when it happens again."""
    from tenancy import audit

    with db.engine.begin() as c:
        where = decrypted._site(c, user, data.site)
        done = run(
            c,
            """UPDATE intrusion_matches SET handled=CASE WHEN :h=1 THEN last_seen ELSE 0 END
            WHERE tenant=:t AND site=:s AND client=:client AND topic=:topic""",
            h=int(data.handled),
            client=data.client,
            topic=data.topic,
            **where,
        ).rowcount
        if not done:
            raise HTTPException(404, "Finding unavailable")
        audit(
            c,
            user,
            "mark a detection finding as handled" if data.handled else "open a detection finding again",
            f"{data.client} · {data.topic.partition(':')[0]}",
            data.site,
        )  # fmt: skip
    return {"ok": True}


def unignore(user, uid):
    from tenancy import audit, require_admin

    require_admin(user)
    with db.engine.begin() as c:
        row = run(
            c,
            """SELECT name,site FROM intrusion_ignored WHERE id=:i AND tenant=:t
            AND (:scope='' OR site=:scope)""",
            i=uid,
            t=user["tenant"],
            scope=user["scope"] or "",
        ).first()
        if row is None:
            raise HTTPException(404, "Entry unavailable")
        run(c, "DELETE FROM intrusion_ignored WHERE id=:i", i=uid)
        audit(c, user, "stop ignoring detection rule", row.name, row.site)
    return {"ok": True}


def clear(c, where):
    """Security › Decrypted traffic › Delete stored data takes the matches too."""
    for table in ("intrusion_matches", "intrusion_gaps", "intrusion_activity"):
        run(c, f"DELETE FROM {table} WHERE tenant=:t AND site=:s", **where)


# ------------------------------------------------------------------ console

NOT_IGNORED = """NOT EXISTS(SELECT 1 FROM intrusion_ignored i WHERE i.tenant=m.tenant
 AND i.sid=m.sid AND i.site IN ('',m.site) AND i.client IN ('',m.client))"""
OPEN = "m.last_seen>m.handled"
IN_PRESET = """m.grade<=COALESCE((SELECT p.preset FROM intrusion_sites p
 WHERE p.tenant=m.tenant AND p.site=m.site),2)"""
RANK = "CASE m.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END"
# What the page can show: findings, those that somebody dealt with, or also what the
# preset leaves out.
VIEWS = {
    "": f"{NOT_IGNORED} AND {OPEN} AND {IN_PRESET}",
    "handled": f"{NOT_IGNORED} AND NOT {OPEN} AND {IN_PRESET}",
    "all": f"{NOT_IGNORED} AND {OPEN}",
}


FAILED = {
    "memory": "The engine was stopped by the system, most likely because the Stratum Sensor's computer has too little memory. It needs about 1 GB free, and more for a busy network.",
    "rules": "The engine could not read the rules.",
    "silent": "The engine runs, but it did not find the test that Stratum sends it every minute.",
}
FELL = (*FAILED, "ended", "failed")
# Why a time has no detection.
BREAKS = {
    "memory": "the engine ran out of memory",
    "rules": "the engine could not read the rules",
    "silent": "the engine did not find Stratum's test",
    "ended": "the engine stopped",
    "failed": "the engine stopped",
    "absent": "the engine was not installed",
    "starting": "the engine was starting",
    "reader": "the Stratum Sensor could not read the copy",
    "connector": "the Stratum Sensor was not connected",
}


def _logs(on):
    """(state, sentence) about the firewall's logs."""
    at, named = on["lines_at"], on["names_at"]
    if at is None:
        return "none", "No firewall sends its logs to Stratum from this site yet."
    if at < now() - FLOWING:
        return "quiet", "No log line has arrived for a while. Check that the firewall still sends them."  # fmt: skip
    if not named or named < now() - DAY:
        return "partial", "Logs arrive, but none names a website, so only addresses are compared. Turn on DNS and web filter logs on the firewall."  # fmt: skip
    return "running", "The sites and addresses in the logs are compared with the rules."


OPTIONAL = "Optional. With a copy of the traffic, attacks and malware inside connections are found too. Open a terminal on the Stratum Sensor's computer, paste the line below, and press Enter. Then mirror a port of the firewall or switch to that computer."  # fmt: skip


def _copy(on, reader, status):
    """(state, sentence) about the copy of the traffic. Only "running" and "partial"
    mean that it is compared."""
    if not reader["intake"]:
        return "off", intake.OFF
    if not on["mirror"]:
        return "off", "Not used."
    alone = reader["rules_only"]
    if not reader["enabled"]:
        if not reader["connectors"]:
            return "none", "This needs a Stratum Sensor on Linux."
        if any(k["ready"] and not k["wide"] for k in reader["connectors"]):
            return "none", "This needs the current version of the Stratum Sensor."
        return "setup", OPTIONAL
    if alone and reader["state"] == "command":
        return "command" if on["worked"] else "setup", OPTIONAL
    if alone and reader["state"] == "starting":
        return "starting", reader["text"]
    if reader["state"] not in ("reading", "waiting", "silent", "encrypted"):
        words = "" if alone else "Waiting for Decrypted traffic: "
        return "waiting", words + reader["text"]
    engine = status.get("engine")
    if engine is None:
        if now() - max(on["changed"], reader["changed"]) < 180:
            return "starting", "Sending the rules to the Stratum Sensor."
        return "command", "The Stratum Sensor cannot run rules yet. This needs the Stratum Sensor in Docker, with the current install. Open a terminal on the Stratum Sensor's computer, paste the line below, and press Enter."  # fmt: skip
    if engine["code"] == "absent":
        if alone and not on["worked"] and not reader["heard"]:
            return "setup", OPTIONAL
        begin = "A copy of the traffic arrives, but the" if reader["heard"] else "The"
        return "command", f"{begin} detection engine is not installed next to the Stratum Sensor, or its container is stopped. Open a terminal on the Stratum Sensor's computer, paste the line below, and press Enter. After two minutes this page says Running."  # fmt: skip
    if engine["code"] == "failed" or (
        engine["code"] == "starting" and on["why"] in FELL
    ):
        why = FAILED.get(engine["why"] or on["why"], "The engine stopped.")
        return "failed", why + " It is started again by itself."
    if engine["code"] == "starting":
        return "starting", "The engine is reading its rules. This takes up to a minute."
    if reader["state"] not in ("reading", "encrypted"):
        return "quiet", f"The engine is ready with {engine['loaded']:,} rules, but it gets nothing to compare. " + reader["text"]  # fmt: skip
    if engine["seen"] >= 1000 and engine["lost"] > engine["seen"] * LOST:
        share = max(1, round(100 * engine["lost"] / engine["seen"]))
        return "partial", f"The Stratum Sensor's computer is overloaded: {share}% of the packets of the last 10 minutes were not compared. {MUSCLE}"  # fmt: skip
    return "running", f"The traffic is compared with {engine['loaded']:,} rules."


def _state(on, rules, logs, copy, expected):
    """(state, sentence) of a site, out of those of its logs and of its copy. Only
    "running" means that something arrives and all of it is compared. expected: a
    person set something up here, or something arrived before."""
    if not on:
        return "off", "Off. Nothing is compared with rules."
    if not rules or not rules["sha256"]:
        if not threat_feeds.enabled():
            return "failed", "This server may not download rules. Threat intelligence is turned off in its settings (STRATUM_THREAT_INTEL)."  # fmt: skip
        if rules and rules["error"]:
            return "failed", f"The rules could not be downloaded from {httpx.URL(SOURCE).host}: {rules['error']}. Trying again every few minutes."  # fmt: skip
        return "starting", "Downloading the rules. This takes a minute."
    flowing = logs[0] in ("running", "partial")
    if copy[0] in ("failed", "partial") or copy[0] == "command" and on["worked"]:
        return copy[0], copy[1] + (" The firewall's logs are still compared." if flowing and copy[0] != "partial" else "")  # fmt: skip
    if copy[0] == "running":
        return "running", copy[1] + (" So are the firewall's logs." if flowing else "")
    if flowing:
        return "running", logs[1]
    if expected and copy[0] in ("starting", "command", "waiting"):
        return copy
    if logs[0] == "quiet" or copy[0] == "quiet" and on["worked"]:
        return "quiet", logs[1] if logs[0] == "quiet" else copy[1]
    return "setup", "Ready, but nothing arrives from a firewall here yet. Let the firewall send its logs to this site's Stratum Sensor. Nothing else has to be set up."  # fmt: skip


def _notes(status, rules):
    """What is worth knowing although it works."""
    out = []
    if not rules or not rules["sha256"]:
        return out
    t = now()
    if rules["checked"] and rules["checked"] < t - STALE:
        days = (t - rules["checked"]) // DAY
        why = f" ({rules['error']})" if rules["error"] else ""
        out.append(f"The rules are {days} days old. Newer ones could not be downloaded{why}.")  # fmt: skip
    engine = status.get("engine") or {}
    if (
        engine.get("code") == "running"
        and engine.get("rules")
        and engine["rules"] != rules["sha256"]
        and rules["changed"] < t - 1800
    ):
        out.append("The engine could not start with the newest rules and uses the ones before.")  # fmt: skip
    if engine.get("more"):
        out.append(f"{engine['more']:,} matches came too fast to be kept. Ignore or turn off a rule that matches ordinary traffic.")  # fmt: skip
    if engine.get("failed", 0) > max(100, engine.get("loaded", 0) // 10):
        out.append(f"The engine did not accept {engine['failed']:,} rules.")
    return out


def _activity(c, tenant, site):
    """[when, log lines, sites named, connections, bytes] per 10 minutes of the last
    day, without those that had nothing."""
    return [
        [r.bucket, r.lines, r.names, r.flows, r.amount]
        for r in run(
            c,
            """SELECT bucket,lines,names,flows,amount FROM intrusion_activity
            WHERE tenant=:t AND site=:s AND bucket>:cut ORDER BY bucket""",
            t=tenant,
            s=site,
            cut=now() - DAY,
        )
    ]


def _unknown(c, tenant, site):
    """Addresses that send logs from this site and belong to nothing Stratum knows."""
    return (
        run(
            c,
            """SELECT source FROM syslog_senders WHERE tenant=:t AND site=:s
            AND last_seen>=:cut ORDER BY count DESC,source LIMIT 3""",
            t=tenant,
            s=site,
            cut=now() - DAY,
        )
        .scalars()
        .all()
    )


def listing(user, site=""):
    """Sites and their engines, the shared rules, own rules and what is ignored."""
    import alert_channels

    readers = decrypted.readers(user, site)["sites"]
    t = user["tenant"]
    with db.engine.connect() as c:
        rules = (
            run(
                c,
                "SELECT sha256,count,changed,checked,error FROM intrusion_rules WHERE id=1",
            )
            .mappings()
            .first()
        )
        turned = {
            r["site"]: r
            for r in run(
                c, "SELECT * FROM intrusion_sites WHERE tenant=:t AND enabled=1", t=t
            ).mappings()
        }
        reported = {
            r.site: json.loads(r.status or "{}")
            for r in run(
                c, "SELECT site,status FROM decrypted_sites WHERE tenant=:t", t=t
            )
        }
        names = {number: name for name, number in PRESETS.items()}
        sites, refused = [], {}
        for reader in readers:
            name, on = reader["site"], turned.get(reader["site"])
            status = reported.get(name) or {}
            logs = _logs(on) if on else ("off", "")
            copy = _copy(on, reader, status) if on else ("off", "")
            expected = reader["enabled"] and not reader["rules_only"]
            expected = expected or on and (on["worked"] or on["lines_at"] or reader["heard"])  # fmt: skip
            state, text = _state(on, rules, logs, copy, expected)
            engine = (status.get("engine") if on else None) or {}
            activity = _activity(c, t, name) if on else []
            box = next(
                (k for k in reader["connectors"] if k["id"] == reader["connector"]), {}
            )
            cards, about = [], []
            if on and copy[0] in ("running", "partial", "quiet"):
                cards, about = port_mirror.arrives(box.get("cards", []), activity, STEP)
            for sid, why in engine.get("problems") or []:
                refused.setdefault(sid, {"site": name, "why": why})
            sites.append(
                {
                    "site": name,
                    "enabled": bool(on),
                    "state": state,
                    "text": text,
                    "auto": bool(on and on["actor"] == AUTO),
                    "logs": {
                        "state": logs[0],
                        "text": logs[1],
                        "at": on["lines_at"] if on else None,
                        "unknown": _unknown(c, t, name)
                        if on and logs[0] == "none"
                        else [],
                    },
                    "intake": reader["intake"],
                    "copy": {
                        "state": copy[0],
                        "text": copy[1],
                        "at": reader["heard"],
                        "used": bool(reader["intake"] and on and on["mirror"]),
                        "readable": reader["enabled"] and not reader["rules_only"],
                        "command": IDS
                        if copy[0] in ("command", "partial", "setup")
                        else "",
                        "counts": {k: engine.get(k, 0) for k in TAKEN},
                        "rules": engine.get("loaded", 0),
                        "cards": cards,
                        "notes": about,
                    },
                    "activity": activity,
                    "notes": _notes(status, rules) if on else [],
                    "worked": on["worked"] if on else None,
                    "memory": engine.get("memory", 0),
                    "preset": names[on["preset"] if on else PRESETS["recommended"]],
                    "alerts": {
                        k: alert_channels.names(c, user, v)
                        for k, v in _ways(c, t, name).items()
                    },
                    "connector": reader["connector_name"],
                }
            )
        own = [
            {
                "sid": r["sid"],
                "name": r["name"],
                "text": r["body"] + ")",
                "severity": r["severity"],
                "enabled": bool(r["enabled"]),
                "changed": r["changed"],
                "actor": r["actor"],
                "refused": refused.get(r["sid"]) if r["enabled"] else None,
            }
            for r in _own(c, t)
        ]
        ignored = [
            dict(r)
            for r in run(
                c,
                """SELECT id,sid,site,client,name,note,created,actor FROM intrusion_ignored
                WHERE tenant=:t AND (:scope='' OR site IN ('',:scope)) ORDER BY created DESC""",
                t=t,
                scope=user["scope"] or "",
            ).mappings()
        ]
    return {
        "sites": sites,
        "rules": {
            "count": rules["count"] if rules else None,
            # Those that can be compared with logs, once this server has read them.
            "names": _known["index"].count if _known["index"] else None,
            "changed": rules["changed"] if rules else None,
            "checked": rules["checked"] if rules else None,
            "error": rules["error"] if rules else None,
            "allowed": threat_feeds.enabled(),
        },
        "own": own,
        "ignored": ignored,
        "whole": not user["scope"],
        "days": int(history.days("decrypted")),
    }


def matches(user, site="", hours=24, view=""):
    """Findings of the period, worst first: what one client did, in plain words, with
    the rules that matched."""
    from tenancy import require_admin

    require_admin(user)
    if view not in VIEWS:
        raise HTTPException(422, "Unknown view")
    hours = next((s for s in decrypted.SPANS if s >= hours), decrypted.SPANS[-1])
    since = now() - hours * 3600
    where = {"t": user["tenant"], "s": user["scope"] or site or "", "cut": since}
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    cond = "m.tenant=:t AND (:s='' OR m.site=:s) AND m.last_seen>=:cut"
    with db.engine.connect() as c:
        groups = [
            dict(r)
            for r in run(
                c,
                f"""SELECT m.site,m.client,m.topic,MIN({RANK}) AS level,MIN(m.first_seen)
                AS first_seen,MAX(m.last_seen) AS last_seen,SUM(m.hits) AS hits
                FROM intrusion_matches m WHERE {cond} AND {VIEWS[view]}
                GROUP BY m.site,m.client,m.topic""",
                **where,
            ).mappings()
        ]
        groups.sort(
            key=lambda g: (g["level"], -g["last_seen"], g["client"], g["topic"])
        )
        counts = dict.fromkeys(SEVERITIES, 0)
        for g in groups:
            g["severity"] = SEVERITIES[g.pop("level")]
            g["hits"] = int(g["hits"])
            counts[g["severity"]] += 1
        found = {(g["site"], g["client"], g["topic"]): g | {"rules": [], "sids": []} for g in groups[:FINDINGS]}  # fmt: skip
        for r in run(
            c,
            f"""SELECT * FROM (SELECT m.sid,m.site,m.client,m.topic,m.host,m.port,m.name,
            m.severity,m.last_seen,m.hits,ROW_NUMBER() OVER (PARTITION BY m.site,m.client,
            m.topic ORDER BY {RANK},m.last_seen DESC,m.sid,m.host,m.port) AS place
            FROM intrusion_matches m WHERE {cond} AND {VIEWS[view]}) x
            WHERE x.place<=:n ORDER BY x.place""",
            n=RULES,
            **where,
        ).mappings():
            if held := found.get((r["site"], r["client"], r["topic"])):
                held["rules"].append(
                    {k: r[k] for k in ("sid", "name", "host", "port", "severity", "last_seen", "hits")}
                )  # fmt: skip
        for r in run(
            c,
            f"""SELECT DISTINCT m.site,m.client,m.topic,m.sid FROM intrusion_matches m
            WHERE {cond} AND {VIEWS[view]} ORDER BY m.sid""",
            **where,
        ):
            held = found.get((r.site, r.client, r.topic))
            if held and len(held["sids"]) < SIDS:
                held["sids"].append(r.sid)
        ignored, handled, beyond = run(
            c,
            f"""SELECT COALESCE(SUM(CASE WHEN x.wanted=0 THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN x.wanted=1 AND x.fits=1 AND x.waits=0 THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN x.wanted=1 AND x.fits=0 AND x.waits=1 THEN 1 ELSE 0 END),0)
            FROM (SELECT CASE WHEN {NOT_IGNORED} THEN 1 ELSE 0 END AS wanted,
            CASE WHEN {IN_PRESET} THEN 1 ELSE 0 END AS fits,
            CASE WHEN {OPEN} THEN 1 ELSE 0 END AS waits
            FROM intrusion_matches m WHERE {cond}) x""",
            **where,
        ).one()
        names = _names(c, user["tenant"], found.values())
        gaps = _breaks(c, user["tenant"], where["s"], since)
    for f in found.values():
        f["client_name"] = names.get((f["site"], f["client"]), "")
        f["outside"] = bool(threat_feeds._public_ip(f["client"]))
        f |= _told(f, f["rules"], f["client_name"])
    return {
        "hours": hours,
        "view": view,
        "findings": list(found.values()),
        "counts": counts,
        "ignored": ignored,
        "handled": handled,
        "beyond": beyond,
        "gaps": gaps,
    }


def _names(c, tenant, rows):
    """{(site, address): name} of the clients."""
    out = {}
    for place in {r["site"] for r in rows}:
        found = flow_analysis.host_names(
            c, tenant, place, {r["client"] for r in rows if r["site"] == place}
        )
        out |= {(place, ip): name for ip, name in found.items()}
    return out


def _told(finding, rules, name=""):
    return intrusion_words.tell(
        finding["topic"],
        finding["severity"],
        name or finding["client"],
        [r["host"] for r in rules],
        rules[0]["name"] if rules else "",
    )


def serious(c, tenant, site="", since=0):
    """Serious matches that wait for somebody, newest first (alerts, quarantine)."""
    return (
        run(
            c,
            f"""SELECT m.site,m.sid,m.client,m.host,m.name,m.topic,m.severity,m.first_seen,
            m.last_seen,m.hits
            FROM intrusion_matches m WHERE m.tenant=:t AND (:s='' OR m.site=:s)
            AND m.severity='high' AND m.last_seen>=:cut AND {VIEWS[""]}
            ORDER BY m.last_seen DESC,m.sid,m.client,m.host LIMIT 1000""",
            t=tenant,
            s=site,
            cut=since,
        )
        .mappings()
        .all()
    )


def _breaks(c, tenant, site, since):
    """Times without detection: the ones that ended, and one for each that goes on."""
    where = {"t": tenant, "s": site, "cut": since}
    out = [
        {"site": r.site, "began": r.began, "ended": r.ended, "why": r.why}
        for r in run(
            c,
            """SELECT site,began,ended,why FROM intrusion_gaps WHERE tenant=:t
            AND (:s='' OR site=:s) AND ended>=:cut ORDER BY began DESC LIMIT 50""",
            **where,
        )
    ]
    for r in run(
        c,
        """SELECT site,changed,worked,why FROM intrusion_sites WHERE tenant=:t
        AND (:s='' OR site=:s) AND enabled=1 AND (worked IS NOT NULL
        OR lines_at IS NULL AND actor<>:auto) ORDER BY site""",
        auto=AUTO,
        t=tenant,
        s=site,
    ):
        began = r.worked or r.changed
        if began < now() - GAP:
            out.insert(
                0,
                {"site": r.site, "began": began, "ended": None, "why": r.why or "connector"},
            )  # fmt: skip
    return [{**g, "why": BREAKS.get(g["why"], BREAKS["failed"])} for g in out]


def _broken(c, tenant, site):
    """Alert: a site where nothing is compared, or no longer all of it."""
    on = run(
        c,
        """SELECT i.changed,i.actor,i.worked,i.why,i.lines_at,d.heard,d.status
        FROM intrusion_sites i LEFT JOIN decrypted_sites d ON d.tenant=i.tenant
        AND d.site=i.site AND d.enabled=1
        WHERE i.tenant=:t AND i.site=:s AND i.enabled=1""",
        t=tenant,
        s=site,
    ).first()
    if on is None:
        return
    t, why = now(), ""
    # Without Stratum Intake only the logs can stop, and no engine is missed.
    used = intake.on(c, tenant, site)
    engine = json.loads(on.status or "{}").get("engine") or {} if used else {}
    arrived = max(on.heard or 0 if used else 0, on.lines_at or 0)
    if not used and not on.lines_at:
        return
    if on.actor == AUTO and not arrived and not on.worked:
        return  # it started by itself, and no firewall sends anything yet
    if (on.worked or on.changed) < t - ALARM and (on.worked or not on.lines_at):
        why = BREAKS.get(on.why or "connector", BREAKS["failed"])
    elif (arrived or on.changed) < t - QUIET:
        why = "nothing has arrived from the firewall for a day"
    elif engine.get("seen", 0) >= 1000 and engine["lost"] > engine["seen"] * LOST * 5:
        why = "the Stratum Sensor's computer is overloaded and skips packets"
    yield (
        "engine",
        "Intrusion detection",
        bool(why),
        (f" · not working: {why}", " · works again"),
    )


def alerts(c, tenant, site, old=None):
    """key, label, down, words: detection that does not work, and one alert per client
    and what it did, over after a quiet day. A rule that matches many clients is often a
    bad rule: those share one alert. An alert whose matches somebody handled or marked as
    normal is over too (old: the keys of the last look)."""
    yield from _broken(c, tenant, site)
    gone = {
        k for k, down in (old or {}).items() if down and k != "engine" and k[0] != "~"
    }
    clients: dict[int, list] = {}
    for r in serious(c, tenant, site, now() - 7 * DAY):
        held = clients.setdefault(r["sid"], [])
        if all(r["client"] != other["client"] for other in held):
            held.append(r)
    told: dict[tuple, list] = {}
    crowds = []
    for sid, held in clients.items():
        # Oldest first, so that a client keeps its alert when others join.
        held.sort(key=lambda r: (r["first_seen"], r["client"]))
        for r in held[:MANY]:
            told.setdefault((r["topic"], r["client"]), []).append(r)
        if more := held[MANY:]:
            crowds.append((sid, more))
    names = _names(c, tenant, [rows[0] for rows in told.values()])
    recent = now() - DAY
    for (topic, client), rows in told.items():
        rows.sort(key=lambda r: -r["last_seen"])
        words = _told(rows[0], rows, names.get((site, client), ""))
        step = " · " + words["steps"][0] if words["steps"] else ""
        gone.discard(f"{topic}/{client}")
        yield (
            f"{topic}/{client}",
            words["head"],
            rows[0]["last_seen"] >= recent,
            (
                f"{step} More in Security › Intrusion detection.",
                " · not seen for a day",
            ),
        )
    for sid, more in crowds:
        gone.discard(f"{sid}/more")
        yield (
            f"{sid}/more",
            f"{len(more)} more clients match “{more[0]['name']}”",
            any(r["last_seen"] >= recent for r in more),
            (
                " · So many at once is often a rule that is wrong. Look at one of them first.",
                " · not seen for a day",
            ),
        )
    for key in sorted(gone):
        topic, _, client = key.partition("/")
        about = {"topic": topic, "severity": "high", "client": client}
        label = (
            _told(about, [])["head"]
            if topic in intrusion_words.TOPICS
            else f"Detection rule {topic.removeprefix('own:')}: {client}"
        )
        yield key, label, False, ("", " · dealt with")
