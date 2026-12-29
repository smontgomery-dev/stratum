"""Security › Threat intelligence, "Lookalike domains": names on the internet that imitate
a client's own domain, found in the public certificate records as soon as somebody gets a
certificate for one (ct_names.py). A fake sign-in page needs one, so this often comes before
the first phishing mail.

An administrator enters a client's domains for a site. A name is reported when it

- glyph: looks the same (rn for m, 0 for o, letters of another alphabet),
- inside: holds the whole domain (example.com.sign-in.net),
- bait: joins the client's name with a word that phishing uses (example-login.com),
- typo: is one keystroke away,
- number: is the client's name with a number,
- ending: is the client's name with another ending (example.net),
- word: only holds the client's name somewhere. Kept as background, never an alert.

It says "looks alike", not "is hostile": a name can belong to an honest company, or to the
client. An administrator files each one as ours, harmless or handled, once.

Short names are compared less freely, because every short word is one keystroke away from
others (``_near``). The domains watched for the same organization never count as lookalikes,
nor do the big providers and the best known sites (threat_sources.shared, the guard list).

Nothing is sent anywhere: the names of all new certificates are downloaded and compared here.
"""

import asyncio
import json
import logging
import re
import secrets
import unicodedata
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

import ct_names
import db
import threat_sources
from db import now, run

log = logging.getLogger(__name__)

DAY = 86400
RECENT = 7 * DAY  # an alert is over when no certificate followed for this long
WATCHES = 500  # domains on one server
KEEP = 400 * DAY  # an open name without a new certificate is forgotten after this
ROOM = {"word": 300, "other": 2000}  # names kept per domain
SHOWN = 300
SEVERITY = {
    "glyph": "high",
    "inside": "high",
    "bait": "high",
    "typo": "medium",
    "number": "medium",
    "ending": "medium",
    "word": "low",
}
RANK = {"high": 3, "medium": 2, "low": 1}
STRENGTH = ("glyph", "inside", "bait", "typo", "number", "ending", "word")

# Words that stand beside a company's name in phishing domains.
BAIT = """access account accounts admin adfs alert alerts auth authenticate authentication
bank banking benefits billing careers claim client cloud confirm connect
customer customers docs document documents download employee employees exchange
file files finance gateway global help helpdesk hr id identity invoice invoices
it jobs login logon mail mailbox meet meeting message mfa microsoft my myaccount
net notice notification office office365 o365 okta online onedrive outlook owa
password pay payment payments payroll portal quarantine recovery refund remote review
reset safe secure secured security service services share sharepoint shop sign
signin signon sso staff store support suspended team teams tickets unlock update updates upgrade
user validate validation verification verify voicemail vpn web webmail workspace
zoom""".split()  # noqa: SIM905

# Letters of other alphabets that read as Latin ones.
_LOOKS = str.maketrans(
    "авеёкмнорстухіјѕԁԛԝһӏɡɑıαβεηικνορτυχωѵցոսօքⅼ",
    "abeekmhopctyxijsdqwhlgaiabenikvoptuxwvgnuoql",
)
_DIGITS = str.maketrans("0134578", "oleastb")


@lru_cache(20_000)
def plain(label):
    """A label as a person reads it, still with its hyphens and digits."""
    if label.startswith("xn--"):
        try:
            label = label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError, OverflowError):
            return label
    label = unicodedata.normalize("NFKD", label.lower())
    label = "".join(ch for ch in label if not unicodedata.combining(ch))
    return label.translate(_LOOKS)


_ODD = re.compile(r"[^a-z-]|rn|vv|^xn--")


def looks(label):
    """What is left when characters that look the same are made one."""
    if not _ODD.search(label):
        return label
    return plain(label).translate(_DIGITS).replace("rn", "m").replace("vv", "w")


_BAIT = {looks(w) for w in BAIT}


def _bait(piece):
    """The phishing word in what stands beside the name, or ''."""
    if piece in _BAIT:
        return piece
    for i in range(2, len(piece) - 1):
        if piece[:i] in _BAIT and piece[i:] in _BAIT:
            return piece
    return ""


def _near(word):
    """Words one keystroke away. Fewer for a short word: "acme" is one letter from
    "acne", which is no imitation."""
    n = len(word)
    if n < 5:
        return set()
    out = {word[:i] + word[i + 1 :] for i in range(n)}
    out |= {word[:i] + word[i + 1] + word[i] + word[i + 2 :] for i in range(n - 1)}
    out |= {word[:i] + word[i] + word[i:] for i in range(n)}
    if n >= 7:
        letters = "abcdefghijklmnopqrstuvwxyz"
        out |= {word[:i] + x + word[i + 1 :] for i in range(n) for x in letters}
        out |= {word[:i] + x + word[i:] for i in range(n + 1) for x in letters}
    out.discard(word)
    return out


@lru_cache(100_000)
def registered(host):
    """The part of a name that somebody registered: login.example.co.uk is example.co.uk."""
    parts = host.split(".")
    for i in range(len(parts) - 1, -1, -1):
        name = ".".join(parts[i:])
        if not threat_sources.registry(name):
            return name
    return ""


class Matcher:
    """Compares names with every watched domain. ``watches``: (id, tenant, site, domain),
    the oldest first. A client with example.com and example.net gets one report of a name
    that imitates both: for the domain it imitates best, else for the older one."""

    def __init__(self, watches):
        self.own: dict[str, set] = {}
        self.whole: dict[str, list] = {}
        self.near: dict[str, list] = {}
        self.brands = []
        for uid, tenant, site, domain in watches:
            label = domain.split(".", 1)[0]
            brand = looks(label).replace("-", "")
            w = (uid, tenant, domain, label, brand, domain.replace(".", "-"), site)
            self.brands.append(w)
            self.own.setdefault(domain, set()).add(tenant)
            self.whole.setdefault(brand, []).append(w)
            for word in _near(brand):
                self.near.setdefault(word, []).append(w)
        words = sorted({w[4] for w in self.brands if len(w[4]) >= 4}, key=len)
        self.held = re.compile("|".join(map(re.escape, words)) or r"(?!)")
        domains = {re.escape(x) for w in self.brands for x in (w[2], w[5])}
        self.full = re.compile(
            r"(?:^|[.-])(?:" + "|".join(sorted(domains)) + r")(?=[.-])"
            if domains
            else r"(?!)"
        )
        self._label = lru_cache(100_000)(self._judge)
        self._under = lru_cache(100_000)(self._beside)

    def check(self, host):
        """[(watch id, registered name, kind, word)] for one name of a certificate."""
        host = host.lower().removeprefix("*.").strip(".")
        name = registered(host)
        if not name or len(host) > 253:
            return []
        best = {}
        for w, kind, word in self._label(name.split(".", 1)[0], name):
            best[w] = (kind, word)
        # Without the public ending: example.com.ua is example with another ending.
        front = host[: -len(name.partition(".")[2])]
        if self.full.search(front):
            for w in self.brands:
                for whole in (w[2], w[5]):
                    if re.search(rf"(?:^|[.-]){re.escape(whole)}(?=[.-])", front):
                        self._keep(best, w, "inside", w[2])
        for part in host[: -len(name) - 1].split(".") if host != name else ():
            for w, kind, word in self._under(part):
                self._keep(best, w, kind, word)
        if not best or threat_sources.shared(name):
            return []
        mine = self.own.get(name, ())
        order = {w: i for i, w in enumerate(self.brands)} if len(best) > 1 else {}
        out: dict = {}
        for w in sorted(best, key=lambda w: (STRENGTH.index(best[w][0]), order.get(w))):
            if w[1] not in mine:
                out.setdefault((w[1], w[6], w[4]), (w[0], name, *best[w]))
        return list(out.values())

    @staticmethod
    def _keep(best, w, kind, word):
        if w not in best or STRENGTH.index(kind) < STRENGTH.index(best[w][0]):
            best[w] = (kind, word)

    def _judge(self, label, name):
        """Compares the registered label: [(watch, kind, word)]."""
        out: dict = {}
        same = looks(label)
        compact = same.replace("-", "")
        for w in self.whole.get(compact, ()):
            if label == w[3]:
                if name != w[2]:
                    self._keep(out, w, "ending", name.split(".", 1)[1])
            elif label.replace("-", "") == w[3].replace("-", ""):
                self._keep(out, w, "typo", "hyphen")
            else:
                self._keep(out, w, "glyph", plain(label))
        for w in self.near.get(compact, ()):
            self._keep(out, w, "typo", plain(label))
        # Without the numbers around it: example-2026, example24.
        read = plain(label) if label.startswith("xn--") else label
        core = "-".join(t for t in read.split("-") if not t.isdigit())
        core = core.strip("0123456789-")
        if core and core != read:
            for w in self.whole.get(looks(core).replace("-", ""), ()):
                self._keep(out, w, "number", label)
        for w, kind, word in self._joined(core or read):
            self._keep(out, w, kind, word)
        return [(w, *x) for w, x in out.items()]

    def _joined(self, label):
        """The client's name together with something else in one label."""
        same = looks(label)
        tokens = [t for t in same.split("-") if t]
        rest_bait = {t: b for t in tokens if (b := _bait(t))}
        compact = "".join(tokens)
        found = []
        if len(tokens) > 1:
            for i, token in enumerate(tokens):
                others = [rest_bait[t] for j, t in enumerate(tokens) if j != i and t in rest_bait]  # fmt: skip
                for w in self.whole.get(token, ()):
                    found.append((w, "bait" if others else "word", (others or [token])[0]))  # fmt: skip
                if others:
                    found += [(w, "bait", others[0]) for w in self.near.get(token, ())]
        if self.held.search(compact):
            for w in self.brands:
                brand = w[4]
                if len(brand) < 4 or compact == brand or brand not in compact:
                    continue
                before, _, after = compact.partition(brand)
                sides = [x for x in (before, after) if x]
                baits = [_bait(x) for x in sides]
                if all(baits):
                    found.append((w, "bait", " ".join(baits)))
                elif len(brand) >= 7:
                    found.append((w, "word", brand))
        return found

    def _beside(self, part):
        """A label in front of somebody's domain: example-login.somewhere.net. The bare
        name there is how honest hosting and web services name a customer."""
        out = [(w, "word", w[3]) for w in self.whole.get(looks(part).replace("-", ""), ())]  # fmt: skip
        return out + [x for x in self._joined(part) if x[1] == "bait"]


class Take:
    """Collects what one round finds (ct_names.read)."""

    def __init__(self, matcher):
        self.matcher = matcher
        self.found: dict[tuple, dict] = {}

    def __call__(self, stamp, hosts):
        for host in hosts:
            for watch, name, kind, word in self.matcher.check(host):
                x = self.found.setdefault(
                    (watch, name),
                    {"kind": kind, "word": word, "hosts": [], "first": stamp, "last": stamp},
                )  # fmt: skip
                host = host.lower()[:253]
                if STRENGTH.index(kind) < STRENGTH.index(x["kind"]):
                    x.update(kind=kind, word=word)
                    # What gave it away comes first.
                    x["hosts"] = [host, *(h for h in x["hosts"] if h != host)][:5]
                if host not in x["hosts"] and len(x["hosts"]) < 5:
                    x["hosts"].append(host)
                x["first"], x["last"] = min(x["first"], stamp), max(x["last"], stamp)

    def save(self, c):
        """Writes and forgets. Runs in the transaction of the reader."""
        found, self.found = self.found, {}
        room: dict[tuple, int] = {}
        for (watch, name), x in found.items():
            old = run(
                c,
                "SELECT kind,hosts,first_seen,last_seen,state FROM lookalike_found WHERE watch=:w AND name=:n",
                w=watch,
                n=name,
            ).first()
            if old:
                hosts = json.loads(old.hosts)
                more = [h for h in x["hosts"] if h not in hosts]
                stronger = STRENGTH.index(x["kind"]) < STRENGTH.index(old.kind)
                kind = x["kind"] if stronger else old.kind
                worse = RANK[SEVERITY[kind]] > RANK[SEVERITY[old.kind]]
                run(
                    c,
                    """UPDATE lookalike_found SET last_seen=:l,first_seen=:f,hosts=:h,kind=:k,
                    severity=:s,word=CASE WHEN :b=1 THEN :x ELSE word END,
                    state=CASE WHEN :r=1 THEN 'open' ELSE state END WHERE watch=:w AND name=:n""",
                    l=max(old.last_seen, x["last"]),
                    f=min(old.first_seen, x["first"]),
                    h=json.dumps((more + hosts if stronger else hosts + more)[:5]),
                    k=kind,
                    s=SEVERITY[kind],
                    b=int(stronger),
                    x=x["word"][:80],
                    # Looked at when it was less serious. Ours and harmless stay.
                    r=int(worse and old.state == "handled"),
                    w=watch,
                    n=name,
                )
                continue
            group = "word" if x["kind"] == "word" else "other"
            if (watch, group) not in room:
                held = run(
                    c,
                    f"""SELECT COUNT(*) FROM lookalike_found WHERE watch=:w
                    AND kind{"=" if group == "word" else "<>"}'word'""",
                    w=watch,
                ).scalar()
                room[watch, group] = ROOM[group] - held
            if room[watch, group] <= 0 or self._famous(c, name):
                continue
            # The domain may have been removed while the logs were read.
            room[watch, group] -= run(
                c,
                """INSERT INTO lookalike_found(watch,name,kind,severity,word,hosts,first_seen,last_seen)
                SELECT id,:n,:k,:s,:x,:h,:f,:l FROM lookalike_watch WHERE id=:w""",
                w=watch,
                n=name,
                k=x["kind"],
                s=SEVERITY[x["kind"]],
                x=x["word"][:80],
                h=json.dumps(x["hosts"]),
                f=x["first"],
                l=x["last"],
            ).rowcount

    @staticmethod
    def _famous(c, name):
        return run(
            c,
            "SELECT 1 FROM threat_indicators WHERE kind=:k AND value=:v",
            k=threat_sources.GOOD,
            v=name,
        ).first()


_kept: dict = {"key": None, "matcher": None}


def run_due(transport=None):
    if not ct_names.enabled():
        return False
    with db.engine.connect() as c:
        key = tuple(
            tuple(r)
            for r in run(
                c,
                "SELECT id,tenant,site,domain FROM lookalike_watch ORDER BY created,LENGTH(domain),domain",
            )
        )
    if not key:
        ct_names.stop()
        return False
    if _kept["key"] != key:
        _kept.update(key=key, matcher=Matcher(key))
    done = ct_names.read(Take(_kept["matcher"]), transport)
    with db.engine.begin() as c:
        run(
            c,
            "DELETE FROM lookalike_found WHERE last_seen<:t AND state IN ('open','handled')",
            t=now() - KEEP,
        )
    return done


async def worker():
    while True:
        try:
            await asyncio.to_thread(run_due)
        except Exception:
            log.exception("The certificate logs could not be read.")
        await asyncio.sleep(60)


# ------------------------------------------------------------------ alerts


def _why(kind, word):
    return {
        "glyph": "Reads the same",
        "inside": "Holds the whole domain",
        "bait": f"Joins the name with “{word}”",
        "typo": "One keystroke away",
        "number": "The name with a number",
        "ending": f"The same name with the ending .{word}",
        "word": "Only holds the name",
    }[kind]


def _telling(name, hosts, kind, domain):
    """The name to show: the registered one, or the longer one that gave it away."""
    if kind not in ("inside", "bait") or not hosts:
        return name
    held = looks(name.split(".", 1)[0]).replace("-", "")
    if looks(domain.split(".", 1)[0]).replace("-", "") in held:
        return name
    return hosts[0].removeprefix("*.").removeprefix("www.")


def alerts(c, tenant, site, old=None):
    """key, label, down, words: one alert per serious lookalike, over when somebody filed
    it or no certificate followed for a week."""
    gone = {k for k, down in (old or {}).items() if down and k[0] != "~"}
    for r in run(
        c,
        """SELECT f.name,f.kind,f.word,f.hosts,f.state,f.last_seen,w.domain FROM lookalike_found f
        JOIN lookalike_watch w ON w.id=f.watch WHERE w.tenant=:t AND w.site=:s
        AND f.severity='high' AND f.last_seen>=:x ORDER BY f.last_seen DESC,f.name LIMIT :n""",
        t=tenant,
        s=site,
        x=now() - RECENT,
        n=SHOWN,
    ):
        key = f"{r.domain}|{r.name}"
        gone.discard(key)
        yield (
            key,
            f"{_telling(r.name, json.loads(r.hosts), r.kind, r.domain)} imitates {r.domain}",
            r.state == "open",
            (
                f" · {_why(r.kind, r.word)}. Somebody got a certificate for it, which a fake sign-in page needs. More in Security › Threat intelligence.",
                " · dealt with",
            ),
        )
    for key in gone:
        domain, _, name = key.partition("|")
        yield key, f"{name} imitates {domain}", False, ("", " · no new certificate for a week")  # fmt: skip


# ------------------------------------------------------------------ the page


def _reader(user, site):
    from tenancy import require_admin

    require_admin(user)
    if user["scope"] and site and site != user["scope"]:
        raise HTTPException(403, "Site unavailable")
    return user["scope"] or site


def _open(c, tenant, site):
    return run(
        c,
        """SELECT w.site,w.domain,w.id AS watch,f.name,f.severity FROM lookalike_found f
        JOIN lookalike_watch w ON w.id=f.watch WHERE w.tenant=:t AND (:s='' OR w.site=:s)
        AND f.state='open' AND f.severity<>'low' ORDER BY f.last_seen DESC,f.name LIMIT 500""",
        t=tenant,
        s=site,
    )


def summary(user, site=""):
    """For the marks in the Security menu."""
    site = _reader(user, site)
    with db.engine.connect() as c:
        watched = run(
            c,
            "SELECT COUNT(*) FROM lookalike_watch WHERE tenant=:t AND (:s='' OR site=:s)",
            t=user["tenant"],
            s=site,
        ).scalar()
        rows = _open(c, user["tenant"], site)
        return {"watched": watched, "alerts": [dict(r._mapping) for r in rows]}


def listing(user, site=""):
    from decoys import _ways

    site, tenant = _reader(user, site), user["tenant"]
    where = {"t": tenant, "s": site}
    with db.engine.connect() as c:
        sites = {
            r.name: {
                "site": r.name,
                "domains": [],
                "found": [],
                "alerts": _ways(c, tenant, r.name, "lookalike"),
            }
            for r in run(
                c,
                "SELECT name FROM sites WHERE tenant=:t AND (:s='' OR name=:s) ORDER BY name",
                **where,
            )
        }
        counts: dict[str, dict] = {}
        for r in run(
            c,
            """SELECT f.watch,f.state,f.severity,COUNT(*) AS n FROM lookalike_found f
            JOIN lookalike_watch w ON w.id=f.watch WHERE w.tenant=:t AND (:s='' OR w.site=:s)
            GROUP BY f.watch,f.state,f.severity""",
            **where,
        ):
            group = "weak" if r.severity == "low" and r.state == "open" else r.state
            mine = counts.setdefault(r.watch, {})
            mine[group] = mine.get(group, 0) + r.n
        for r in run(
            c,
            """SELECT id,site,domain,created,actor FROM lookalike_watch
            WHERE tenant=:t AND (:s='' OR site=:s) ORDER BY domain""",
            **where,
        ):
            sites[r.site]["domains"].append(
                {
                    "id": r.id,
                    "domain": r.domain,
                    "created": r.created,
                    "actor": r.actor,
                    "counts": counts.get(r.id, {}),
                }
            )
            for f in run(
                c,
                """SELECT * FROM lookalike_found WHERE watch=:w ORDER BY
                CASE state WHEN 'open' THEN 0 ELSE 1 END,
                CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
                last_seen DESC,name LIMIT :n""",
                w=r.id,
                n=SHOWN,
            ):
                sites[r.site]["found"].append(
                    {
                        "watch": r.id,
                        "domain": r.domain,
                        "name": f.name,
                        "telling": _telling(
                            f.name, json.loads(f.hosts), f.kind, r.domain
                        ),
                        "readable": readable(f.name),
                        "severity": f.severity,
                        "why": _why(f.kind, f.word),
                        "hosts": json.loads(f.hosts),
                        "first": f.first_seen,
                        "last": f.last_seen,
                        "state": f.state,
                        "actor": f.actor,
                        "decided": f.decided,
                    }
                )
        return {"sites": list(sites.values()), "reading": ct_names.progress(c)}


def readable(name):
    """A name in another alphabet as a browser may show it, else ''."""
    if "xn--" not in name:
        return ""
    out = []
    for part in name.split("."):
        try:
            out.append(part[4:].encode().decode("punycode") if part.startswith("xn--") else part)  # fmt: skip
        except (UnicodeError, ValueError, OverflowError):
            return ""
    text = ".".join(out)
    # No characters that turn the text around or hide in it.
    return text if text.isprintable() else ""


def _domain(value):
    text = value.strip().lower().rstrip(".")
    text = text.removeprefix("https://").removeprefix("http://").split("/", 1)[0]
    text = text.rsplit("@", 1)[-1].removeprefix("www.")
    if not text.isascii():
        try:
            text = text.encode("idna").decode()
        except UnicodeError:
            raise HTTPException(422, f"{value} is not a domain name.") from None
    if not threat_sources._DOMAIN.match(text) or threat_sources.registry(text):
        raise HTTPException(422, f"{value} is not a domain name, such as example.com.")
    if threat_sources.shared(text):
        raise HTTPException(
            422,
            f"{text} belongs to a big provider. Enter the client's own domain.",
        )
    name = registered(text)
    if len(looks(name.split(".", 1)[0]).replace("-", "")) < 3:
        raise HTTPException(
            422, f"{name} is too short to compare: half the internet looks like it."
        )
    return name


class Add(BaseModel):
    model_config = ConfigDict(extra="forbid")
    site: str = Field(min_length=1, max_length=80)
    domains: list[Annotated[str, Field(min_length=1, max_length=260)]] = Field(
        min_length=1, max_length=50
    )
    # Also send alerts, the way this site sends its other ones.
    alert: bool = False


class Remove(BaseModel):
    model_config = ConfigDict(extra="forbid")
    watch: str = Field(pattern=r"^[0-9a-f]{24}$")


class Decision(Remove):
    name: str = Field(min_length=3, max_length=253)
    state: Literal["open", "handled", "harmless", "ours"]


def _site(c, user, site):
    from tenancy import require_admin

    require_admin(user)
    if (user["scope"] and site != user["scope"]) or not run(
        c, "SELECT 1 FROM sites WHERE tenant=:t AND name=:s", t=user["tenant"], s=site
    ).first():
        raise HTTPException(404, "Site unavailable")


def _watch(c, user, uid):
    from tenancy import require_admin

    require_admin(user)
    row = run(
        c,
        """SELECT id,site,domain FROM lookalike_watch WHERE id=:i AND tenant=:tenant
        AND (:scope='' OR site=:scope)""",
        i=uid,
        tenant=user["tenant"],
        scope=user["scope"],
    ).first()
    if row is None:
        raise HTTPException(404, "This domain is not watched any more.")
    return row


def add(user, data: Add):
    import alerts as alerting
    from decoys import _ways
    from tenancy import audit

    with db.engine.begin() as c:
        _site(c, user, data.site)
        domains = sorted({_domain(d) for d in data.domains})
        held = run(c, "SELECT COUNT(*) FROM lookalike_watch").scalar()
        if held + len(domains) > WATCHES:
            raise HTTPException(409, f"This server watches {WATCHES} domains at most.")
        for domain in domains:
            run(
                c,
                """INSERT INTO lookalike_watch(id,tenant,site,domain,created,actor)
                VALUES(:i,:t,:s,:d,:n,:a) ON CONFLICT(tenant,site,domain) DO NOTHING""",
                i=secrets.token_hex(12),
                t=user["tenant"],
                s=data.site,
                d=domain,
                n=now(),
                a=user["name"],
            )
            # It was reported as a lookalike of another domain until now.
            run(
                c,
                """DELETE FROM lookalike_found WHERE name=:d AND watch IN
                (SELECT id FROM lookalike_watch WHERE tenant=:t)""",
                d=domain,
                t=user["tenant"],
            )
        audit(c, user, "watch for lookalike domains", ", ".join(domains), data.site)
        ways = _ways(c, user["tenant"], data.site, "lookalike")
    if data.alert and ways["ready"] and not ways["on"]:
        alerting.save(
            user,
            alerting.Rule(site=data.site, kind="lookalike", channels=set(ways["ready"])),
        )  # fmt: skip
    return {"ok": True, "domains": domains}


def remove(user, data: Remove):
    from tenancy import audit

    with db.engine.begin() as c:
        row = _watch(c, user, data.watch)
        run(c, "DELETE FROM lookalike_found WHERE watch=:i", i=row.id)
        run(c, "DELETE FROM lookalike_watch WHERE id=:i", i=row.id)
        audit(c, user, "stop watching for lookalike domains", row.domain, row.site)
    return {"ok": True}


def decide(user, data: Decision):
    from tenancy import audit

    with db.engine.begin() as c:
        row = _watch(c, user, data.watch)
        if not run(
            c,
            "UPDATE lookalike_found SET state=:s,actor=:a,decided=:n WHERE watch=:i AND name=:d",
            s=data.state,
            a=user["name"],
            n=now(),
            i=row.id,
            d=data.name,
        ).rowcount:
            raise HTTPException(404, "This name is not on the list any more.")
        audit(
            c,
            user,
            {
                "open": "reopen lookalike domain",
                "handled": "mark lookalike domain handled",
                "harmless": "mark lookalike domain harmless",
                "ours": "mark lookalike domain as own",
            }[data.state],
            data.name,
            row.site,
            {"imitates": row.domain},
        )
    return {"ok": True}
