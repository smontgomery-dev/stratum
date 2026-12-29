"""Lookalike domains: what counts as an imitation, reading the certificate logs from a
simulated log, what an administrator does with a find, and the alert. The names are made up."""

import gzip
import json

import httpx
import pytest

import alerts
import ct_names
import db
import lookalikes as lk
import threat_feeds
import threat_sources
from test_app import login

HOUR = 3600


def kinds(domain, *names, near="other.example"):
    matcher = lk.Matcher([("w", "t", "s", domain), ("x", "t", "s", near)])
    out = {}
    for name in names:
        out[name] = next((k for w, _, k, _ in matcher.check(name) if w == "w"), None)
    return out


def test_what_counts_as_an_imitation():
    assert kinds(
        "northwind.com",
        "northvvind.com",
        "n0rthwind.net",
        "xn--nrthwind-nbh.com",  # a Cyrillic o
        "xn--nrthwind-login-vzl.com",
        "xn--nrthwind-n4a.com",  # an o with dots
        "northwind.com.verify.net",
        "www.northwind-com.somewhere.org",
        "northwind-login.com",
        "loginnorthwind.com",
        "nortwind-login.com",
        "northwind-login.somewhere.org",
        "northwind-login.pages.dev",
        "nortwind.com",
        "north-wind.com",
        "northwind2026.com",
        "northwind.net",
        "*.northwind.co.uk",
        "www.northwind.com.ua",
        "northwindtraders.com",
        "autodiscover.northwind.hosting.example",
    ) == {
        "northvvind.com": "glyph",
        "n0rthwind.net": "glyph",
        "xn--nrthwind-nbh.com": "glyph",
        "xn--nrthwind-login-vzl.com": "bait",
        "xn--nrthwind-n4a.com": "glyph",
        "northwind.com.verify.net": "inside",
        "www.northwind-com.somewhere.org": "inside",
        "northwind-login.com": "bait",
        "loginnorthwind.com": "bait",
        "nortwind-login.com": "bait",
        "northwind-login.somewhere.org": "bait",
        "northwind-login.pages.dev": "bait",
        "nortwind.com": "typo",
        "north-wind.com": "typo",
        "northwind2026.com": "number",
        "northwind.net": "ending",
        "*.northwind.co.uk": "ending",
        "www.northwind.com.ua": "ending",
        "northwindtraders.com": "word",
        "autodiscover.northwind.hosting.example": "word",
    }


def test_what_does_not():
    assert not any(
        kinds(
            "northwind.com",
            "northwind.com",
            "vpn.northwind.com",
            "*.mail.northwind.com",
            "southwind.com",
            "com",
            "",
            "example.org",
        ).values()
    )
    # A short name is a letter away from ordinary words.
    assert not any(kinds("acme.com", "acne.com", "came.com", "pacmen.com").values())
    assert kinds("acme.com", "acme-login.com") == {"acme-login.com": "bait"}
    # The client's other domain, and a provider everybody uses.
    assert kinds("northwind.com", "northwind.net", near="northwind.net") == {"northwind.net": None}  # fmt: skip
    assert not lk.Matcher([("w", "t", "s", "northwind.com")]).check("northwind.sharepoint.com")  # fmt: skip
    # Another organization's own domain does count: the two do not know of each other.
    # Two domains of one client at one site: one report, for the one it imitates best.
    pair = lk.Matcher(
        [("a", "t", "s", "northwind.com"), ("b", "t", "s", "northwind.org")]
    )
    assert pair.check("northwind.io") == [("a", "northwind.io", "ending", "io")]
    assert [x[0] for x in pair.check("northwind.org.verify.net")] == ["b"]
    two = lk.Matcher(
        [("a", "t", "s", "northwind.com"), ("b", "u", "s", "northwind.net")]
    )
    assert {w for w, *_ in two.check("www.northwind.net")} == {"a"}


# ------------------------------------------------------------------ a simulated log


class Logs:
    """Chrome's list and three logs: one with names, one without, one that fails."""

    def __init__(self):
        self.entries = {"good": [["old.example"]] * 600, "plain": [["x.example"]] * 600}
        self.asked = []
        self.fail = set()
        self.broken = None

    def list(self):
        def log(name, start="2020-01-01", end="2099-01-01"):
            return {
                "description": name.title(),
                "monitoring_url": f"https://{name}.example/",
                "state": {"usable": {}},
                "temporal_interval": {
                    "start_inclusive": start + "T00:00:00Z",
                    "end_exclusive": end + "T00:00:00Z",
                },
            }

        return {
            "operators": [
                {
                    "name": "Somebody",
                    "logs": [],
                    "tiled_logs": [
                        log("good"),
                        log("plain"),
                        log("past", end="2021-01-01"),
                        {"description": "broken"},
                    ],
                }
            ]
        }

    def __call__(self, request):
        host, path = request.url.host.split(".")[0], request.url.path
        self.asked.append(f"{host}{path}")
        assert request.headers["user-agent"] == "Stratum"
        if "log_list" in path:
            return httpx.Response(200, json=self.list())
        if host in self.fail:
            return httpx.Response(429)
        entries = self.entries[host]
        if path == "/checkpoint":
            return httpx.Response(200, text=f"{host}.example\n{len(entries)}\nhash\n")
        if path == self.broken:
            return httpx.Response(500)
        if host == "plain":
            return httpx.Response(404)
        part = path.removeprefix("/tile/names/")
        number, _, width = part.partition(".p/")
        first = int(number.replace("x", "").replace("/", "")) * 256
        lines = entries[first : first + int(width or 256)]
        assert len(lines) == int(width or 256), "asked for a file that is not there"
        body = "\n".join(
            json.dumps({"Timestamp": db.now() * 1000, "DNS": n}) if n else "{broken"
            for n in lines
        )
        return httpx.Response(
            200,
            content=gzip.compress(body.encode()),
            headers={"content-encoding": "gzip"},
        )


@pytest.fixture
def logs(client):
    login(client)
    client.post("/sites", json={"name": "local"})
    return Logs()


def due(logs):
    return lk.run_due(httpx.MockTransport(logs))


def page(client, site="local"):
    r = client.get("/lookalikes", params={"site": site})
    assert r.status_code == 200, r.text
    return r.json()


def watch(client, *domains, **more):
    r = client.post("/lookalikes/watch", json={"site": "local", "domains": domains, **more})  # fmt: skip
    assert r.status_code == 200, r.text
    return r.json()["domains"]


def test_paths_of_the_files():
    assert [ct_names.path(n) for n in (0, 67, 1234067)] == ["000", "067", "x001/x234/067"]  # fmt: skip


def test_from_a_certificate_to_the_page(client, logs):
    assert not due(logs) and not logs.asked  # nothing is read while nobody watches
    assert watch(client, "https://www.Northwind.com/", "northwind.org") == ["northwind.com", "northwind.org"]  # fmt: skip
    assert due(logs)
    # Reading starts at the end of each log: what was there before is not read.
    assert not any("tile" in a and "names/001" not in a for a in logs.asked)
    d = page(client)
    assert d["sites"][0]["found"] == []
    assert [x["name"] for x in d["reading"]["logs"]] == ["Good"]
    assert d["reading"]["other"] == 1

    logs.entries["good"] = logs.entries["good"] + [
        ["northwind-login.com", "www.northwind-login.com"],
        ["northwind.com", "www.northwind.com"],
        None,  # a line that cannot be read
        ["northwind.net"],
        ["northwind.org"],
        ["northwindtraders.com"],
        ["mail.northwind.com.verify.net"],
    ]
    logs.asked.clear()
    with db.engine.begin() as c:  # the unfinished file is read after a while
        s = ct_names.state(c)
        s["logs"]["https://good.example/"]["read"] = 0
        threat_feeds._put(c, ct_names.STATE, s)
    assert due(logs)
    assert "good/tile/names/002.p/95" in logs.asked
    assert not any(a.startswith("plain") for a in logs.asked)
    found = {f["telling"]: f for f in page(client)["sites"][0]["found"]}
    assert {n: (f["severity"], f["domain"]) for n, f in found.items()} == {
        "northwind-login.com": ("high", "northwind.com"),
        "mail.northwind.com.verify.net": ("high", "northwind.com"),
        "northwind.net": ("medium", "northwind.com"),
        "northwindtraders.com": ("low", "northwind.com"),
    }
    assert found["northwind-login.com"]["hosts"] == ["northwind-login.com", "www.northwind-login.com"]  # fmt: skip
    assert page(client)["reading"]["certificates"] == 6

    # Nothing is read twice, and the rest of a file only once.
    before = len(logs.entries["good"])
    logs.entries["good"] = logs.entries["good"] + [["a.example"]] * 300
    assert due(logs)
    with db.engine.connect() as c:
        position = ct_names.state(c)["logs"]["https://good.example/"]["position"]
    assert before < position == len(logs.entries["good"]) // 256 * 256
    assert page(client)["reading"]["certificates"] == 6 + position - before


def test_failures_and_long_stops(client, logs, monkeypatch):
    watch(client, "northwind.com")
    due(logs)
    logs.fail.add("good")
    due(logs)
    (log,) = page(client)["reading"]["logs"]
    assert log["error"] is None  # not for one failure
    monkeypatch.setattr(ct_names, "LATE", -1)
    (log,) = page(client)["reading"]["logs"]
    assert log["error"] == "It asked Stratum to read more slowly."
    logs.fail.clear()
    monkeypatch.setattr(ct_names, "BEHIND", 1000)
    logs.entries["good"] = [["northwind-vpn.com"]] * 5000
    due(logs)
    (log,) = page(client)["reading"]["logs"]
    assert log["error"] is None and log["missed"] == 5000 - 1000 - 600
    # One worker at a time.
    assert ct_names._claim("another")
    assert not due(logs)
    with pytest.raises(ct_names.Lost), db.engine.begin() as c:
        ct_names._save(c, "mine", {})


def test_a_file_that_fails_keeps_what_came_before(client, logs):
    watch(client, "northwind.com")
    due(logs)
    logs.entries["good"] = [["northwind-vpn.com"]] * 1500 + [["northwind-pay.com"]] * 548  # fmt: skip
    logs.broken = "/tile/names/005"
    due(logs)
    assert [f["name"] for f in page(client)["sites"][0]["found"]] == ["northwind-vpn.com"]  # fmt: skip
    logs.broken = None
    due(logs)
    assert len(page(client)["sites"][0]["found"]) == 2
    (log,) = page(client)["reading"]["logs"]
    assert log["behind"] == 0 and page(client)["reading"]["certificates"] == 2048 - 600


def test_no_log_can_be_reached(client, logs):
    watch(client, "northwind.com")
    logs.fail |= {"good", "plain"}
    due(logs)
    r = page(client)["reading"]
    assert r["logs"] == [] and r["unreached"] == 2


def test_off(client, logs, monkeypatch):
    watch(client, "northwind.com")
    monkeypatch.setenv("STRATUM_CT", "0")
    assert not due(logs) and not logs.asked
    assert page(client)["reading"]["enabled"] is False


# ------------------------------------------------------------------ what people do


def find(*names, at=None):
    """Certificates for these names, as the reader hands them over."""
    with db.engine.begin() as c:
        rows = db.run(
            c,
            "SELECT id,tenant,site,domain FROM lookalike_watch ORDER BY created,domain",
        ).all()
        take = lk.Take(lk.Matcher([tuple(r) for r in rows]))
        take(at or db.now(), names)
        take.save(c)


def test_filing_a_name(client, logs):
    watch(client, "northwind.com")
    find("northwind.net", "northwind-login.com", "northwindtraders.com")
    s = client.get("/lookalikes/summary").json()
    assert s["watched"] == 1
    assert {a["name"] for a in s["alerts"]} == {"northwind.net", "northwind-login.com"}
    (uid,) = {a["watch"] for a in s["alerts"]}

    def decide(name, state, code=200):
        r = client.post("/lookalikes/decide", json={"watch": uid, "name": name, "state": state})  # fmt: skip
        assert r.status_code == code, r.text

    decide("northwind.net", "harmless")
    decide("northwind-login.com", "handled")
    decide("nobody.example", "ours", 404)
    decide("northwind.net", "nonsense", 422)
    assert client.get("/lookalikes/summary").json()["alerts"] == []
    # A renewed certificate does not bring them back, something worse does.
    find("northwind.net", "northwind-login.com")
    assert client.get("/lookalikes/summary").json()["alerts"] == []
    decide("northwindtraders.com", "handled")
    find("northwind-login.northwindtraders.com")
    (a,) = client.get("/lookalikes/summary").json()["alerts"]
    assert (a["name"], a["severity"]) == ("northwindtraders.com", "high")

    # The client owns that one: it is watched itself, and no imitation any more.
    watch(client, "northwindtraders.com")
    assert client.get("/lookalikes/summary").json()["alerts"] == []
    find("northwindtraders.com")
    assert client.get("/lookalikes/summary").json()["alerts"] == []
    assert client.post("/lookalikes/remove", json={"watch": uid}).status_code == 200
    assert client.post("/lookalikes/remove", json={"watch": uid}).status_code == 404
    assert [x["domain"] for x in page(client)["sites"][0]["domains"]] == ["northwindtraders.com"]  # fmt: skip


@pytest.mark.parametrize("value", ["com", "co.uk", "10.0.0.1", "a b", "microsoft.com", "ab.com", "x" * 80 + ".com"])  # fmt: skip
def test_domains_that_cannot_be_watched(client, logs, value):
    r = client.post("/lookalikes/watch", json={"site": "local", "domains": [value]})
    assert r.status_code == 422, r.text


def test_who_may(client, logs):
    r = client.post("/lookalikes/watch", json={"site": "nowhere", "domains": ["northwind.com"]})  # fmt: skip
    assert r.status_code == 404
    watch(client, "northwind.com")
    find("northwind-login.com")
    uid = page(client)["sites"][0]["domains"][0]["id"]
    stranger = {"tenant": "other", "scope": "", "role": "admin", "name": "x"}
    elsewhere = {"tenant": "default", "scope": "branch", "role": "admin", "name": "x"}
    for user in (stranger, elsewhere):
        assert lk.summary(user)["alerts"] == []
        with pytest.raises(lk.HTTPException):
            lk.remove(user, lk.Remove(watch=uid))
    with pytest.raises(lk.HTTPException):
        lk.listing({"tenant": "default", "scope": "", "role": "viewer", "name": "x", "monitor_only": False})  # fmt: skip


def test_limits(client, logs, monkeypatch):
    watch(client, "northwind.com")
    monkeypatch.setitem(lk.ROOM, "word", 2)
    find(*(f"northwind{x}land.com" for x in ("green", "blue", "red", "grey")), "northwind.net")  # fmt: skip
    found = page(client)["sites"][0]["found"]
    assert sorted(f["severity"] for f in found) == ["low", "low", "medium"]
    # A site on the list of the best known ones is not reported.
    with db.engine.begin() as c:
        threat_feeds.store(c, "majestic", [(threat_sources.GOOD, "northwind.io", "")])
    find("northwind.io")
    assert len(page(client)["sites"][0]["found"]) == 3


def test_the_alert(client, logs):
    watch(client, "northwind.com", "contoso-north.com")
    assert client.post("/alerts", json={"site": "local", "kind": "lookalike", "channels": ["email"]}).is_success  # fmt: skip
    find("northwind.net", "login-northwind.com.verify.net", "northwind-pay.com")

    def look():
        with db.engine.begin() as c:
            old = json.loads(
                db.run(c, "SELECT snapshot FROM alert_rules WHERE kind='lookalike'").scalar() or "{}"
            )  # fmt: skip
            return {k: (label, down) for k, label, down, _ in lk.alerts(c, *who, old)}

    with db.engine.connect() as c:
        who = tuple(db.run(c, "SELECT tenant,site FROM lookalike_watch").first())
    # The medium one stays on the page.
    assert look() == {
        "northwind.com|northwind-pay.com": ("northwind-pay.com imitates northwind.com", True),
        "northwind.com|verify.net": ("login-northwind.com.verify.net imitates northwind.com", True),
    }  # fmt: skip
    alerts.evaluate()
    with db.engine.connect() as c:
        sent = db.run(c, "SELECT message FROM alert_events WHERE kind='lookalike'").scalars().all()  # fmt: skip
    assert len(sent) == 2 and any("fake sign-in page" in m for m in sent)
    uid = client.get("/lookalikes/summary").json()["alerts"][0]["watch"]
    client.post("/lookalikes/decide", json={"watch": uid, "name": "verify.net", "state": "handled"})  # fmt: skip
    assert look()["northwind.com|verify.net"][1] is False
