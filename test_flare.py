"""Stratum Flare: what counts as a scan or an attack, who is never listed, which sites
take part, and that nobody learns whose firewall reported an address.
The addresses are arbitrary public ones."""

import json
import subprocess
import sys

import pytest

import db
import feed_serve
import firewall_feeds as ff
import firewall_logs as fw
import flare
import plugins
import threat_feeds as tf
from conftest import site_exchange
from test_app import login
from test_connectors import EMPTY, SITE
from test_firewall_logs import site_with_firewall
from test_receiver_ports import paired

GUESSER = "91.240.118.7"
ATTACKER = "45.9.20.5"
SCANNER = "185.220.101.9"
FORTI = 'devname="FG" devid="FG100F" '
DAY = flare.DAY


def failed(ip, user):
    return (
        f'<188>{FORTI}logid="0101039426" type="event" subtype="vpn" level="alert" '
        f'logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" '
        f'remip={ip} user="{user}" reason="sslvpn_login_unknown_user" msg="SSL user failed to logged in"'
    )


def attack(ip, port=443, severity="critical", subtype="ips", name="Log4j"):
    return (
        f'<185>{FORTI}logid="0419016384" type="utm" subtype="{subtype}" level="alert" '
        f'severity="{severity}" srcip={ip} dstip=192.0.2.20 dstport={port} proto=6 '
        f'action="dropped" attack="{name}"'
    )


def knock(ip, port, proto=6, kind="local"):
    """A FortiGate's line for a connection from the internet that it denied."""
    return (
        f'<189>{FORTI}logid="0001000014" type="traffic" subtype="{kind}" level="notice" '
        f"srcip={ip} srcport=51000 dstip=93.184.216.34 dstport={port} proto={proto} "
        f'action="deny" policyid=0 sentbyte=0 rcvdbyte=0'
    )


def guesses(ip, accounts=4, times=3):
    return [failed(ip, f"user{n}") for n in range(accounts) for _ in range(times)]


def scan(ip, ports=(22, 23, 445, 3389, 5900)):
    return [knock(ip, p) for p in ports]


def add(client, *sites):
    body = {"plugin": "flare", "sites": {s: True for s in sites or [SITE]}}
    assert client.post("/plugins", json=body).is_success


@pytest.fixture
def firewall(client):
    uid = site_with_firewall(client)
    add(client)
    return uid


def told(firewall, lines, tenant="default", site=SITE):
    with db.engine.begin() as c:
        fw.ingest(c, tenant, site, firewall, [{"raw": line} for line in lines])


def listed(kind=None):
    with db.engine.connect() as c:
        found = flare.collect(c)
    return {
        ip: ", ".join(sorted(x["why"]))
        for (_, ip, k), x in found.items()
        if kind in (None, k)
    }


def moved(seconds):
    with db.engine.begin() as c:
        db.run(c, "UPDATE firewall_events SET stamp=stamp-:s", s=seconds)
        db.run(c, "UPDATE firewall_flows SET bucket=bucket-:s", s=seconds)


def flow(site, src, dst, port, action="allow", tenant="default", at=None):
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO firewall_flows(tenant,site,firewall,bucket,src,dst,dport,proto,
            action,hits) VALUES(:t,:s,:f,:b,:a,:d,:p,'tcp',:x,1)""",
            t=tenant,
            s=site,
            f=f"{tenant}-{site}",
            b=at or db.now() - 600,
            a=src,
            d=dst,
            p=port,
            x=action,
        )


def session(ip, started):
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO vpn_sessions(id,tenant,site,source,username,public_ip,started,seen)
            VALUES(:i,'default',:s,'x','ana',:i,:a,:t)""",
            i=ip,
            s=SITE,
            a=started,
            t=db.now() + 5,
        )


def bravo(client, sites=("Bravo HQ",)):
    """Another organization, and the test stays signed in to the first."""
    who = {"username": "bravo-admin", "password": "only-for-testing"}
    body = {"name": "Bravo", "collector": "bravo", "administrator": who}
    uid = client.post("/organizations", json=body).json()["id"]
    with db.engine.begin() as c:
        for s in sites:
            db.run(c, "INSERT INTO sites(tenant,name) VALUES(:t,:s)", t=uid, s=s)
    return uid


def plug(tenant, *sites):
    with db.engine.begin() as c:
        for s in sites:
            db.run(
                c,
                """INSERT INTO plugin_sites(tenant,plugin,site,enabled,changed,actor)
                VALUES(:t,'flare',:s,1,1,'x')""",
                t=tenant,
                s=s,
            )


# ------------------------------------------------------------------ what counts


def test_a_port_scan_puts_an_address_on_the_list(firewall):
    told(
        firewall,
        [
            *scan(SCANNER),
            *scan("185.220.101.10", (22, 23, 445, 3389)) * 9,  # four ports only
            # Late answers of a web server, to ports a client chose.
            *scan("185.220.101.11", range(50000, 50040)),
            *[knock("185.220.101.12", p, 17) for p in (53, 69, 123, 161, 500, 514)],
            *scan("10.1.2.3"),
            attack("185.220.101.13", subtype="anomaly", name="tcp_port_scan"),
            attack("185.220.101.14", subtype="anomaly", name="udp_scan"),
            attack("185.220.101.15", subtype="anomaly", name="tcp_syn_flood"),
        ],
    )
    assert listed("scan") == {SCANNER: flare.PORTSCAN, "185.220.101.13": flare.FOUND}
    assert listed("attack") == {}
    moved(3 * DAY)
    assert listed() == {}


def test_the_same_port_at_several_clients_counts_together(client, firewall):
    """Nobody sees more than one try, and all together see a scan."""
    other = bravo(client, ("Bravo HQ", "Bravo North", "Bravo South"))
    plug(other, "Bravo HQ", "Bravo North")
    at = db.now() - 60
    for site, tenant in (
        (SITE, "default"),
        ("Bravo HQ", other),
        ("Bravo South", other),
    ):
        flow(site, SCANNER, "93.184.216.34", 3389, "block", tenant, at)
        flow(site, "185.220.101.20", "93.184.216.34", 443, "block", tenant, at)
    assert listed() == {}  # Bravo South does not take part, so that makes two
    for ip, port in ((SCANNER, 3389), ("185.220.101.20", 443)):
        flow("Bravo North", ip, "93.184.216.35", port, "block", other, at)
    # Search engines and mail servers try the web and mail ports everywhere.
    assert listed() == {SCANNER: flare.SWEEP}
    with db.engine.connect() as c:
        assert {t for t, _, _ in flare.collect(c)} == {"default", other}


def test_what_counts_as_an_attacker(firewall):
    told(
        firewall,
        [
            *guesses(GUESSER),
            # One account over and over is a phone with an old password.
            *[failed("93.184.216.34", "ana")] * 60,
            # The same person under three spellings, and two others.
            *guesses("93.184.216.35", 2, 5),
            *[failed("93.184.216.35", a) for a in ("ana", "CORP\\\\Ana", "ana@corp.example")],
            # Four people who each mistyped once.
            *guesses("93.184.216.36", 4, 1),
            *[attack(ATTACKER)] * 3,
            *[attack("45.9.20.6")] * 2,
            *[attack("45.9.20.7", severity="medium")] * 9,
            *[attack("45.9.20.8", port=25)] * 9,  # mail that somebody else wrote
            *[attack("45.9.20.9", subtype="anomaly", name="udp_flood")] * 9,
            *[attack("192.0.2.77")] * 9,  # inside
        ],
    )  # fmt: skip
    assert listed() == {GUESSER: flare.GUESSED, ATTACKER: flare.HIT}
    # Guessing counts per day, and an address leaves 30 days after its last attack.
    moved(6 * DAY)
    assert set(listed()) == {GUESSER, ATTACKER}
    moved(23 * DAY)
    assert set(listed()) == {GUESSER, ATTACKER}
    moved(2 * DAY)
    assert listed() == {}


def forget():
    """The logs are gone, as after a week on a small server."""
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM firewall_events")
        db.run(c, "DELETE FROM firewall_flows")


def test_it_stays_until_nobody_saw_it_for_thirty_days(client, firewall):
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    assert flare.make() == 2
    forget()
    now = db.now()
    assert flare.make(now + 29 * DAY) == 2
    # A blocked connection counts as seen, also on a web port and at another client.
    other = bravo(client)
    plug(other, "Bravo HQ")
    flow("Bravo HQ", SCANNER, "192.0.2.9", 443, "block", other, now + 29 * DAY - 60)
    assert flare.make(now + 29 * DAY) == 2
    forget()
    assert flare.make(now + 31 * DAY) == 1
    assert flare.make(now + 58 * DAY) == 1
    # It kept the address on the list, and did not make a second site of it.
    page = client.get("/flare").json()
    assert [(x["address"], x["level"]) for x in page["listed"]] == [(SCANNER, "low")]
    assert flare.make(now + 60 * DAY) == 0


def test_the_days_are_a_setting(client, firewall):
    told(firewall, scan(SCANNER))
    flare.make()
    forget()
    assert client.get("/flare").json()["sites"][0]["days"] == 30
    for wrong in (0, 91):
        assert (
            client.post("/flare/site", json={"site": SITE, "days": wrong}).status_code
            == 422
        )
    done = client.post("/flare/site", json={"site": SITE, "days": 7})
    assert done.json() == {"site": SITE, "level": "low", "days": 7, "trial": 0}
    now = db.now()
    assert flare.make(now + 6 * DAY) == 1 and flare.make(now + 8 * DAY) == 0
    bravo(client)
    login(client, "bravo-admin")
    # Another client's site is not there for them.
    assert client.post("/flare/site", json={"site": SITE, "days": 9}).status_code == 404


def test_what_is_in_use_or_leaves_flare_is_not_remembered(client, firewall):
    told(firewall, [*scan(SCANNER), *scan("185.220.101.20")])
    assert flare.make() == 2
    forget()
    flow(SITE, "192.0.2.9", SCANNER, 443)  # a device inside uses it
    assert flare.make() == 1
    client.post("/plugins", json={"plugin": "flare", "sites": {SITE: False}})
    assert flare.make() == 0


# ------------------------------------------------------------------ who is spared


def test_who_is_never_blocked(client, firewall, monkeypatch):
    names = ("own", "staff", "office", "allowed", "service", "inside")
    ips = {n: f"93.184.217.{40 + i}" for i, n in enumerate(names)}
    bad = [*ips.values(), "104.16.5.5", "8.8.8.8", "130.176.1.1", GUESSER]
    told(firewall, [line for ip in bad for line in [*guesses(ip), *scan(ip)]])
    assert set(listed()) == {*ips.values(), GUESSER}  # delivery networks and resolvers
    monkeypatch.setattr(ff, "_own", lambda c: {ff.ipaddress.ip_network(ips["own"])})
    t = db.now()
    session(ips["staff"], t - 5 * DAY)
    session(GUESSER, t + 5)  # began after the guessing: perhaps a guess that worked
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO audit(stamp,actor,action,subject,ip) VALUES(:t,'sam','login','',:i),
            (:t,'root','login failed','',:g)""",
            t=t - DAY,
            i=ips["office"],
            g=GUESSER,
        )
        # A site that uses public addresses inside, and one that names no real network.
        db.run(c, "UPDATE sites SET networks=:n", n=f"0.0.0.0/0, {ips['inside']}/32")
    for n in range(flare.CLIENTS):
        flow(SITE, f"192.0.2.{50 + n}", ips["service"], 443, at=t - 600 - n)
    body = {"allow_ips": [ips["allowed"]]}
    assert client.post("/threat-intel/settings", json=body).is_success
    assert set(listed()) == {GUESSER}


def test_a_made_up_sender_cannot_block_what_people_use(firewall):
    """Anybody can write any sender on a scan. One device that uses it is enough."""
    told(firewall, [*scan(SCANNER), *scan(ATTACKER), *[attack(ATTACKER)] * 3])
    flow(SITE, "192.0.2.50", SCANNER, 443)
    flow(SITE, "192.0.2.50", ATTACKER, 443)
    # An attack needs a real connection, so there it takes more devices.
    assert listed() == {ATTACKER: flare.HIT}


def test_a_scan_that_stratum_made_does_not_count(firewall):
    told(firewall, [*scan(SCANNER), *[attack(SCANNER)] * 3])
    t = db.now()
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO site_scans(id,tenant,site,kind,target,actor,runner,state,created,
            started,finished) VALUES('x','default',:s,'public','93.184.216.34','sam','',
            'done',:a,:a,:t)""",
            s=SITE,
            a=t - 60,
            t=t,
        )
    assert listed() == {}


def test_a_guess_that_worked_does_not_clear_itself_later(firewall):
    told(firewall, guesses(GUESSER))
    moved(10 * DAY)
    told(firewall, guesses(GUESSER))
    session(GUESSER, db.now() - 9 * DAY)
    assert set(listed()) == {GUESSER}


def test_one_organization_cannot_fill_the_list(firewall, monkeypatch):
    monkeypatch.setitem(flare.MOST, "attack", 2)
    monkeypatch.setitem(flare.MOST, "scan", 1)
    told(firewall, [x for n in range(5) for x in [attack(f"45.9.20.{n + 1}")] * 3])
    told(firewall, [x for n in range(5) for x in scan(f"45.9.21.{n + 1}")])
    assert len(listed("attack")) == 2 and len(listed("scan")) == 1


# ------------------------------------------------------------------ the plugin


def test_without_the_plugin_nothing_is_shared(client):
    firewall = site_with_firewall(client)
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    assert listed() == {} and flare.run_due() is None
    assert client.get("/flare").status_code == 404
    with db.engine.connect() as c:
        assert ff.config(c, "default", SITE) is None
        assert ("flare", flare.ROOM) not in ff._wanted(c)
    add(client)
    assert flare.run_due() == 2
    assert flare.run_due() is None  # not before five minutes have passed
    client.post("/plugins", json={"plugin": "flare", "sites": {SITE: False}})
    assert flare.make() == 0


def test_every_client_is_told_and_nobody_learns_who(client, firewall):
    """Attacked at the first organization; Bravo is warned and can block."""
    other = bravo(client, ("Bravo HQ", "Bravo North"))
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    flare.make()
    for site in ("Bravo HQ", "Bravo North"):
        for ip in (GUESSER, SCANNER):
            flow(site, ip, "192.0.2.9", 443, tenant=other)

    def events():
        with db.engine.connect() as c:
            return tf.incident_events(c, other, db.now() - 3600, db.now())

    login(client, "bravo-admin")
    # Without the plugin Bravo neither gives nor gets.
    assert events() == []
    assert client.get("/threat-intel/seen").json()["matches"] == []
    assert not client.get(f"/threat-intel/lookup?q={GUESSER}").json()["listed"]
    plug(other, "Bravo HQ")
    found = events()
    assert [(e["site"], e["title"]) for e in found] == [
        ("Bravo HQ", "A known bad address connected in")  # the scanner is only context
    ]
    seen = client.get("/threat-intel/seen").json()["matches"]
    assert [(m["site"], m["indicator"], m["severity"]) for m in seen] == [
        ("Bravo HQ", GUESSER, "medium"),
        ("Bravo HQ", SCANNER, "low"),
    ]
    page = client.get("/flare").json()
    assert {x["address"]: x["why"] for x in page["listed"]} == {
        GUESSER: [flare.GUESSED],
        SCANNER: [flare.PORTSCAN],
    }
    assert page["mine"]["total"] == 0 and (page["attackers"], page["scanners"]) == (1, 1)  # fmt: skip
    answers = [
        page,
        seen,
        found,
        client.get("/threat-intel/summary").json(),
        client.get(f"/threat-intel/lookup?q={GUESSER}").json(),
    ]
    assert answers[-1]["lists"][0]["label"] == flare.GUESSED
    text = json.dumps(answers)
    assert not {SITE, "default", "Default"} & set(text.split('"')) and '"by"' not in text  # fmt: skip

    login(client)
    page = client.get(f"/flare?site={SITE}").json()
    assert page["mine"]["total"] == 2
    assert page["listed"][0]["by"][0]["sites"] == [SITE]
    assert page["sites"][0]["logs"]["blocked"]


def test_an_administrator_of_one_site_sees_that_site(client, firewall):
    assert client.post("/sites", json={"name": "Second"}).is_success
    add(client, "Second")
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    flow("Second", ATTACKER, "93.184.216.34", 22, "block")
    flare.make()
    assert client.get("/flare?site=Second").json()["mine"]["total"] == 0
    assert [s["site"] for s in client.get("/flare?site=Second").json()["sites"]] == ["Second"]  # fmt: skip


# ------------------------------------------------------------------ for the firewalls


def packed(name="flare"):
    with db.engine.connect() as c:
        row = db.run(c, "SELECT * FROM feed_files WHERE name=:n", n=name).first()
    return row and (ff.gzip.decompress(ff.file(row.sha256)).decode().split(), row.items)


def test_the_firewalls_file(client, firewall):
    ff.run_due()
    assert packed() is None  # not before the first list
    flare.make()
    assert ff.run_due() == ["flare"]
    # Empty, but never without an entry: no firewall may read that as "any".
    assert packed() == (["192.0.2.1"], 0)
    told(firewall, [*guesses(GUESSER), *scan(SCANNER)])
    flare.make()
    with db.engine.connect() as c:
        rev = tf.revision(c)
    assert ff.run_due() == ["flare"]
    assert packed() == (sorted([SCANNER, GUESSER]), 2)
    told(firewall, scan(SCANNER))
    flare.make()
    assert ff.run_due() == []  # one more try is no change
    # What a platform administrator allows is gone with the next file.
    body = {"allow_ips": [SCANNER]}
    assert client.post("/threat-intel/settings", json=body).is_success
    assert ff.run_due() == ["flare"] and packed() == ([GUESSER], 1)
    assert client.get("/flare").json()["total"] == 1
    # The other lists are not made again because of Flare.
    with db.engine.connect() as c:
        assert tf.revision(c) > rev
        now = tf.revision(c)
    told(firewall, scan("185.220.101.30"))
    flare.make()
    with db.engine.connect() as c:
        assert tf.revision(c) == now
        assert ff.make(c, "ips", 9) == ff.make(c, "scanners", 9) == ([], 0)


def test_a_relay_from_before_flare_keeps_its_lists(client):
    """feed_serve.settings of an older version refuses every list for one it does not
    know, so the hub names Flare only to a connector that says it knows it."""
    _, identity = paired(client)
    add(client)
    flare.make()
    ff.run_due()

    def feeds(**status):
        raw = {"now": db.now(), "port": 6516, "held": {}, "readers": [], **status}
        said = EMPTY | {"lan": "192.0.2.5", "feeds": raw, "config": None}
        site_exchange(identity, said)
        return site_exchange(identity, said)["config"]["feeds"]

    def state():
        card = client.get("/plugins").json()["plugins"]
        p = next(p for p in card if p["key"] == "flare")
        box = next(s for s in p["sites"] if s["site"] == SITE)["boxes"][0]
        assert box["state"] in plugins.STATES
        return box["state"], box["text"]

    raw = EMPTY | {"lan": "192.0.2.5", "config": None}
    # Serving nothing is enough to be asked what it knows.
    first = site_exchange(identity, raw)["config"]["feeds"]
    assert first == {"lists": {}, "waiting": []}
    server = feed_serve.Server()
    server.configure(feed_serve.settings(first))
    knows = server.message()["knows"]
    assert "flare" in knows
    assert feeds() == first and "next update" in state()[1]
    given = feeds(knows=knows)
    assert set(given["lists"]) == {"flare"}
    assert feed_serve.settings(given)["lists"]["flare"]["items"] == 0
    held = {"flare": {"sha256": given["lists"]["flare"]["sha256"], "items": 0, "at": 1}}
    feeds(knows=knows, held=held)
    assert state()[0] == "command"
    reader = {"address": "192.0.2.1", "lists": {"flare": db.now()}, "count": 1, "at": db.now(), "code": 200}  # fmt: skip
    feeds(knows=knows, held=held, readers=[reader])
    assert state() == ("running", "1 firewall reads the list.")

    # Other lists are chosen beside it. Turned off, Flare stays.
    choice = {"site": SITE, "enabled": True, "firewall": "paloalto", "lists": ["ips"]}
    assert client.post("/firewall-feeds/settings", json=choice).is_success
    asked = feeds(knows=knows)
    assert {*asked["lists"], *asked["waiting"]} == {"ips", "flare"}
    client.post("/firewall-feeds/settings", json={"site": SITE, "enabled": False})
    assert set(feeds(knows=knows)["lists"]) == {"flare"}
    choice["lists"] = ["flare"]  # the plugin turns it on, not this
    assert client.post("/firewall-feeds/settings", json=choice).status_code == 422
    client.post("/plugins", json={"plugin": "flare", "sites": {SITE: False}})
    said = EMPTY | {"lan": "192.0.2.5", "config": None}
    # Its firewall gets an empty list from then on, once that is made.
    left = site_exchange(identity, said)["config"]["feeds"]
    assert left == {"lists": {}, "waiting": ["flare"]}


def test_palo_altos_address_lists_fit_together():
    sizes = ff.SIZES["paloalto"]
    assert sizes["ips"] + sizes["scanners"] + sizes["flare"] == 50_000


def test_a_failed_round_keeps_the_list(firewall, monkeypatch):
    told(firewall, guesses(GUESSER))
    assert flare.run_due() == 1

    def fault(c, now=None):
        raise RuntimeError("no")

    monkeypatch.setattr(flare, "collect", fault)
    with pytest.raises(RuntimeError):
        flare.run_due(db.now() + flare.EVERY)
    with db.engine.connect() as c:
        assert set(flare.hits(c)) == {GUESSER}
        assert flare._state(c)[0]["error"]


@pytest.mark.parametrize("name", ["flare", "reports", "firewall_feeds"])
def test_it_loads_as_the_first_module(name):
    """flare.py and firewall_feeds.py need each other. No order of loading may break them."""
    done = subprocess.run([sys.executable, "-c", f"import {name}"], check=False, capture_output=True, text=True)  # fmt: skip
    assert done.returncode == 0, done.stderr[-2000:]
