"""Security > Intrusion detection without decryption: a firewall's logs compared with the
rules, the connector that reads any mirror by itself, and what the page says arrives. The
rules, names, addresses and log lines are made up. No real firewall is involved."""

import pytest

import db
import decrypted
import firewall_logs as fw
import intrusion
import intrusion_logs
import intrusion_words
import packet_probe as probe
from test_connectors import SITE
from test_decrypted import CARDS, exchange, site, turn_on  # noqa: F401
from test_intrusion import archive, listed, served, shown
from test_packet_captures import sql

FIREWALL = "192.0.2.1"
CLIENT = "192.0.2.50"
SURE = "classtype:domain-c2; metadata:confidence High, signature_severity Major;"
RULES = f"""\
alert dns $HOME_NET any -> any any (msg:"ET MALWARE Loader Domain"; dns.query; bsize:12; content:"evil.example"; nocase; {SURE} sid:2100001; rev:1;)
alert dns $HOME_NET any -> any any (msg:"ET MALWARE Loader Zone"; dns.query; dotprefix; content:".bad|2e|example"; nocase; endswith; {SURE} sid:2100002; rev:1;)
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE Loader Site"; flow:established,to_server; tls.sni; content:"evil.example"; bsize:12; {SURE} sid:2100003; rev:1;)
alert dns $HOME_NET any -> any any (msg:"ET MALWARE Part of a name"; dns.query; content:"good"; {SURE} sid:2100004; rev:1;)
alert dns $HOME_NET any -> any any (msg:"ET MALWARE Not this"; dns.query; content:!"good.example"; {SURE} sid:2100005; rev:1;)
alert dns $HOME_NET any -> any any (msg:"ET MALWARE Pattern"; dns.query; content:"pat.example"; endswith; pcre:"/^x/"; {SURE} sid:2100006; rev:1;)
alert http $HOME_NET any -> any any (msg:"ET MALWARE Host and page"; http.host; content:"half.example"; bsize:12; http.uri; content:"/x"; {SURE} sid:2100007; rev:1;)
alert ip [1.10.16.0/20,45.0.0.7] any -> $HOME_NET any (msg:"ET DROP Spamhaus DROP Listed Traffic Inbound group 1"; reference:url,x; threshold: type limit, track by_src, seconds 3600, count 1; classtype:misc-attack; flowbits:set,ET.Evil; sid:2400001; rev:1;)
"""


def forti(**fields):
    fields = {"devname": "FGT", "srcip": CLIENT, "dstip": "45.1.1.1", "dstport": 443} | fields  # fmt: skip
    return "<189>date=2026-12-26 time=05:00:00 " + " ".join(f'{k}="{v}"' for k, v in fields.items())  # fmt: skip


def dns(name):
    return forti(type="utm", subtype="dns", qname=name, qtype="A", action="pass")


def web(name, action="passthrough"):
    return forti(type="utm", subtype="webfilter", hostname=name, action=action)


def flow(target, source=CLIENT):
    return forti(type="traffic", subtype="forward", action="close", proto=6, srcip=source, dstip=target)  # fmt: skip


@pytest.fixture
def index():
    rank = lambda line: intrusion_words.grade(line)
    return intrusion_logs.Index(RULES, rank)


@pytest.fixture
def firewall(site, monkeypatch):  # noqa: F811
    """A site whose firewall sends logs. Nobody turned anything on."""
    monkeypatch.setattr(intrusion, "FEWEST", 1)
    monkeypatch.setattr(intrusion.threat_feeds, "enabled", lambda: True)
    client, uid, identity = site
    assert intrusion.refresh(served(archive({"emerging-dns.rules": RULES}))[0])
    made = client.post("/firewalls", json={"site": SITE, "name": "edge", "address": FIREWALL, "vendor": "fortigate"})  # fmt: skip
    assert made.status_code == 200, made.text

    def send(*lines):
        records = [{"source": FIREWALL, "raw": x, "transport": "udp", "received": db.now()} for x in lines]  # fmt: skip
        return exchange(identity, syslog=records)

    return client, uid, identity, send


def about(console):
    return listed(console)["sites"][0]


def alarm():
    with db.engine.connect() as c:
        return [r[3][0] for r in intrusion.alerts(c, "default", SITE) if r[2] and r[0] == "engine"]  # fmt: skip


# ------------------------------------------------------------------ the rules


def test_only_rules_about_a_name_or_an_address_count(index):
    assert index.count == 5
    assert index.name("evil.example") == index.name("EVIL.example.") == 2100001
    assert index.name("evil.example", "opened") == 2100003
    assert index.name("www.evil.example") is None
    # The zone and all below it, and never a name that only ends the same.
    assert index.name("bad.example") == index.name("a.b.bad.example", "opened") == 2100002  # fmt: skip
    assert index.name("notbad.example") is None
    for other in ("good.example", "x.pat.example", "half.example", "example", ""):
        assert index.name(other) is None
    assert index.address("1.10.31.255") == index.address("45.0.0.7") == 2400001
    for other in ("1.10.32.0", "45.0.0.8", "10.0.0.1", "nonsense", "2001:4860::1"):
        assert index.address(other) is None
    assert index.name(probe.TRIAL_NAME) == probe.TRIAL


@pytest.mark.parametrize(
    ("line", "site_"),
    [
        (web("www.example.com"), (CLIENT, "www.example.com", 443)),
        (forti(type="utm", subtype="ssl", hostname="a.example.com", dstport=8443), (CLIENT, "a.example.com", 8443)),
        ('<134>id=firewall sn=1 m=97 src=10.0.0.5:51000:X0 dst=1.2.3.4:443:X1 dstname=www.example.com arg=/', ("10.0.0.5", "www.example.com", 443)),
        ("<134>1 1700000000.1 MX urls src=10.0.0.5:51000 dst=1.2.3.4:443 mac=AA request: UNKNOWN https://www.example.com/...", ("10.0.0.5", "www.example.com", 443)),
        ('<14>1,2026/12/26 05:00:00,001,THREAT,url,2562,2026/12/26 05:00:00,10.0.0.5,1.2.3.4,0.0.0.0,0.0.0.0,web,,,ssl,vsys1,in,out,e1,e2,log,2026/12/26 05:00:00,1,1,51000,443,0,0,0x0,tcp,alert,"www.example.com/a,b",(9999),news,informational,client-to-server', ("10.0.0.5", "www.example.com", 443)),
        # The name of a person's computer or of the firewall is no visit.
        (forti(type="event", subtype="system", hostname="laptop.example.com"), None),
        ('<30>dhcpd: hostname="laptop.example.com"', None),
        (forti(type="traffic", subtype="forward"), None),
        ("", None),
    ],
)  # fmt: skip
def test_reads_visits_from_several_firewalls(line, site_):
    assert fw._visited(line, fw.parse(line) or {}) == site_


# ------------------------------------------------------------------ from log to finding


def test_a_firewall_that_sends_logs_is_enough(firewall):
    client, _, _, send = firewall
    before = about(client)
    assert before["enabled"] and before["auto"] and before["state"] == "setup"
    assert before["logs"]["state"] == "none" and not before["activity"]
    assert alarm() == [] and shown(client)["gaps"] == []
    send(dns("ok.example.com"), web("ok.example.com"), flow("93.184.215.14"))
    after = about(client)
    assert after["state"] == after["logs"]["state"] == "running"
    assert after["logs"]["at"] and [a[1:] for a in after["activity"]] == [[3, 2, 0, 0]]
    assert shown(client)["findings"] == []
    send(
        dns("evil.example"), dns("evil.example"), web("x.bad.example"),
        web("evil.example", "blocked"), flow("1.10.16.9"),
        flow("192.0.2.60", source="1.10.16.9"),  # knocks from outside are no news
    )  # fmt: skip
    found = {(r["sid"], r["host"], r["hits"], f["topic"], f["severity"]) for f in shown(client)["findings"] for r in f["rules"]}  # fmt: skip
    assert found == {
        (2100001, "evil.example", 2, "lookup", "high"),
        (2100002, "x.bad.example", 1, "lookup", "high"),
        (2100003, "evil.example", 1, "malware", "high"),
        (2400001, "1.10.16.9", 1, "listed", "medium"),
    }
    # Quiet for a while, then for a day: said on the page, then an alert.
    sql("UPDATE intrusion_sites SET lines_at=lines_at-3600")
    assert about(client)["state"] == "quiet" and alarm() == []
    sql("UPDATE intrusion_sites SET lines_at=lines_at-90000")
    assert "nothing has arrived" in alarm()[0]


def test_the_test_name_shows_in_logs(firewall):
    client, _, _, send = firewall
    send(dns(probe.TRIAL_NAME))
    (found,) = shown(client)["findings"]
    assert found["topic"] == "test"


def test_logs_without_names_are_said(firewall):
    client, _, _, send = firewall
    send(flow("93.184.215.14"))
    row = about(client)
    assert row["state"] == "running" and row["logs"]["state"] == "partial"
    assert "DNS and web filter logs" in row["logs"]["text"]


def test_own_rules_look_at_logs_too(firewall):
    client, _, _, send = firewall
    text = 'alert dns any any -> any any (msg:"Not allowed here"; dns.query; content:"files.example.net"; endswith;)'
    sid = client.post("/intrusion/rules", json={"text": text}).json()["sid"]
    send(dns("a.files.example.net"))
    (found,) = shown(client)["findings"]
    assert found["rules"][0]["sid"] == sid and found["rules"][0]["name"] == "Not allowed here"  # fmt: skip
    client.post("/intrusion/rules", json={"sid": sid, "text": text, "enabled": False})
    send(dns("b.files.example.net"))
    assert len(shown(client)["findings"][0]["rules"]) == 1


def test_off_stays_off(firewall):
    client, _, identity, send = firewall
    client.post("/intrusion/settings", json={"site": SITE, "enabled": False})
    send(dns("evil.example"))
    exchange(identity, capture_sources=CARDS | {"wide": True})
    row = about(client)
    assert not row["enabled"] and row["state"] == "off" and not shown(client)["findings"]  # fmt: skip
    assert "decrypted" not in exchange(identity)["config"]


def test_a_problem_with_the_rules_costs_no_log_line(firewall, monkeypatch):
    client, _, _, send = firewall
    monkeypatch.setattr(intrusion_logs.Seen, "matches", lambda *a: 1 / 0)
    send(flow("93.184.215.14"))
    assert client.get("/firewalls").json()["firewalls"][0]["traffic"] == 1


def test_an_unknown_sender_is_named(firewall):
    client, _, identity, _ = firewall
    exchange(identity, syslog=[{"source": "192.0.2.77", "raw": dns("x.example.com"), "transport": "udp", "received": db.now()}])  # fmt: skip
    assert about(client)["logs"]["unknown"] == ["192.0.2.77"]


# ------------------------------------------------------------------ any mirror


def status(identity, taken, code="running", frames=10):
    engine = {"code": code, "loaded": 8, "up": 60, "seen": 5000, "lost": 0, **taken}
    return exchange(identity, {"clock": db.now(), "status": {"code": "reading", "interface": "*", "frames": frames, "engine": engine}})  # fmt: skip


def test_a_connector_reads_any_mirror_by_itself(firewall):
    client, _, identity, _ = firewall
    # A connector from before this would refuse the name for all cards.
    assert "decrypted" not in exchange(identity)["config"]
    assert "current version" in about(client)["copy"]["text"]
    told = exchange(identity, capture_sources=CARDS | {"wide": True})["config"]
    assert told["decrypted"]["interface"] == "*" and told["decrypted"]["intrusion"]
    assert probe.Mirror.settings(told["decrypted"]) == "*"
    # Decrypted traffic itself stays off.
    page = client.get("/decrypted?site=" + SITE).json()["sites"][0]
    assert not page["enabled"] and page["state"] == "off" and page["interface"] == ""
    status(identity, {}, code="absent", frames=0)
    assert about(client)["copy"]["state"] == "setup" and alarm() == []
    status(identity, {}, code="absent", frames=40)  # a switch that does not know better
    assert about(client)["copy"]["state"] == "setup"
    status(identity, {}, code="absent", frames=4000)
    row = about(client)
    assert row["state"] == "command" and "copy of the traffic arrives" in row["text"]
    assert "STRATUM_IDS=1" in row["copy"]["command"]
    first = {"packets": 900, "amount": 70000, "flows": 30, "web": 1, "tls": 20, "names": 9}  # fmt: skip
    status(identity, first)
    status(identity, {k: v * 2 for k, v in first.items()})
    row = about(client)
    assert row["state"] == row["copy"]["state"] == "running" and row["copy"]["at"]
    assert row["copy"]["counts"]["tls"] == 40
    assert [a[3:] for a in row["activity"]] == [[60, 140000]]
    status(identity, first)  # started again: counts from zero
    assert [a[3:] for a in about(client)["activity"]] == [[90, 210000]]
    # Works, but nothing arrives any more.
    sql("UPDATE decrypted_sites SET heard=heard-7200")
    status(identity, first)
    row = about(client)
    assert row["state"] == row["copy"]["state"] == "quiet"


def test_decrypted_traffic_goes_first_and_gives_back(firewall):
    client, uid, identity, _ = firewall
    exchange(identity, capture_sources=CARDS | {"wide": True})
    assert turn_on(client, uid).status_code == 200
    assert exchange(identity)["config"]["decrypted"]["interface"] == "ens224"
    exchange(identity, capture_sources=CARDS | {"wide": True})
    assert exchange(identity)["config"]["decrypted"]["interface"] == "ens224"
    page = client.get("/decrypted?site=" + SITE).json()["sites"][0]
    assert page["enabled"], page
    client.post("/decrypted/settings", json={"site": SITE, "enabled": False})
    assert exchange(identity)["config"]["decrypted"]["interface"] == "*"
    client.post("/intrusion/settings", json={"site": SITE, "enabled": True, "mirror": False})  # fmt: skip
    assert "decrypted" not in exchange(identity)["config"]
    assert about(client)["copy"]["state"] == "off"
    client.post("/intrusion/settings", json={"site": SITE, "enabled": True, "mirror": True})  # fmt: skip
    assert exchange(identity)["config"]["decrypted"]["interface"] == "*"


def test_an_engine_that_broke_is_said_although_logs_arrive(firewall):
    client, _, identity, send = firewall
    exchange(identity, capture_sources=CARDS | {"wide": True})
    status(identity, {"packets": 10, "flows": 1})
    send(dns("ok.example.com"))
    assert about(client)["state"] == "running"
    exchange(identity, {"clock": db.now(), "status": {"code": "reading", "interface": "*", "frames": 9, "engine": {"code": "failed", "why": "memory"}}})  # fmt: skip
    row = about(client)
    assert row["state"] == "failed" and "logs are still compared" in row["text"]
    sql("UPDATE intrusion_sites SET worked=worked-1000")
    assert "memory" in alarm()[0]


def test_old_activity_goes(firewall):
    _, _, _, send = firewall
    send(flow("93.184.215.14"))
    sql("UPDATE intrusion_activity SET bucket=bucket-:n", n=intrusion.KEPT + 1200)
    with db.engine.begin() as c:
        decrypted.prune(c)
    assert not sql("SELECT * FROM intrusion_activity")
