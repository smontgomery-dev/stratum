"""From a FortiGate's log line to every page that should show it: Firewall logs, Threat
intelligence, Suspicious clients, Intrusion detection, Quarantine, Incidents and alerts.
Lines enter the way a Stratum Sensor sends them. Documentation addresses and names only."""

import auto_quarantine
import db
import incidents
import intrusion
import packet_probe as probe
import threat_sources
from test_connectors import SITE
from test_decrypted import site  # noqa: F401
from test_firewall_logs import FORTI, forti_dns
from test_intrusion import shown
from test_intrusion_logs import firewall  # noqa: F401
from test_threat_feeds import fill

BAD = "malware.badness.example.net"
C2 = "45.155.205.99"
LEASE = (
    '<189>devid="FG100F" logid="0100026001" type="event" subtype="system" msg="DHCP Ack log" '
    'dhcp_msg="Ack" mac="AA:BB:CC:DD:EE:44" ip=192.0.2.44 hostname="sams-pc" lease=86400'
)
GO = FORTI + (
    'type="traffic" subtype="forward" srcip=192.0.2.44 srcport=5{} dstip={} dstport=443 proto=6 '
    'action="close" policyid=1 sentbyte=100 rcvdbyte=100 service="HTTPS"'
)


def lists():
    """One name and one address on lists that are in use."""
    feeds = {f.id: f for f in threat_sources.FEEDS.values()}
    assert feeds["feodo"].severity == "high"
    fill("feodo", [("ip", C2, "Example C2")])
    fill("certpl", [("domain", BAD, "")])


def test_what_the_fortigate_logs_reaches_every_page(firewall):  # noqa: F811
    client, _, _, send = firewall
    lists()
    send(
        LEASE,
        # The harmless test of docs/detection-test.md, asked and answered.
        forti_dns(probe.TRIAL_NAME, None, 1, "dns-query"),
        forti_dns(probe.TRIAL_NAME, "pass", 1),
        # A listed name that the DNS filter let through.
        forti_dns(BAD, None, 2, "dns-query"),
        forti_dns(BAD, "pass", 2),
        # Calls to a listed address.
        *(GO.format(1000 + n, C2) for n in range(6)),
        # The web filter stopped a page.
        FORTI + 'type="utm" subtype="webfilter" eventtype="ftgd_blk" action="blocked" srcip=192.0.2.44 '
        'dstip=203.0.113.9 dstport=443 hostname="bad.example.com" catdesc="Malicious Websites"',
    )  # fmt: skip

    events = client.get("/firewalls/events/security").json()["rows"]
    assert [(e["type"], e["action"], e["severity"]) for e in events] == [("webfilter", "block", "high")]  # fmt: skip
    names = {d["name"]: d["hits"] for d in client.get("/firewalls/summary").json()["domains"]}  # fmt: skip
    assert names == {probe.TRIAL_NAME: 1, BAD: 1}

    seen = client.get("/threat-intel/seen").json()
    assert {(m["kind"], m["who"], m["indicator"]) for m in seen["matches"]} == {
        ("lookup", "192.0.2.44", BAD),
        ("outbound", "192.0.2.44", C2),
    }
    assert seen["compared"]["traffic"] and seen["compared"]["dns"]
    assert seen["compared"]["agent"] is None

    rules = {f["rule"] for f in client.get("/suspicious").json()["findings"]}
    assert {"threat_domain", "threat_destination"} <= rules
    assert [f["topic"] for f in shown(client)["findings"]] == ["test"]

    # The page of the Windows agent stays empty, and says where these lookups are.
    page = client.get("/dns-lookups").json()
    assert page["servers"] == [] and page["firewall"]["hits"] == 2

    auto_quarantine.work()
    with db.engine.connect() as c:
        raised = [a for a in auto_quarantine.alerts(c, "default", SITE, {}) if a[2]]
    assert raised and C2 in raised[0][3][0]

    incidents.turn("default", db.now() - 3600, full=True)
    found = client.get("/incidents").json()["incidents"]
    assert [i["site"] for i in found] == [SITE]


def test_a_blocked_lookup_is_not_told_as_answered(firewall):  # noqa: F811
    """FortiGate answers a blocked name with its block page and calls that redirect."""
    client, _, _, send = firewall
    lists()
    send(
        forti_dns(BAD, None, 7, "dns-query"),
        forti_dns(BAD, "redirect", 7, catdesc="Malicious Websites"),
    )
    (match,) = client.get("/threat-intel/seen").json()["matches"]
    assert (match["hits"], match["blocked"]) == (1, 1)
    (found,) = [f for f in client.get("/suspicious").json()["findings"] if f["rule"] == "threat_domain"]  # fmt: skip
    told = {e["label"]: e["value"] for e in found["evidence"]}["In 7 days"]
    assert told == "0 answered, 1 blocked by DNS filtering"
    (event,) = client.get("/firewalls/events/security").json()["rows"]
    assert (event["type"], event["action"], event["severity"]) == ("dns", "block", "high")  # fmt: skip
    with db.engine.connect() as c:
        assert not [a for a in intrusion.alerts(c, "default", SITE) if a[2]]
