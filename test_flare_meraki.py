"""Stratum Flare's outbound rules on a Meraki MX (flare_meraki.py), against the simulated
dashboard of meraki_lab.py. Nothing here was captured from a real one."""

import asyncio
import json

import httpx
import pytest

import db
import flare
import flare_meraki as fm
import port_config
from meraki_lab import KEY, WRITE_KEY
from test_app import login
from test_flare import SCANNER
from test_flare import add as plug_in
from test_flare_hits import off, page
from test_meraki_networks import OFFICE, add, fresh, lab, poll_now

__all__ = ["fresh", "lab"]
SITE = "Summit Law"
OWN = [
    {"comment": "No telnet", "policy": "deny", "protocol": "tcp", "srcPort": "Any", "srcCidr": "Any", "destPort": "23", "destCidr": "Any", "syslogEnabled": True},
    {"comment": "Guests", "policy": "deny", "protocol": "any", "srcPort": "Any", "srcCidr": "VLAN(90).*", "destPort": "Any", "destCidr": "GRP[12],10.0.0.0/8", "syslogEnabled": False},
]  # fmt: skip


def report(*ips):
    """These addresses are on the list."""
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM flare_reports")
        for n, ip in enumerate(ips):
            db.run(
                c,
                """INSERT INTO flare_reports(tenant,address,kind,reasons,sites,tries,
                first_seen,last_seen,listed) VALUES('default',:a,'attack','x','[]',1,1,:l,1)""",
                a=ip,
                l=db.now() - n,
            )
        flare.stamp(c, made=db.now())


@pytest.fixture
def mx(client, lab, monkeypatch):
    lab.rules[OFFICE] = [dict(r) for r in OWN]
    add(client)
    poll_now(client)
    monkeypatch.setattr(fm, "TRANSPORT", lab.transport())
    monkeypatch.setattr(port_config, "enabled", lambda c: True)
    monkeypatch.setattr(fm.meraki.PACE, "wait", lambda bucket: 0)
    plug_in(client, SITE)
    devices = client.get("/inventory").json()["devices"]
    lab.uid = next(d["id"] for d in devices if d["platform"] == "meraki-mx")
    report("45.9.20.5", "2606:4700:1::5", "91.240.118.7")
    return lab


def ask(client, mx, **more):
    return client.post("/flare/firewall", json={"device": mx.uid, **more}).json()


def turn_on(client, mx):
    seen = ask(client, mx)
    done = ask(client, mx, approve=seen["approve"], password=WRITE_KEY)
    assert done["lines"][0]["state"] == "done", done


def blocked(mx):
    rows = [r for r in mx.rules[OFFICE] if fm.ours(r)]
    assert mx.rules[OFFICE][len(rows) :] == OWN  # theirs, as they were, below
    assert all(r["policy"] == "deny" and r["srcCidr"] == "Any" for r in rows)
    return [ip.removesuffix("/32") for r in rows for ip in r["destCidr"].split(",")]


def writes(mx):
    return [r for r in mx.requests if r.method == "PUT"]


def later(seconds=fm.SPACE + 60):
    fm.run_due(db.now() + seconds)


def kept():
    with db.engine.connect() as c:
        return db.run(c, "SELECT * FROM flare_meraki").mappings().first()


def test_review_confirm_and_remove(client, mx):
    site = next(s for s in page(client)["sites"] if s["site"] == SITE)
    assert [(f["id"], f["platform"]) for f in site["firewalls"]] == [(mx.uid, "meraki-mx")]  # fmt: skip
    seen = ask(client, mx)
    assert {x["part"]: x["state"] for x in seen["lines"]} == {"list": "change", "outbound": "change", "inbound": "skip"}  # fmt: skip
    assert "Your 2 own rules" in seen["lines"][1]["detail"] and not writes(mx)
    # The stored key may only read. One that may write is kept for this alone.
    refused = ask(client, mx, approve=seen["approve"])
    assert refused["key"] and mx.rules[OFFICE] == OWN and kept() is None
    turn_on(client, mx)
    assert blocked(mx) == ["45.9.20.5", "91.240.118.7"]  # IPv4 only
    assert mx.logs[OFFICE] is True
    assert WRITE_KEY not in str(dict(kept()))
    with db.engine.connect() as c:
        text = str(db.run(c, "SELECT * FROM audit").all())
    assert "set up on a Meraki MX" in text and WRITE_KEY not in text
    state = next(s for s in page(client)["sites"] if s["site"] == SITE)["meraki"]
    assert (state[0]["items"], state[0]["error"]) == (2, None)
    assert ask(client, mx)["lines"][0]["state"] == "ready"
    gone = ask(client, mx, remove=True)
    assert "Delete the 1 outbound rule named" in gone["lines"][0]["detail"]
    ask(client, mx, remove=True, approve=gone["approve"])
    assert mx.rules[OFFICE] == OWN and kept() is None
    assert ask(client, mx, remove=True)["lines"][0]["state"] == "ready"


def test_kept_up_to_date(client, mx):
    turn_on(client, mx)
    before = len(writes(mx))
    later()
    assert len(writes(mx)) == before  # the same list
    report("45.9.20.5", SCANNER)
    fm.run_due()
    assert len(writes(mx)) == before  # not yet an hour
    mx.rules[OFFICE].insert(0, dict(OWN[0], comment="New one"))  # somebody works there
    later()
    ours = [r for r in mx.rules[OFFICE] if fm.ours(r)]
    assert mx.rules[OFFICE] == [*ours, dict(OWN[0], comment="New one"), *OWN]
    assert "185.220.101.9/32" in ours[0]["destCidr"]
    assert "91.240.118.7" not in ours[0]["destCidr"]


def test_a_false_positive_leaves_at_once(client, mx):
    turn_on(client, mx)
    assert off(client, "45.9.20.5").is_success
    fm.run_due()
    assert blocked(mx) == ["91.240.118.7"]


def test_without_the_plugin_nothing_is_blocked(client, mx):
    turn_on(client, mx)
    client.post("/plugins", json={"plugin": "flare", "sites": {SITE: False}})
    later()
    assert mx.rules[OFFICE] == OWN
    plug_in(client, SITE)
    later(2 * fm.SPACE + 200)
    assert blocked(mx) == ["45.9.20.5", "91.240.118.7"]


def test_rules_deleted_in_the_dashboard_stay_deleted(client, mx):
    turn_on(client, mx)
    mx.rules[OFFICE] = [dict(r) for r in OWN]
    report(SCANNER)
    later()
    later(9 * fm.SPACE)
    assert mx.rules[OFFICE] == OWN and kept()["stopped"] == 1
    turn_on(client, mx)  # confirmed again
    assert blocked(mx) == [SCANNER]


def test_the_old_rules_come_back(client, mx):
    seen = ask(client, mx)
    mx.spoil = True
    failed = ask(client, mx, approve=seen["approve"], password=WRITE_KEY)
    assert "old rules were put back" in failed["error"]
    assert mx.rules[OFFICE] == OWN and mx.logs.get(OFFICE, True) is True and kept() is None
    # Changed between the review and the confirmation.
    mx.rules[OFFICE] = OWN[:1]
    failed = ask(client, mx, approve=seen["approve"], password=WRITE_KEY)
    assert "changed since you checked" in failed["error"]
    assert mx.rules[OFFICE] == OWN[:1]


def test_a_failure_is_shown_and_tried_again(client, mx):
    turn_on(client, mx)
    report(SCANNER)
    mx.refuse = ("l3FirewallRules",)
    later()
    assert kept()["error"] and not kept()["stopped"]
    mx.refuse = ()
    later(fm.SPACE + 90)
    assert blocked(mx) != [SCANNER]  # an hour between two tries
    later(fm.SPACE + fm.AGAIN + 90)
    assert blocked(mx) == [SCANNER] and kept()["error"] is None


def test_where_it_does_not_start(client, mx, monkeypatch):
    mx.templates.add(OFFICE)
    assert "configuration template" in ask(client, mx)["error"]
    mx.templates.clear()
    mx.rules[OFFICE] = [dict(OWN[0], schedule="nights")]
    assert "does not know" in ask(client, mx)["error"]
    monkeypatch.setattr(port_config, "enabled", lambda c: False)
    assert "Device changes are turned off" in ask(client, mx)["detail"]


def model(name):
    with db.engine.begin() as c:
        for r in db.run(c, "SELECT id,latest FROM devices WHERE platform='meraki-mx'").all():  # fmt: skip
            latest = json.loads(r.latest) | {"model": name}
            db.run(c, "UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(latest), i=r.id)  # fmt: skip


def test_an_mx_gets_no_more_than_its_model_should(client, mx):
    assert [fm.room(m) for m in ("MX64", "MX67C-NA", "MX68CW", "Z3", "", None, "MX999")] == [100] * 7  # fmt: skip
    assert [fm.room(m) for m in ("MX75", "MX85", "MX95", "MX105")] == [250] * 4
    assert [fm.room(m) for m in ("MX250", "MX450")] == [500] * 2
    report(*(f"45.{n // 250}.{n % 250}.9" for n in range(fm.MOST + 40)))
    assert "100 now, 100 at most" in ask(client, mx)["lines"][0]["detail"]
    turn_on(client, mx)
    rows = [r for r in mx.rules[OFFICE] if fm.ours(r)]
    assert len(rows) == 1 and len(blocked(mx)) == 100
    model("MX250")
    later()
    assert len([r for r in mx.rules[OFFICE] if fm.ours(r)]) == 5
    assert len(blocked(mx)) == fm.MOST and kept()["items"] == fm.MOST
    model("MX68")
    later(3 * fm.SPACE)
    assert len(blocked(mx)) == 100


def test_their_own_rules_count_too(client, mx):
    many = ",".join(f"10.{n}.0.0/16" for n in range(230))
    mx.rules[OFFICE] = [dict(OWN[0], destCidr=many)]
    report(*(f"45.0.{n}.9" for n in range(200)))
    left = 300 - 230 - len(str(OWN[0]["srcCidr"]).split(","))
    assert f"{left} now, {left} at most" in ask(client, mx)["lines"][0]["detail"]
    seen = ask(client, mx)
    done = ask(client, mx, approve=seen["approve"], password=WRITE_KEY)
    assert done["lines"][0]["detail"].startswith(f"{left} addresses")
    assert kept()["items"] == left
    many = ",".join(f"10.{n // 250}.{n % 250}.0/24" for n in range(400))
    mx.rules[OFFICE] = [mx.rules[OFFICE][0], dict(OWN[0], destCidr=many)]
    report("45.0.250.9", SCANNER)
    before = len(writes(mx))
    later()
    assert "adds none" in kept()["error"] and kept()["stopped"] == 1
    assert len(writes(mx)) == before


def test_no_write_without_a_change_and_none_after_a_refusal(client, mx):
    turn_on(client, mx)
    before = len(writes(mx))
    # Seen again on the same day: the same addresses, in whatever order.
    with db.engine.begin() as c:
        db.run(c, "UPDATE flare_reports SET last_seen=last_seen+5,tries=tries+9")
    for n in range(1, 5):
        later(n * fm.SPACE + 60)
    assert len(writes(mx)) == before
    report(SCANNER)
    mx.deny = True
    later(6 * fm.SPACE)
    assert "refused" in kept()["error"] and kept()["stopped"] == 1
    tried = len(writes(mx))
    mx.deny = False
    report("45.9.20.99")
    later(20 * fm.SPACE)
    assert len(writes(mx)) == tried  # not before somebody confirms again
    turn_on(client, mx)
    assert kept()["stopped"] == 0


def test_logged_where_the_network_logs(client, mx):
    report("45.0.0.9")
    turn_on(client, mx)
    rows = [r for r in mx.rules[OFFICE] if fm.ours(r)]
    # Logged only where the network sends its connections somewhere.
    assert not rows[0]["syslogEnabled"]
    mx.syslog[OFFICE] = [{"host": "10.0.0.9", "port": 514, "roles": ["Flows"]}]
    report("45.9.20.5")
    later()
    assert mx.rules[OFFICE][0]["syslogEnabled"] is True


def test_nobody_else_can(client, mx):
    from test_flare import bravo

    bravo(client)
    login(client, "bravo-admin")
    answer = client.post("/flare/firewall", json={"device": mx.uid})
    assert answer.status_code == 404


def test_the_key_goes_nowhere_else(mx):
    seen = []

    def elsewhere(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"location": "https://example.net/x"})

    writer = fm.Writer(("api.meraki.com", "1", OFFICE), KEY, httpx.MockTransport(elsewhere))  # fmt: skip
    with pytest.raises(fm.MerakiProblem):
        asyncio.run(writer.put(["45.9.20.5"]))
    assert set(seen) == {"api.meraki.com"}
