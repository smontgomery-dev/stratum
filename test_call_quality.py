"""Troubleshooting › Call quality: what a connector's rows become, what caused a bad call, and
who may see it. The figures are made up; test_call_meter.py covers the measuring."""

import json

import pytest

import call_quality
import db
import decrypted
from test_connectors import SITE
from test_decrypted import CARDS, exchange, intake, sql
from test_receiver_ports import paired

CLIENT, OTHER, THIRD = "10.20.0.5", "10.20.0.6", "10.20.0.7"
TEAMS, PHONE = "52.113.10.20", "198.51.100.9"
WIDE = CARDS | {"wide": True}
GOOD = {"got": 3000, "lost": 0, "jitter": 200, "cuts": 0, "gap": 0}
LOSSY = {"got": 2700, "lost": 300, "jitter": 400, "cuts": 3, "gap": 900}


@pytest.fixture
def site(client):
    """A site whose connector can read a copy, with call quality on."""
    uid, identity = paired(client, kind="native")
    intake()
    exchange(identity, capture_sources=WIDE)
    assert client.post(
        "/calls/settings", json={"site": SITE, "enabled": True}
    ).is_success
    return client, uid, identity


@pytest.fixture
def start():
    return db.now() // 60 * 60 - 600


def row(at, way="out", client=CLIENT, far=TEAMS, media="audio", app="", missed=0, port=3479, **more):  # fmt: skip
    m = GOOD | more
    ends = [client, 50000, far, port]
    if way == "in":
        ends = ends[2:] + ends[:2]
    return [at, *ends, media, app, 0, 60, m["got"], m["lost"], m["jitter"], m["cuts"], m["gap"], missed]  # fmt: skip


def talk(start, minutes=5, out=GOOD, back=GOOD, **more):
    return [
        r
        for n in range(minutes)
        for r in (
            row(start + 60 * n, **out, **more),
            row(start + 60 * n, "in", **back, **more),
        )
    ]


def send(identity, rows, uid="b1", clock=None, **status):
    t = db.now()
    return exchange(
        identity,
        {
            "batch": {"id": uid, "at": t, "rows": [], "found": [], "calls": rows},
            "clock": clock or t,
            "status": {
                "code": "reading", "interface": "*", "frames": 9, "connections": 0,
                "requests": 0, "encrypted": 0,
                "calls": {"code": "reading", "streams": 2, "heard": 2}, **status,
            },
        },
    )  # fmt: skip


def listing(console, **more):
    r = console.get("/calls", params={"site": SITE, **more})
    assert r.status_code == 200, r.text
    return r.json()


def judged(client, identity, rows):
    """The only call of these rows, judged, in full."""
    send(identity, rows)
    call_quality.work()
    (call,) = listing(client)["calls"]
    return client.get("/calls/" + call["id"]).json()


# ------------------------------------------------------------------ settings


def test_off_until_an_administrator_turns_it_on(client, start):
    _, identity = paired(client, kind="native")
    intake()
    exchange(identity, capture_sources=WIDE)
    assert listing(client)["sites"][0]["state"] == "off"
    # Intrusion detection reads the same copy. Without it, nothing is read.
    alone = {"site": SITE, "enabled": False}
    assert client.post("/intrusion/settings", json=alone).is_success
    assert "decrypted" not in exchange(identity)["config"]
    send(identity, talk(start))  # not asked for: not stored
    assert not sql("SELECT 1 FROM calls")

    on = {"site": SITE, "enabled": True}
    assert client.post("/calls/settings", json=on).is_success
    assert exchange(identity)["config"]["decrypted"] == {"interface": "*", "calls": True}  # fmt: skip
    assert client.post("/calls/settings", json=on | {"enabled": False}).is_success
    assert "decrypted" not in exchange(identity)["config"]
    actions = {a["action"] for a in client.get("/audit").json()}
    assert {"turn on call quality", "turn off call quality"} <= actions


def test_it_shares_the_reader_with_intrusion_detection(site):
    client, _, identity = site
    on = {"site": SITE, "enabled": True}
    assert client.post("/intrusion/settings", json=on).is_success
    assert exchange(identity)["config"]["decrypted"]["calls"] is True
    assert client.post("/calls/settings", json=on | {"enabled": False}).is_success
    assert exchange(identity)["config"]["decrypted"] == {"interface": "*"}


@pytest.mark.parametrize(
    ("status", "state"),
    [
        ({}, "reading"),
        ({"calls": {"code": "reading", "streams": 0, "heard": 0}, "frames": 10**6}, "listening"),
        ({"calls": {"code": "reading", "streams": 0, "heard": 0}, "frames": 0}, "waiting"),
        ({"calls": {"code": "old"}}, "old"),
        ({"calls": None}, "update"),
    ],
)  # fmt: skip
def test_it_says_what_is_missing(site, status, state):
    client, _, identity = site
    send(identity, [], **status)
    (here,) = listing(client)["sites"]
    assert here["state"] == state
    assert bool(here["command"]) == (state == "old")


def test_only_administrators(site, start):
    client, _, identity = site
    send(identity, talk(start))
    uid = listing(client)["calls"][0]["id"]
    sql("UPDATE users SET role='viewer' WHERE role='admin'")
    for answer in (
        client.get("/calls"),
        client.get("/calls/" + uid),
        client.post("/calls/settings", json={"site": SITE, "enabled": False}),
        client.post("/calls/clear", json={"site": SITE}),
    ):
        assert answer.status_code == 403, answer.text


def test_one_organization_never_sees_the_calls_of_another(site, start):
    client, _, identity = site
    send(identity, talk(start))
    uid = listing(client)["calls"][0]["id"]
    user = {"tenant": "elsewhere", "scope": "", "role": "admin", "name": "x"}
    assert call_quality.listing(user)["calls"] == []
    with pytest.raises(Exception, match="not found"):
        call_quality.detail(user, uid)
    scoped = {"tenant": "default", "scope": "Another site", "role": "admin"}
    with pytest.raises(Exception, match="not found"):
        call_quality.detail(scoped, uid)


# ------------------------------------------------------------------ calls from rows


def test_a_good_call(site, start):
    client, _, identity = site
    call = judged(client, identity, talk(start))
    assert (call["verdict"], call["service"], call["client"]) == ("good", "Microsoft Teams", CLIENT)  # fmt: skip
    assert call["causes"] == [] and call["audio"] and not call["video"]
    assert (call["started"], call["ended"]) == (start, start + 300)
    assert len(call["minutes"]) == 10 and call["minutes"][0]["jitter"] == 2
    page = listing(client)
    assert page["totals"] == {"poor": 0, "fair": 0, "good": 1, "unknown": 0}
    assert sum(x["good"] for x in page["timeline"]) == 1


def test_the_streams_of_one_call_are_one_call(site, start):
    client, _, identity = site
    # Teams moves to another relay, and video joins. A second call comes later.
    rows = [
        *talk(start - 1200, 3),
        *talk(start - 1020, 2, far="52.114.1.1"),
        *talk(start - 1080, 2, media="video", port=3480),
        *talk(start, 2),
        *talk(start, 2, client=OTHER),
    ]
    send(identity, rows[:7])
    send(identity, rows[7:], uid="b2")
    send(identity, rows[7:], uid="b2")  # sent twice, stored once
    calls = listing(client)["calls"]
    assert sorted((c["client"], c["started"] - start, c["video"]) for c in calls) == [
        (CLIENT, -1200, True), (CLIENT, 0, False), (OTHER, 0, False),
    ]  # fmt: skip


def test_an_untrusted_row_is_dropped(site, start):
    _client, _, identity = site
    fine = row(start)
    broken = [
        None, [], fine[:-1], [*fine, 1], [start + 1, *fine[1:]], [True, *fine[1:]],
        [start, "<b>", *fine[2:]], [*fine[:5], "text", *fine[6:]],
        [*fine[:9], -1, *fine[10:]], [*fine[:9], 1.5, *fine[10:]],
        [start - 86400, *fine[1:]], [start + 86400 - (start % 60), *fine[1:]],
    ]  # fmt: skip
    send(identity, broken)
    assert not sql("SELECT 1 FROM calls")
    send(identity, [*broken, fine], uid="b2")
    assert len(sql("SELECT 1 FROM calls")) == 1


def test_the_clock_of_the_site_may_be_off(site, start):
    client, _, identity = site
    send(identity, talk(start - 7200), clock=db.now() - 7200)
    assert listing(client)["calls"][0]["started"] == start


def test_a_minute_that_the_reader_missed_says_nothing(site, start):
    client, _, identity = site
    call = judged(client, identity, talk(start, out=LOSSY, missed=1))
    assert call["verdict"] == "unknown" and call["minutes"][0]["state"] is None


# ------------------------------------------------------------------ the cause


def place(client=CLIENT, kind="wired", port="1/1/7", start=0):
    device = sql("SELECT id FROM devices WHERE site=:s", s=SITE)[0]["id"]
    sql(
        """INSERT INTO client_places(tenant,site,mac,device,kind,port,how,detail,ip,since,last_seen)
        VALUES('default',:s,:m,:d,:k,:p,'','{}',:ip,:a,:b)""",
        s=SITE, m="02:00:00:00:00:" + client[-1].zfill(2), d=device, k=kind, p=port, ip=client,
        a=start, b=db.now(),
    )  # fmt: skip
    return device


def cause(call):
    return [(c["code"], c["way"]) for c in call["causes"]]


def wifi(monkeypatch, verdict="poor", why="The signal is weak"):
    station = {"verdict": verdict, "cause": why, "fix": "Move closer.", "ap_name": "AP-3",
               "ssid": "Office", "band": "2.4 GHz", "rssi": -79}  # fmt: skip
    monkeypatch.setattr(call_quality, "_stations", lambda *_: lambda: {CLIENT: station})


def test_loss_before_the_firewall_with_poor_wifi(site, start, monkeypatch):
    client, _, identity = site
    wifi(monkeypatch)
    call = judged(client, identity, talk(start, out=LOSSY))
    assert call["verdict"] == "poor" and cause(call) == [("wifi", "out")]
    assert "10% of the packets were missing" in call["causes"][0]["what"]
    assert "The signal is weak at AP-3" in call["causes"][0]["said"][0]
    assert call["causes"][0]["fix"] == "Move closer."
    assert listing(client)["parts"][0]["part"] == "wifi"
    assert listing(client, part="wifi")["calls"] and not listing(client, part="beyond")["calls"]  # fmt: skip


def test_poor_wifi_that_the_packets_do_not_show(site, start, monkeypatch):
    client, _, identity = site
    wifi(monkeypatch)
    call = judged(client, identity, talk(start))
    assert call["verdict"] == "fair" and cause(call) == [("wifi_only", "")]


def test_a_damaged_cable(site, start):
    client, _, identity = site
    device = place()
    held = {"1/1/7": {"found": [{"text": "14 damaged frames in the last hour"}]}}
    sql(
        "INSERT INTO link_state(device,stamp,ports) VALUES(:d,:n,:p)",
        d=device, n=db.now(), p=json.dumps(held),
    )  # fmt: skip
    call = judged(client, identity, talk(start, out=LOSSY))
    assert cause(call) == [("cable", "out")]
    assert "1/1/7: 14 damaged frames" in call["causes"][0]["said"][0]


@pytest.mark.parametrize(
    ("others", "kind", "code"),
    [
        (LOSSY, "wired", "shared"),
        (GOOD, "wired", "device"),
        (GOOD, "wireless", "wifi_likely"),
        (GOOD, None, "inside"),
    ],
)
def test_other_calls_at_the_same_time_tell_more(site, start, others, kind, code):
    client, _, identity = site
    if kind:
        place(kind=kind)
    rows = talk(start, out=LOSSY)
    for other in (OTHER, THIRD):
        rows += talk(start, out=others, client=other)
    send(identity, rows)
    call_quality.work()
    call = next(c for c in listing(client)["calls"] if c["client"] == CLIENT)
    assert call["cause"]["code"] == code


def ping(start, lost=0, down=0):
    for n in range(5):
        sql(
            """INSERT INTO site_pings(tenant,site,at,seconds,down,sent,lost,latency,jitter,source,targets)
            VALUES('default',:s,:a,60,:d,60,:l,120,10,'','')""",
            s=SITE, a=start + 60 * n, l=lost, d=down,
        )  # fmt: skip


@pytest.mark.parametrize(
    ("lost", "others", "code"),
    [
        (6, GOOD, "line"),
        (0, GOOD, "beyond"),
        (None, LOSSY, "line_likely"),
        (None, None, "line_likely"),
    ],
)
def test_loss_on_the_way_to_the_site(site, start, lost, others, code):
    client, _, identity = site
    if lost is not None:
        ping(start, lost)
    rows = talk(start, back=LOSSY)
    if others:
        rows += talk(start, back=others, client=OTHER)
    send(identity, rows)
    call_quality.work()
    call = next(c for c in listing(client)["calls"] if c["client"] == CLIENT)
    assert call["cause"]["code"] == code


def test_a_full_line(site, start):
    client, _, identity = site
    device = sql("SELECT id FROM devices WHERE site=:s", s=SITE)[0]["id"]
    sql(
        """INSERT INTO wan_links(device,name,position,status,since,first_seen,speed,rx_bps,tx_bps,last_seen)
        VALUES(:d,'wan1',0,'up',0,0,100000000,97000000,1000,:n)""",
        d=device, n=db.now(),
    )  # fmt: skip
    call = judged(client, identity, talk(start, back=LOSSY))
    assert (
        cause(call) == [("full", "in")] and "97% full" in call["causes"][0]["said"][0]
    )


def test_a_call_inside_the_network(site, start):
    client, _, identity = site
    call = judged(client, identity, talk(start, back=LOSSY, far="10.30.0.9"))
    assert cause(call) == [("other_end", "in")]


def test_both_halves_when_both_are_to_blame(site, start):
    client, _, identity = site
    call = judged(client, identity, talk(start, out=LOSSY, back=LOSSY))
    assert {way for _, way in cause(call)} == {"in", "out"}


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        ([0] * 60, "good"),
        ([0] * 59 + [2], "fair"),
        ([0] * 57 + [2] * 3, "poor"),
        ([2, 0], "poor"),
        ([1, 0, 0, 0], "fair"),
        ([0] * 58 + [1] * 2, "good"),
        ([None, None], "unknown"),
        ([None, 0], "good"),
    ],
)
def test_the_verdict_of_a_call(states, expected):
    assert call_quality.verdict(states) == expected


# ------------------------------------------------------------------ told, kept, deleted


def test_several_poor_calls_raise_one_alert(site, start):
    _client, _, identity = site
    rows = [r for x in (CLIENT, OTHER) for r in talk(start, back=LOSSY, client=x)]
    send(identity, rows)
    call_quality.work()
    with db.engine.connect() as c:
        assert not list(call_quality.alerts(c, "default", SITE))
    send(identity, talk(start, back=LOSSY, client=THIRD), uid="b2")
    call_quality.work()
    with db.engine.connect() as c:
        ((key, label, down, words),) = call_quality.alerts(c, "default", SITE)
        assert (key, down) == ("internet", True) and "Internet connection" in label
        assert "3 clients" in words[0]
        gone = list(call_quality.alerts(c, "default", "Another site", {"internet": True}))  # fmt: skip
        assert gone[0][2] is False
        (event,) = call_quality.incident_events(c, "default", start - 60, db.now())
        assert event["site"] == SITE and event["page"] == "calls"


def test_the_alert_rule_can_be_chosen(site):
    client, _, _ = site
    assert listing(client)["sites"][0]["alerts"] is False
    rule = {"site": SITE, "kind": "calls", "channels": ["push"]}
    assert client.post("/alerts", json=rule).is_success
    assert listing(client)["sites"][0]["alerts"] is True


def test_filters(site, start):
    client, _, identity = site
    send(identity, [*talk(start, out=LOSSY), *talk(start, client=OTHER)])
    call_quality.work()
    assert [c["client"] for c in listing(client, show="bad")["calls"]] == [CLIENT]
    assert [c["client"] for c in listing(client, show="good")["calls"]] == [OTHER]
    assert [c["client"] for c in listing(client, client=OTHER)["calls"]] == [OTHER]
    assert [x["client"] for x in listing(client)["clients"]] == [CLIENT]
    for bad in ({"show": "x"}, {"part": "x"}, {"client": "x'"}):
        assert client.get("/calls", params=bad).status_code == 422


def test_old_calls_go_and_all_can_be_deleted(site, start, monkeypatch):
    client, _, identity = site
    send(identity, [*talk(start), *talk(start, client=OTHER)])
    with db.engine.begin() as c:
        monkeypatch.setattr(call_quality, "KEPT", 1)
        call_quality.prune(c, db.now())
    assert not sql("SELECT 1 FROM calls") or len(sql("SELECT 1 FROM calls")) == 1
    send(identity, talk(start, client=THIRD), uid="b2")
    with db.engine.begin() as c:
        call_quality.prune(c, db.now() + 86400 * 4000)
    assert not sql("SELECT 1 FROM calls") and not sql("SELECT 1 FROM call_minutes")
    send(identity, talk(start), uid="b3")
    assert client.post("/calls/clear", json={"site": SITE}).is_success
    assert not sql("SELECT 1 FROM call_minutes")
    assert decrypted.config  # the setting stays
    assert listing(client)["sites"][0]["enabled"]
