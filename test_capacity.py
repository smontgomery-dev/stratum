"""Forecasts of uplinks, PoE budgets and DHCP ranges (capacity.py)."""

import json
import random

import pytest

import capacity
from test_app import device, login

DAY, HOUR = 86400, 3600
WEEKEND = (2, 3)  # day numbers since 1970 that are a Saturday or Sunday, modulo 7
TODAY = 20000


def days(count, value, *, noise=0.0, weekend=1.0, seed=1):
    dice = random.Random(seed)
    out = []
    for i in range(count):
        day = TODAY - count + i
        used = value(i) * (weekend if day % 7 in WEEKEND else 1)
        out.append((day, used * (1 + dice.uniform(-noise, noise))))
    return out


# ------------------------------------------------------------------ the trend


def test_steady_growth_gets_a_date_inside_its_range():
    # 40 to 60 of 100 in 60 days: a third of a point per day, so 80 is 60 days away.
    found = capacity.trend(days(60, lambda i: 40 + i / 3, noise=0.03), 100, 0.8)
    assert found.state == "filling"
    assert found.per_day == pytest.approx(1 / 3, rel=0.15)
    assert found.left == pytest.approx(60, abs=12)
    assert found.early < found.left < found.late


def test_quiet_weekends_are_not_a_trend_and_do_not_hide_one():
    flat = capacity.trend(days(60, lambda i: 50, noise=0.05, weekend=0.2), 100, 0.8)
    assert flat.state == "steady" and flat.left is None
    grows = capacity.trend(
        days(60, lambda i: 40 + i / 3, noise=0.03, weekend=0.2), 100, 0.8
    )
    assert grows.state == "filling" and grows.left == pytest.approx(60, abs=15)


@pytest.mark.parametrize("seed", range(40))
def test_noise_alone_rarely_gets_a_date(seed):
    found = capacity.trend(days(90, lambda i: 50, noise=0.2, seed=seed), 100, 0.8)
    assert found.state != "filling" or found.left > 90


def test_a_jump_is_not_growth():
    jumped = days(60, lambda i: 10 if i < 30 else 40, noise=0.05)
    found = capacity.trend(jumped, 100, 0.8)
    assert found.state == "steady" and found.changed
    assert found.since == pytest.approx(TODAY - 30, abs=1)
    # Too soon after it to say anything.
    late = capacity.trend(
        days(60, lambda i: 10 if i < 50 else 40, noise=0.05), 100, 0.8
    )
    assert late.state == "learning" and late.changed
    # New devices every few weeks are growth.
    stairs = days(90, lambda i: 20 + 10 * (i // 18), noise=0.02)
    assert capacity.trend(stairs, 100, 0.9).state == "filling"


def test_one_odd_day_moves_nothing():
    rows = days(60, lambda i: 30, noise=0.02)
    rows[40] = (rows[40][0], 95.0)
    found = capacity.trend(rows, 100, 0.8)
    assert found.state == "steady" and found.level < 32


def test_a_date_is_never_further_than_the_days_support():
    slow = days(30, lambda i: 10 + i / 10, noise=0.001)
    assert capacity.trend(slow, 100, 0.8).state == "growing"
    assert capacity.trend(days(10, lambda i: 10 + i), 100, 0.8).state == "learning"
    assert capacity.trend(days(10, lambda i: 90), 100, 0.8).state == "full"
    falls = capacity.trend(days(60, lambda i: 60 - i / 3), 100, 0.8)
    assert falls.state == "steady" and falls.per_day < 0


@pytest.mark.parametrize(
    "length,words",
    [(0.4, "1 day"), (9, "9 days"), (42, "6 weeks"), (120, "4 months")],
)
def test_lengths_in_words(length, words):
    assert capacity.about(length) == words


# ------------------------------------------------------------------ the store

SWITCH = {
    "status": "online",
    "ports": [
        {"port": "Te1/1/1", "state": "connected", "speed": "1G", "rx_bps": 1, "tx_bps": 1},
        {"port": "Gi1/0/1", "state": "connected", "speed": "1G", "rx_bps": 1, "tx_bps": 1},
        {"port": "Gi1/0/2", "state": "connected", "speed": "1G", "rx_bps": 1, "tx_bps": 1},
        {"port": "Te1/1/2", "state": "connected", "speed": "10G"},
    ],
    "neighbors": [
        {"port": "Te1/1/1", "remote_name": "core-1", "capabilities": ["bridge", "router"]},
        {"port": "Te1/1/2", "remote_name": "core-2", "capabilities": ["bridge"]},
        {"port": "Gi1/0/2", "remote_name": "ap-7", "capabilities": ["bridge", "access-point"]},
    ],
    "poe": [
        {"unit": "1", "used": 500, "budget": 740},
        {"unit": "2", "used": 100, "budget": 740},
    ],
}  # fmt: skip


@pytest.fixture
def site(client):
    """60 days of one switch and one DHCP range, all growing except stack member 2."""
    import db

    login(client)
    uid = client.post("/devices", json=dict(device, name="edge-1", site="Lab")).json()[
        "id"
    ]
    t = db.now()
    today = (t - HOUR) // DAY
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE devices SET latest=:l WHERE id=:i",
            l=json.dumps(SWITCH),
            i=uid,
        )
        db.run(
            c,
            """INSERT INTO dhcp_servers(id,tenant,site,name,address,token_hash,token_hint,
            created,actor) VALUES('dhcp-1','default','Lab','dc-1','192.0.2.5','h','h',1,'a')""",
        )
        db.run(
            c,
            """INSERT INTO dhcp_scopes(server,scope,tenant,prefix,name,first_ip,last_ip,
            free,used,details,updated) VALUES('dhcp-1','192.0.2.0','default','192.0.2.0/24',
            'Guests','192.0.2.11','192.0.2.210',60,140,'{}',:t)""",
            t=t,
        )
        for i in range(60):
            for hour in range(24):
                busy = 0.4 + i / 300 if hour == 15 else 0.1
                stamp = (today - 60 + i) * DAY + hour * HOUR
                rate = int(busy * 1e9)
                ports = {
                    p: [30, 30 * rate, 30, rate, 1, 30, 10**9]
                    for p in ("Te1/1/1", "Gi1/0/1", "Gi1/0/2")
                }
                one = 440 + 2 * i
                metrics = {
                    "poe": [30, 0, one + 100, 0],
                    "poe/1": [30, 0, one, 0],
                    "poe/2": [30, 0, 100, 0],
                }
                db.run(
                    c,
                    """INSERT INTO history(device,step,bucket,online,metrics,ports,rolled)
                    VALUES(:d,3600,:b,30,:m,:p,1)""",
                    d=uid,
                    b=stamp,
                    m=json.dumps(metrics),
                    p=json.dumps(ports),
                )
                db.run(
                    c,
                    """INSERT INTO dhcp_usage(server,scope,bucket,tenant,used,size)
                    VALUES('dhcp-1','192.0.2.0',:b,'default',:u,200)""",
                    b=stamp,
                    u=80 + i,
                )
    return client, uid, t


def test_a_round_forecasts_uplinks_power_and_ranges(site):
    client, uid, t = site
    capacity.work(t)
    body = client.get("/capacity").json()
    found = {(f["kind"], f["subject"]): f for f in body["forecasts"]}
    # Not the desk port, not the access point, not the link that reports no traffic.
    assert set(found) == {
        ("uplink", "Te1/1/1"),
        ("poe", "1"),
        ("poe", "2"),
        ("dhcp", "192.0.2.0"),
    }
    up = found["uplink", "Te1/1/1"]
    assert up["state"] == "filling" and up["detail"] == "core-1"
    # 0.597 on the last day and 1/300 per day: 80% about 61 days later.
    assert (up["full_at"] - t) / DAY == pytest.approx(61, abs=3)
    assert found["poe", "1"]["label"] == "edge-1 · member 1"
    assert (found["poe", "1"]["full_at"] - t) / DAY == pytest.approx(54, abs=3)
    assert found["poe", "2"]["state"] == "steady"
    assert (found["dhcp", "192.0.2.0"]["full_at"] - t) / DAY == pytest.approx(61, abs=3)
    # The soonest first.
    assert body["forecasts"][0]["kind"] == "poe"

    days = client.get(
        "/capacity/days", params={"source": uid, "kind": "uplink", "subject": "Te1/1/1"}
    ).json()["points"]
    assert len(days) == 60 and days[-1]["used"] == pytest.approx(0.4e9 + 59e9 / 300, 1)


def test_a_second_round_reads_only_new_days_and_drops_what_is_gone(site, monkeypatch):
    import db

    client, uid, t = site
    capacity.work(t)
    read = []
    monkeypatch.setattr(
        capacity,
        "_busiest",
        lambda rows, *a, real=capacity._busiest: (
            read.append(len(rows)) or real(rows, *a)
        ),
    )
    capacity.work(t + 60)
    assert read == [24]
    with db.engine.begin() as c:
        alone = dict(SWITCH, neighbors=[], poe=None)
        db.run(
            c, "UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(alone), i=uid
        )
        db.run(c, "UPDATE dhcp_scopes SET active=0")
    capacity.work(t + 120)
    assert client.get("/capacity").json()["forecasts"] == []


def test_a_day_with_few_hours_does_not_count(site):
    import db

    _, _, t = site
    with db.engine.begin() as c:
        last = ((t - HOUR) // DAY - 1) * DAY
        db.run(c, "DELETE FROM history WHERE bucket>=:b", b=last + 6 * HOUR)
    capacity.work(t)
    with db.engine.connect() as c:
        newest = db.run(c, "SELECT MAX(day) FROM capacity_days").scalar()
    assert newest == last // DAY - 1


def test_only_the_own_organization_and_site(site):
    import db

    client, _, t = site
    capacity.work(t)
    ask = {"source": "dhcp-1", "kind": "dhcp", "subject": "192.0.2.0"}
    assert len(client.get("/capacity/days", params=ask).json()["points"]) == 60
    assert client.get("/capacity?site=Nowhere").status_code == 404
    assert client.get("/capacity/days", params=dict(ask, source="x")).status_code == 404
    person = {"tenant": "default", "scope": None, "monitor_only": True}
    kinds = {f["kind"] for f in capacity.overview(person)["forecasts"]}
    assert kinds == {"uplink", "poe"}  # DHCP says something about clients
    with pytest.raises(capacity.HTTPException):
        capacity.series(person, "dhcp-1", "dhcp", "192.0.2.0")
    other = {"tenant": "other", "scope": None}
    assert capacity.overview(other)["forecasts"] == []
    with db.engine.connect() as c:
        assert capacity.listing(c, "default", "Elsewhere") == []


def test_alert_starts_at_30_days_and_ends_over_45(site):
    import alerts
    import db

    client, _, t = site
    capacity.work(t)
    saved = client.post(
        "/alerts", json={"site": "Lab", "kind": "capacity", "channels": ["push"]}
    )
    assert saved.status_code == 200, saved.text

    def turn(days):
        with db.engine.begin() as c:
            db.run(
                c,
                "UPDATE capacity_forecasts SET full_at=:f WHERE kind='uplink'",
                f=db.now() + days * DAY,
            )
            db.run(c, "UPDATE alert_rules SET due=0")
        alerts.evaluate()
        with db.engine.connect() as c:
            return [
                r.message
                for r in db.run(c, "SELECT message FROM alert_events ORDER BY stamp")
            ]

    assert turn(40) == []
    (first,) = turn(20)
    assert first.startswith("Uplink edge-1 · Te1/1/1 · will be full in about 3 weeks")
    assert len(turn(40)) == 1  # still told
    assert any("no longer" in m for m in turn(50))


def test_recommendation_names_what_to_do(site):
    client, _, t = site
    capacity.work(t)
    found = [
        x
        for x in client.get("/recommendations").json()["findings"]
        if x["rule"] == "capacity_forecast"
    ]
    assert len(found) == 3 and {x["severity"] for x in found} == {"low"}
    assert {x["subject"] for x in found} == {
        "Uplink Te1/1/1",
        "PoE power 1",
        "DHCP range Guests",
    }


# ------------------------------------------------------------------ PoE per vendor


def test_poe_in_history_keeps_members_apart():
    import history

    found = history.figures(SWITCH)
    assert found["poe"][1] == 600 and found["poe/1"][1] == 500
    one = dict(SWITCH, poe=SWITCH["poe"][:1])
    assert "poe/1" not in history.figures(one)
    assert "poe" not in history.figures(dict(SWITCH, poe=None))


def test_poe_units_refuse_what_makes_no_sense():
    import drivers

    assert drivers.poe_unit(1, "124.60", "740.00") == {
        "unit": "1",
        "used": 124.6,
        "budget": 740.0,
    }
    for used, budget in ((None, 740), (10, 0), (-1, 740), ("nan", 740), ("n/a", 1)):
        assert drivers.poe_unit(1, used, budget) is None
    assert drivers.poe_units([None]) == {}


def test_fortiswitch_adds_up_its_ports():
    from drivers import FortiFabric

    row = {
        "max_poe_budget": 370,
        "ports": [{"port_power": 4.5}, {"port_power": 0}, {"interface": "port3"}],
    }
    assert FortiFabric.power(row) == {
        "poe": [{"unit": "1", "used": 4.5, "budget": 370.0}]
    }
    assert FortiFabric.power({"max_poe_budget": 0, "ports": row["ports"]}) == {}
    assert FortiFabric.power({}) == {}


def test_poe_crosses_the_connector():
    import remote_results

    sent = {"status": "online", "ports": None, "poe": SWITCH["poe"]}
    kept = remote_results.normalize(sent, "catalyst")
    assert kept["poe"][0] == {"unit": "1", "used": 500, "budget": 740}
