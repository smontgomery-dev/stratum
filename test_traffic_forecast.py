"""Projected connector traffic (2026-12-24): what a site's connector will send and
receive, from its measured days. Documentation addresses only."""

import random
from pathlib import Path

import pytest

import db
import hub_traffic
import traffic_forecast as forecast
from test_connectors import EMPTY, PAIR, SITE

DAY = 86400
MB = 1_000_000


def series(count, value, *, noise=0.05, weekend=1.0, last=20_000, seed=1):
    dice = random.Random(seed)
    out = []
    for i in range(count):
        day = last - count + 1 + i
        quiet = weekend if day % 7 in (2, 3) else 1
        out.append((day, value(i) * quiet * (1 + dice.uniform(-noise, noise))))
    return tuple(out)


def month(points, ahead=0, download=0.0):
    line = forecast.fit(points)
    return forecast.total(line, line.last + 1 + ahead, 30, download)


# ------------------------------------------------------------------ the projection


def test_growth_goes_on_and_the_range_widens():
    # 100 MB a day, 1 MB more every day, for 60 days.
    points = series(60, lambda i: (100 + i) * MB)
    line = forecast.fit(points)
    assert line.slope == pytest.approx(MB, rel=0.15)
    soon, late = month(points), month(points, 90)
    assert soon["expected"] == pytest.approx(
        sum(160 + i for i in range(30)) * MB, rel=0.05
    )
    assert late["expected"] == pytest.approx(
        sum(250 + i for i in range(30)) * MB, rel=0.1
    )
    for t in (soon, late):
        assert t["low"] < t["expected"] < t["high"]
    assert late["high"] - late["low"] > soon["high"] - soon["low"]
    assert forecast.reach(line) == 180


@pytest.mark.parametrize("seed", range(20))
def test_the_real_month_is_in_the_range(seed):
    points = series(90, lambda i: (200 + i) * MB, noise=0.15, weekend=0.4, seed=seed)
    found = month(points[:60])
    real = sum(v for _, v in points[60:])
    wide = found["high"] - found["low"]
    # 90% of the time by design. A miss is a near miss.
    assert found["low"] - wide * 0.3 < real < found["high"] + wide * 0.3


def test_steady_site_with_quiet_weekends_stays_as_it_is():
    points = series(60, lambda i: 100 * MB, weekend=0.2)
    line = forecast.fit(points)
    assert line.slope == 0
    # Four whole weeks, as the last eight were on average.
    assert forecast.total(line, 20_001, 28)["expected"] == pytest.approx(
        sum(v for _, v in points[-56:]) / 2, rel=0.03
    )
    # The coming weekend is projected quiet too.
    days = {d % 7: line.at(d) + line.weekday[d % 7] for d in range(20_001, 20_008)}
    assert days[2] < 0.3 * days[5]


def test_a_storm_does_not_set_the_level():
    points = list(series(40, lambda i: 100 * MB))
    points[20] = (points[20][0], 5_000 * MB)
    assert month(tuple(points))["expected"] == pytest.approx(3_000 * MB, rel=0.05)


def test_after_a_jump_only_the_new_days_count():
    found = forecast.fit(series(60, lambda i: (50 if i < 30 else 200) * MB))
    assert found.changed and found.slope == 0
    assert found.at(20_010) == pytest.approx(200 * MB, rel=0.05)


def test_few_days_are_early_and_only_a_month_ahead():
    line = forecast.fit(series(5, lambda i: 100 * MB))
    assert line.slope == 0 and forecast.reach(line) == 30
    t = forecast.total(line, 20_001, 30)
    assert t["low"] <= 0.76 * t["expected"] and t["high"] >= 1.24 * t["expected"]


# ------------------------------------------------------------------ what is counted


def test_bytes_are_counted_by_type():
    import json

    message = dict(
        EMPTY,
        poll={"id": "job", "ports": ["x" * 50]},
        check="busy",
        syslog=[
            {"raw": "a" * 80},
            {"raw": "b" * 80},
            {"raw": "c" * 80},
            {"raw": "d" * 80},
        ],
        flows={"rows": [1, 2, 3]},
        decrypted={"rows": ["host"]},
        lan="192.0.2.5",
    )
    found = hub_traffic.counts(message, firewall_lines=3)
    assert found["bytes"] == len(json.dumps(message, separators=(",", ":")))
    types = found["types"]
    assert set(types) == {"devices", "logs", "firewall", "flows", "decrypted"}
    assert types["firewall"] == pytest.approx(3 * types["logs"], abs=4)
    assert sum(types.values()) < found["bytes"]
    assert hub_traffic.counts(dict(EMPTY))["types"] == {}


def rows(sql="SELECT * FROM connector_days ORDER BY bucket,kind", **values):
    with db.engine.connect() as c:
        return [dict(r) for r in db.run(c, sql, **values).mappings()]


@pytest.fixture
def paired(client, monkeypatch, tmp_path):
    import connector_pki
    import connectors
    from test_connectors import prepare
    from test_tunnel import site_folder

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    code = prepare(client)["code"]
    _, fingerprint = site_folder(tmp_path, connector_pki)
    client.identity = connectors.authenticate(fingerprint, code)
    client.fingerprint = fingerprint
    return client


def test_exchange_counts_both_ways_per_day(paired, monkeypatch):
    import connector_hub as hub

    line = {"source": "192.0.2.20", "raw": "<187>link down", "transport": "udp"}
    hub.exchange(paired.identity, dict(EMPTY, syslog=[line]))
    hub.exchange(paired.identity, dict(EMPTY))
    kept = {r["kind"]: r for r in rows()}
    assert set(kept) == {"all", "logs"}
    total = kept["all"]
    assert total["exchanges"] == total["replies"] == 2 and total["spans"] == 1
    assert total["sent"] > 0 and total["bytes"] > kept["logs"]["bytes"] > 0
    assert total["bucket"] % DAY == 0
    # A later ten minutes of the same day is one more span.
    remote = {"id": total["connector"], "tenant": total["tenant"], "site": SITE}
    with db.engine.begin() as c:
        for stamp in (total["bucket"] + 80_000, total["bucket"] + 80_001):
            db.run(c, "UPDATE connector_days SET seen=0")
            hub_traffic.record(c, remote, hub_traffic.counts(dict(EMPTY)), {}, stamp)
            break
    assert rows()[0]["spans"] == 2
    hub_traffic.download(paired.fingerprint, 5000)
    hub_traffic.download("nobody", 5000)
    assert [r["sent"] for r in rows() if r["kind"] == "software"] == [5000]


def test_days_outlive_the_ten_minute_rows(paired):
    import connector_hub as hub

    hub.exchange(paired.identity, dict(EMPTY))
    with db.engine.begin() as c:
        db.run(c, "UPDATE connector_traffic SET bucket=bucket-100*86400")
        db.run(c, "UPDATE connector_days SET bucket=bucket-100*86400")
        hub_traffic.prune(c)
    assert rows() and not rows("SELECT * FROM connector_traffic")
    with db.engine.begin() as c:
        db.run(c, "UPDATE connector_days SET bucket=bucket-400*86400")
        hub_traffic.prune(c)
    assert not rows()


def test_the_migration_keeps_the_days_already_counted(paired):
    with db.engine.begin() as c:
        for n in range(3):
            db.run(
                c,
                """INSERT INTO connector_traffic(tenant,site,connector,bucket,exchanges,bytes)
                VALUES('default',:s,'old',:b,10,1000)""",
                s=SITE,
                b=DAY * 20_000 + 600 * n,
            )
        script = Path(forecast.__file__).with_name("135.sql").read_text()
        backfill = script.split(";")[-1]
        db.run(c, backfill)
    (row,) = [r for r in rows() if r["connector"] == "old"]
    assert row["bucket"] == DAY * 20_000 and row["kind"] == "all"
    assert (row["bytes"], row["exchanges"], row["spans"]) == (3000, 30, 3)
    assert row["replies"] == 0, "the reply was not counted then"


# ------------------------------------------------------------------ the page


def measure(
    site, days, daily, *, connector="c1", sent=4 * MB, spans=144, tenant="default"
):
    """Full days up to yesterday."""
    today = db.now() // DAY
    with db.engine.begin() as c:
        for i in range(days):
            for kind, size in (("all", daily(i)), ("logs", daily(i) // 2)):
                db.run(
                    c,
                    """INSERT INTO connector_days(tenant,site,connector,bucket,kind,bytes,sent,
                    exchanges,replies,spans,seen) VALUES(:t,:s,:conn,:b,:k,:n,:sent,:x,:x,:spans,0)""",
                    t=tenant,
                    s=site,
                    conn=connector,
                    b=(today - days + i) * DAY,
                    k=kind,
                    n=size,
                    sent=sent if kind == "all" else 0,
                    x=49_000 if kind == "all" else 0,
                    spans=spans,
                )


def test_overview_and_detail(paired):
    assert paired.post(
        "/sites", json={"name": "new", "networks": "192.0.2.224/28"}
    ).is_success
    assert paired.post("/connectors", json=dict(PAIR, site="new", name="n1")).is_success
    empty = {s["site"]: s for s in paired.get("/traffic/projection").json()["sites"]}
    assert empty[SITE]["state"] == empty["new"]["state"] == "none"

    measure(SITE, 60, lambda i: (300 + 5 * i) * MB)
    with db.engine.begin() as c:
        # The connector belongs to the renamed site now; its days follow it.
        db.run(c, "UPDATE connector_days SET site='former name' WHERE connector='c1'")
        db.run(
            c,
            "UPDATE connector_days SET connector=(SELECT id FROM site_connectors WHERE site=:s)",
            s=SITE,
        )
    data = paired.get("/traffic/projection").json()
    found = {s["site"]: s for s in data["sites"]}
    grown = found[SITE]
    assert grown["state"] == "measured" and grown["days"] == 60
    assert grown["later_days"] == 180
    assert grown["later"]["expected"] > grown["next30"]["expected"] > grown["last30"]
    # Counted bytes plus spacing, packets, headers and the download.
    assert grown["next30"]["expected"] > 30 * 600 * MB * 1.1
    assert data["per_device"]["sites"] == 1

    # A site with devices and no days is estimated from the measured one.
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET site='new' WHERE name='other'")
    estimated = {
        s["site"]: s for s in paired.get("/traffic/projection").json()["sites"]
    }["new"]
    assert estimated["state"] == "estimate" and estimated["devices"] == 1
    assert estimated["next30"]["low"] < estimated["next30"]["expected"]

    one = paired.get("/traffic/projection/site", params={"site": SITE}).json()
    assert len(one["points"]) == 60 and len(one["ahead"]) == 180
    assert one["ahead"][0]["at"] == one["points"][-1]["at"] + DAY
    assert 4 <= len(one["months"]) <= 6
    assert one["types"]["logs"] == pytest.approx(one["types"]["checkins"], rel=0.01)
    assert paired.get("/traffic/projection/site?site=nowhere").status_code == 404


def test_days_the_connector_was_away_are_not_a_trend(paired):
    measure(SITE, 30, lambda i: 100 * MB, spans=60)
    site = next(
        s
        for s in paired.get("/traffic/projection").json()["sites"]
        if s["site"] == SITE
    )
    assert site["days"] == 0 and site["state"] != "measured"


def test_only_platform_administrators_and_their_organizations(client):
    from test_tenant_isolation import login, provision

    provision(client)
    for path in ("/traffic/projection", "/traffic/projection/site?site=alphasite"):
        login(client, "alpha-admin")
        assert client.get(path).status_code == 403
