"""Long history: polls added up per 5 minutes, hour and day, and how long all is kept."""

import json

import pytest

import db
import history
import poll
import talkers
from test_app import login

NOW = 1_790_000_000 - 1_790_000_000 % 86400 + 15 * 3600  # 15:00 UTC


@pytest.fixture
def kept(client, monkeypatch):
    """Two switches at two sites, and a clock that stands still."""
    monkeypatch.setattr(history, "_rolled", 0.0)
    history.forget()
    for module in (history, talkers, poll):
        monkeypatch.setattr(module, "now", lambda: NOW)
    login(client)
    with db.engine.begin() as c:
        for i, site in ((1, "Campus"), (2, "Branch")):
            db.run(
                c,
                """INSERT INTO sites(tenant,name) VALUES('default',:s)
                ON CONFLICT DO NOTHING""",
                s=site,
            )
            db.run(
                c,
                """INSERT INTO devices(id,name,site,address,secret,platform,tenant,latest,collector)
                VALUES(:i,:n,:s,:a,'x','iosxe','default',:l,'local')""",
                i=f"sw{i}",
                n=f"switch-{i}",
                s=site,
                a=f"192.0.2.{i}",
                l=json.dumps(result(1, 1)),
            )
    yield client
    history.forget()


def result(rx, tx, status="online", cpu=20, state="connected"):
    return {
        "status": status,
        "health": {"cpu": cpu, "memory": 40},
        "learned_count": 12,
        "ports": [
            {
                "port": "Te1/1/1",
                "state": state,
                "speed": "1G",
                "description": "Uplink",
                "rx_bps": rx,
                "tx_bps": tx,
            },
            {"port": "Gi1/0/9", "state": "notconnect", "speed": None},
        ],
        "neighbors": [{"port": "Te1/1/1", "remote_name": "core-1"}],
    }


def store(device, stamp, found):
    with db.engine.begin() as c:
        poll.store_sample(c, device, stamp, json.dumps(found), found["status"])


def rows(step):
    with db.engine.connect() as c:
        return [
            dict(r)
            for r in db.run(
                c, "SELECT * FROM history WHERE step=:s ORDER BY device,bucket", s=step
            ).mappings()
        ]


def test_polls_add_up_per_hour_and_day(kept):
    start = NOW - 2 * 3600
    for i in range(30):  # one hour at two minutes: 100 Mbps, a burst in the middle
        rate = 900_000_000 if i == 15 else 100_000_000
        store(
            "sw1", start + i * 120, result(rate, 10_000_000, cpu=80 if i == 3 else 20)
        )
    store("sw1", start + 3600, {"status": "error", "reason": "Timeout"})
    fine = rows(300)
    assert len(fine) == 13 and sum(r["online"] for r in fine) == 30
    assert "Gi1/0/9" not in fine[0]["ports"], "a port that was down takes no space"
    assert history.roll() == 1 and history.roll() == 0
    hours, (day,) = rows(3600), rows(86400)
    assert [(r["online"], r["error"]) for r in hours] == [(30, 0), (0, 1)]
    n, rx, tx, rx_max, tx_max, up, speed = json.loads(day["ports"])["Te1/1/1"]
    assert (n, up, speed) == (30, 30, 10**9)
    assert rx == 29 * 100_000_000 + 900_000_000 and tx == 300_000_000
    assert (rx_max, tx_max) == (900_000_000, 10_000_000)
    assert json.loads(day["metrics"])["cpu"] == [30, 660, 80, 20]
    # Another poll of the same hour is added without counting the others again.
    store("sw1", start + 3500, result(100_000_000, 10_000_000))
    history.roll()
    assert rows(3600)[0]["online"] == 31 and rows(86400)[0]["online"] == 31


def test_port_and_device_over_time(kept):
    for i in range(24 * 30):
        store(
            "sw1",
            NOW - 86400 + i * 120,
            result(200_000_000 if i % 20 else 800_000_000, 1000),
        )
    history.roll()
    for hours, step in ((24, 300), (720, 3600), (8760, 86400)):
        found = kept.get(
            "/devices/sw1/long-history/port", params={"port": "Te1/1/1", "hours": hours}
        ).json()
        assert found["rows"] == step, hours
        s = found["summary"]
        assert s["rx"] == 230_000_000 and s["rx_max"] == 800_000_000
        assert s["up"] == 100 and s["speed"] == 10**9
        # 230 Mbps for a day is about 2.5 TB.
        assert abs(s["rx_bytes"] / (230e6 / 8 * 86400) - 1) < 0.02
        assert len(found["points"]) <= history.POINTS + 1
    found = kept.get("/devices/sw1/long-history", params={"hours": 24}).json()
    assert found["availability"] == 100 and found["ports"][0]["port"] == "Te1/1/1"
    assert found["series"]["cpu"][0]["avg"] == 20 and "ports_up" in found["series"]
    # A period in the past, and one without anything.
    past = {"port": "Te1/1/1", "hours": 24, "end": NOW - 10 * 86400}
    empty = kept.get("/devices/sw1/long-history/port", params=past).json()
    assert empty["points"] == [] and empty["summary"] is None
    assert kept.get("/devices/none/long-history").status_code == 404


def test_rankings_and_change(kept):
    for day in range(14):
        rate = 100_000_000 if day < 7 else 300_000_000
        for i in range(12):
            at = NOW - 86400 * (14 - day) + i * 7200 + 600
            store("sw1", at, result(rate, 0))
            store("sw2", at, result(rate // 10, 0, status="partial"))
        store("sw2", NOW - 86400 * (14 - day) + 900, {"status": "error"})
    history.roll()
    found = kept.get("/history/interfaces", params={"hours": 168}).json()
    first, second = found["interfaces"]
    assert (first["device_name"], first["site"]) == ("switch-1", "Campus")
    assert first["description"] == "Uplink" and first["neighbor"] == "core-1"
    assert first["use"] > second["use"] and first["change"] > 100
    only = kept.get("/history/interfaces", params={"site": "Branch"}).json()
    assert [p["device"] for p in only["interfaces"]] == ["sw2"]
    devices = kept.get("/history/devices", params={"hours": 336}).json()["devices"]
    assert [d["id"] for d in devices] == ["sw2", "sw1"]
    assert devices[0]["failed"] == 14 and devices[0]["availability"] < 100
    assert devices[1]["figures"]["cpu"] == {"avg": 20, "max": 20}
    for hours in (720, 2160, 8760):
        buckets = kept.get("/activity", params={"hours": hours}).json()["buckets"]
        assert len(buckets) == 24, hours
        assert sum(b["online"] for b in buckets) == 14 * 12
        assert sum(b["error"] for b in buckets) == 14
    assert kept.get("/activity", params={"hours": 5}).status_code == 422


def test_existing_polls_are_added_once(kept, monkeypatch):
    with db.engine.begin() as c:
        for i in range(3 * 720):
            found = result(50_000_000, 0)
            db.run(
                c,
                "INSERT INTO samples(device,stamp,payload,status) VALUES('sw1',:t,:p,NULL)",
                t=NOW - 3 * 86400 + i * 120,
                p=json.dumps(found),
            )
        db.run(
            c,
            "INSERT INTO samples(device,stamp,payload,status) VALUES('sw2',:t,'broken','')",
            t=NOW - 4000,
        )
    store("sw1", NOW - 60, result(50_000_000, 0))  # arrived before the fill started
    history.work()
    # The poll at the very end was already there, its 5 minutes are not written over.
    total = sum(r["online"] for r in rows(86400))
    assert total == 3 * 720 + 1 - 2
    monkeypatch.setattr(history, "_rolled", 0.0)
    history.work()
    assert sum(r["online"] for r in rows(86400)) == total
    with db.engine.connect() as c:
        assert history.progress(c, "filled") == "done"


def clients(device, stamp, mac, rx, tx):
    with db.engine.begin() as c:
        identity = {
            "kind": "wired",
            "mac": mac,
            "ip": "192.0.2.50",
            "name": "pc-" + mac[-2:],
        }
        db.run(
            c,
            "INSERT INTO talker_usage VALUES(:d,:who,:t,120,:rx,:tx,:i)",
            d=device,
            who=talkers.token("default", "mac/" + mac),
            t=stamp,
            rx=rx,
            tx=tx,
            i=db.vault().encrypt(json.dumps(identity).encode()).decode(),
        )


def test_client_traffic_is_kept(kept, monkeypatch):
    a, b = "00:00:5e:00:53:0a", "00:00:5e:00:53:0b"
    for hour in range(1, 12):
        clients("sw1", NOW - hour * 3600, a, 100, 900)
        clients("sw2", NOW - hour * 3600, b, 10, 40)
    history.roll_clients(NOW)
    history.roll_clients(NOW)
    found = kept.get("/talkers", params={"hours": 720}).json()
    assert [c["name"] for c in found["clients"]] == ["pc-0a", "pc-0b"]
    assert found["clients"][0]["rx"] == 1100 and found["clients"][0]["mac"] == a
    assert found["total"] == {"rx": 1210, "tx": 10340} and found["client_count"] == 2
    year = kept.get("/history/clients", params={"hours": 8760}).json()
    assert year["total"] == found["total"] and year["step"] % 86400 == 0
    uid = found["clients"][0]["id"]
    one = kept.get("/history/client", params={"client": uid, "hours": 168}).json()
    assert sum(p["tx"] for p in one["points"]) == 9900
    # The raw rows go after a day. What was added up stays.
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM talker_usage")
    history.roll_clients(NOW + 3600)
    assert kept.get("/talkers", params={"hours": 168}).json()["client_count"] == 2
    login(kept, "viewer")
    seen = kept.get("/talkers", params={"hours": 720}).json()["clients"][0]
    assert seen["ip"] is None and seen["mac"].startswith("••")


def test_retention_is_set_in_the_console(kept, monkeypatch):
    names = {k["name"]: k for k in kept.get("/settings/history").json()["kinds"]}
    assert set(names) == set(history.KINDS)
    assert names["polls"]["days"] == 7 and not names["polls"]["chosen"]
    monkeypatch.setenv("STRATUM_SAMPLE_DAYS", "9")
    assert poll.sample_retention() == 9 * 86400
    store("sw1", NOW - 100 * 86400, result(1, 1))
    store("sw1", NOW - 5 * 86400, result(1, 1))
    history.roll()
    saved = kept.post(
        "/settings/history", json={"days": {"daily": 90, "polls": 60, "detail": 3}}
    ).json()
    assert {k["name"] for k in saved["kinds"] if k["chosen"]} == {
        "daily",
        "polls",
        "detail",
    }
    assert poll.sample_retention() == 60 * 86400, "the console wins over the variable"
    history.prune(NOW)
    assert rows(300) == [] and len(rows(3600)) == 2 and len(rows(86400)) == 1
    back = kept.post("/settings/history", json={"days": {"polls": None}}).json()
    assert next(k for k in back["kinds"] if k["name"] == "polls")["days"] == 9
    for bad in ({"polls": 0}, {"polls": 9999}, {"nothing": 5}):
        assert kept.post("/settings/history", json={"days": bad}).status_code == 422
    login(kept, "viewer")
    assert kept.get("/settings/history").status_code == 403
    assert (
        kept.post("/settings/history", json={"days": {"polls": 5}}).status_code == 403
    )


def test_more_is_kept_on_an_external_server(kept, monkeypatch):
    small = history.days("hourly")
    monkeypatch.setattr(history, "external", lambda: True)
    assert history.days("hourly") > small
    assert all(k.low <= k.compact <= k.roomy <= k.high for k in history.KINDS.values())


def test_history_never_costs_a_poll(kept, monkeypatch):
    monkeypatch.setattr(history, "add", lambda *a, **k: 1 / 0)
    store("sw1", NOW, result(1, 1))
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM samples").scalar() == 1


def test_removed_with_the_device(kept):
    import offboard

    store("sw1", NOW - 60, result(1, 1))
    clients("sw1", NOW - 60, "00:00:5e:00:53:0a", 1, 1)
    history.roll()
    history.roll_clients(NOW)
    with db.engine.begin() as c:
        offboard.purge(c, "sw1")
        for table in ("history", "client_traffic", "client_names"):
            assert db.run(c, f"SELECT COUNT(*) FROM {table}").scalar() == 0


def test_nothing_is_added_up_on_the_fallback(kept, monkeypatch):
    import dbfailover

    store("sw1", NOW - 60, result(1, 1))
    monkeypatch.setattr(dbfailover, "mode", lambda: "fallback")
    history.work()
    assert rows(3600) == []
    monkeypatch.setattr(dbfailover, "mode", lambda: "primary")
    history.work()
    assert len(rows(3600)) == 1
