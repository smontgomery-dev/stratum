"""Isolated PostgreSQL exercise for the hub. No live device requests."""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import text


def sample():
    return {
        "status": "online",
        "model": "C9300",
        "release": "17.12",
        "ports": [
            {
                "port": f"Gi1/0/{n}",
                "state": "connected",
                "vlan": "10",
                "description": "Simulated",
                "speed": "1G",
                "rx_bps": 125000,
                "tx_bps": 35000,
            }
            for n in range(1, 49)
        ],
    }


def seed():
    import db
    import poll

    with db.engine.connect() as c:
        assert db.run(c, "SELECT count(*) FROM devices").scalar() == 0
    sites, count = 120, 25
    secret = db.vault().encrypt(json.dumps(["fixture", "fixture"]).encode()).decode()
    scope = [
        {"site": f"lab-{s}", "net": f"192.0.{s}.0/24"} for s in range(1, sites + 1)
    ]
    with db.engine.begin() as c:
        db.run(c, "UPDATE organizations SET networks='192.0.0.0/16' WHERE id='default'")
        for sql in [
            "INSERT INTO sites(tenant,name,networks) VALUES('default',:site,:net)",
            "INSERT INTO remote_sites(tenant,site) VALUES('default',:site)",
            """INSERT INTO site_connectors(id,tenant,site,name,expires,session_id)
            VALUES(:site,'default',:site,:site,2000000000,:site)""",
        ]:
            c.execute(text(sql), scope)
        c.execute(
            text("""INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret)
            VALUES(:id,'default','local',:site,:id,:address,'iosxe',:secret)"""),
            [
                {
                    "id": f"sw-{s}-{n}",
                    "site": f"lab-{s}",
                    "address": f"192.0.{s}.{n}",
                    "secret": secret,
                }
                for s in range(1, sites + 1)
                for n in range(1, count + 1)
            ],
        )
        db.run(c, "ANALYZE devices")
    assert poll.claim() is None
    return sites, count


def exercise():
    import connector_hub as hub
    import db

    sites, count = seed()
    report = sample()
    latencies = []

    def step(pair):
        i, result = pair
        identity = {"uid": f"lab-{i}", "session": f"lab-{i}"}
        message = {
            "check": None,
            "poll": result,
            "poll_ready": True,
            "scan": None,
            "action": None,
            "lan": f"192.0.{i}.254",
            "version": {
                "mode": "installed",
                "api": 1,
                "kind": "docker",
                "updates": False,
            },
        }
        start = time.perf_counter()
        jobs = hub.exchange(identity, message)
        latencies.append(time.perf_counter() - start)
        if "poll" in jobs:
            assert jobs["poll"]["address"].startswith(f"192.0.{i}.")
            return i, {"id": jobs["poll"]["id"], "result": report}
        return i, None

    pending = [(i, None) for i in range(1, sites + 1)]
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=12) as executor:
        for round_no in range(count + 1):
            pending = list(executor.map(step, pending))
            assert all((r is not None) == (round_no < count) for _, r in pending)
    elapsed = time.perf_counter() - start
    with db.engine.connect() as c:
        assert (
            db.run(c, "SELECT count(DISTINCT device) FROM samples").scalar()
            == sites * count
        )
        assert (
            db.run(c, "SELECT count(*) FROM devices WHERE lease IS NOT NULL").scalar()
            == 0
        )
    print(
        f"Fleet: {sites * count} samples in {elapsed:.2f}s, {sites * count / elapsed:.1f} samples/s, "
        f"p95 exchange {sorted(latencies)[int(len(latencies) * 0.95)] * 1000:.1f} ms"
    )


if __name__ == "__main__":
    # Only a separate, freshly created CI database. Never target the install DB.
    if os.getenv("STRATUM_FLEET_TEST") != "1" or os.getenv("STRATUM_FLEET") != "1":
        raise SystemExit("Run the isolated pytest fixture or the Compose CI job")
    from sqlalchemy.engine import make_url

    from fleet_init import credentials

    key, url = credentials()
    os.environ.update(
        STRATUM_FLEET="0",
        STRATUM_KEY=key,
        DATABASE_URL=make_url(url)
        .set(database="fleet_fixture")
        .render_as_string(hide_password=False),
        MANAGEMENT_CIDRS="192.0.0.0/16",
        CONNECTOR_UPDATES="0",
        INTERVAL="1800",
    )
    import db

    db.init()
    exercise()
