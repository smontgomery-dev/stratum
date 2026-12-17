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


def seed(sites=120, count=25):
    import db
    import poll

    with db.engine.connect() as c:
        assert db.run(c, "SELECT count(*) FROM devices").scalar() == 0
    secret = db.vault().encrypt(json.dumps(["fixture", "fixture"]).encode()).decode()
    assert sites <= 250 and count <= 250  # One /24 per site inside 192.0.0.0/16.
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


def sweep(sites, count, report, latencies, workers=12):
    """Every site claims and returns `count` polls through the hub. Returns seconds."""
    import connector_hub as hub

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
    with ThreadPoolExecutor(max_workers=workers) as executor:
        for round_no in range(count + 1):
            pending = list(executor.map(step, pending))
            assert all((r is not None) == (round_no < count) for _, r in pending)
    return time.perf_counter() - start


def percentile(values, share):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * share))]


def exercise():
    import db

    sites, count = seed()
    latencies: list[float] = []
    elapsed = sweep(sites, count, sample(), latencies)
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
        f"p95 exchange {percentile(latencies, 0.95) * 1000:.1f} ms"
    )


DASHBOARD = (
    "inventory",
    "inventory/devices?limit=100",
    "inventory/devices?limit=100&status=error",
    "issues?hours=24",
    "activity?hours=1",
    "activity?hours=24",
    "organizations/overview",
    "devices/sw-1-1/history",
    "audit",
)


def sustained(client, sweeps=3, sites=160, count=25, history_hours=24, viewers=2):
    """Repeated full sweeps of sites x count devices while dashboards refresh.

    Every sweep sends each device's 48-port report through the hub exchange and
    persistence path. `viewers` threads request the dashboard endpoints in a loop
    meanwhile. Prints reports per second per sweep and endpoint p50/p95.
    """
    import threading

    import db

    seed(sites, count)
    now = db.now()
    with db.engine.begin() as c:
        # Prior history so the activity and history queries read a realistic table.
        db.run(
            c,
            """INSERT INTO samples(device,stamp,payload,status)
            SELECT d.id, g, '{"status": "online", "stamp": ' || g || '}', 'online'
            FROM devices d, generate_series(:lo, :hi, 120) g""",
            lo=now - history_hours * 3600,
            hi=now - 120,
        )
        db.run(c, "ANALYZE samples")
    assert client.post(
        "/login", json={"username": "admin", "password": "only-for-testing"}
    ).is_success
    timings: dict[str, list[float]] = {path: [] for path in DASHBOARD}
    stop = threading.Event()
    errors: list[str] = []

    def viewer():
        while not stop.is_set():
            for path in DASHBOARD:
                start = time.perf_counter()
                response = client.get("/" + path)
                timings[path].append(time.perf_counter() - start)
                if response.status_code != 200:
                    errors.append(f"{path} {response.status_code}")

    threads = [threading.Thread(target=viewer, daemon=True) for _ in range(viewers)]
    for thread in threads:
        thread.start()
    rates = []
    exchanges: list[float] = []
    try:
        for _ in range(sweeps):
            with db.engine.begin() as c:
                db.run(c, "UPDATE devices SET due=0")
            elapsed = sweep(sites, count, sample(), exchanges)
            rates.append(sites * count / elapsed)
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=120)
    assert not errors, errors[:5]
    with db.engine.connect() as c:
        assert (
            db.run(c, "SELECT count(*) FROM devices WHERE lease IS NOT NULL").scalar()
            == 0
        )
        rows = db.run(c, "SELECT count(*) FROM samples").scalar()
    print(
        f"Sustained: {sweeps} sweeps of {sites * count} devices, {rows} samples. "
        + "reports/s "
        + ", ".join(f"{r:.1f}" for r in rates)
        + f"; p95 exchange {percentile(exchanges, 0.95) * 1000:.0f} ms"
    )
    for path, values in timings.items():
        if values:
            print(
                f"  {path:45s} n={len(values):4d} p50 {percentile(values, 0.5) * 1000:7.0f} ms"
                f"  p95 {percentile(values, 0.95) * 1000:7.0f} ms"
            )
    return rates, timings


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
