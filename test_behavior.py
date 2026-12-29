"""What is normal for each device, and what is not (behavior.py). Traffic is written the
way the firewall and flow modules store it, in an isolated database."""

import json

import pytest

import alerts
import behavior
import db
import firewall_logs
import history
import incidents
import suspicious
from db import run
from test_app import login
from test_firewall_logs import TRAFFIC

HOUR, DAY, MB, GB = 3600, 86400, 10**6, 10**9
NOW = 1_790_000_000 // HOUR * HOUR + 1200  # 14:13 UTC
SITE, OTHER = "A", "B"
CAMERA, PC, NEW = "10.0.5.20", "10.0.1.50", "10.0.1.99"
MAC = "00:1b:21:aa:bb:01"
CLOUD, ODD = "8.8.4.4", "9.9.9.9"


class Net:
    def __init__(self, client):
        self.client, self.t = client, NOW

    def fw(self, src, dst, port=443, at=None, sent=0, got=None, action="allow", proto="tcp", site=SITE, firewall="fw"):  # fmt: skip
        at = self.t if at is None else at
        with db.engine.begin() as c:
            run(
                c,
                """INSERT INTO firewall_flows(tenant,site,firewall,bucket,src,dst,dport,proto,action,hits,bytes,sent)
                VALUES('default',:s,:f,:b,:src,:dst,:p,:proto,:a,1,:n,:sent) ON CONFLICT DO NOTHING""",
                s=site, f=firewall, b=at - at % 600, src=src, dst=dst, p=port, proto=proto,
                a=action, n=sent + (sent if got is None else got), sent=sent,
            )  # fmt: skip

    def flow(self, client, server, up, size, port=443, at=None, exporter="x1"):
        at = self.t if at is None else at
        with db.engine.begin() as c:
            run(
                c,
                """INSERT INTO flow_exporters(id,tenant,site,address,kind,via,first_seen,last_seen)
                VALUES(:i,'default',:s,:i,'netflow9','k',0,0) ON CONFLICT DO NOTHING""",
                i=exporter, s=SITE,
            )  # fmt: skip
            run(
                c,
                """INSERT INTO flow_usage VALUES(:x,300,:b,:who,:v,6,:p,'',:up,1,2,0,:n,1,1)""",
                x=exporter, b=at - at % 300, who=client, v=server, p=port, up=up, n=size,
            )  # fmt: skip

    def usual(self, days=10, night=False, **more):
        """A camera and a PC that do the same every day."""
        for d in range(days, 0, -1):
            for h in (0, 3, 6):
                at = self.t - d * DAY + h * HOUR
                self.fw(CAMERA, CLOUD, at=at, sent=20 * MB, **more)
                self.fw(PC, "10.0.9.1", 445, at=at)
                self.fw(PC, CLOUD, at=at, sent=30 * MB)

    def turn(self, t=None):
        self.t = t or self.t
        with db.engine.connect() as c:
            row = run(c, "SELECT done FROM behavior_turns WHERE tenant='default'").scalar()  # fmt: skip
        if row is None:
            behavior._claim(self.t)
        behavior.turn("default", row or 0, t=self.t)

    def found(self, all=False, **params):
        data = self.client.get("/suspicious", params=params).json()
        return {
            (f["rule"], f["ips"][0]): f
            for f in data["findings"]
            if f["rule"].startswith("unusual") and (all or not f["expected"])
        }

    def knows(self, ip, mac=MAC, category=None, since=0):
        with db.engine.begin() as c:
            run(
                c,
                """INSERT INTO client_identities(tenant,site,mac,ip,hostname,category,source,first_seen,last_seen)
                VALUES('default',:s,:m,:i,'lobby-cam',:kind,'x',0,:t) ON CONFLICT(tenant,site,mac) DO UPDATE SET ip=excluded.ip""",
                s=SITE, m=mac, i=ip, kind=category, t=self.t,
            )  # fmt: skip


@pytest.fixture
def net(client, monkeypatch):
    login(client)
    for name in (SITE, OTHER):
        assert client.post("/sites", json={"name": name}).is_success
    it = Net(client)
    for module in (behavior, suspicious, alerts, incidents):
        monkeypatch.setattr(module, "now", lambda: it.t)
    return it


# ------------------------------------------------------------------ uploads


def test_a_camera_that_uploads_gigabytes(net):
    net.knows(CAMERA, category="iot")
    net.usual()
    net.turn()
    assert net.found() == {}
    net.fw(CAMERA, ODD, sent=4 * GB, got=MB)
    net.turn()
    f = net.found()["unusual_upload", CAMERA]
    assert f["severity"] == "high" and f["site"] == SITE and f["macs"] == [MAC]
    assert f["device_name"] == "lobby-cam" and f["id"].startswith(f"unusual_upload:{SITE}:{MAC}:")  # fmt: skip
    said = {e["label"]: e["value"] for e in f["evidence"]}
    assert said["What happened"] == "4 GB sent to the internet in one hour. Before, 20 MB at most."  # fmt: skip
    assert said["Where to"].startswith(f"{ODD}: 4 GB")
    # The client's profile and the menu's marks read the same list.
    seen = net.client.post("/clients/detail", json={"site": SITE, "mac": MAC})
    assert seen.is_success, seen.text
    assert [x["id"] for x in seen.json()["suspicious"]] == [f["id"]]
    # It goes on for another hour: still one finding, with the larger figure.
    net.fw(CAMERA, ODD, at=net.t + HOUR, sent=5 * GB)
    net.turn(net.t + HOUR)
    (again,) = net.found().values()
    assert again["id"] == f["id"]
    said = {e["label"]: e["value"] for e in again["evidence"]}
    assert said["What happened"].startswith("5 GB") and said["Went on for"] == "2 hours"


def test_downloads_and_small_uploads_are_not_flagged(net):
    net.usual()
    net.fw(PC, ODD, sent=MB, got=80 * GB)
    net.fw(CAMERA, ODD, sent=200 * MB)  # ten times the usual, and still little
    net.turn()
    assert net.found() == {}


def test_a_larger_upload_than_ever_at_this_time_only(net):
    """Ten gigabytes a night are normal for a backup. The same at noon is worth knowing."""
    for d in range(10, 0, -1):
        for h in range(24):
            net.fw(PC, CLOUD, at=net.t - d * DAY + h * HOUR, sent=9 * GB if h == 12 else 10 * MB)  # fmt: skip
    net.fw(PC, CLOUD, sent=9 * GB)
    net.turn()
    f = net.found()["unusual_upload", PC]
    assert f["severity"] == "low"
    assert "At this time of the day" in f["evidence"][0]["value"]
    # At its own time it is normal, also when it moves by an hour.
    net.t += 13 * HOUR
    net.fw(PC, CLOUD, sent=9 * GB)
    net.turn()
    assert len(net.found()) == 1


def test_nothing_is_flagged_before_a_device_is_known(net):
    net.usual(days=5)
    net.fw(CAMERA, ODD, sent=9 * GB)
    net.turn()
    assert net.found() == {}
    (site,) = net.client.get("/behavior", params={"site": SITE}).json()["sites"]
    assert site["devices"] == 2 and site["known"] == 0 and site["ready"] > net.t
    assert site["measured"] and site["enabled"] and site["sensitivity"] == "normal"


def test_a_log_without_direction_is_never_an_upload(net):
    """Also the rows from before the column was there: they must not teach "sends nothing"."""
    for d in range(10, 0, -1):
        for h in (0, 5):
            net.fw(CAMERA, CLOUD, at=net.t - d * DAY + h * HOUR, sent=0, got=GB)
    net.fw(CAMERA, ODD, sent=0, got=50 * GB)
    net.turn()
    assert net.found() == {}
    (site,) = net.client.get("/behavior", params={"site": SITE}).json()["sites"]
    assert site["devices"] == 1 and not site["measured"]
    net.fw(CAMERA, "9.9.9.10", sent=9 * GB)  # the first line with a direction
    net.turn()
    assert net.found() == {}


def test_an_upload_somebody_from_outside_fetches_counts_too(net):
    net.usual()
    net.fw(ODD, PC, 443, sent=MB, got=3 * GB)
    net.turn()
    assert net.found()["unusual_upload", PC]["severity"] == "medium"


def test_flow_records_and_firewall_logs_are_not_added_together(net):
    net.usual()
    net.fw(PC, ODD, sent=300 * MB)
    for exporter in ("x1", "x2"):  # two switches on the way see the same bytes
        net.flow(PC, ODD, 1, 300 * MB, exporter=exporter)
    net.turn()
    assert net.found() == {}
    net.flow(PC, CLOUD, 1, 400 * MB)
    net.turn()
    f = net.found()["unusual_upload", PC]
    assert f["evidence"][0]["value"].startswith("700 MB") and f["severity"] == "low"


# ------------------------------------------------------------------ many others


def test_a_pc_that_reaches_many_others(net):
    net.usual()
    for n in range(1, 61):
        net.fw(PC, f"10.0.2.{n}", 445, action="allow" if n < 11 else "block")
    net.turn()
    f = net.found()["unusual_spread", PC]
    said = {e["label"]: e["value"] for e in f["evidence"]}
    assert f["severity"] == "high"
    assert said["What happened"] == "60 addresses inside the network contacted in one hour. Before, 1 at most."  # fmt: skip
    assert said["Blocked or no answer"] == "50 of 60"
    assert said["Services"] == "SMB file sharing (60)"
    assert said["Where to"].startswith("10.0.2.1, 10.0.2.2, ") and "55 more" in said["Where to"]  # fmt: skip


def test_broadcast_and_multicast_are_nobody(net):
    net.usual()
    for n in range(1, 60):
        net.fw(PC, f"239.1.1.{n}", 5000, proto="udp")
    net.turn()
    assert net.found() == {} and behavior.side("255.255.255.255") is None
    assert behavior.side("fe80::1") is None and behavior.side("not one") is None


def test_a_new_computer_that_looks_around(net):
    """There is nothing to compare it with, but no device needs a hundred others."""
    net.usual()
    for n in range(1, 91):
        net.fw(NEW, f"10.0.2.{n}", 80)
    net.turn()
    assert net.found() == {}
    for n in range(91, 121):
        net.fw(NEW, f"10.0.2.{n}", 80)
    net.turn()
    f = net.found()["unusual_spread", NEW]
    assert "new here" in f["evidence"][0]["value"] and f["severity"] == "medium"


def test_the_first_week_of_a_site_flags_nothing(net):
    for n in range(1, 200):
        net.fw(NEW, f"10.0.2.{n}", 445)
    net.turn()
    assert net.found() == {}


def test_scanners_of_the_organization_are_left_alone(net):
    net.usual()
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO decoy_scanners(id,tenant,site,network,note,actor,created)
            VALUES('s1','default',:s,'10.0.1.48/29','','admin',0)""",
            s=SITE,
        )
    for n in range(1, 61):
        net.fw(PC, f"10.0.2.{n}", 445)
    net.fw(PC, ODD, sent=4 * GB)
    net.turn()
    assert list(net.found()) == [("unusual_upload", PC)]  # an upload still counts


def test_many_internet_addresses(net):
    net.usual()
    for n in range(500):
        net.fw(CAMERA, f"11.{n // 250}.1.{n % 250 + 1}", 23, action="block")
        net.fw(PC, f"11.{n // 250}.1.{n % 250 + 1}", 443)
    net.turn()
    found = net.found()
    assert found["unusual_contacts", CAMERA]["severity"] == "high"
    assert found["unusual_contacts", PC]["severity"] == "low"  # web sites


# ------------------------------------------------------------------ a new service


def test_a_device_that_always_did_the_same_uses_another_service(net):
    net.knows(CAMERA, category="iot")
    net.usual()
    net.fw(CAMERA, "10.0.1.7", 3389)
    net.fw(PC, "10.0.9.1", 445)
    net.turn()
    (f,) = net.found().values()
    assert (f["rule"], f["ips"], f["severity"]) == ("unusual_service", [CAMERA], "medium")  # fmt: skip
    assert "Remote Desktop inside the network" in f["evidence"][0]["value"]
    # The next one is not hidden by the first, and the first is not told twice.
    net.fw(CAMERA, "10.0.1.7", 22, at=net.t + 5 * HOUR)
    net.fw(CAMERA, "10.0.1.7", 3389, at=net.t + 5 * HOUR)
    net.turn(net.t + 5 * HOUR)
    rules = [f for f in net.client.get("/suspicious").json()["findings"] if f["rule"] == "unusual_service"]  # fmt: skip
    assert len(rules) == 2 and all(f["last"] == net.t for f in rules)


def test_blocked_attempts_and_busy_devices_have_no_new_service(net):
    net.usual()
    for d in range(9, 0, -1):
        for port in range(20, 30):
            net.fw(PC, "10.0.9.1", port, at=net.t - d * DAY)
    net.fw(PC, "10.0.9.1", 3389)
    net.fw(CAMERA, "10.0.9.1", 3389, action="block")
    net.turn()
    assert net.found() == {}


# ------------------------------------------------------------------ what a person says


def test_expected_is_learned(net):
    net.usual()
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    (f,) = net.found().values()
    ok = net.client.post("/suspicious/expected", json={"finding": f["id"], "note": "Cloud"})  # fmt: skip
    assert ok.is_success, ok.text
    assert net.found() == {} and len(net.found(all=True)) == 1
    # As much on the next day is normal now, much more is a finding of its own.
    net.t += DAY
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    assert net.found() == {}
    net.t += DAY
    net.fw(CAMERA, ODD, sent=30 * GB)
    net.turn()
    (more,) = net.found().values()
    assert more["id"] != f["id"] and "4 GB at most" in more["evidence"][0]["value"]
    # Watched again: its hours are no longer normal.
    assert net.client.post("/suspicious/expected/reset", json={"finding": f["id"]}).is_success  # fmt: skip
    open_ = [x["id"] for x in net.client.get("/suspicious").json()["findings"] if not x["expected"]]  # fmt: skip
    assert f["id"] in open_


def test_what_nobody_called_normal_is_not_learned(net):
    net.usual()
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    net.t += 3 * DAY
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    ids = [f["id"] for f in net.client.get("/suspicious").json()["findings"] if f["rule"] == "unusual_upload"]  # fmt: skip
    assert len(ids) == 2


# ------------------------------------------------------------------ whose traffic it is


def test_a_device_is_known_by_its_mac_address(net):
    """Its address changes, and what it learned stays with it."""
    net.usual()
    net.knows(CAMERA, category="iot")
    net.turn()
    with db.engine.connect() as c:
        assert run(c, "SELECT COUNT(*) FROM behavior_hours WHERE client=:m", m=MAC).scalar() == 30  # fmt: skip
    net.knows("10.0.5.77")
    net.fw("10.0.5.77", ODD, sent=4 * GB)
    net.turn()
    assert net.found()["unusual_upload", "10.0.5.77"]["macs"] == [MAC]


def test_an_address_that_changed_hands_is_not_blamed_on_the_new_owner(net):
    with db.engine.begin() as c:
        run(
            c,
            """INSERT INTO ip_sightings(tenant,site,ip,mac,source,since,last_seen)
            VALUES('default',:s,:i,:m,'wired',:a,:t)""",
            s=SITE,
            i=CAMERA,
            m=MAC,
            a=net.t - DAY,
            t=net.t,
        )
        who = behavior.owners(c, "default")
    hour = net.t - net.t % HOUR
    assert behavior.client_of(who, SITE, CAMERA, hour) == MAC
    assert behavior.client_of(who, SITE, CAMERA, hour - 2 * DAY) == CAMERA
    assert behavior.client_of(who, OTHER, CAMERA, hour) == CAMERA


# ------------------------------------------------------------------ the worker


def test_hours_are_not_counted_twice_and_late_reports_are_added(net):
    net.usual()
    net.turn()
    look = "SELECT client,bucket,sent,inside,outside FROM behavior_hours ORDER BY 1,2"
    with db.engine.connect() as c:
        before = run(c, look).all()
    net.turn()
    with db.engine.connect() as c:
        assert run(c, look).all() == before
    late = net.t - 8 * HOUR
    net.fw(NEW, CLOUD, at=late, sent=MB)
    net.turn()
    with db.engine.connect() as c:
        assert run(c, look).all() == before
        done = run(c, "SELECT done FROM behavior_turns WHERE tenant='default'").scalar()
    behavior.turn("default", done, full=True, t=net.t)
    with db.engine.connect() as c:
        assert run(c, "SELECT sent FROM behavior_hours WHERE client=:n", n=NEW).scalar() == MB  # fmt: skip


def test_hours_that_were_missed_are_compared_too(net):
    """Stratum was off, or a site had no link for a while. A first turn flags no history."""
    net.usual()
    net.fw(CAMERA, ODD, at=net.t - 30 * HOUR, sent=4 * GB)
    net.turn(net.t - 26 * HOUR)
    assert net.found() == {}
    net.fw(CAMERA, ODD, at=net.t + 12 * HOUR, sent=30 * GB)
    net.turn(net.t + 26 * HOUR)
    (f,) = net.found().values()
    assert "30 GB sent" in f["evidence"][0]["value"]
    # An hour earlier than that arrives last: the same finding, which began before.
    net.fw(PC, ODD, at=net.t - 6 * HOUR, sent=4 * GB)
    with db.engine.connect() as c:
        done = run(c, "SELECT done FROM behavior_turns").scalar()
    behavior.turn("default", done, t=net.t)
    assert len(net.found()) == 1
    behavior.turn("default", done, full=True, t=net.t)
    assert len(net.found()) == 2


def test_a_long_first_turn_goes_on_where_it_stopped(net, monkeypatch):
    net.usual()
    monkeypatch.setattr(behavior, "BUDGET", -1)
    for _ in range(3):
        net.turn()
    with db.engine.connect() as c:
        some = run(c, "SELECT COUNT(*) FROM behavior_hours").scalar()
    monkeypatch.setattr(behavior, "BUDGET", 60)
    net.turn()
    with db.engine.connect() as c:
        assert 0 < some < run(c, "SELECT COUNT(*) FROM behavior_hours").scalar() == 60


def test_one_worker_gets_a_turn(net):
    assert [x[0] for x in behavior._claim(net.t)] == ["default"]
    assert behavior._claim(net.t) == []
    assert len(behavior._claim(net.t + behavior.EVERY)) == 1


def test_old_rows_go(net):
    net.usual()
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    (f,) = net.found().values()
    assert net.client.post("/suspicious/expected", json={"finding": f["id"]}).is_success
    with db.engine.begin() as c:
        behavior.prune(c, net.t)
        assert run(c, "SELECT COUNT(*) FROM behavior_findings").scalar() == 1
        behavior.prune(c, net.t + history.seconds("behavior") + DAY)
        for table in ("behavior_hours", "behavior_services", "behavior_findings", "suspicious_expected"):  # fmt: skip
            assert run(c, f"SELECT COUNT(*) FROM {table}").scalar() == 0, table


# ------------------------------------------------------------------ alerts and incidents


def test_alert_and_incident(net):
    net.knows(CAMERA, category="iot")
    net.usual()
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    with db.engine.connect() as c:
        (found,) = behavior.alerts(c, "default", SITE)
        key, label, down, words = found
        assert down and label == "lobby-cam · Unusual upload"
        assert "4 GB sent to the internet" in words[0]
        assert list(behavior.alerts(c, "default", OTHER)) == []
        (event,) = behavior.incident_events(c, "default", net.t - 7200, net.t)
        assert event["severity"] == "high" and event["mac"] == MAC and event["site"] == SITE  # fmt: skip
        assert [e["title"] for e in incidents.SOURCES["behavior"](c, "default", net.t - 7200, net.t)] == ["Unusual upload"]  # fmt: skip
    assert net.client.post("/suspicious/expected", json={"finding": key}).is_success
    with db.engine.connect() as c:
        ((k, _, down, _),) = behavior.alerts(c, "default", SITE, {key: True})
        assert k == key and not down
        assert list(behavior.alerts(c, "default", SITE)) == []
        assert list(behavior.incident_events(c, "default", net.t - 7200, net.t)) == []


def test_many_at_once_are_one_alert_more(net):
    for d in range(10, 0, -1):
        for n in range(1, 16):
            net.fw(f"10.0.7.{n}", CLOUD, at=net.t - d * DAY, sent=MB)
    for n in range(1, 16):
        net.fw(f"10.0.7.{n}", ODD, sent=GB)
    net.turn()
    with db.engine.connect() as c:
        first = list(behavior.alerts(c, "default", SITE))
        assert len(first) == behavior.MANY + 1 and "5 more devices" in first[-1][3][0]
        told = {k: True for k, *_ in first}
        rest = [x for x in behavior.alerts(c, "default", SITE, told) if x[0] not in told]  # fmt: skip
        assert len(rest) == 5


# ------------------------------------------------------------------ settings and rights


def test_settings(net):
    net.usual()
    net.fw(CAMERA, ODD, sent=200 * MB)
    save = lambda **x: net.client.post("/behavior/settings", json={"site": SITE, "enabled": True} | x)  # fmt: skip
    assert save(sensitivity="wild").status_code == 422
    assert save(site="Nowhere").status_code == 404
    net.turn()
    assert net.found() == {}
    assert save(sensitivity="high").is_success
    net.turn()
    assert len(net.found()) == 1
    assert save(enabled=False, sensitivity="high").is_success
    assert net.found() == {}
    (site,) = net.client.get("/behavior", params={"site": SITE}).json()["sites"]
    assert not site["enabled"] and site["sensitivity"] == "high"


def test_viewers_see_no_addresses_and_change_nothing(net):
    net.knows(CAMERA)
    net.usual()
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    net.client.post("/logout")
    login(net.client, "viewer")
    data = net.client.get("/suspicious").json()
    text = json.dumps(next(f for f in data["findings"] if f["rule"] == "unusual_upload")["evidence"])  # fmt: skip
    assert "4 GB sent" in text and ODD not in text and CAMERA not in text
    body = {"site": SITE, "enabled": False}
    assert net.client.post("/behavior/settings", json=body).status_code == 403


def test_chart(net):
    net.usual()
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    (f,) = net.found().values()
    d = net.client.get("/behavior/chart", params={"finding": f["id"]}).json()
    hour = net.t - net.t % HOUR
    assert d["points"][-1] == [hour, 4 * GB] and d["normal"] == 20 * MB
    assert d["found"] == [hour, hour] and d["unit"] == "bytes" and len(d["points"]) == 31  # fmt: skip
    assert net.client.get("/behavior/chart", params={"finding": "x"}).status_code == 404


def test_one_site_does_not_see_another(net):
    net.usual()
    net.fw(CAMERA, ODD, sent=4 * GB)
    net.turn()
    (f,) = net.found().values()
    there = {"name": "x", "role": "admin", "tenant": "default", "scope": OTHER, "monitor_only": False}  # fmt: skip
    with db.engine.connect() as c:
        assert behavior.current(c, there) == []
    assert [s["site"] for s in behavior.overview(there)["sites"]] == [OTHER]
    for call in (
        lambda: behavior.chart(there, f["id"]),
        lambda: behavior.overview(there, SITE),
        lambda: behavior.save(there, behavior.Setup(site=SITE, enabled=False)),
    ):
        with pytest.raises(Exception) as error:
            call()
        assert error.value.status_code in (403, 404)


# ------------------------------------------------------------------ the logs


@pytest.mark.parametrize(
    ("name", "sent"),
    [("palo alto", 2000), ("fortigate", 1000), ("sonicwall", 1000), ("sophos", 100), ("asa teardown", 0)],
)  # fmt: skip
def test_which_way_the_bytes_went(name, sent):
    assert firewall_logs.parse(TRAFFIC[name][0])["sent"] == sent


FORTI = (
    'logid="{}" type="traffic" subtype="forward" srcip=10.0.5.20 srcport=5000 '
    'dstip=9.9.9.9 dstport=443 proto=6 action="{}" policyid=1 {}'
)


def test_a_long_session_of_a_fortigate_is_not_counted_again_and_again():
    line = lambda *x: firewall_logs.parse(FORTI.format(*x))  # fmt: skip
    running = line("0000000020", "accept", "sentbyte=9000 rcvdbyte=900 sentdelta=100 rcvddelta=10")  # fmt: skip
    assert (running["bytes"], running["sent"], running["teardown"]) == (110, 100, True)
    older = line("0000000020", "accept", "sentbyte=9000 rcvdbyte=900")
    assert (older["bytes"], older["sent"]) == (0, 0)
    ended = line("0000000013", "close", "sentbyte=9100 rcvdbyte=910")
    assert (ended["bytes"], ended["sent"]) == (10010, 9100) and "teardown" not in ended
