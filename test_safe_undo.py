"""Safe undo: the switch puts a change back by itself when it cut Stratum off.

Simulated switches only. fire() stands in for the end of the switch's own timer."""

import asyncio
import json
import time

import httpx
import pytest

import backups
import config_save
import db
import drivers
import port_config
import site_jobs
from test_app import login
from test_port_config import (
    ACCOUNT,
    ADDRESS,
    CX,
    EOS_LINES,
    IOS_LINES,
    NX_ALL,
    XE_1712,
    Aruba,
    Catalyst,
    Cli,
    Shell,
    ios,
    job,
    ready,
    run_poll,
)

URL = "/devices/{}/port-config"


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)
    monkeypatch.setattr(drivers, "BOUNCE_WAIT", 0)


class Checkpoint(Aruba):
    """AOS-CX with "checkpoint auto": it keeps the whole configuration."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.held = None
        self.dead = self.dead_after_write = False
        self.old_release = False

    def __call__(self, request):
        if self.dead:
            raise httpx.ConnectError("down")
        if request.url.path.endswith("/configs/autocheckpoint"):
            self.calls.append(f"{request.method} timer")
            if request.method == "POST":
                assert json.loads(request.content) == {"minutes": 3}
                if self.held or self.old_release:
                    return httpx.Response(400)
                self.held = self.entry
            else:
                self.held = None
            return httpx.Response(200)
        reply = super().__call__(request)
        if request.method == "PUT":
            self.dead = self.dead_after_write
        return reply

    def fire(self):
        self.dead, self.entry, self.held = False, self.held, None


def guarded(platform, port, handler, before, after, undo="must", alive=None, **extra):
    return asyncio.run(
        drivers.port_run(
            platform,
            ADDRESS,
            ACCOUNT,
            {
                "kind": "apply",
                "port": port,
                "before": before,
                "after": after,
                "undo": undo,
                **extra,
            },
            httpx.MockTransport(handler),
            alive,
        )
    )


def test_every_guarded_change_fits_inside_the_shortest_timer():
    # NX-OS counts in whole minutes: the undo runs 149 to 209 seconds after it is set.
    assert drivers.UNDO_TIMEOUT + 30 < 149
    assert port_config.UNDO_WAIT >= 209
    save = drivers.SAVE_TIMEOUT + 5
    assert site_jobs.LIMITS["port"] >= drivers.UNDO_TIMEOUT + 5 + save
    assert port_config.LOST > site_jobs.LIMITS["port"]
    assert set(drivers.UNDO_PLATFORMS) <= set(drivers.PORT_FEATURES)


def test_undo_lines():
    before = dict(
        drivers.port_defaults("ios"), mode="access", access_vlan=10, description="a"
    )
    after = dict(before, mode="trunk", allowed_vlans="10,20", description="b")
    assert drivers.undo_lines("ios", "Gi1/0/1", before, after) == [
        "interface Gi1/0/1",
        " description a",
        " switchport trunk allowed vlan all",
        " switchport mode access",
    ]
    # A description with a quote or a dollar sign is left out, never sent half.
    odd = dict(before, description='5$ "desk"')
    assert "description" not in str(drivers.undo_lines("ios", "Gi1/0/1", odd, after))
    # A setting Stratum only knows as custom cannot be written back.
    odd = dict(before, speed="custom")
    after = dict(after, speed="1000")
    assert drivers.undo_lines("ios", "Gi1/0/1", odd, after) is None


# ---------------------------------------------------------------- each platform


def nexus(**kwargs):
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, **kwargs)
    before = job("nxos", "Eth1/5", switch.nxapi)["config"]
    return switch, before, dict(before, access_vlan=30)


def test_nxos_holds_the_undo_and_forgets_it():
    switch, before, after = nexus()
    seen = {}

    def handler(request):
        if "switchport access vlan 30" in request.content.decode() and not switch.sent:
            seen.update(jobs=dict(switch.jobs), schedules=dict(switch.schedules))
        return switch.nxapi(request)

    done = guarded("nxos", "Eth1/5", handler, before, after)
    assert done == {"code": "applied", "config": after, "undo": "armed"}
    # It was on the switch before the change was sent. 15:04:05 plus about 3 minutes.
    (lines,) = seen["jobs"].values()
    assert lines == [
        "configure terminal",
        "interface Ethernet1/5",
        "switchport access vlan 10",
    ]
    (row,) = seen["schedules"].values()
    assert row["time"] == "2026:12:23:15:07"
    # Nothing is left behind, and the scheduler is off again as it was found.
    assert not switch.jobs and not switch.schedules and not switch.scheduler


def test_nxos_leaves_other_jobs_alone():
    switch, before, after = nexus()
    switch.scheduler = True
    switch.jobs = {"nightly": ["copy running-config startup-config"]}
    # Left over from a server that stopped half way.
    switch.jobs["STRATUM-UNDO"] = ["configure terminal"]
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, after)
    assert done["code"] == "applied"
    assert switch.scheduler and list(switch.jobs) == ["nightly"]


def test_nxos_cut_off_and_back():
    switch, before, after = nexus()
    switch.dead_after_write = True
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, after)
    assert done == {"code": "undoing", "config": None, "undo": "armed"}
    assert "switchport access vlan 30" in switch.lines
    switch.fire()
    switch.dead_after_write = False
    check = job("nxos", "Eth1/5", switch.nxapi, "check", before=before, after=after)
    assert check["code"] == "read" and check["config"] == before
    assert not switch.jobs and not switch.schedules and not switch.scheduler


def test_a_switch_that_cannot_hold_the_undo():
    switch, before, after = nexus()
    switch.no_scheduler = True
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, after)
    assert done == {"code": "no_undo", "config": before, "undo": "none"}
    assert switch.sent == []
    for undo in ("try", "skip"):
        switch, before, after = nexus()
        switch.no_scheduler = True
        done = guarded("nxos", "Eth1/5", switch.nxapi, before, after, undo)
        assert done == {"code": "applied", "config": after, "undo": "none"}
    # Without an undo on the switch, a lost change stays what it was: not confirmed.
    switch, before, after = nexus()
    switch.dead_after_write = True
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, after, "skip")
    assert done["code"] == "unconfirmed"


def test_refused_lines_and_a_stale_read_leave_no_timer():
    switch, before, after = nexus(reject=("vlan 30",))
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, after)
    assert done["code"] == "rejected" and done["config"] == before
    assert not switch.jobs and not switch.scheduler
    done = guarded("nxos", "Eth1/5", switch.nxapi, dict(before, access_vlan=9), after)
    assert done["code"] == "changed" and not switch.jobs
    bad = dict(before, access_vlan=30, description="x ; reload")
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, bad)
    assert done["code"] == "unsupported" and not switch.jobs
    # A description cuts nothing off: no undo is set for it.
    switch, before, after = nexus()
    after = dict(before, description="Desk")
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, after)
    assert done == {"code": "applied", "config": after}


def test_eos_commit_timer_is_the_undo():
    switch = Cli("eos", "Ethernet7", EOS_LINES)
    before = job("eos", "Et7", switch.eapi)["config"]
    after = dict(before, access_vlan=30)
    done = guarded("eos", "Et7", switch.eapi, before, after)
    assert done["code"] == "applied" and switch.committed
    assert len(switch.sessions) == 1
    switch = Cli("eos", "Ethernet7", EOS_LINES)
    switch.dead_after_write = True
    done = guarded("eos", "Et7", switch.eapi, before, after)
    assert done["code"] == "undoing" and not getattr(switch, "committed", False)
    switch.fire()
    assert job("eos", "Et7", switch.eapi, "check")["config"] == before


@pytest.mark.parametrize(
    ("release", "event", "action"),
    [
        ("16.12.8", {"timer": {"countdown": {"time": 180}}}, "cli"),
        ("17.12.4", {"timer-choice": {"countdown": {"time": 180}}}, "cli-choice"),
        (
            "17.15.1",
            {"timer-choice": {"countdown": {"time-set": "180.000"}}},
            "cli-choice",
        ),
    ],
)
def test_iosxe_applet_follows_the_release(release, event, action):
    entry = drivers.undo_xe(release, ["interface Gi1/0/5", " shutdown"])
    assert entry["name"] == "STRATUM-UNDO" and entry["authorization"] == "bypass"
    assert entry["event"] == event
    steps = entry.get("action") or entry["action-config"]["action"]
    assert ("action-config" in entry) == (release == "17.15.1")
    assert [s[action]["command"] for s in steps] == [
        "enable",
        "configure terminal",
        "interface Gi1/0/5",
        "shutdown",
        "no event manager applet STRATUM-UNDO",
        "end",
    ]
    assert [s["name"] for s in steps] == sorted(s["name"] for s in steps)


@pytest.mark.parametrize("release", ["16.12.8", "17.12.4", "17.15.1"])
def test_iosxe_sets_and_removes_the_applet(release):
    switch = Catalyst(XE_1712)
    before = job("iosxe", "Gi1/0/5", switch, release=release)["config"]
    after = dict(before, access_vlan=20)
    done = guarded("iosxe", "Gi1/0/5", switch, before, after, release=release)
    assert done == {"code": "applied", "config": after, "undo": "armed"}
    assert switch.armed == 1 and switch.applet is None

    switch = Catalyst(XE_1712)
    switch.no_applets = True
    done = guarded("iosxe", "Gi1/0/5", switch, before, after, release=release)
    assert done["code"] == "no_undo" and not switch.puts

    # A change the switch refuses leaves no applet either.
    switch = Catalyst(XE_1712, reject=True)
    done = guarded("iosxe", "Gi1/0/5", switch, before, after, release=release)
    assert done["code"] == "rejected" and switch.applet is None

    switch = Catalyst(XE_1712)

    def cut(request):
        if switch.puts:
            raise httpx.ConnectTimeout("down")
        return switch(request)

    done = guarded("iosxe", "Gi1/0/5", cut, before, after, release=release)
    assert done["code"] == "undoing" and switch.applet


def test_ios_applet(monkeypatch):
    shell = Shell(IOS_LINES)
    before = ios(monkeypatch, shell)["config"]
    after = dict(before, access_vlan=20)
    ask = {"before": before, "after": after, "undo": "must"}
    done = ios(monkeypatch, shell, "apply", **ask)
    assert done == {"code": "applied", "config": after, "undo": "armed"}
    assert shell.armed == 1 and not shell.applet
    at = shell.sent.index("event manager applet STRATUM-UNDO authorization bypass")
    assert shell.sent[at + 1 : at + 8] == [
        "event timer countdown time 180 maxrun 60",
        'action 001 cli command "enable"',
        'action 002 cli command "configure terminal"',
        'action 003 cli command "interface GigabitEthernet1/0/5"',
        'action 004 cli command "switchport access vlan 10"',
        'action 005 cli command "no event manager applet STRATUM-UNDO"',
        'action 006 cli command "end"',
    ]
    assert at < shell.sent.index("switchport access vlan 20")

    shell = Shell(IOS_LINES)
    shell.no_applets = True
    done = ios(monkeypatch, shell, "apply", **ask)
    assert done["code"] == "no_undo" and "switchport access vlan 20" not in shell.sent


def test_aoscx_checkpoint():
    switch = Checkpoint(CX)
    before = job("aoscx", "1/1/5", switch)["config"]
    after = dict(before, access_vlan=20)
    done = guarded("aoscx", "1/1/5", switch, before, after)
    assert done["code"] == "applied" and done["undo"] == "armed"
    assert switch.held is None and switch.calls.count("PUT timer") == 1

    switch = Checkpoint(CX)
    switch.dead_after_write = True
    done = guarded("aoscx", "1/1/5", switch, before, after)
    assert done["code"] == "undoing"
    switch.fire()
    assert job("aoscx", "1/1/5", switch, "check")["config"] == before

    # Another change is already waiting for its confirmation on the switch.
    switch = Checkpoint(CX)
    switch.held = CX
    done = guarded("aoscx", "1/1/5", switch, before, after)
    assert done["code"] == "no_undo" and not switch.puts
    # Its timer belongs to somebody else and is left running.
    assert switch.held is CX


def test_the_site_lost_the_server():
    """The connector still reaches the switch, but the server does not answer."""

    async def silent(since):
        return False

    switch, before, after = nexus()
    done = guarded("nxos", "Eth1/5", switch.nxapi, before, after, alive=silent)
    assert done == {"code": "undone", "config": before, "undo": "armed"}
    assert not switch.jobs
    switch = Cli("eos", "Ethernet7", EOS_LINES)
    before = job("eos", "Et7", switch.eapi)["config"]
    after = dict(before, access_vlan=30)
    done = guarded("eos", "Et7", switch.eapi, before, after, alive=silent)
    assert done["code"] == "undone" and switch.lines == EOS_LINES


def test_an_undo_that_cannot_be_called_off_is_not_a_success():
    """The switch would put the change back later, so it must not be reported as done."""
    switch, before, after = nexus()

    def handler(request):
        if "no scheduler" in request.content.decode():
            return httpx.Response(500)
        return switch.nxapi(request)

    done = guarded("nxos", "Eth1/5", handler, before, after)
    assert done["code"] == "undoing" and switch.schedules


def test_bounce_is_turned_on_by_the_switch():
    switch, _before, _after = nexus()
    ask = {"kind": "bounce", "port": "Eth1/5", "undo": "try"}
    run = lambda: asyncio.run(
        drivers.port_run(
            "nxos", ADDRESS, ACCOUNT, ask, httpx.MockTransport(switch.nxapi)
        )
    )
    done = run()
    assert done["code"] == "applied" and done["undo"] == "armed" and not switch.jobs
    switch, _before, _after = nexus()
    switch.dead_after_write = True
    assert run()["code"] == "undoing" and "shutdown" in switch.lines
    switch.fire()
    assert "no shutdown" in switch.lines


# ---------------------------------------------------------------- connector


def test_a_change_counts_only_when_the_site_answers_afterwards(monkeypatch):
    monkeypatch.setattr(site_jobs, "CONTACT_WAIT", 0.5)

    class Route:
        def __init__(self, *said):
            self.said = list(said)

        async def answers(self):
            now = self.said.pop(0) if self.said else TimeoutError()
            if isinstance(now, Exception):
                raise now
            return now

    def asked(route):
        async def wait():
            site_jobs.ROUTE.set(route)
            return await site_jobs.in_contact(time.monotonic())

        return asyncio.run(wait())

    # No link, a link that breaks, then an answer.
    assert asked(Route(False, ConnectionResetError(), True)) is True
    assert asked(Route(False)) is False
    assert asked(None) is False


def test_connector_asks_the_hub_only_for_guarded_changes(monkeypatch):
    seen = []

    async def port_run(platform, address, account, job_, **kwargs):
        seen.append(kwargs)
        return {"code": "read", "config": None}

    monkeypatch.setattr(site_jobs, "port_run", port_run)
    base = {
        "id": "j",
        "platform": "nxos",
        "address": ADDRESS,
        "username": "u",
        "password": "p",
    }
    for port in ({"kind": "read"}, {"kind": "apply", "undo": "must"}):
        asyncio.run(site_jobs.perform("port", {**base, "port": port}))
    assert seen == [{}, {"alive": site_jobs.in_contact}]


# ---------------------------------------------------------------- server


def view(client, uid, port="Eth1/5"):
    return client.get(URL.format(uid), params={"port": port}).json()


def send(client, uid, switch, port="Eth1/5", **extra):
    url = URL.format(uid)
    assert client.post(url + "/read", json={"port": port}).is_success
    run_poll(uid, switch.nxapi)
    change = {
        "port": port,
        "revision": view(client, uid, port)["job"]["id"],
        "settings": {"access_vlan": 30},
        **extra,
    }
    plan = client.post(url, json=change).json()["plan"]
    sent = client.post(url, json=dict(change, approve=plan["digest"], confirm=True))
    assert sent.is_success, sent.text
    return plan


def later(seconds):
    with db.engine.begin() as c:
        db.run(c, "UPDATE port_jobs SET requested=requested-:s", s=seconds)


def test_the_plan_says_how_a_link_is_guarded(client):
    login(client)
    uid = ready(client)
    plan = send(client, uid, Cli("nxos", "Ethernet1/5", NX_ALL))
    # An ordinary port: guarded quietly.
    assert plan["undo"] == "try" and plan["undo_note"] == ""
    mode, note = port_config.undo_mode, port_config.undo_note
    vlan = ["access_vlan"]
    assert mode("nxos", ["description", "voice_vlan"], False) is None
    assert mode("nxos", vlan, True) == "must"
    assert "by itself" in note("nxos", "must", True)
    assert mode("nxos", vlan, True, without=True) == "skip"
    for platform in ("cbs", "fortiswitch"):
        assert mode(platform, vlan, True) == "skip"
        assert "cannot undo" in note(platform, "skip", True)


def test_cut_off_undone_and_told(client):
    login(client)
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    send(client, uid, switch)
    switch.dead_after_write = True
    run_poll(uid, switch.nxapi)
    job_ = view(client, uid)["job"]
    assert job_["state"] == "queued" and job_["code"] == "undoing"
    assert job_["message"] == port_config.MESSAGES["undoing"]
    # Nothing else is sent meanwhile, and the timer is not saved or backed up.
    r = client.post(URL.format(uid) + "/read", json={"port": "Eth1/6"})
    assert r.status_code == 409 and "putting back" in r.json()["detail"]
    with db.engine.begin() as c:
        assert config_save.holding(c, uid)
        db.run(c, "UPDATE backup_jobs SET due=1 WHERE device=:i", i=uid)
        assert not backups.claim(c, uid) and not config_save.claim(c, uid)
        # Not before the switch had its time.
        assert port_config.next_job(c, "local") is None
        assert port_config.claim(c, uid, "nxos") is None
    # Still out of reach: tried again.
    later(port_config.UNDO_WAIT)
    run_poll(uid, switch.nxapi)
    assert view(client, uid)["job"]["code"] == "undoing"
    switch.fire()
    switch.dead_after_write = False
    later(port_config.UNDO_AGAIN)
    run_poll(uid, switch.nxapi)
    job_ = view(client, uid)["job"]
    assert job_["state"] == "failed" and job_["code"] == "undone"
    assert job_["config"]["access_vlan"] == 10
    assert not switch.jobs and not switch.scheduler
    with db.engine.begin() as c:
        assert not config_save.holding(c, uid)
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit").all()]
    assert "Port change undoing" in actions and "Port change undone" in actions
    # The result is the base for the next change.
    send(client, uid, switch)
    run_poll(uid, switch.nxapi)
    assert view(client, uid)["job"]["code"] == "applied"


def test_checks_go_on_when_port_changes_are_turned_off(client):
    login(client)
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    send(client, uid, switch)
    switch.dead_after_write = True
    run_poll(uid, switch.nxapi)
    client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})
    switch.fire()
    later(port_config.UNDO_WAIT)
    run_poll(uid, switch.nxapi)
    assert view(client, uid)["job"]["code"] == "undone"


def test_only_the_answer_was_lost(client):
    login(client)
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    send(client, uid, switch)
    # The poller took the change and was never heard of again.
    with db.engine.begin() as c:
        taken = port_config.next_job(c, "local")
    assert taken["port"]["undo"] == "try"
    switch.configure(["switchport access vlan 30"])
    later(port_config.LOST + 1)
    run_poll(uid, switch.nxapi)
    assert view(client, uid)["job"]["state"] == "queued"
    run_poll(uid, switch.nxapi)
    job_ = view(client, uid)["job"]
    assert job_["state"] == "done" and job_["code"] == "applied"


def test_a_switch_that_never_came_back(client):
    login(client)
    uid = ready(client)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    send(client, uid, switch)
    switch.dead_after_write = True
    run_poll(uid, switch.nxapi)
    with db.engine.begin() as c:
        row = db.run(c, "SELECT id,job FROM port_jobs WHERE code='undoing'").first()
        old = json.dumps(dict(json.loads(row[1]), until=0))
        db.run(c, "UPDATE port_jobs SET job=:j WHERE id=:i", j=old, i=row[0])
    later(port_config.UNDO_WAIT)
    run_poll(uid, switch.nxapi)
    job_ = view(client, uid)["job"]
    assert job_["state"] == "failed" and job_["code"] == "undoing"
    assert job_["message"] == port_config.MESSAGES["undo_unknown"]


def test_link_without_undo_needs_a_second_word(client):
    login(client)
    uid = ready(client)
    trunk = [x.replace("mode access", "mode trunk") for x in NX_ALL]
    switch = Cli("nxos", "Ethernet1/6", trunk)
    switch.no_scheduler = True
    ask = {"settings": {"native_vlan": 99}}
    plan = send(client, uid, switch, "Eth1/6", **ask)
    assert plan["undo"] == "must" and "by itself" in plan["undo_note"]
    run_poll(uid, switch.nxapi)
    job_ = view(client, uid, "Eth1/6")["job"]
    assert job_["code"] == "no_undo" and switch.sent == []
    assert "without automatic undo" in job_["message"]
    send(client, uid, switch, "Eth1/6", without_undo=True, **ask)
    run_poll(uid, switch.nxapi)
    assert view(client, uid, "Eth1/6")["job"]["code"] == "applied"


def test_a_change_waits_for_a_save_on_its_way(client):
    login(client)
    uid = ready(client)
    send(client, uid, Cli("nxos", "Ethernet1/5", NX_ALL))
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO config_saves(device,state,actor,requested)
            VALUES(:i,'sending','admin',:t)""",
            i=uid,
            t=db.now(),
        )
        assert port_config.next_job(c, "local") is None
        db.run(c, "UPDATE config_saves SET state='saved'")
        assert port_config.next_job(c, "local")["port"]["kind"] == "apply"
