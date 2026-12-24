"""Change UniFi ports, networks and Wi-Fi through the controller (unifi_config.py,
unifi_settings.py).

Everything runs against unifi_lab's simulated controllers. How they take a write mirrors a
UniFi Network Application 10.6.111 in a lab. No real controller is contacted.
"""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

import db
import drivers
import offboard
import poll
import unifi_actions
import unifi_config as uc
import unifi_hosted
import unifi_lab
from test_app import login
from test_approvals import answer, people, requests, require
from unifi_lab import SW

NET = {v: f"net{n:021d}" for v, n in ((1, 1), (20, 20), (30, 30), (40, 40))}
CONSOLE = "900A6F00301100000000074A6BA90000000007A3387E0000000063EC9853:123456789"
SECRET = "correct horse 42"


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))
    monkeypatch.setattr(drivers, "UNDO_SETTLE", 0)
    monkeypatch.setattr(uc, "SEEN_POLL", 0)
    unifi_hosted.SESSIONS.clear()
    yield
    unifi_hosted.SESSIONS.clear()


class Way:
    """One way in: the simulator, the address, the account and a switch behind it."""

    def __init__(self, kind):
        self.kind = kind
        self.member, self.vlans = SW, NET
        if kind == "login" or kind == "login-os":
            self.sim = unifi_lab.Controller(unifi_os=kind == "login-os")
            self.book = self.sim.book("default")
            self.address = "unifi.example.com:8443/default"
            self.account = ("stratum", "lab-password")
            row = next(d for d in self.book.devices if d["type"] == "usw")
            self.member = row["_id"]
            self.vlans = {uc.vlan_of(n): n["_id"] for n in self.book.networks}
            return
        self.console = unifi_lab.Console()
        self.book, self.sim = self.console.book, self.console
        self.address, self.account = "192.0.2.1", ("default", unifi_lab.KEY)
        if kind == "cloud":
            self.sim = unifi_lab.Cloud({CONSOLE: ("Harbor UDM", self.console)})
            self.address = f"api.ui.com/{CONSOLE}/default"
            self.account = ("@key", "lab-cloud-key")
        if kind == "hosted-key":
            self.address = "unifi.example.com/default"
            self.account = ("@key", unifi_lab.KEY)

    def job(self, port, kind="read", platform="unifi-device", alive=None, **extra):
        return asyncio.run(
            drivers.port_job(
                platform,
                self.address,
                self.account,
                {"kind": kind, "port": port, "member": self.member, **extra},
                self.sim.transport(),
                alive,
            )
        )

    def set(self, port, link=False, **values):
        before = self.job(port)["config"]
        after = {**before, **values}
        return before, self.job(
            port, "apply", before=before, after=after, undo="skip" if link else "try"
        )

    def entry(self, index):
        row = next(d for d in self.book.devices if d["type"] == "usw")
        return next((p for p in row["port_overrides"] if p["port_idx"] == index), None)

    @property
    def switch(self):
        return next(d for d in self.book.devices if d["type"] == "usw")


WAYS = ("console", "cloud", "hosted-key", "login", "login-os")


@pytest.fixture(params=WAYS)
def way(request):
    return Way(request.param)


# ------------------------------------------------------------------ ports


def test_a_port_is_changed_and_read_back_on_every_kind_of_controller(way):
    found = way.job("Port 4")
    assert found["code"] == "read", found
    config = found["config"]
    assert (config["mode"], config["native_vlan"], config["allowed_vlans"]) == (
        "trunk",
        1,
        "all",
    )
    _, done = way.set(
        "Port 4", mode="access", access_vlan=20, description="Desk: Ann's PC #4"
    )
    assert done["code"] == "applied", done
    assert done["config"]["access_vlan"] == 20
    entry = way.entry(4)
    assert entry["native_networkconf_id"] == way.vlans[20]
    assert (entry["tagged_vlan_mgmt"], entry["forward"]) == ("block_all", "native")
    assert entry["name"] == "Desk: Ann's PC #4"
    # One write, to the controller's own API. Nothing goes to the switch.
    assert [w[:2] for w in way.book.writes] == [
        ("PUT", f"rest/device/{way.switch['_id']}")
    ]
    if way.kind == "login-os":
        put = next(r for r in way.sim.requests if r.method == "PUT")
        assert put.headers["x-csrf-token"] == unifi_lab.Controller.CSRF


def test_other_ports_and_unknown_settings_stay_as_they_are():
    way = Way("console")
    other = {"port_idx": 2, "name": "Camera", "poe_mode": "off", "forward": "native"}
    mine = {
        "port_idx": 3,
        "stormctrl_bcast_enabled": False,
        "setting_preference": "auto",
    }
    way.switch["port_overrides"] = [dict(other), dict(mine)]
    _, done = way.set("Port 3", description="Till")
    assert done["code"] == "applied"
    sent = way.book.writes[0][2]["port_overrides"]
    assert sent == [other, {**mine, "name": "Till"}]
    _, done = way.set("Port 3", description="")
    assert done["code"] == "applied" and "name" not in way.entry(3)


def test_trunks_speed_poe_and_storm_control():
    way = Way("console")
    _, done = way.set("Port 3", link=True, allowed_vlans="20,30", native_vlan=40)
    assert done["code"] == "applied", done
    entry = way.entry(3)
    assert entry["excluded_networkconf_ids"] == [NET[1]]
    assert (entry["tagged_vlan_mgmt"], entry["forward"]) == ("custom", "customize")
    assert done["config"]["allowed_vlans"] == "20,30"
    # A list of every VLAN there is stays a list: a new network is not on this port.
    _, done = way.set("Port 3", link=True, allowed_vlans="1,20,30")
    assert done["code"] == "applied" and way.entry(3)["excluded_networkconf_ids"] == []
    _, done = way.set("Port 3", link=True, allowed_vlans="all")
    assert done["code"] == "applied" and way.entry(3)["tagged_vlan_mgmt"] == "auto"
    _, done = way.set("Port 3", speed="1000", duplex="full", poe="off", storm="5")
    assert done["code"] == "applied", done
    entry = way.entry(3)
    assert (entry["autoneg"], entry["speed"], entry["full_duplex"]) == (False, 1000, True)  # fmt: skip
    assert (entry["poe_mode"], entry["stormctrl_bcast_rate"]) == ("off", 5)
    _, done = way.set("Port 3", speed="auto", duplex="auto", storm="off")
    assert done["code"] == "applied" and way.entry(3)["autoneg"] is True
    # Port 6 has no PoE, so there is nothing to set.
    assert way.job("Port 6")["config"]["poe"] is None


def test_a_port_is_turned_off_the_one_way_unifi_takes():
    way = Way("console")
    assert way.set("Port 4", mode="access", access_vlan=30)[1]["code"] == "applied"
    before, done = way.set("Port 4", enabled=False)
    assert done["code"] == "applied", done
    assert done["config"] == drivers.port_settled("unifi-device", {**before, "enabled": False})  # fmt: skip
    assert way.entry(4)["forward"] == "disabled"
    assert way.entry(4)["native_networkconf_id"] == ""
    _, done = way.set("Port 4", enabled=True, access_vlan=30)
    assert done["code"] == "applied"
    assert done["config"]["enabled"] and done["config"]["access_vlan"] == 30


@pytest.mark.parametrize(
    "prepare,values,code",
    [
        (lambda w: None, {"mode": "access", "access_vlan": 77}, "vlan_missing"),
        (lambda w: w.switch.update(state=0), {"description": "x"}, "offline"),
        (lambda w: setattr(w.book, "read_only", True), {"description": "x"}, "refused"),
        (lambda w: w.switch.update(port_overrides=[{"port_idx": 4, "voice_networkconf_id": NET[20]}]), {"mode": "access"}, "voice"),
        (lambda w: None, {"speed": "5000", "duplex": "full"}, "rejected"),
    ],
)  # fmt: skip
def test_what_is_not_sent_says_why(prepare, values, code):
    way = Way("console")
    prepare(way)
    before = json.dumps(way.switch["port_overrides"])
    _, done = way.set("Port 4", **values)
    assert done["code"] == code
    assert json.dumps(way.switch["port_overrides"]) == before


def test_the_uplink_is_protected():
    way = Way("console")
    for values in ({"enabled": False}, {"native_vlan": 20}, {"allowed_vlans": "20"}):
        assert way.set("Port 8", link=True, **values)[1]["code"] == "uplink"
    assert way.set("Port 8", description="To the gateway")[1]["code"] == "applied"
    assert len(way.book.writes) == 1


def test_a_switch_that_goes_quiet_gets_its_old_settings_back(monkeypatch):
    monkeypatch.setattr(uc, "SEEN_WAIT", 0)
    way = Way("console")
    way.switch["port_overrides"] = [{"port_idx": 3, "name": "To the annex"}]
    way.book.cut.add(way.switch["mac"])
    way.switch["last_seen"] = 1
    _, done = way.set("Port 3", link=True, native_vlan=30)
    assert done["code"] == "undone", done
    assert way.entry(3) == {"port_idx": 3, "name": "To the annex"}
    # The same at a site whose connector lost the server.
    way.book.cut.clear()

    async def lost(since):
        return False

    before = way.job("Port 3")["config"]
    after = {**before, "native_vlan": 30}
    done = way.job("Port 3", "apply", before=before, after=after, undo="skip", alive=lost)  # fmt: skip
    assert done["code"] == "undone" and "native_networkconf_id" not in way.entry(3)


def test_a_setting_the_controller_drops_is_not_called_done():
    way = Way("console")
    way.book.ignore.add("tagged_vlan_mgmt")
    _, done = way.set("Port 3", mode="access", access_vlan=20, description="Till")
    assert done["code"] == "applied"  # "forward" alone says access on such a release.
    _, done = way.set("Port 4", allowed_vlans="20")
    assert done["code"] == "reverted" and way.entry(4) is None


def test_a_change_made_in_unifi_meanwhile_stops_it():
    way = Way("console")
    before = way.job("Port 4")["config"]
    way.switch["port_overrides"] = [{"port_idx": 4, "name": "Somebody else"}]
    done = way.job(
        "Port 4", "apply", before=before, after={**before, "description": "Mine"}
    )
    assert done["code"] == "changed" and not way.book.writes


def test_profiles_aggregates_and_gateways_are_left_alone():
    way = Way("console")
    way.switch["port_overrides"] = [
        {"port_idx": 2, "portconf_id": "abc"},
        {"port_idx": 3, "op_mode": "aggregate", "aggregate_members": [3, 4]},
    ]
    assert way.job("Port 2")["config"]["mode"] == "other"
    assert way.job("Port 3")["config"]["channel"] == 3
    way.member = unifi_lab.GW
    assert way.job("Port 2")["code"] == "unsupported"
    way.member = "00000000-0000-4000-8000-0000000000ff"
    assert way.job("Port 2")["code"] == "gone"


def test_a_key_the_controller_takes_for_its_published_api_only():
    way = Way("console")
    way.console.legacy = False
    assert way.job("Port 4")["code"] == "key_refused"
    way = Way("login")
    way.account = ("stratum", "wrong")
    assert way.job("Port 4")["code"] == "refused"


def test_a_session_that_ended_is_opened_again():
    way = Way("login")
    assert way.job("Port 4")["code"] == "read"
    way.sim.sign_out_everyone()
    assert way.set("Port 4", description="Till")[1]["code"] == "applied"
    assert way.sim.logins == 2


def test_an_address_outside_the_management_networks_is_refused():
    way = Way("console")
    way.address = "198.51.100.9"
    assert way.job("Port 4")["code"] == "outside"
    assert way.job(uc.SETTINGS, platform="unifi", op="read")["code"] == "outside"
    assert not way.sim.requests


# ------------------------------------------------------------------ restart and PoE


def test_restarting_the_power_of_a_port_changes_no_setting(way):
    done = way.job("Port 4", "bounce")
    assert done["code"] == "applied", done
    if way.kind.startswith("login"):
        assert way.book.commands == [
            {"cmd": "power-cycle", "mac": way.switch["mac"], "port_idx": 4}
        ]
    else:
        assert way.console.actions == [("garage-switch port 4", {"action": "POWER_CYCLE"})]  # fmt: skip
    assert not [w for w in way.book.writes if w[0] == "PUT"]
    assert way.job("Port 20" if way.kind.startswith("login") else "Port 6", "bounce")["code"] == "no_poe"  # fmt: skip


def test_restart_and_poe_plans_work_with_a_user_name():
    way = Way("login")
    act = lambda **more: asyncio.run(
        drivers.run_unifi_action(
            {"address": way.address, "username": way.account[0], "password": way.account[1], "device": way.member, **more},
            way.sim.transport(),
        )
    )  # fmt: skip
    assert act(kind="restart") == {"ok": True, "reason": None}
    assert way.book.commands[0]["cmd"] == "restart"
    assert act(kind="poe", port=4)["ok"]
    assert "PoE" in act(kind="poe", port=20)["reason"]
    way.book.read_only = True
    assert "Site Admin" in act(kind="restart")["reason"]
    way.switch["state"] = 0
    assert "not connected" in act(kind="restart")["reason"]


def test_a_client_is_blocked_with_a_user_name():
    way = Way("login")
    client = {"mac": "02:aa:00:00:00:01", "blocked": False}
    way.book.clients = [client]
    done = way.job("(Client)", "block", platform="unifi", mac=client["mac"], blocked=True)  # fmt: skip
    assert done["code"] == "applied" and client["blocked"]


# ------------------------------------------------------------------ networks and Wi-Fi


def settings(way, **job):
    return way.job(uc.SETTINGS, "unifi", platform="unifi", **job)


def item(state, topic, name):
    return next(x for x in state[topic] if x["name"] == name)


def edit(way, topic, name=None, key="", remove=False, **values):
    state = settings(way, op="read")["settings"]
    found = item(state, topic, name) if name else {}
    before = uc.compared(topic, found)
    after = {} if remove else {**(before or {"site": "default"}), **values}
    return settings(
        way, op="apply", topic=topic, item=found.get("id", ""), before=before, after=after, key=key
    )  # fmt: skip


def test_networks_are_added_renamed_and_removed(way):
    done = settings(
        way, op="apply", topic="networks", item="", before={},
        after={"site": "default", "name": "Tills", "vlan": 55},
    )  # fmt: skip
    assert done["code"] == "applied", done
    assert item(done["settings"], "networks", "Tills")["vlan"] == 55
    done = edit(way, "networks", "Tills", vlan=56)
    assert item(done["settings"], "networks", "Tills")["vlan"] == 56
    assert edit(way, "networks", "Tills", vlan=20)["code"] == "vlan_exists"
    done = edit(way, "networks", "Tills", remove=True)
    assert done["code"] == "applied"
    assert "Tills" not in [n["name"] for n in done["settings"]["networks"]]
    # WANs and what the controller holds beside a network never leave the module.
    assert "Internet 1" not in json.dumps(done)


def test_a_network_in_use_or_routed_by_unifi_stays():
    way = Way("console")
    assert way.set("Port 4", mode="access", access_vlan=30)[1]["code"] == "applied"
    done = edit(way, "networks", "Cameras", remove=True)
    assert done["code"] == "in_use" and "never-leaves" not in json.dumps(done)
    assert edit(way, "networks", "Voice", vlan=21)["code"] == "unsupported"


def test_wifi_is_added_changed_and_removed(way):
    wanted = {"site": "default", "name": "Guests", "enabled": True, "hidden": False, "security": "wpa2wpa3", "network": way.vlans[30]}  # fmt: skip
    made = settings(way, op="apply", topic="wifi", item="", before={}, after=wanted, key=SECRET)  # fmt: skip
    assert made["code"] == "applied", made
    assert SECRET not in json.dumps(made)
    row = next(w for w in way.book.wlans if w["name"] == "Guests")
    assert row["x_passphrase"] == SECRET and row["ap_group_ids"] == ["group00default"]
    assert (row["wpa3_support"], row["wpa3_transition"], row["pmf_mode"]) == (True, True, "optional")  # fmt: skip
    done = edit(way, "wifi", "Guests", enabled=False, hidden=True)
    assert done["code"] == "applied"
    assert not row["enabled"] and row["hide_ssid"]
    assert row["x_passphrase"] == SECRET
    # Only the password.
    assert edit(way, "wifi", "Guests", key="another secret")["code"] == "applied"
    assert row["x_passphrase"] == "another secret"
    assert edit(way, "wifi", "Guests", remove=True)["code"] == "applied"
    assert row not in way.book.wlans


def test_a_password_the_controller_did_not_take_is_not_called_done():
    way = Way("console")
    way.book.ignore.add("x_passphrase")
    assert edit(way, "wifi", "Lake", key=SECRET)["code"] in ("partial", "reverted", "rejected")  # fmt: skip
    way.book.read_only = True
    done = edit(way, "wifi", "Lake", enabled=False)
    assert done["code"] == "refused" and way.book.wlans[0]["enabled"]


def test_values_are_fixed():
    net = {"site": "default", "name": "A", "vlan": 5}
    assert uc.valid("networks", {}, net)
    for bad in ({"vlan": 1}, {"vlan": True}, {"vlan": 4095}, {"name": " A"}, {"name": ""}, {"site": "../x"}, {"extra": 1}):  # fmt: skip
        assert not uc.valid("networks", {}, {**net, **bad}), bad
    wifi = {"site": "default", "name": "A", "enabled": True, "hidden": False, "security": "wpa2", "network": "n1"}  # fmt: skip
    assert uc.valid("wifi", {}, wifi, SECRET)
    assert not uc.valid("wifi", {}, wifi)  # No password.
    assert uc.valid("wifi", {}, {**wifi, "security": "open"})
    assert not uc.valid("wifi", {**wifi, "security": "open"}, wifi)
    for bad in ({"name": "é" * 17}, {"name": "a\n"}, {"security": "wep"}, {"network": "a/b"}):  # fmt: skip
        assert not uc.valid("wifi", {}, {**wifi, **bad}, SECRET), bad
    assert not uc.valid("wifi", {}, wifi, "short")
    assert not uc.valid("else", {}, wifi, SECRET)


# ------------------------------------------------------------------ the console's pages


def ready(client, way, name="hq-console"):
    """The console and its members, as a poll leaves them."""
    secret = db.vault().encrypt(json.dumps(list(way.account)).encode()).decode()
    result = asyncio.run(drivers.UniFi(way.sim.transport()).collect(way.address, *way.account)) if not way.kind.startswith("login") else asyncio.run(unifi_hosted.Classic(way.sim.transport()).collect(way.address, *way.account))  # fmt: skip
    result = {k: v for k, v in result.items() if not k.startswith("_")}
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','hq') ON CONFLICT DO NOTHING")  # fmt: skip
        db.run(
            c,
            """INSERT INTO devices(id,name,address,site,secret,tenant,platform,collector,latest)
            VALUES('con',:n,:a,'hq',:k,'default','unifi','local',:l)""",
            n=name, a=way.address, k=secret, l=json.dumps({**result, "stamp": db.now()}),
        )  # fmt: skip
        poll.unifi_members.sync(c, "con", result, db.now())
        return db.run(
            c, "SELECT id FROM devices WHERE parent='con' AND member=:m", m=way.member
        ).scalar()


def work(way):
    assert asyncio.run(poll.port_once(way.sim.transport()))


def allow(client):
    sent = client.post("/devices/con/unifi-config/access", json={"config": True})
    assert sent.status_code == 200, sent.text


def read_port(client, way, uid, port="Port 4"):
    assert client.post(f"/devices/{uid}/port-config/read", json={"port": port}).status_code == 200  # fmt: skip
    work(way)
    return client.get(f"/devices/{uid}/port-config", params={"port": port}).json()


def test_a_port_from_the_dialog(client):
    login(client)
    way = Way("console")
    uid = ready(client, way)
    view = client.get(f"/devices/{uid}/port-config", params={"port": "Port 4"}).json()
    assert view["supported"] and view["can_allow"]
    assert view["blocked"].startswith("Stratum only reads this UniFi controller")
    allow(client)
    view = read_port(client, way, uid)
    assert view["job"]["code"] == "read" and not view["blocked"]
    change = {
        "port": "Port 4",
        "revision": view["job"]["id"],
        "settings": {"mode": "access", "access_vlan": 30, "allowed_vlans": "all"},
    }
    plan = client.post(f"/devices/{uid}/port-config", json=change).json()["plan"]
    assert [x["field"] for x in plan["changes"]] == ["mode", "access_vlan"]
    assert plan["needs_confirm"] and "UniFi" in plan["warnings"][0]
    assert "reports to its controller" in plan["undo_note"] and not plan["lines"]
    sent = client.post(
        f"/devices/{uid}/port-config",
        json={**change, "approve": plan["digest"], "confirm": True},
    )
    assert sent.status_code == 200, sent.text
    work(way)
    view = client.get(f"/devices/{uid}/port-config", params={"port": "Port 4"}).json()
    assert view["job"]["code"] == "applied", view["job"]
    assert "after a restart" in view["job"]["message"]
    assert way.entry(4)["native_networkconf_id"] == NET[30]
    # Turned off for the console again: a queued change is not sent.
    client.post("/devices/con/unifi-config/access", json={"config": False})
    assert client.post(f"/devices/{uid}/port-config", json=change).status_code == 409


def test_only_a_port_with_poe_can_be_restarted(client):
    login(client)
    way = Way("console")
    uid = ready(client, way)
    allow(client)
    ask = lambda port, **more: client.post(f"/devices/{uid}/port-bounce", json={"port": port, **more})  # fmt: skip
    assert "forget its VLANs" in ask("Port 7").json()["detail"]
    assert "No setting changes" in ask("Port 4").json()["plan"]["warnings"][0]
    # The phone app offers it on the same ports.
    offered = {p["port"]: p["bounce"] for p in client.get(f"/mobile/devices/{uid}").json()["ports"]}  # fmt: skip
    assert offered["Port 4"] and not offered["Port 7"]
    done = ask("Port 4", confirm=True)
    assert done.status_code == 200, done.text
    work(way)
    assert way.console.actions
    view = client.get(f"/devices/{uid}/port-config", params={"port": "Port 4"}).json()
    assert view["job"]["message"].startswith("The power of the port")


def read_console(client, way):
    assert client.post("/devices/con/unifi-config/read").status_code == 200
    work(way)
    return client.get("/devices/con/unifi-config").json()


def test_networks_and_wifi_from_the_page(client):
    login(client)
    way = Way("cloud")
    ready(client, way)
    view = read_console(client, way)
    assert view["read_only"] and view["can_allow"] and view["limits"]
    names = [n["name"] for n in view["state"]["networks"]]
    assert names == ["Default", "Voice", "Cameras", "Printers"]
    add = {
        "topic": "wifi",
        "values": {"name": "Guests", "network": NET[30], "password": SECRET},
    }
    send = lambda body: client.post("/devices/con/unifi-config", json=body)
    assert send(add).status_code == 409
    allow(client)
    plan = send(add).json()["plan"]
    assert SECRET not in json.dumps(plan)
    assert {"label": "Password", "before": "", "after": "New"} in plan["changes"]
    # The digest covers the password.
    other = {**add, "values": {**add["values"], "password": SECRET + "x"}}
    assert send({**other, "approve": plan["digest"]}).status_code == 409
    assert send({**add, "approve": plan["digest"]}).status_code == 200
    held = lambda: db.engine.connect().execute(db.text("SELECT job FROM port_jobs")).scalars().all()  # fmt: skip
    assert SECRET not in str(held()) and '"sealed": "g' in str(held())
    work(way)
    view = client.get("/devices/con/unifi-config").json()
    assert view["job"]["code"] == "applied", view["job"]
    assert item(view["state"], "wifi", "Guests")["network"] == NET[30]
    assert '"sealed": "g' not in str(held())
    wrong = (
        ({"topic": "networks", "values": {"name": "Voice", "vlan": 9}}, 409),
        ({"topic": "networks", "values": {"name": "X", "vlan": 20}}, 409),
        ({"topic": "networks", "values": {"name": "X", "vlan": 1}}, 422),
        ({"topic": "networks", "item": NET[20], "values": {"name": "X", "vlan": 21}}, 409),
        ({"topic": "wifi", "values": {"name": "No key", "network": NET[1]}}, 422),
        ({"topic": "wifi", "values": {"name": "Lake", "network": NET[1], "password": SECRET}}, 409),
        ({"topic": "networks", "item": NET[30], "remove": True}, 409),
    )  # fmt: skip
    for body, code in wrong:
        assert send(body).status_code == code, body
    audit = client.get("/audit").text
    assert "UniFi change requested" in audit and SECRET not in audit


def test_a_second_administrator_approves_first(client):
    login(client)
    people("second", "third")
    way = Way("console")
    ready(client, way)
    allow(client)
    read_console(client, way)
    require(client)
    body = {"topic": "networks", "values": {"name": "Tills", "vlan": 55}}
    plan = client.post("/devices/con/unifi-config", json=body).json()["plan"]
    asked = client.post(
        "/devices/con/unifi-config", json={**body, "approve": plan["digest"]}
    ).json()
    assert asked["asked"] and not way.book.writes
    found = next(r for r in requests(client) if r["kind"] == "unifi")
    assert answer(client, "second", found["id"]).status_code == 200
    work(way)
    assert [n for n in way.book.networks if n["name"] == "Tills"]


def test_a_hosted_controller_is_the_hubs_also_at_a_connector_site(client):
    login(client)
    way = Way("login")
    uid = ready(client, way)
    allow(client)
    with db.engine.begin() as c:
        db.run(c, "INSERT INTO remote_sites(tenant,site) VALUES('default','hq')")
    view = read_port(client, way, uid)
    assert view["job"]["code"] == "read", view["job"]
    with db.engine.begin() as c:
        import port_config

        remote = {"tenant": "default", "site": "hq"}
        user = {"name": "admin"}
        row = db.run(c, "SELECT * FROM devices WHERE id=:i", i=uid).mappings().one()
        port_config._queue(c, user, row, "Port 4", "read", {})
        assert port_config.next_job(c, "local", remote) is None
        # A console on the site's own network goes to the site's connector.
        db.run(c, "UPDATE devices SET address='192.0.2.1' WHERE id='con'")
        assert port_config.next_job(c, "local") is None
        job = port_config.next_job(c, "local", remote)
        assert job["address"] == "192.0.2.1" and job["port"]["member"] == way.member
        assert unifi_actions.claim_local(c) is None


def test_a_viewer_and_a_removed_console(client):
    login(client)
    way = Way("console")
    ready(client, way)
    allow(client)
    with db.engine.begin() as c:
        offboard.purge(c, "con")
        assert not db.run(c, "SELECT 1 FROM firewall_access WHERE device='con'").first()


def test_nothing_goes_over_ssh():
    """A UniFi device forgets what was set over SSH, so no change may take that way."""
    source = Path(uc.__file__).read_text(encoding="utf-8")
    assert "asyncssh" not in source and "ssh_connect" not in source
    assert drivers.port_lines("unifi-device", "Port 1", {}, {}) == []


def test_only_requests_to_the_controller_are_made(way):
    way.set("Port 4", description="Till")
    hosts = {r.url.host for r in way.sim.requests}
    assert hosts <= {"192.0.2.1", "api.ui.com", "unifi.example.com"}
    assert all(isinstance(r, httpx.Request) for r in way.sim.requests)
