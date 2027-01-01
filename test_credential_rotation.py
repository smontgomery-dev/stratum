"""Rotating switch passwords. Simulated switches only: each keeps real accounts and
refuses a wrong password, so a lockout in these tests is a lockout."""

import asyncio
import base64
import contextlib
import json
import re
from urllib.parse import parse_qs, unquote

import httpx
import pytest

import approvals
import connector_hub
import credential_rotation as rotation
import db
import drivers
import poll
import port_config
import snmp_trap
import syslog_intake
from test_app import login
from test_approvals import people, require
from test_port_config import ready

ADDRESS = "192.0.2.20"
OLD, NEW = "fixture-Secret1", "Brand-new.Pass9"
SPARE = {"name": "stratum-tmp-0a1b2c", "password": "Temporary.pass-22"}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", "/dev/null")
    monkeypatch.setattr(drivers, "LOGIN_RETRY", (0, 0))


class Switch:
    """One switch with its own accounts. radius: sign-ins go to a server that only knows
    the first account. deaf: the switch takes a password and still refuses it. dies: the
    link drops right after the password changed."""

    def __init__(self, platform, name="admin", password=OLD, **odd):
        self.platform = platform
        self.accounts = {name: password}
        self.admins = {name}
        self.central = {name: password} if odd.get("radius") else None
        self.odd = odd
        self.down = False
        self.saved = None
        self.failed = 0
        self.session = self.before = None
        self.sent = []
        self.cookies = {}

    def signs_in(self, name, password):
        known = self.accounts if self.central is None else self.central
        good = known.get(name) == password and password not in self.odd.get("deaf", ())
        self.failed += not good
        return good

    def change(self, name, password):
        if password in self.odd.get("weak", ()):
            return False
        self.accounts[name] = password
        if self.odd.get("dies") and password == NEW:
            self.down = True
            self.odd = {}
        return True

    # HTTPS
    def __call__(self, request):
        if self.down:
            raise httpx.ConnectError("down")
        if self.platform == "aoscx":
            return self.aruba(request)
        kind, _, word = request.headers.get("authorization", "").partition(" ")
        name, _, password = base64.b64decode(word).decode().partition(":")
        if kind != "Basic" or not self.signs_in(name, password):
            return httpx.Response(401)
        return getattr(self, self.platform)(request)

    def iosxe(self, request):
        root = "/restconf/data/Cisco-IOS-XE-native:native"
        path = unquote(request.url.path)
        if path.endswith("save-config"):
            self.saved = dict(self.accounts)
            return httpx.Response(204)
        if path == root and request.method == "PATCH":
            body = json.loads(request.content)["Cisco-IOS-XE-native:native"]
            for row in body["username"]:
                assert row["secret"]["encryption"] == "0"
                if not self.change(row["name"], row["secret"]["secret"]):
                    return httpx.Response(400)
                if row.get("privilege") == 15:
                    self.admins.add(row["name"])
            return httpx.Response(204, request=request)
        name = path.removeprefix(root + "/username=")
        if name not in self.accounts:
            return httpx.Response(404)
        if request.method == "DELETE":
            del self.accounts[name]
            return httpx.Response(204)
        row = {"name": name, "secret": {"encryption": "9", "secret": "$9$x"}}
        row |= {"privilege": 15} if name in self.admins else {}
        return httpx.Response(200, json={"Cisco-IOS-XE-native:username": row})

    def nxos(self, request):
        body = json.loads(request.content)["ins_api"]
        code, text = "200", ""
        if body["input"].startswith("copy running"):
            self.saved = dict(self.accounts)
        elif body["type"] == "cli_show_ascii":
            assert body["input"] == "show running-config | section ^username"
            text = "".join(
                f"username {n} password 5 $5$abc  role "
                f"{'network-admin' if n in self.admins else 'network-operator'}\n"
                for n in self.accounts
            )
        else:
            self.sent.append(body["input"])
            words = body["input"].split()
            if words[0] == "no":
                del self.accounts[words[2]]
            elif not self.change(words[1], words[3]):
                code = "400"
            elif words[4:] == ["role", "network-admin"]:
                self.admins.add(words[1])
        out = {"code": code, "msg": "x", "body": text, "clierror": "weak"}
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": out}}})

    def eos(self, request):
        cmds = json.loads(request.content)["params"]["cmds"][1:]
        out = [{}]
        for cmd in cmds:
            text, words = "", cmd.split()
            if cmd == "show running-config section username":
                text = "".join(
                    f"username {n} privilege 15 role network-admin secret sha512 $6$x\n"
                    for n in self.accounts
                )
            elif cmd.startswith("copy running"):
                self.saved = dict(self.accounts)
            elif words[0] == "username":
                if words[3] in self.odd.get("weak", ()):
                    return httpx.Response(200, json={"error": {"message": "invalid"}})
                self.session = (words[1], words[3])
            elif " commit timer " in cmd:
                self.before = dict(self.accounts)
                self.change(*self.session)
            elif cmd.endswith(" commit"):
                self.before = None
            out.append({"output": text})
        return httpx.Response(200, json={"result": out})

    def timer_ends(self):
        if self.before is not None:
            self.accounts, self.before = self.before, None

    def aruba(self, request):
        path = unquote(request.url.path).removeprefix("/rest/v10.08")
        if path == "/login":
            form = parse_qs(request.content.decode())
            if not self.signs_in(form["username"][0], form["password"][0]):
                return httpx.Response(401)
            token = str(len(self.cookies))
            self.cookies[token] = form["username"][0]
            return httpx.Response(200, headers={"set-cookie": f"id={token}; Path=/"})
        if request.headers.get("cookie", "").removeprefix("id=") not in self.cookies:
            return httpx.Response(401)
        if path == "/logout":
            return httpx.Response(200)
        if path.startswith("/fullconfigs"):
            self.saved = dict(self.accounts)
            return httpx.Response(200)
        if request.method == "POST":
            row = json.loads(request.content)
            assert row["user_group"].endswith("/user_groups/administrators")
            self.change(row["name"], row["password"])
            self.admins.add(row["name"])
            return httpx.Response(201)
        name = path.removeprefix("/system/users/")
        if name not in self.accounts:
            return httpx.Response(404)
        if request.method == "DELETE":
            del self.accounts[name]
            return httpx.Response(204)
        if request.method == "PUT":
            row = json.loads(request.content)
            if self.odd.get("complex") and (
                row.get("current_password") != self.accounts[name]
            ):
                return httpx.Response(400)
            assert row["authorized_keys"] == ["ssh-rsa x"]
            good = self.change(name, row["password"])
            return httpx.Response(204 if good else 400)
        group = "administrators" if name in self.admins else "operators"
        return httpx.Response(
            200,
            json={
                "authorized_keys": ["ssh-rsa x"],
                "user_group": {group: f"/rest/v10.08/system/user_groups/{group}"},
            },
        )

    # SSH, for classic IOS
    def ssh(self, address, *, username, password, **_):
        switch = self

        class Shell:
            def __init__(self):
                self.stdin = self.stdout = self
                self.out = ["sw1#"]

            def write(self, text):
                line = text.strip()
                words = line.split()
                body, mode = "", "(config)" if line.startswith("conf") else ""
                if line.startswith("show running-config | include"):
                    body = "".join(
                        f"username {n} privilege 15 secret 5 $1$x\r\n"
                        for n in switch.accounts
                        if n == words[-1]
                    )
                elif words[0] == "username":
                    mode = "(config)"
                    if not switch.change(words[1], words[3]):
                        body = "% Invalid Password length\r\n"
                self.out.append(f"{line}\r\n{body}sw1{mode}#")

            async def read(self, _):
                if switch.down:
                    return ""
                return self.out.pop(0) if self.out else ""

        class Session:
            @contextlib.asynccontextmanager
            async def create_process(self, **_):
                yield Shell()

            async def run(self, command, **_):
                assert command == "write memory"
                switch.saved = dict(switch.accounts)
                return type("R", (), {"stdout": "[OK]"})

        @contextlib.asynccontextmanager
        async def connect():
            if switch.down:
                raise OSError("down")
            if not switch.signs_in(username, password):
                raise drivers.asyncssh.PermissionDenied("no")
            yield Session()

        return connect()


def change(switch, monkeypatch, password=NEW, old=OLD, **more):
    monkeypatch.setattr(drivers, "ssh_connect", switch.ssh)
    return asyncio.run(
        drivers.port_run(
            switch.platform,
            ADDRESS,
            ["admin", old],
            {"kind": "login", "password": password, "spare": SPARE, **more},
            httpx.MockTransport(switch),
        )
    )


EVERY = pytest.mark.parametrize("platform", drivers.LOGIN_PLATFORMS)
SPARED = pytest.mark.parametrize("platform", drivers.LOGIN_SPARE)


@EVERY
def test_new_password_is_proven_saved_and_nothing_is_left(platform, monkeypatch):
    switch = Switch(platform)
    done = change(switch, monkeypatch)
    assert done == {"code": "applied", "leftover": False, "saved": "saved"}
    assert switch.accounts == {"admin": NEW} == switch.saved
    assert switch.failed == 0


@EVERY
def test_password_the_switch_refuses_leaves_the_old_one(platform, monkeypatch):
    switch = Switch(platform, weak=(NEW,))
    done = change(switch, monkeypatch)
    assert done["code"] == "rejected" and not done["leftover"]
    assert switch.accounts == {"admin": OLD}


@EVERY
def test_password_that_does_not_work_is_put_back(platform, monkeypatch):
    # The switch takes it, and then nobody can sign in with it.
    switch = Switch(platform, deaf=(NEW,))
    done = change(switch, monkeypatch)
    if platform == "eos":
        assert done["code"] == "unconfirmed" and switch.accounts == {"admin": NEW}
        switch.timer_ends()
        done = change(switch, monkeypatch, check=True)
    assert done == {"code": "reverted", "leftover": False}
    assert switch.accounts == {"admin": OLD} and switch.saved is None


@SPARED
def test_central_sign_in_stops_before_anything_changes(platform, monkeypatch):
    switch = Switch(platform, radius=True)
    done = change(switch, monkeypatch)
    assert done == {"code": "unproven", "leftover": False}
    assert switch.accounts == {"admin": OLD}


@EVERY
def test_account_that_is_not_on_the_switch(platform, monkeypatch):
    switch = Switch(platform, radius=True)
    switch.accounts = {"other": "x"}
    assert change(switch, monkeypatch)["code"] == "not_local"
    assert switch.accounts == {"other": "x"}


@EVERY
def test_lost_contact_is_cleared_up_by_the_check(platform, monkeypatch):
    switch = Switch(platform, dies=True)
    assert change(switch, monkeypatch)["code"] == "unconfirmed"
    # Still away: still nobody knows.
    assert change(switch, monkeypatch, check=True)["code"] == "unconfirmed"
    switch.down = False
    switch.timer_ends()
    done = change(switch, monkeypatch, check=True)
    assert done["code"] == ("reverted" if platform == "eos" else "applied")
    assert switch.accounts == {"admin": OLD if platform == "eos" else NEW}


@SPARED
def test_temporary_account_opens_a_switch_that_takes_neither(platform, monkeypatch):
    switch = Switch(platform)
    switch.accounts = {"admin": "garbled", SPARE["name"]: SPARE["password"]}
    switch.admins.add(SPARE["name"])
    done = change(switch, monkeypatch, check=True)
    assert done == {"code": "reverted", "leftover": False}
    assert switch.accounts == {"admin": OLD}


@EVERY
def test_locked_is_said_and_tries_stay_few(platform, monkeypatch):
    switch = Switch(platform, password="somebody-else")
    assert change(switch, monkeypatch, check=True)["code"] == "locked"
    assert switch.failed <= 6
    # A wrong stored password never gets as far as a change.
    assert change(switch, monkeypatch)["code"] == "refused"
    assert switch.accounts == {"admin": "somebody-else"}


def test_aruba_with_password_complexity(monkeypatch):
    switch = Switch("aoscx", complex=True)
    assert change(switch, monkeypatch)["code"] == "applied"
    switch = Switch("aoscx", complex=True, deaf=(NEW,))
    assert change(switch, monkeypatch)["code"] == "reverted"
    assert switch.accounts == {"admin": OLD}


def test_values_are_fixed(monkeypatch):
    switch = Switch("nxos")
    for bad in (
        "short",
        "has space 12345",
        "semi;colon12345",
        'quote"12345678',
        "a?b12345678",
    ):
        assert change(switch, monkeypatch, password=bad)["code"] == "unsupported"
    assert switch.sent == []
    odd = "cannot;type-this1"
    switch = Switch("nxos", password=odd)
    assert change(switch, monkeypatch, old=odd)["code"] == "old_password"
    assert change(Switch("junos"), monkeypatch)["code"] == "unsupported"
    monkeypatch.setenv("MANAGEMENT_CIDRS", "198.51.100.0/24")
    assert change(Switch("nxos"), monkeypatch)["code"] == "outside"


def test_generated_passwords():
    for _ in range(200):
        text = rotation.generate()
        assert not rotation.problem(text) and len(text) == 20
        assert drivers.LOGIN_PASSWORD.fullmatch(text)
    assert rotation.problem("Short.1") and rotation.problem("alllowercaseletters")
    assert rotation.problem("Good-password-1", {"password"})
    assert not rotation.problem("Good-password-1", {"admin"})


# ---------------------------------------------------------------- the server


def on(client):
    r = client.post("/settings/device-writes", json={"enabled": True, "name": "logins"})
    assert r.is_success, r.text


def sql(text, **values):
    with db.engine.begin() as c:
        found = db.run(c, text, **values)
        return found.mappings().all() if found.returns_rows else None


def fleet(client, count=3, platform="nxos"):
    """Switches in inventory whose stored login is admin / OLD, and their simulators."""
    first = ready(client, platform)
    row = dict(sql("SELECT * FROM devices WHERE id=:i", i=first)[0])
    row |= {"secret": rotation._seal(["admin", OLD]), "until_at": 0, "lease": None}
    out = {}
    for n in range(count):
        uid = first if not n else f"{first[:-2]}-{n}"
        row |= {"id": uid, "name": f"sw{n}", "address": f"192.0.2.{20 + n}"}
        keys = list(row)
        if n:
            sql(
                f"INSERT INTO devices({','.join(keys)}) "
                f"VALUES({','.join(':' + k for k in keys)})",
                **row,
            )
        else:
            sql(
                f"UPDATE devices SET {','.join(f'{k}=:{k}' for k in keys)} WHERE id=:id",
                **row,
            )
        out[uid] = Switch(platform)
    return out


def drive(switches, rounds=1):
    """The worker: hand out what is queued, until nothing is."""
    where = {f"192.0.2.{20 + n}": s for n, s in enumerate(switches.values())}

    def network(request):
        return where[request.url.host](request)

    for _ in range(rounds):
        while asyncio.run(poll.port_once(httpx.MockTransport(network))):
            rotation.work()
        rotation.work()


def stored(uid):
    held = sql("SELECT secret FROM devices WHERE id=:i", i=uid)[0]["secret"]
    return rotation._open(held)


def start(client, uids, **body):
    r = client.post("/credentials/logins", json={"devices": list(uids), **body})
    assert r.is_success, r.text
    return r.json()["rotations"][0]


def view(client, rid=None):
    found = client.get("/credentials").json()["rotations"]
    return next(r for r in found if rid in (None, r["id"]))


def test_off_until_turned_on_and_administrators_only(client):
    login(client)
    uid, *_ = fleet(client, 1)
    assert client.get("/credentials").json()["enabled"] is False
    r = client.post("/credentials/logins", json={"devices": [uid]})
    assert r.status_code == 409 and "Device writes" in r.json()["detail"]
    login(client, "viewer")
    assert client.get("/credentials").status_code == 403
    r = client.post("/credentials/logins", json={"devices": [uid]})
    assert r.status_code == 403


def test_one_password_for_many_switches(client):
    login(client)
    on(client)
    switches = fleet(client, 7)
    started = start(client, switches, password=NEW)
    # The first switch goes alone.
    assert [i["state"] for i in started["items"]].count("sending") == 1
    drive(switches)
    done = view(client)
    assert done["state"] == "done"
    assert {i["state"] for i in done["items"]} == {"done"}
    for uid, switch in switches.items():
        assert switch.accounts == {"admin": NEW} == switch.saved
        assert stored(uid) == ["admin", NEW]
    # No password is left behind in any table, or in the log.
    for table in ("port_jobs", "credential_rotations", "credential_items", "audit"):
        assert NEW not in json.dumps([dict(r) for r in sql(f"SELECT * FROM {table}")])
    assert not sql("SELECT 1 FROM credential_items WHERE secret IS NOT NULL")
    assert not sql("SELECT 1 FROM credential_rotations WHERE secret IS NOT NULL")


def test_random_passwords_can_be_looked_up(client):
    login(client)
    on(client)
    switches = fleet(client, 2)
    rid = start(client, switches)["id"]
    drive(switches)
    found = {s.accounts["admin"] for s in switches.values()}
    assert len(found) == 2 and OLD not in found
    item = view(client)["items"][0]
    assert item["can_show"]
    shown = client.post(f"/credentials/{rid}/show", json={"item": item["id"]}).json()
    assert shown["account"] == "admin"
    assert (
        shown["passwords"][0]["password"] == switches[item["device"]].accounts["admin"]
    )
    assert sql("SELECT 1 FROM audit WHERE action='Switch password viewed'")


def test_first_failure_stops_the_others(client):
    login(client)
    on(client)
    switches = fleet(client, 4)
    first, second, *_ = switches.values()
    first.odd["weak"] = (NEW,)
    rid = start(client, switches, password=NEW)["id"]
    drive(switches, 3)
    held = view(client)
    assert [i["state"] for i in held["items"]] == ["failed", *["queued"] * 3]
    assert held["halted"] and held["can_continue"]
    assert second.accounts == {"admin": OLD}
    r = client.post(f"/credentials/{rid}/step", json={"what": "continue"})
    assert r.is_success
    drive(switches)
    done = view(client)
    assert [i["state"] for i in done["items"]] == ["failed", *["done"] * 3]
    assert done["state"] == "done" and first.accounts == {"admin": OLD}
    assert stored(next(iter(switches))) == ["admin", OLD]


def test_switch_out_of_reach_is_skipped_and_the_others_go_on(client):
    login(client)
    on(client)
    switches = fleet(client, 3)
    next(iter(switches.values())).down = True
    start(client, switches, password=NEW)
    drive(switches)
    done = view(client)
    assert [i["state"] for i in done["items"]] == ["skipped", "done", "done"]
    assert "Nothing changed" in done["items"][0]["message"]


def later(seconds):
    """Let time pass for the rotation, not for the clock."""
    sql("UPDATE credential_items SET retry=retry-:s", s=seconds)


def test_lost_answer_is_cleared_up_before_the_next_switch(client):
    login(client)
    on(client)
    switches = fleet(client, 2)
    (a, first), (b, second) = switches.items()
    first.odd["dies"] = True
    start(client, switches, password=NEW)
    drive(switches)
    held = view(client)
    assert [i["state"] for i in held["items"]] == ["unsure", "queued"]
    # Until it is known, the old login stays and cannot be edited, and no poll runs.
    assert stored(a) == ["admin", OLD]
    r = client.post(f"/devices/{a}/edit", json={"password": "x"})
    assert r.status_code == 409 and "being changed" in r.json()["detail"]
    assert sql("SELECT due FROM devices WHERE id=:i", i=a)[0]["due"] > db.now()
    first.down = False
    later(100)
    rotation.work()
    drive(switches)
    assert view(client)["state"] == "done"
    assert stored(a) == stored(b) == ["admin", NEW]
    assert second.accounts == first.accounts == {"admin": NEW}


def test_poller_that_dies_after_the_change(client):
    """The worker changed the switch and stopped before it could say so."""
    login(client)
    on(client)
    switches = fleet(client, 1)
    ((uid, switch),) = switches.items()
    start(client, switches)
    job = port_config.take_local("local")
    assert job["port"]["kind"] == "login"
    switch.accounts["admin"] = job["port"]["password"]
    sql("UPDATE port_jobs SET requested=requested-:s", s=port_config.LOST + 1)
    sql("UPDATE devices SET until_at=0")
    rotation.work()
    assert view(client)["items"][0]["state"] == "unsure"
    later(100)
    rotation.work()
    drive(switches)
    assert view(client)["items"][0]["state"] == "done"
    assert stored(uid) == ["admin", switch.accounts["admin"]]


def test_no_poll_beside_a_change(client):
    login(client)
    on(client)
    switches = fleet(client, 1)
    ((_uid, switch),) = switches.items()
    # A poll is under way: the change waits.
    sql("UPDATE devices SET until_at=:u,lease='x'", u=db.now() + 60)
    start(client, switches, password=NEW)
    assert port_config.take_local("local") is None
    sql("UPDATE devices SET until_at=0,lease=NULL,due=0")
    assert port_config.take_local("local")
    # And while it runs, no poll is handed out, nor a change by a poll.
    assert poll.claim() is None
    assert switch.failed == 0


def test_locked_switch_keeps_every_password(client):
    login(client)
    on(client)
    switches = fleet(client, 2)
    first = next(iter(switches.values()))
    first.odd["dies"] = True
    rid = start(client, switches, password=NEW)["id"]
    drive(switches)
    first.down, first.accounts = False, {"admin": "garbled"}
    later(100)
    rotation.work()
    drive(switches)
    held = view(client)
    item = held["items"][0]
    assert item["state"] == "locked" and held["halted"] and item["can_show"]
    shown = client.post(f"/credentials/{rid}/show", json={"item": item["id"]}).json()
    assert {NEW, OLD} <= {p["password"] for p in shown["passwords"]}


def test_not_saved_keeps_the_old_password(client, monkeypatch):
    login(client)
    on(client)
    switches = fleet(client, 1)

    async def refuse(*_):
        return "refused"

    monkeypatch.setattr(drivers, "save_startup", refuse)
    rid = start(client, switches, password=NEW)["id"]
    drive(switches)
    item = view(client)["items"][0]
    assert item["state"] == "done" and item["warn"] and "restart" in item["message"]
    shown = client.post(f"/credentials/{rid}/show", json={"item": item["id"]}).json()
    assert [p["password"] for p in shown["passwords"]] == [NEW, OLD]


def test_stop_and_turn_off(client):
    login(client)
    on(client)
    switches = fleet(client, 3)
    rid = start(client, switches, password=NEW)["id"]
    # One rotation at a time for a switch.
    r = client.post("/credentials/logins", json={"devices": list(switches)})
    assert r.status_code == 409
    client.post(f"/credentials/{rid}/step", json={"what": "cancel"})
    drive(switches)
    assert [i["state"] for i in view(client)["items"]] == [
        "done",
        "cancelled",
        "cancelled",
    ]
    client.post("/settings/device-writes", json={"enabled": True, "name": "logins"})
    rid = start(client, list(switches)[1:], password=NEW)["id"]
    client.post("/settings/device-writes", json={"enabled": False, "name": "logins"})
    drive(switches)
    assert {i["state"] for i in view(client, rid)["items"]} == {"skipped"}
    assert list(switches.values())[1].accounts == {"admin": OLD}


def test_console_with_the_same_account_follows(client):
    login(client)
    on(client)
    switches = fleet(client, 1)
    ((uid, _),) = switches.items()
    sql(
        """INSERT INTO console_access(device,host_key,secret,access,actor,stamp,expires)
        VALUES(:d,'k',:x,'configure','admin',0,0)""",
        d=uid,
        x=rotation._seal(["admin", OLD]),
    )
    start(client, switches, password=NEW)
    drive(switches)
    held = sql("SELECT secret FROM console_access")[0]["secret"]
    assert rotation._open(held) == ["admin", NEW]


def test_second_administrator(client):
    login(client)
    on(client)
    people("second")
    require(client)
    switches = fleet(client, 2)
    waiting = start(client, switches, password=NEW)
    assert waiting["state"] == "waiting"
    drive(switches)
    assert view(client)["items"][0]["state"] == "queued"
    (item,) = client.get("/approvals").json()["requests"]
    assert item["title"] == "New login password on 2 switches"
    assert NEW not in json.dumps(client.get("/approvals").json())
    assert client.post(f"/approvals/{item['id']}/approve", json={}).status_code == 403
    login(client, "second")
    assert client.post(f"/approvals/{item['id']}/approve", json={}).is_success
    drive(switches)
    assert view(client)["state"] == "done"
    login(client)
    rid = start(client, switches, password="Another-pass.10")["id"]
    (item,) = [
        r
        for r in client.get("/approvals").json()["requests"]
        if r["state"] == "pending"
    ]
    login(client, "second")
    client.post(f"/approvals/{item['id']}/reject", json={})
    rotation.work()
    assert view(client, rid)["state"] == "cancelled"
    assert not sql("SELECT 1 FROM credential_rotations WHERE secret IS NOT NULL")


def test_what_cannot_be_changed_is_said(client):
    login(client)
    on(client)
    uid, *_ = fleet(client, 1, "nxos")
    sql("UPDATE devices SET platform='junos'")
    (row,) = client.get("/credentials").json()["switches"]
    assert "Junos" in row["blocked"]
    r = client.post("/credentials/logins", json={"devices": [uid]})
    assert r.status_code == 422
    sql("UPDATE devices SET platform='nxos'")
    for bad in ("short", "all-lower-case-x", "Has space 12345", "xadminX-12345"):
        r = client.post("/credentials/logins", json={"devices": [uid], "password": bad})
        assert r.status_code == 422, bad
    r = client.post("/credentials/logins", json={"devices": ["nope"]})
    assert r.status_code == 404


# ---------------------------------------------------------------- SNMP


@pytest.fixture
def snmp(client, monkeypatch):
    """A site with an SNMPv3 user, and switches that answer SNMP with what they hold."""
    login(client)
    on(client)
    switches = fleet(client, 3)
    site = sql("SELECT site FROM devices")[0]["site"]
    with db.engine.begin() as c:
        first = syslog_intake.ensure_snmp(c, "default", site)
    old = {k: first[k] for k in ("auth_password", "priv_password")}
    where = {}
    for n, s in enumerate(switches.values()):
        s.snmp, where[f"192.0.2.{20 + n}"] = dict(old), s

    async def answers(address, job, secrets, waits=(0,)):
        return where[address].snmp == secrets

    async def group(self, name):
        return "network-operator"

    def nxos(self, request, real=Switch.nxos):
        cmd = json.loads(request.content)["ins_api"]["input"]
        found = re.fullmatch(
            r"snmp-server user stratum auth sha (\S+) priv aes-128 (\S+)", cmd
        )
        if not found:
            return real(self, request)
        if not self.odd.get("ignores"):
            self.snmp = {"auth_password": found[1], "priv_password": found[2]}
            if self.odd.get("garbles") and found[1] != old["auth_password"]:
                self.snmp = {}
        out = {"code": "200", "msg": "x", "body": ""}
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": out}}})

    monkeypatch.setattr(drivers, "_snmp_answers", answers)
    monkeypatch.setattr(drivers._LoginNexus, "snmp_group", group)
    monkeypatch.setattr(Switch, "nxos", nxos)
    return client, switches, site, old


def held_by(site):
    remote = {"tenant": "default", "site": site}
    with db.engine.begin() as c:
        return syslog_intake.snmp_config(c, remote)


def test_snmp_user_of_a_site(snmp):
    client, switches, site, old = snmp
    before = held_by(site)
    body = {"site": site, "devices": list(switches)}
    r = client.post("/credentials/snmp", json=body)
    assert r.is_success, r.text
    # The connector learns the new pair before the first switch has it.
    during = held_by(site)
    assert during["next"] and during["digest"] != before["digest"]
    assert during["auth_password"] == old["auth_password"]
    drive(switches)
    after = held_by(site)
    assert "next" not in after and after["auth_password"] != old["auth_password"]
    for s in switches.values():
        assert s.snmp == {k: after[k] for k in old}
        assert s.accounts == {"admin": OLD}
    assert view(client)["state"] == "done"


def test_snmp_mixed_site_keeps_both_until_someone_decides(snmp):
    client, switches, site, old = snmp
    last = list(switches.values())[2]
    last.odd["garbles"] = True
    body = {"site": site, "devices": list(switches)}
    rid = client.post("/credentials/snmp", json=body).json()["rotations"][0]["id"]
    drive(switches)
    held = view(client)
    assert [i["state"] for i in held["items"]] == ["done", "done", "failed"]
    assert last.snmp == old
    assert held["state"] == "running" and held["can_finish"]
    assert held_by(site)["next"]
    # The site's user cannot be replaced underneath.
    r = client.post("/syslog/snmp", json={"site": site, "enabled": False})
    assert r.status_code in (404, 409)
    del last.odd["garbles"]
    assert client.post(f"/credentials/{rid}/step", json={"what": "retry"}).is_success
    drive(switches)
    assert view(client)["state"] == "done"
    assert last.snmp["auth_password"] == held_by(site)["auth_password"]


def test_snmp_that_does_not_answer_is_left_alone(snmp):
    client, switches, site, old = snmp
    for s in switches.values():
        s.snmp = {"other": 1}
    body = {"site": site, "devices": list(switches)}
    client.post("/credentials/snmp", json=body)
    drive(switches)
    done = view(client)
    assert {i["state"] for i in done["items"]} == {"skipped"}
    # Nothing used the new secrets, so nothing is left of them.
    assert done["state"] == "done" and "next" not in held_by(site)
    assert held_by(site)["auth_password"] == old["auth_password"]


def test_connector_takes_traps_with_either_pair():
    make = lambda a, p: snmp_trap.Credentials("stratum", "sha", a, "aes", p)
    first, second = make("old-auth-1", "old-priv-1"), make("new-auth-1", "new-priv-1")
    trap = lambda by: snmp_trap.encode_trap(
        by, b"\x80\x00\x00\x09\x01", 1, 100, "1.3.6.1.6.3.1.1.5.3", []
    )
    receiver = snmp_trap.Receiver(first)
    with pytest.raises(snmp_trap.Refused):
        receiver.decode(trap(second))
    receiver.next = second
    assert receiver.decode(trap(first))["oid"] == receiver.decode(trap(second))["oid"]
    with pytest.raises(snmp_trap.Refused):
        receiver.decode(trap(make("wrong-auth", "wrong-priv")))


# ---------------------------------------------------------------- connector sites


def test_connector_site_gets_the_job_and_only_codes_come_back(client, monkeypatch):
    login(client)
    on(client)
    switches = fleet(client, 1)
    ((uid, _),) = switches.items()
    row = sql("SELECT site,tenant,collector FROM devices")[0]
    remote = {"id": "c1", **row}
    monkeypatch.setattr(connector_hub, "allowed", lambda *_: True)
    first = start(client, switches, password=NEW)["id"]
    with db.engine.begin() as c:
        if not c.exec_driver_sql("SELECT 1 FROM remote_sites").first():
            db.run(
                c,
                "INSERT INTO remote_sites(tenant,site) VALUES(:t,:s)",
                t=row["tenant"],
                s=row["site"],
            )
    assert port_config.take_local("local") is None
    with db.engine.begin() as c:
        job = connector_hub.claim_port(c, remote)
    assert job["password"] == OLD and job["port"]["password"] == NEW
    # A connector from before this feature knows no such port.
    old = {"code": "unsupported", "config": None}
    with db.engine.begin() as c:
        connector_hub.accept_port(c, remote, {"id": job["id"], "result": old})
    item = view(client)["items"][0]
    assert item["state"] == "skipped" and "updating itself" in item["message"]
    assert stored(uid) == ["admin", OLD]
    start(client, switches, password=NEW)
    # Both can start in the same second, so neither is surely listed first.
    both = {r["id"] for r in client.get("/credentials").json()["rotations"]}
    (rid,) = both - {first}
    with db.engine.begin() as c:
        job = connector_hub.claim_port(c, remote)
        lie = {"code": "applied, trust me", "leftover": "x", "saved": 1}
        connector_hub.accept_port(c, remote, {"id": job["id"], "result": lie})
    assert view(client, rid)["items"][0]["state"] == "unsure"


def test_kinds_are_known():
    assert set(drivers.LOGIN_CODES) <= set(rotation.MESSAGES) | set(
        rotation.SNMP_MESSAGES
    ) | set(rotation.SERVICE_MESSAGES)
    assert "rotation" in approvals.KINDS
