"""Accounts of Stratum's own. Simulated devices only, with real accounts and a startup
configuration, so an account that is lost at a restart is lost here too."""

import asyncio
import contextlib
import json
import re
from pathlib import Path

import httpx
import pytest

import config_save
import credential_rotation as rotation
import db
import drivers
import poll
import service_accounts as own
import watchguard_setup
from test_app import login
from test_approvals import people, require
from test_credential_rotation import ADDRESS, OLD, Switch, fleet, quick, sql, stored  # noqa: F401
from test_port_config import ready
from test_watchguard_setup import added, kept  # noqa: F401

NAME, PASSWORD = "stratum-0a1b", "Made.by-Stratum_22"
EVERY = pytest.mark.parametrize("platform", drivers.ACCOUNT_PLATFORMS)
HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
)


class Device(Switch):
    """A switch that can also be typed at. startup: the accounts after a restart. full:
    it takes no save."""

    def __init__(self, platform, name="admin", password=OLD, **odd):
        super().__init__("iosxe" if platform == "c9800" else platform, name, password, **odd)  # fmt: skip
        self.startup = dict(self.accounts)

    def restart(self):
        self.accounts = dict(self.startup)

    def __setattr__(self, key, value):
        super().__setattr__(key, value)
        if key == "saved" and value is not None:
            self.startup = dict(value)

    def __call__(self, request):
        path = request.url.path
        body = request.content
        if self.odd.get("full") and (
            path.endswith("save-config")
            or path.startswith("/rest/v10.08/fullconfigs")
            or b"copy running" in body
        ):
            return httpx.Response(500)
        reply = super().__call__(request)
        if self.odd.get("dies") and len(self.accounts) > 1:
            self.odd, self.down = {}, True
        return reply

    def eos(self, request):
        cmds = json.loads(request.content)["params"]["cmds"]
        if cmds[1:2] == ["configure"]:
            words = cmds[2].split()
            if words[0] == "no":
                del self.accounts[words[2]]
            else:
                assert words[2:7] == [
                    "privilege",
                    "15",
                    "role",
                    "network-admin",
                    "secret",
                ]
                if not self.change(words[1], words[7]):
                    return httpx.Response(200, json={"error": {"message": "invalid"}})
            return httpx.Response(200, json={"result": [{}, {}, {}]})
        return super().eos(request)

    # SSH: IOS, OS10, Cisco Business, Junos
    def typed(self, line, state):
        """(reply, whether it waits for a key)"""
        words = line.split()
        if line in ("write memory",):
            if self.odd.get("full"):
                return "% Error: no space", False
            self.saved = dict(self.accounts)
            return "[OK] Copy succeeded", False
        if line.startswith("show") and ("running" in line or "login" in line):
            out = []
            for n in self.accounts:
                boss = n in self.admins
                out.append(
                    f"set system login user {n} class {'super-user' if boss else 'read-only'}"
                    if self.platform == "junos"
                    else f"username {n} password $6$x role {'sysadmin' if boss else 'netoperator'}"
                    if self.platform == "os10"
                    else f"username {n} password encrypted $15$x privilege {15 if boss else 1}"
                    if self.platform == "cbs"
                    else f"username {n} privilege 15 secret 9 $9$x"
                )
            if "include" in words:
                out = [x for x in out if x.split()[1] == words[-1]]
            return "\r\n".join(out), False
        if words[:2] == ["no", "username"]:
            if self.platform == "ios":
                state["ask"] = words[2]
                return "This operation will remove all username related configurations with same name.Do you want to continue? [confirm]", True  # fmt: skip
            del self.accounts[words[2]]
        elif words[:4] == ["delete", "system", "login", "user"]:
            del self.accounts[words[4]]
        elif words[:4] == ["set", "system", "login", "user"] and "encrypted-password" in words:  # fmt: skip
            hashed = words[-1].strip('"')
            assert drivers.sha512_crypt(state["new"], hashed.split("$")[2]) == hashed
            self.change(words[4], state["new"])
            self.admins.add(words[4])
        elif words[:1] == ["username"]:
            at = words.index("secret" if self.platform == "ios" else "password")
            if not self.change(words[1], words[at + 1]):
                return "% Invalid password", False
            self.admins.add(words[1])
        elif line.startswith("commit"):
            self.saved = dict(self.accounts)
            return "commit complete", False
        return "", False

    def ssh(self, address, *, username, password, **_):
        switch = self
        name = username.split(";")[0]

        class Shell:
            def __init__(self):
                self.stdin = self.stdout = self
                self.deep = False
                self.state = {"new": switch.odd.get("new")}
                self.out = [self.prompt()]

            def prompt(self):
                if switch.platform == "junos":
                    return "admin@sw1# " if self.deep else "admin@sw1> "
                return "sw1(config)#" if self.deep else "sw1#"

            def write(self, text):
                line = text.strip()
                if "ask" in self.state:
                    del switch.accounts[self.state.pop("ask")]
                    self.out.append("\r\n" + self.prompt())
                    return
                if line.startswith("conf"):
                    self.deep = True
                elif line in ("end", "exit"):
                    self.deep = False
                reply, waits = switch.typed(line, self.state)
                if switch.odd.get("dies") and len(switch.accounts) > 1:
                    switch.odd = {"new": switch.odd.get("new")}
                    switch.down = True
                self.out.append(f"{line}\r\n{reply}" + ("" if waits else ("\r\n" if reply else "") + self.prompt()))  # fmt: skip

            async def read(self, _):
                if switch.down:
                    return ""
                return self.out.pop(0) if self.out else ""

        class Session:
            @contextlib.asynccontextmanager
            async def create_process(self, **_):
                yield Shell()

            async def run(self, command, **_):
                reply, _ = switch.typed(command, {})
                return type("R", (), {"stdout": reply})

        @contextlib.asynccontextmanager
        async def connect():
            if switch.down:
                raise OSError("down")
            if not switch.signs_in(name, password):
                raise drivers.asyncssh.PermissionDenied("no")
            yield Session()

        return connect()


def account(device, monkeypatch, login=("admin", OLD), platform=None, **more):
    job = {"kind": "account", "name": NAME, "password": PASSWORD, "host_key": HOST_KEY}
    job |= more
    device.odd["new"] = job["password"]
    monkeypatch.setattr(drivers, "ssh_connect", device.ssh)
    return asyncio.run(
        drivers.port_run(
            platform or device.platform,
            ADDRESS,
            list(login),
            job,
            httpx.MockTransport(device),
        )
    )


# ---------------------------------------------------------------- one device


@EVERY
def test_an_account_is_made_and_later_replaced(platform, monkeypatch):
    device = Device(platform)
    done = account(device, monkeypatch, platform=platform)
    saved = "not_needed" if platform == "junos" else "saved"
    assert done == {"code": "applied", "leftover": False, "saved": saved}
    # The administrator's account is as it was, and both survive a restart.
    assert device.accounts == {"admin": OLD, NAME: PASSWORD}
    device.restart()
    second = {"name": "stratum-2c3d", "password": "Second.by-Stratum_3", "drop": NAME}
    done = account(device, monkeypatch, (NAME, PASSWORD), platform, **second)
    assert done == {"code": "applied", "leftover": False, "saved": saved}
    device.restart()
    assert device.accounts == {"admin": OLD, "stratum-2c3d": second["password"]}
    assert device.failed == 0


@EVERY
def test_a_refused_password_changes_nothing(platform, monkeypatch):
    if platform == "junos":
        pytest.skip("only a hash reaches the switch")
    device = Device(platform, weak=(PASSWORD,))
    done = account(device, monkeypatch, platform=platform)
    assert done["code"] in ("rejected", "unproven") and device.accounts == {
        "admin": OLD
    }


@EVERY
def test_an_account_that_cannot_sign_in_is_removed(platform, monkeypatch):
    device = Device(platform, radius=True)
    done = account(device, monkeypatch, platform=platform)
    assert done == {"code": "unproven", "leftover": False}
    assert device.accounts == {"admin": OLD}


@EVERY
def test_a_switch_that_does_not_save_keeps_the_old_login(platform, monkeypatch):
    if platform == "junos":
        pytest.skip("a commit is kept")
    device = Device(platform, full=True)
    done = account(device, monkeypatch, platform=platform)
    assert done["code"] == "unsaved" and not done["leftover"]
    assert device.accounts == {"admin": OLD}
    # The same with an account of Stratum's own in use: it stays.
    device = Device(platform, NAME, PASSWORD, full=True)
    done = account(device, monkeypatch, (NAME, PASSWORD), platform, name="stratum-2c3d", drop=NAME)  # fmt: skip
    assert done["code"] == "unsaved" and device.accounts == {NAME: PASSWORD}


@EVERY
def test_lost_contact_is_cleared_up(platform, monkeypatch):
    device = Device(platform, dies=True)
    assert account(device, monkeypatch, platform=platform)["code"] == "unconfirmed"
    assert account(device, monkeypatch, platform=platform, check=True)["code"] == "unconfirmed"  # fmt: skip
    device.down = False
    done = account(device, monkeypatch, platform=platform, check=True)
    assert done["code"] == ("applied" if NAME in device.accounts else "reverted")
    assert device.accounts["admin"] == OLD


def test_the_end_of_a_change_that_was_cut_off(monkeypatch):
    # The old one was removed already, and the switch takes no save: the new one stays.
    device = Device("nxos", "stratum-2c3d", "Second.by-Stratum_3", full=True)
    done = account(device, monkeypatch, (NAME, PASSWORD), name="stratum-2c3d", password="Second.by-Stratum_3", drop=NAME, check=True)  # fmt: skip
    assert done["code"] == "applied" and list(device.accounts) == ["stratum-2c3d"]
    # It never arrived.
    device = Device("nxos", NAME, PASSWORD)
    done = account(device, monkeypatch, (NAME, PASSWORD), name="stratum-2c3d", drop=NAME, check=True)  # fmt: skip
    assert done["code"] == "reverted" and list(device.accounts) == [NAME]
    device = Device("nxos", "x", "y")
    assert account(device, monkeypatch, check=True)["code"] == "locked"


def test_only_accounts_of_stratum_are_touched(monkeypatch):
    device = Device("nxos")
    for bad in ({"drop": "admin"}, {"name": "admin"}, {"name": "stratum-a b"}, {"password": "a b c d e f g"}):  # fmt: skip
        assert account(device, monkeypatch, **bad)["code"] == "unsupported"
    assert account(device, monkeypatch, platform="sonic")["code"] == "unsupported"
    assert device.sent == [] and device.accounts == {"admin": OLD}
    reader = Device("nxos")
    reader.admins = set()
    assert account(reader, monkeypatch)["code"] == "refused"
    assert reader.accounts == {"admin": OLD}
    monkeypatch.setenv("MANAGEMENT_CIDRS", "198.51.100.0/24")
    assert account(device, monkeypatch)["code"] == "outside"


def test_sha512_crypt():
    # openssl passwd -6 -salt abcdefgh12345678 A.long-Passw0rd+xyz_9
    assert drivers.sha512_crypt("A.long-Passw0rd+xyz_9", "abcdefgh12345678") == (
        "$6$abcdefgh12345678$yFA7YB0tI8rXNYsDvqUICGU.Y.0oUyyg4p7zQgOM/ZKn0kIj"
        ".ydZ10bnL/I35pDva3d7XGHxR4hDXQVQfwxpZ0"
    )


# ---------------------------------------------------------------- the server


def devices(client, count=3, platform="nxos", **odd):
    """Devices in the inventory that answer their polls, and their simulators."""
    out = {uid: Device(platform, **odd) for uid in fleet(client, count, platform)}
    for uid in out:
        latest = json.loads(sql("SELECT latest FROM devices WHERE id=:i", i=uid)[0]["latest"] or "{}")  # fmt: skip
        sql("UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(latest | {"status": "online"}), i=uid)  # fmt: skip
    return out


def drive(switches):
    where = {f"192.0.2.{20 + n}": s for n, s in enumerate(switches.values())}
    network = httpx.MockTransport(lambda r: where[r.url.host](r))
    for _ in range(2):
        while asyncio.run(poll.port_once(network)):
            rotation.work()
        rotation.work()


def ask(client, uids, what="create"):
    return client.post("/service-accounts", json={"devices": list(uids), "what": what})


def page(client):
    found = client.get("/service-accounts").json()
    return {d["id"]: d for d in found["devices"]}


def later(seconds):
    own.STARTED = 0  # long ago
    sql("UPDATE service_accounts SET next_at=next_at-:s WHERE next_at<:n", s=seconds, n=own.NEVER)  # fmt: skip


def row(uid):
    return sql("SELECT * FROM service_accounts WHERE device=:d", d=uid)[0]


def rule(client, kind="device"):
    sql("INSERT INTO alert_rules(tenant,site,kind,channels,snapshot,due) SELECT DISTINCT tenant,site,:k,:ch,'{}',0 FROM devices", k=kind, ch='["webhook"]')  # fmt: skip


def alerts():
    return [r["message"] for r in sql("SELECT message FROM alert_events WHERE ref LIKE 'service/%' ORDER BY stamp,id")]  # fmt: skip


def test_nothing_happens_to_devices_nobody_chose(client):
    login(client)
    switches = devices(client, 2)
    assert own.work() == [] and not sql("SELECT 1 FROM credential_rotations")
    assert all(not d["managed"] and not d["why"] and not d["wanted"] for d in page(client).values())  # fmt: skip
    drive(switches)
    assert all(s.accounts == {"admin": OLD} for s in switches.values())


def test_made_once_and_new_every_15_days(client):
    login(client)
    switches = devices(client)
    r = ask(client, switches)
    assert r.is_success, r.text
    assert all(d["busy"] and d["wanted"] for d in page(client).values())
    drive(switches)
    first = {}
    for uid, s in switches.items():
        name, password = first[uid] = stored(uid)
        assert name.startswith("stratum-") and s.accounts == {"admin": OLD, name: password}  # fmt: skip
        shown = page(client)[uid]
        assert shown["managed"] and shown["account"] == name and not shown["problem"]
        assert shown["next"] - shown["changed"] == 15 * 86400
        assert password not in client.get("/service-accounts").text
        assert password not in client.get("/credentials").text
    assert len({p for _, p in first.values()}) == 3
    later(14 * 86400)
    own.work()
    drive(switches)
    assert stored(uid) == first[uid]
    later(86400)
    own.work()
    drive(switches)
    for uid, s in switches.items():
        name, password = stored(uid)
        assert name != first[uid][0] and s.accounts == {"admin": OLD, name: password}
        assert s.startup == s.accounts
    # Everything in one rotation, by Stratum itself, with nothing to look up.
    (found,) = [r for r in client.get("/credentials").json()["rotations"] if r["actor"] == "Stratum"]  # fmt: skip
    assert found["service"] and len(found["items"]) == 3
    assert not any(i["can_show"] for i in found["items"])
    assert not sql("SELECT 1 FROM credential_items WHERE secret IS NOT NULL")


def test_one_bad_switch_does_not_stop_the_others_and_is_told(client):
    login(client)
    switches = devices(client)
    rule(client)
    ask(client, switches)
    drive(switches)
    bad, *good = switches
    before = stored(bad)
    switches[bad].odd = {"full": True}
    later(15 * 86400)
    own.work()
    drive(switches)
    assert stored(bad) == before and switches[bad].accounts.keys() == {"admin", before[0]}  # fmt: skip
    assert all(page(client)[u]["next"] > db.now() + 14 * 86400 for u in good)
    assert "did not save" in page(client)[bad]["problem"] and not alerts()
    assert 3000 < row(bad)["next_at"] - db.now() <= 3600
    later(3600)
    own.work()
    drive(switches)
    assert len(alerts()) == 1 and "could not change its password" in alerts()[0]
    later(6 * 3600)
    own.work()
    drive(switches)
    assert len(alerts()) == 1  # told once
    switches[bad].odd = {}
    later(86400)
    own.work()
    drive(switches)
    assert stored(bad) != before and not page(client)[bad]["problem"]
    assert len(alerts()) == 2 and any("again" in x for x in alerts())


def test_offline_devices_wait(client):
    login(client)
    switches = devices(client, 1)
    ask(client, switches)
    drive(switches)
    (uid,) = switches
    sql("""UPDATE devices SET latest='{"status":"error"}'""")
    later(16 * 86400)
    own.work()
    assert len(sql("SELECT 1 FROM credential_rotations")) == 1
    sql("""UPDATE devices SET latest='{"status":"online"}'""")
    switches[uid].down = True
    own.work()
    drive(switches)
    assert row(uid)["tries"] == 0 and row(uid)["next_at"] > db.now()


def test_a_first_account_is_not_tried_for_ever(client):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    switches[uid].central = {"admin": OLD}
    ask(client, switches)
    for _ in range(4):
        drive(switches)
        later(86400)
        own.work()
    assert row(uid)["tries"] == 3 and row(uid)["next_at"] == own.NEVER
    assert "RADIUS" in page(client)[uid]["problem"]
    assert stored(uid) == ["admin", OLD]
    switches[uid].central = None
    ask(client, switches)
    drive(switches)
    assert page(client)[uid]["managed"]


def test_a_login_typed_later_ends_it(client):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    ask(client, switches)
    drive(switches)
    mine = stored(uid)[0]
    sql("UPDATE devices SET secret=:x,until_at=0 WHERE id=:i", x=rotation._seal(["admin", OLD]), i=uid)  # fmt: skip
    shown = page(client)[uid]
    assert not shown["managed"] and not shown["wanted"]
    later(15 * 86400)
    own.work()
    assert "typed with Edit" in page(client)[uid]["problem"]
    assert mine in switches[uid].accounts and row(uid)["next_at"] == own.NEVER
    # Asked again, the login of the person is left alone once more.
    ask(client, switches)
    drive(switches)
    assert switches[uid].accounts["admin"] == OLD and page(client)[uid]["managed"]
    assert mine not in switches[uid].accounts and len(switches[uid].accounts) == 2


def test_interval(client):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    ask(client, switches)
    drive(switches)
    set_ = lambda n: client.post("/service-accounts/interval", json={"every": n})
    assert set_(30).json()["every"] == 30
    shown = page(client)[uid]
    assert shown["next"] - shown["changed"] == 30 * 86400
    assert set_(0).is_success and page(client)[uid]["next"] is None
    assert set_(3).status_code == 422
    later(400 * 86400)
    own.work()
    assert len(sql("SELECT 1 FROM credential_rotations")) == 1
    # A person can still ask for a new one.
    was = stored(uid)
    assert ask(client, switches, "rotate").is_success
    drive(switches)
    assert stored(uid) != was
    assert page(client)[uid]["next"] is None


def test_who_may_and_off(client):
    login(client)
    switches = devices(client, 1)
    (_uid,) = switches
    assert ask(client, switches, "rotate").status_code == 409
    assert ask(client, ["nope"]).status_code == 404
    client.post("/settings/device-writes", json={"enabled": False, "name": own.SETTING})
    r = ask(client, switches)
    assert r.status_code == 409 and "Device writes" in r.text
    assert client.get("/service-accounts").json()["enabled"] is False
    login(client, "viewer")
    assert client.get("/service-accounts").status_code == 403
    assert ask(client, switches).status_code == 403
    assert client.post("/service-accounts/interval", json={"every": 7}).status_code == 403  # fmt: skip


def test_other_organizations_and_sites_stay_apart(client):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    sql("INSERT INTO organizations(id,name,collector) VALUES('other','Other','other')")
    sql("INSERT INTO sites(tenant,name) SELECT 'other',site FROM devices")
    sql("UPDATE devices SET tenant='other',collector='other' WHERE id=:i", i=uid)
    assert page(client) == {} and ask(client, switches).status_code == 404


def test_approval_is_for_the_account_and_not_for_every_password(client):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    people("second")
    require(client)
    assert ask(client, switches).is_success
    drive(switches)
    assert switches[uid].accounts == {"admin": OLD}
    (item,) = client.get("/approvals").json()["requests"]
    assert "every 15 days" in item["title"]
    login(client, "second")
    assert client.post(f"/approvals/{item['id']}/approve", json={}).is_success
    drive(switches)
    was = stored(uid)
    assert was[0] in switches[uid].accounts
    later(15 * 86400)
    own.work()
    drive(switches)
    assert stored(uid) != was


def test_a_rejected_approval_is_not_asked_again(client):
    login(client)
    switches = devices(client, 1)
    people("second")
    require(client)
    ask(client, switches)
    (item,) = client.get("/approvals").json()["requests"]
    login(client, "second")
    client.post(f"/approvals/{item['id']}/reject", json={})
    rotation.work()
    later(86400)
    own.work()
    assert len(sql("SELECT 1 FROM credential_rotations")) == 1
    login(client)
    (shown,) = page(client).values()
    assert "not approved" in shown["problem"]


def test_a_console_follows_stratums_account_only(client):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    ask(client, switches)
    drive(switches)
    sql("DELETE FROM console_access")
    sql("INSERT INTO console_access(device,secret,host_key,access,actor,stamp) VALUES(:d,:s,'x','observe','admin',1)", d=uid, s=rotation._seal(stored(uid)))  # fmt: skip
    later(15 * 86400)
    own.work()
    drive(switches)
    console = lambda: rotation._open(sql("SELECT secret FROM console_access")[0]["secret"])  # fmt: skip
    assert console() == stored(uid)
    sql("UPDATE console_access SET secret=:s", s=rotation._seal(["admin", OLD]))
    later(15 * 86400)
    own.work()
    drive(switches)
    assert console() == ["admin", OLD]


def test_a_new_device_gets_one_after_its_first_poll(client):
    login(client)
    ready(client, "nxos")
    body = {"name": "new-1", "address": "192.0.2.90", "site": "HQ", "username": "admin", "password": OLD, "platform": "nxos"}  # fmt: skip
    uid = client.post("/devices", json=body | {"own_account": True}).json()["id"]
    assert page(client)[uid]["wanted"]
    own.work()
    assert not sql("SELECT 1 FROM credential_rotations")
    sql("""UPDATE devices SET latest='{"status":"online"}' WHERE id=:i""", i=uid)
    own.work()
    assert sql("SELECT device FROM credential_items")[0]["device"] == uid
    other = client.post("/devices", json=body | {"name": "new-2", "address": "192.0.2.91"})  # fmt: skip
    assert not page(client)[other.json()["id"]]["wanted"]


def test_every_platform_says_why_not(client):
    import platforms

    for name in platforms.REGISTRY:
        row = {"platform": name, "secret": rotation._seal(["admin", OLD]), "firebox": None}  # fmt: skip
        assert bool(own.why_not(row)) == (name not in drivers.ACCOUNT_PLATFORMS), name
    assert own.SETTING in config_save.WRITE_NAMES
    # The list in the browser is the same one.
    script = (Path(__file__).parent / "enroll.js").read_text(encoding="utf-8")
    listed = re.search(r"const OWN=\[([^]]*)\]", script)[1]
    assert set(re.findall(r"\w+", listed)) == set(drivers.ACCOUNT_PLATFORMS)


# ---------------------------------------------------------------- a Firebox


def jobs(monkeypatch, box, mode):
    """Runs the jobs Stratum starts by itself in place, past the real queue."""
    import connection_checks
    import fortigate_setup

    async def pick():
        while mode["on"]:
            if mode.get("taken", True):
                await connection_checks.once()
            await asyncio.sleep(0.05)

    async def run(address, account, task, opener=None):
        from test_watchguard_setup import go

        if mode.get("lost"):
            raise OSError("gone")
        return await asyncio.to_thread(go, monkeypatch, box, task["op"].removeprefix("watchguard-"), admin=tuple(account), **{k: v for k, v in task.items() if k != "op"})  # fmt: skip

    monkeypatch.setattr(fortigate_setup, "run", run)
    monkeypatch.setattr(connection_checks, "WAIT_FOR_WORKER", 1)

    async def both(uid):
        mode["on"] = True
        picker = asyncio.create_task(pick())
        try:
            await own.firewall(uid)
        finally:
            mode["on"] = False
            await picker

    return lambda uid: asyncio.run(both(uid))


def test_a_firebox_follows_the_same_schedule(added, monkeypatch):  # noqa: F811
    client, box, uid = added
    sql("DELETE FROM remote_sites")  # the jobs run on this server here
    mode: dict = {}
    turn = jobs(monkeypatch, box, mode)
    rule(client)
    shown = page(client)[uid]
    assert shown["managed"] and shown["next"] - shown["changed"] == 15 * 86400
    sql("""UPDATE devices SET latest='{"status":"online"}',until_at=0""")
    assert own.work() == []
    later(15 * 86400)
    assert own.work() == [uid]
    first = kept(uid)
    turn(uid)
    second = kept(uid)
    assert second[0][1] != first[0][1] and second[2] != first[2] and not second[1]
    assert box.users["stratum"][0] == second[0][1]
    assert page(client)[uid]["next"] > db.now() + 14 * 86400 and own.work() == []
    # Nobody takes the job: nothing is left open.
    mode["taken"] = False
    turn(uid)
    assert kept(uid) == second and row(uid)["tries"] == 0
    mode["taken"] = True
    # The Firebox goes away in the middle: both are kept, and it is found out.
    mode["lost"] = True
    turn(uid)
    assert kept(uid)[1] and kept(uid)[0] == second[0] and page(client)[uid]["problem"]
    assert client.get(f"/devices/{uid}/managed-passwords").json()["problem"]
    with db.engine.connect() as c, pytest.raises(Exception, match="being changed"):
        watchguard_setup.account(c, uid)
    mode["lost"] = False
    turn(uid)
    assert not kept(uid)[1]
    turn(uid)
    third = kept(uid)
    assert third[0] != second[0] and not page(client)[uid]["problem"]
    with db.engine.connect() as c:
        assert watchguard_setup.account(c, uid)["password"] == third[0][1]


def test_a_firebox_that_refuses_says_so(added, monkeypatch):  # noqa: F811
    client, box, uid = added
    sql("DELETE FROM remote_sites")
    turn = jobs(monkeypatch, box, {})
    rule(client)
    sql("UPDATE devices SET until_at=0")
    box.refuse = ("device-mgmt-user",)
    was = kept(uid)
    turn(uid)
    now_ = kept(uid)
    assert now_[0] == was[0] and now_[2] != was[2] and not now_[1]
    shown = page(client)[uid]
    assert "old password still works" in shown["problem"]
    assert row(uid)["next_at"] > db.now() + 14 * 86400
    assert len(alerts()) == 1, row(uid)
    turn(uid)
    assert len(alerts()) == 1 and row(uid)["tries"] == 2
    # An SNMP user somebody else changed is left alone.
    box.refuse, box.snmp = (), ["stratum", "theirs-123", "theirs-456"]
    turn(uid)
    assert box.snmp[1] == "theirs-123" and kept(uid)[0] != was[0]
    assert "left it alone" in page(client)[uid]["problem"]


def test_words_hold_no_secret_and_every_code_has_some():
    assert set(drivers.LOGIN_CODES) - {"snmp_silent", "snmp_missing", "partial"} <= (
        set(rotation.MESSAGES) | set(rotation.SERVICE_MESSAGES)
    )
    assert not re.search(r"—", json.dumps(rotation.SERVICE_MESSAGES))


# ---------------------------------------------------------------- what must not go wrong


def test_the_schedule_waits_after_a_start(client, monkeypatch):
    """An upgrade that is taken back restores the passwords from before it."""
    login(client)
    switches = devices(client, 2)
    first, second = switches
    ask(client, [first])
    drive(switches)
    was = stored(first)
    later(15 * 86400)
    sql("UPDATE service_accounts SET asked=NULL")
    monkeypatch.setattr(own, "STARTED", db.now())
    own.work()
    drive(switches)
    assert stored(first) == was and len(sql("SELECT 1 FROM credential_rotations")) == 1
    # What a person asks for now is done now.
    ask(client, [second])
    drive(switches)
    assert page(client)[second]["managed"] and stored(first) == was
    # A rotation that was open when the server stopped waits as well.
    monkeypatch.setattr(own, "STARTED", 0)
    own.work()
    sql("UPDATE credential_rotations SET created=created-60")
    rotation.work()
    assert sql("SELECT 1 FROM port_jobs WHERE state='queued'")
    monkeypatch.setattr(own, "STARTED", db.now())
    drive(switches)
    assert stored(first) == was
    monkeypatch.setattr(own, "STARTED", db.now() - own.QUIET)
    sql("UPDATE port_jobs SET requested=requested-:s WHERE state='queued'", s=own.QUIET)
    drive(switches)
    assert stored(first) != was


def test_an_open_change_is_settled_right_after_a_start(client, monkeypatch):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    ask(client, switches)
    switches[uid].odd = {"dies": True}
    drive(switches)
    switches[uid].down = False
    monkeypatch.setattr(own, "STARTED", db.now() + 1)
    sql("UPDATE credential_items SET retry=0")
    rotation.work()
    drive(switches)
    assert page(client)[uid]["managed"]


def test_a_device_is_handed_out_once(client):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    ask(client, switches)
    drive(switches)
    later(15 * 86400)
    t = db.now()
    with db.engine.begin() as c:
        assert own._claim(c, uid, t, t + 600)
        assert not own._claim(c, uid, t, t + 600)
    with db.engine.begin() as c:
        assert own.begin(c) == []
    assert len(sql("SELECT 1 FROM credential_rotations")) == 1


def test_one_firebox_does_not_hold_up_the_next(monkeypatch):
    seen = []

    async def firewall(uid):
        seen.append(uid)
        raise RuntimeError("x")

    monkeypatch.setattr(own, "work", lambda: ["a", "b"])
    monkeypatch.setattr(own, "firewall", firewall)
    asyncio.run(own.turn())
    assert seen == ["a", "b"]


def test_a_firebox_that_was_moved_is_recorded(added, monkeypatch):  # noqa: F811
    from fastapi import HTTPException

    client, _, uid = added
    was = kept(uid)

    def moved(*_):
        raise HTTPException(409, "The device was changed. Test it again.")

    monkeypatch.setattr(watchguard_setup.connection_checks, "schedule_own", moved)
    sql("UPDATE devices SET until_at=0")
    asyncio.run(own.firewall(uid))
    assert kept(uid) == was  # nothing was sent, so nothing is open
    assert row(uid)["tries"] == 1 and "was changed" in page(client)[uid]["problem"]
    # Only what is open is settled after a start; a new change waits.
    sql("""UPDATE devices SET latest='{"status":"online"}'""")
    later(3600)
    sql("UPDATE service_accounts SET asked=NULL")
    monkeypatch.setattr(own, "STARTED", db.now())
    assert own.work() == []
    sql("UPDATE firewall_accounts SET pending='x'")
    assert own.work() == [uid] and own.work() == []


def test_a_new_account_refused_for_a_moment_is_not_lost(client, monkeypatch):
    login(client)
    switches = devices(client, 1)
    (uid,) = switches
    device = switches[uid]
    ask(client, switches)
    drive(switches)
    was = stored(uid)
    later(15 * 86400)
    own.work()
    # It takes too long, after the earlier account was removed.
    real = drivers._account_keep

    async def keep(*args):
        await real(*args)
        raise TimeoutError

    with monkeypatch.context() as patch:
        patch.setattr(drivers, "_account_keep", keep)
        drive(switches)
    assert was[0] not in device.accounts and stored(uid) == was
    (mine,) = set(device.accounts) - {"admin"}
    secret = device.accounts[mine]
    device.accounts[mine] = "for a moment"
    for _ in range(len(rotation.CHECKS) + 1):
        sql("UPDATE credential_items SET retry=0")
        drive(switches)
    # Given up for now, and an administrator can see both.
    (item,) = [i for r in client.get("/credentials").json()["rotations"] for i in r["items"] if i["state"] == "locked"]  # fmt: skip
    assert item["can_show"]
    rid = sql("SELECT rotation FROM credential_items WHERE state='locked'")[0]["rotation"]  # fmt: skip
    shown = client.post(f"/credentials/{rid}/show", json={"item": item["id"]}).json()
    assert [p["password"] for p in shown["passwords"]] == [secret, was[1]]
    # The next try starts with that account, and does not make another.
    later(3600)
    own.work()
    drive(switches)
    assert stored(uid) == was and page(client)[uid]["problem"]
    device.accounts[mine] = secret
    later(86400)
    own.work()
    drive(switches)
    assert stored(uid) == [mine, secret] and not page(client)[uid]["problem"]
    assert not sql("SELECT 1 FROM credential_items WHERE secret IS NOT NULL")


def test_the_hub_waits_after_a_start_too(monkeypatch):
    """It is a process of its own and hands out jobs at switches as well."""
    import connector_hub

    monkeypatch.setattr(own, "STARTED", 0)
    monkeypatch.setattr(connector_hub.db, "init", lambda: None)

    def stop(_name):
        raise InterruptedError

    monkeypatch.setattr(connector_hub.events, "setup", stop)
    with pytest.raises(InterruptedError):
        asyncio.run(connector_hub.main())
    assert own.STARTED and own.quiet(own.STARTED - 1)
