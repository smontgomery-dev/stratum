"""List and add VRFs. Simulated switches only."""

import asyncio
import json
import re
from urllib.parse import unquote

import httpx
import pytest

import db
import drivers
import poll
from test_app import login
from test_approvals import answer, requests, team  # noqa: F401
from test_port_config import ACCOUNT, ADDRESS, fast  # noqa: F401
from test_workflows import enroll

BLANK = {"name": "", "description": "", "rd": "", "ipv4": None, "ipv6": None}


def vrf(platform, name="GUEST", **values):
    families = "ipv4" in drivers.VRF_FIELDS[platform]
    base = dict(
        BLANK, name=name, ipv4=families or None, ipv6=False if families else None
    )
    return {**base, **values}


class Switch:
    """Keeps VRFs the way each platform writes them. Every request is answered."""

    def __init__(self, platform, *held, refuse="", ignore="", deny=False, stuck=False):
        self.platform = platform
        self.vrfs = {v["name"]: dict(v) for v in held}
        self.members = {}  # {interface: VRF}
        self.refuse, self.ignore, self.deny, self.stuck = refuse, ignore, deny, stuck
        self.sent: list = []
        self.before = None
        self.mode = None
        self.out = "\r\nsw1#"
        self.stdin = self.stdout = self

    # ------------------------------------------------ command lines
    def config(self):
        head = {"nxos": "vrf context", "eos": "vrf instance"}.get(
            self.platform, "vrf definition"
        )
        out = []
        for v in self.vrfs.values():
            out.append(f"{head} {v['name']}")
            for key in ("rd", "description"):
                if v[key]:
                    out.append(f" {key} {v[key]}")
            for family in ("ipv4", "ipv6"):
                if self.platform == "ios" and v[family]:
                    out += [" !", f" address-family {family}", " exit-address-family"]
            out.append("!")
        return out

    def show(self, line):
        if line == "show vrf interface":
            rows = [f"{p:<25}{v:<33}3 --" for p, v in self.members.items()]
            return "\n".join(["Interface   VRF-Name   VRF-ID  Site-of-Origin", *rows])
        ports = []
        for port, name in self.members.items():
            word = "vrf" if self.platform == "eos" else "vrf forwarding"
            ports += [f"interface {port}", f"   {word} {name}"]
        if "include" in line:
            return "\n".join(ports)
        out = self.config()
        if self.platform == "eos":
            for v in self.vrfs.values():
                if v["ipv4"]:
                    out.append(f"ip routing vrf {v['name']}")
                if v["ipv6"]:
                    out.append(f"ipv6 unicast-routing vrf {v['name']}")
            # A section that names a VRF without being one.
            out += [*ports, "router bgp 65000", "   vrf GHOST", "      rd 1:1"]
        return "\n".join(out)

    def line(self, line):
        """One configuration line. False when the switch refuses it."""
        self.sent.append(line)
        if self.refuse and self.refuse in line:
            return False
        if self.ignore and self.ignore in line:
            return True
        found = re.fullmatch(r"(no )?vrf (?:definition|context|instance) (\S+)", line)
        if found and found[1]:
            if not self.stuck:
                del self.vrfs[found[2]]
        elif found:
            self.mode = self.vrfs.setdefault(
                found[2], vrf(self.platform, found[2], **self.empty())
            )
        elif line.startswith(("rd ", "description ")):
            key, value = line.split(" ", 1)
            self.mode[key] = value
        elif line in ("address-family ipv4", "address-family ipv6"):
            self.mode[line[-4:]] = True
        elif " vrf " in line:
            self.vrfs[line.split()[-1]]["ipv6" if "ipv6" in line else "ipv4"] = True
        else:
            assert line in ("exit", "exit-address-family"), line
        return True

    def empty(self):
        return {"ipv4": False, "ipv6": False} if self.platform != "nxos" else {}

    # ------------------------------------------------ transports
    def __call__(self, request):
        if request.url.path.endswith(("/login", "/logout")):
            return httpx.Response(200)
        return getattr(self, self.platform)(request)

    def nxos(self, request):
        body = json.loads(request.content)["ins_api"]
        if body["type"] == "cli_show_ascii":
            out = {"code": "200", "msg": "Success", "body": self.show(body["input"])}
        elif self.deny:
            out = {"code": "401", "msg": "Permission denied"}
        else:
            out = []
            for line in body["input"].split(" ; "):
                ok = self.line(line)
                out.append({"code": "200" if ok else "400", "msg": "", "body": ""})
                if not ok:
                    break
        return httpx.Response(200, json={"ins_api": {"outputs": {"output": out}}})

    def eos(self, request):
        _, first, *lines = json.loads(request.content)["params"]["cmds"]
        result: dict = {"result": [{}, {}]}
        if first.startswith("show "):
            result = {"result": [{}, {"output": self.show(first)}]}
        elif self.deny:
            result = {"error": {"message": "permission denied"}}
        elif lines:
            if any(self.refuse and self.refuse in x for x in lines):
                result = {"error": {"message": "invalid command"}}
            self.session = lines
        elif "commit timer" in first:
            self.before = json.loads(json.dumps(self.vrfs))
            for line in self.session:
                self.line(line)
        elif first.endswith(" commit"):
            self.committed = True
        elif first.endswith(" abort") and self.before is not None:
            self.vrfs = self.before
        return httpx.Response(200, json=result)

    def iosxe(self, request):
        path = unquote(request.url.path).split("/restconf/data/")[1]
        ns = "Cisco-IOS-XE-native:"
        if request.method == "GET":
            if path == ns + "native/ip/vrf":
                return httpx.Response(200, json={ns + "vrf": [{"name": "OLD"}]})
            if path == ns + "native/vrf":
                rows = []
                for v in self.vrfs.values():
                    row = {k: v[k] for k in ("name", "description", "rd") if v[k]}
                    row["address-family"] = {f: {} for f in ("ipv4", "ipv6") if v[f]}
                    rows.append(row)
                if not rows:
                    return httpx.Response(204)
                return httpx.Response(200, json={ns + "vrf": {"definition": rows}})
            assert path == "Cisco-IOS-XE-vrf-oper:vrf-oper-data"
            rows = [
                {
                    "vrf-name": n,
                    "interface": [p for p, v in self.members.items() if v == n],
                }
                for n in self.vrfs
            ]
            return httpx.Response(
                200, json={"Cisco-IOS-XE-vrf-oper:x": {"vrf-entry": rows}}
            )
        name = path.removeprefix(ns + "native/vrf/definition=")
        self.sent.append((request.method, name))
        if self.deny or self.refuse:
            return httpx.Response(403 if self.deny else 400)
        if request.method == "DELETE":
            del self.vrfs[name]
            return httpx.Response(204)
        entry = json.loads(request.content)[ns + "definition"]
        self.vrfs[name] = {
            "name": name,
            "description": entry.get("description", ""),
            "rd": "" if self.ignore else entry.get("rd", ""),
            **{f: f in entry["address-family"] for f in ("ipv4", "ipv6")},
        }
        return httpx.Response(201)

    def aoscx(self, request):
        path = unquote(request.url.path).removeprefix("/rest/v10.08/system/")
        if request.method == "GET":
            if path == "vrfs":
                rows = {n: {"rd": v["rd"] or None} for n, v in self.vrfs.items()}
                return httpx.Response(200, json=rows)
            assert path == "interfaces"
            rows = {p: {"name": p, "vrf": {v: "x"}} for p, v in self.members.items()}
            return httpx.Response(200, json=rows)
        self.sent.append((request.method, path, request.content.decode()))
        if self.deny or self.refuse:
            return httpx.Response(403 if self.deny else 400)
        if request.method == "DELETE":
            del self.vrfs[path.removeprefix("vrfs/")]
            return httpx.Response(204)
        body = json.loads(request.content)
        rd = "" if self.ignore else body.get("rd", "")
        self.vrfs[body["name"]] = vrf("aoscx", body["name"], rd=rd)
        return httpx.Response(201)

    # ------------------------------------------------ an IOS shell over SSH
    def write(self, text):
        line, reply = text.strip(), ""
        if line.startswith("show "):
            reply = self.show(line).replace("\n", "\r\n") + "\r\n"
        elif line == "configure terminal":
            self.prompt = "(config)"
        elif line == "end":
            self.prompt = ""
        elif not line.startswith("terminal ") and not self.line(line):
            reply = "% Invalid input detected at '^' marker.\r\n"
        self.out += f"{line}\r\n{reply}sw1{getattr(self, 'prompt', '')}#"

    async def read(self, _):
        out, self.out = self.out, ""
        return out

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False

    def create_process(self, **_):
        return self


@pytest.fixture
def job(monkeypatch):
    monkeypatch.setenv("DEVICE_KNOWN_HOSTS", "/nonexistent")

    def send(switch, wanted=None, platform=None):
        switch.out = "\r\nsw1#"
        monkeypatch.setattr(drivers, "ssh_connect", lambda *a, **k: switch)
        task = {"kind": "vrf", "vrf": wanted} if wanted else {"kind": "vrfs"}
        return asyncio.run(
            drivers.port_job(
                platform or switch.platform,
                ADDRESS,
                ACCOUNT,
                {"port": "(VRFs)", **task},
                httpx.MockTransport(switch),
            )
        )

    return send


def full(platform):
    """A VRF with everything the platform takes."""
    fields = drivers.VRF_FIELDS[platform]
    return vrf(
        platform,
        rd="65000:10" if "rd" in fields else "",
        description="Visitors (2nd floor)" if "description" in fields else "",
        ipv6=True if "ipv6" in fields else None,
    )


@pytest.mark.parametrize("platform", drivers.VRF_PLATFORMS)
def test_read_and_add(platform, job):
    switch = Switch(platform, vrf(platform, "CORP"))
    switch.members = {"Vlan20": "CORP", "Vlan21": "CORP", "Vlan1": "default"}
    before = job(switch)
    assert before["code"] == "read" and switch.sent == []
    corp = next(v for v in before["vrfs"] if v["name"] == "CORP")
    assert corp == {**vrf(platform, "CORP"), "interfaces": ["Vlan20", "Vlan21"]}
    wanted = full(platform)
    done = job(switch, wanted)
    assert done["code"] == "applied", (done, switch.sent)
    assert {**wanted, "interfaces": []} in done["vrfs"]
    assert switch.vrfs["CORP"] == vrf(platform, "CORP")
    if platform == "eos":
        assert switch.committed
    count = len(switch.sent)
    # The name is taken now, in any spelling.
    again = job(switch, dict(wanted, name="guest"))
    assert again["code"] == "vrf_exists" and len(switch.sent) == count


@pytest.mark.parametrize("platform", drivers.VRF_PLATFORMS)
def test_a_vrf_the_switch_does_not_take_is_removed(platform, job):
    corp = vrf(platform, "CORP")
    # Accepted, but one setting did not stick.
    switch = Switch(platform, corp, ignore="ipv6" if platform == "eos" else "rd 65000")
    done = job(switch, full(platform))
    assert done["code"] == "reverted" and list(switch.vrfs) == ["CORP"]
    # One line refused.
    switch = Switch(platform, corp, refuse="ipv6" if platform == "eos" else "rd 65000")
    done = job(switch, full(platform))
    assert done["code"] == "rejected" and list(switch.vrfs) == ["CORP"]


@pytest.mark.parametrize("platform", ("iosxe", "nxos", "eos", "aoscx"))
def test_a_read_only_login(platform, job):
    switch = Switch(platform, deny=True)
    assert job(switch)["code"] == "read"
    assert job(switch, vrf(platform))["code"] == "refused" and not switch.vrfs


def test_left_behind_unreachable_and_unsupported(job):
    switch = Switch("nxos", refuse="rd 65000", stuck=True)
    assert job(switch, full("nxos"))["code"] == "partial"

    def down(request):
        raise httpx.ConnectError("down")

    down.platform = "nxos"
    out = asyncio.run(
        drivers.vrf_job(
            "nxos", ADDRESS, ACCOUNT, {"kind": "vrfs"}, httpx.MockTransport(down)
        )
    )
    assert out == {"code": "unreachable", "config": None, "vrfs": None}
    out = asyncio.run(
        drivers.vrf_job("nxos", "198.51.100.9", ACCOUNT, {"kind": "vrfs"})
    )
    assert out["code"] == "outside"
    assert job(Switch("nxos"), platform="junos")["code"] == "unsupported"


def test_older_ip_vrf_counts_as_taken(job):
    switch = Switch("iosxe")
    assert [v["name"] for v in job(switch)["vrfs"]] == ["OLD"]
    assert job(switch, vrf("iosxe", "OLD"))["code"] == "vrf_exists"
    rows = drivers.vrf_parse(
        "ios", "ip vrf OLD\n rd 1:2\n!\nend", "interface Vlan5\n ip vrf forwarding OLD"
    )
    assert rows == [vrf("ios", "OLD", rd="1:2", interfaces=["Vlan5"])]


def test_values_are_fixed(job):
    ok = lambda p, **k: drivers.vrf_valid(p, vrf(p, **k))
    assert ok("iosxe") and ok("sonic", name="VrfGuest") and ok("nxos", rd="auto")
    for name in (
        "",
        "a b",
        "a;b",
        "a\nb",
        "-x",
        "x" * 33,
        "default",
        "Mgmt-vrf",
        "management",
    ):
        for platform in drivers.VRF_FIELDS:
            assert not ok(platform, name=name), name
    assert not ok("sonic") and not ok("sonic", name="VrfTooLongForLinux")
    for rd in (
        "auto",
        "10",
        "1:2:3",
        "0:1",
        "65536:65536",
        "300.1.1.1:1",
        "1.1.1.1:70000",
        "1:1 ; reload",
    ):
        assert not ok("iosxe", rd=rd), rd
    for rd in ("65000:4294967295", "4200000000:10", "192.0.2.1:10"):
        assert ok("iosxe", rd=rd), rd
    assert not ok("eos", rd="1:1") and not ok("aoscx", description="x")
    assert not ok("ios", description="a ; b") and not ok("ios", ipv4=False)
    assert not ok("nxos", ipv4=True) and not ok("iosxe", extra=1)
    switch = Switch("nxos")
    assert job(switch, vrf("nxos", "x ; reload"))["code"] == "unsupported"
    assert switch.sent == []


def test_lines_per_platform():
    lines = lambda p, **k: drivers.vrf_lines(p, vrf(p, **k))
    assert drivers.vrf_lines("ios", full("ios")) == [
        "vrf definition GUEST",
        " description Visitors (2nd floor)",
        " rd 65000:10",
        " address-family ipv4",
        " exit-address-family",
        " address-family ipv6",
        " exit-address-family",
    ]
    assert lines("nxos", rd="auto") == ["vrf context GUEST", " rd auto"]
    assert lines("eos") == ["vrf instance GUEST", "exit", "ip routing vrf GUEST"]
    assert lines("aoscx", rd="1:1") == ["vrf GUEST", " rd 1:1"]
    assert lines("os10") == ["ip vrf GUEST"]
    assert lines("junos", description="Lab") == [
        "set routing-instances GUEST instance-type virtual-router",
        'set routing-instances GUEST description "Lab"',
        "commit",
    ]
    assert lines("sonic", name="VrfA")[0] == "sudo config vrf add VrfA"


def work(switch):
    return asyncio.run(poll.port_once(httpx.MockTransport(switch)))


def test_from_the_console(client):
    login(client)
    uid = enroll(client, "nxos")
    url = f"/devices/{uid}/vrfs"
    switch = Switch("nxos", vrf("nxos", "CORP", rd="65000:1"))
    first = client.get(url).json()
    assert first["sends"] and first["vrfs"] is None and not first["blocked"]
    assert first["fields"] == ["description", "rd"]
    assert client.post(url + "/read").is_success and work(switch)
    view = client.get(url).json()
    assert view["job"]["code"] == "read" and view["vrfs"][0]["name"] == "CORP"
    for bad, status in (
        ({"name": "corp"}, 409),
        ({"name": "LAB", "rd": "65000:1"}, 409),
        ({"name": "management"}, 422),
        ({"name": "a;b"}, 422),
        ({"name": "LAB", "rd": "nope"}, 422),
        ({"name": "LAB", "description": 'say "hi"'}, 422),
    ):
        assert client.post(url, json=bad).status_code == status, bad
    wanted = {"name": "GUEST", "rd": "65000:10", "description": "Visitors"}
    plan = client.post(url, json=wanted).json()["plan"]
    assert plan["lines"][0] == "vrf context GUEST" and not work(switch)
    other = dict(wanted, name="LAB", approve=plan["digest"])
    assert client.post(url, json=other).status_code == 409
    sent = client.post(url, json=dict(wanted, approve=plan["digest"]))
    assert sent.json()["job"]["state"] == "queued" and work(switch)
    view = client.get(url).json()
    assert view["job"]["message"] == "VRF added and confirmed on the switch."
    assert [v["name"] for v in view["vrfs"]] == ["CORP", "GUEST"]
    assert switch.sent == ["vrf context GUEST", "description Visitors", "rd 65000:10"]
    with db.engine.connect() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit").all()]
    assert "VRF requested" in actions and "VRF change applied" in actions
    # Port dialogs of the same switch are not confused by it.
    assert client.get("/inventory").is_success
    client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})
    assert client.get(url).json()["blocked"]
    assert client.post(url, json={"name": "X"}).status_code == 409


def test_a_poller_is_not_trusted(client):
    login(client)
    uid = enroll(client, "nxos")
    url = f"/devices/{uid}/vrfs"
    good = {**vrf("nxos"), "interfaces": []}
    for outcome, code in (
        (
            {"code": "read", "config": None, "vrfs": [{**good, "note": "x"}]},
            "unreadable",
        ),
        ({"code": "read", "config": None}, "unreadable"),
        ({"code": "unsupported", "config": None}, "unsupported"),
        ({"code": "read", "config": None, "vrfs": [good]}, "read"),
    ):
        client.post(url + "/read").raise_for_status()
        assert poll.port_config.take_local("local")
        poll.port_config.finish_local(uid, outcome)
        assert client.get(url).json()["job"]["code"] == code
    assert client.get(url).json()["vrfs"] == [good]


def test_lines_to_paste_and_switches_without_vrfs(client):
    login(client)
    uid = enroll(client, "junos")
    url = f"/devices/{uid}/vrfs"
    view = client.get(url).json()
    assert view["supported"] and not view["sends"] and not view["blocked"]
    plan = client.post(url, json={"name": "GUEST"}).json()["plan"]
    assert "virtual-router" in plan["lines"][0]
    body = {"name": "GUEST", "approve": plan["digest"]}
    assert client.post(url, json=body).status_code == 409
    assert client.post(url + "/read").status_code == 409
    other = enroll(client, "aoss", "old", "192.0.2.21")
    assert "no VRFs" in client.get(f"/devices/{other}/vrfs").json()["blocked"]
    assert client.post(f"/devices/{other}/vrfs", json={"name": "X"}).status_code == 409


def test_a_second_administrator(team):  # noqa: F811
    uid = enroll(team, "eos")
    url = f"/devices/{uid}/vrfs"
    switch = Switch("eos")
    wanted = {"name": "GUEST", "ipv6": True}
    plan = team.post(url, json=wanted).json()["plan"]
    asked = team.post(url, json=dict(wanted, approve=plan["digest"], reason="Lab"))
    assert asked.json()["asked"] and not work(switch)
    (row,) = requests(team)
    assert row["kind"] == "vrf" and row["title"] == "VRF GUEST"
    assert row["devices"][0]["lines"] == plan["lines"]
    assert answer(team, "second", row["id"]).is_success
    assert work(switch) and switch.vrfs["GUEST"]["ipv6"] is True
    (row,) = requests(team)
    assert row["state"] == "done" and "VRF added" in row["result"]


def test_other_organizations_and_viewers(client):
    login(client)
    uid = enroll(client, "nxos")
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO users(name,digest,role) VALUES('looker',:d,'viewer')",
            d=db.digest("only-for-testing"),
        )
        db.run(
            c,
            "INSERT INTO memberships(username,tenant,role) VALUES('looker','default','viewer')",
        )
    login(client, "looker")
    url = f"/devices/{uid}/vrfs"
    assert "Administrator" in client.get(url).json()["blocked"]
    assert client.post(url + "/read").status_code == 403
    assert client.post(url, json={"name": "X"}).status_code == 403
    assert client.get("/devices/unknown/vrfs").status_code == 404
