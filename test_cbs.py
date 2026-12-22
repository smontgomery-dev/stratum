"""Cisco Business 250/350 over SSH, against a simulated switch on loopback.

The switch below speaks real SSH (asyncssh) and answers like CBS350 firmware 3.x: no
exec requests, a paged-off interactive shell, an overwrite question on save. Names,
addresses and keys are invented; the layout follows Cisco's CLI guide and output that
the community.ciscosmb project recorded.
"""

import asyncio
import hashlib
import json

import asyncssh
import pytest

import config_reader
import db
import drivers
import platforms
import poll
import remote_results
from test_app import login
from test_workflows import enroll

KEY = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
PIN = hashlib.sha256(KEY.public_data).hexdigest()
USER, PASSWORD = "netops", "fixture-secret"
ADDRESS = "192.0.2.20"

SYSTEM = """\
System Description:                       CBS350-24P-4G 24-Port Gigabit PoE Managed Switch
System Up Time (days,hour:min:sec):       21,05:26:26
System Contact:
System Name:                              office-sw-01
System Location:
System MAC Address:                       00:00:5e:00:53:01
System Object ID:                         1.3.6.1.4.1.9.6.1.1004.28.5

Unit          Type
---- ----------------------
 1       CBS350-24P-4G


Unit                Fans Status
----   -------------------------------------
 1           Fans status is N/A
"""
VERSION = """\
Active-image: flash://system/images/image1.bin
  Version: 3.4.0.17
  Date: 18-Jun-2024
Inactive-image: flash://system/images/_image1.bin
  Version: 3.0.0.61
"""
INVENTORY = """\
NAME: 1   DESCR: CBS350-24P-4G 24-Port Gigabit PoE Managed Switch
PID: CBS350-24P-4G   VID: V01   SN: SIM0000001A
"""
STATUS = """\
                                             Flow Link          Back   Mdix
Port     Type         Duplex  Speed Neg      ctrl State       Pressure Mode
-------- ------------ ------  ----- -------- ---- ----------- -------- -------
gi1/0/1  1G-Copper    Full    1000  Enabled  Off  Up          Disabled Off
gi1/0/2  1G-Copper    Full    100   Enabled  Off  Up          Disabled Off
gi1/0/3  1G-Copper      --      --     --     --  Down           --     --
gi1/0/4  1G-Copper      --      --     --     --  Down           --     --
gi1/0/25 1G-Fiber     Full    1000  Disabled Off  Up          Disabled Off

                                          Flow    Link
Ch       Type    Duplex  Speed  Neg      control  State
-------- ------- ------  -----  -------- -------  -----------
Po1         --     --      --      --       --    Not Present
"""
LLDP = """\
System capability legend:
B - Bridge; R - Router; W - Wlan Access Point; T - telephone;
D - DOCSIS Cable Device; H - Station; r - Repeater;
TP - Two Ports MAC Relay; S - S-VLAN; C - C-VLAN; O - Other

  Port        Device ID         Port ID         System Name    Capabilities  TTL
--------- ----------------- --------------- ----------------- ------------ -----
gi1/0/1   00:00:5e:00:53:10 gi24            office-ap-lobby-s     B, W      101
                                            outh
gi1/0/25  00:00:5e:00:53:20 Te1/0/1         core-sw-01            B, R      113
"""
MACS = """\
Flags: I - Internal usage VLAN
Aging time is 300 sec

    Vlan          Mac Address         Port       Type
------------ --------------------- ---------- ----------
     1         00:00:5e:00:53:01       0         self
     20        00:00:5e:00:53:31    gi1/0/2    dynamic
     20        00:00:5e:00:53:32    gi1/0/25   dynamic
"""


class Switch(asyncssh.SSHServer):
    """One simulated CBS350. A new server object is made per connection."""

    def __init__(self, ports=None, *, password_auth=True, level=15, refuse=()):
        self.ports = ports or {
            1: ['description "Lobby AP"', "switchport mode trunk"]
            + ["switchport trunk native vlan 10"],
            2: ["switchport access vlan 20", "spanning-tree portfast"],
            3: ["shutdown"],
        }
        self.password_auth, self.level, self.refuse = password_auth, level, refuse
        self.typed: list[str] = []
        self.offered: list[str] = []
        self.saved = 0
        self.port = None

    # ---- SSH side
    def __call__(self):
        return self

    def begin_auth(self, username):
        return self.password_auth

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        self.offered.append(password)
        return (username, password) == (USER, PASSWORD)

    # ---- shell side
    async def shell(self, process):
        out, lines = process.stdout, process.stdin
        out.write("\r\n\r\n")
        if not self.password_auth:
            for _ in range(3):
                out.write("User Name:")
                user = (await lines.readline()).strip()
                out.write("Password:")
                word = (await lines.readline()).strip()
                self.offered.append(word)
                out.write("\r\n\r\n")
                if (user, word) == (USER, PASSWORD):
                    break
                out.write("% Authentication failed\r\n")
            else:
                return
        mode, sign = "", "#" if self.level == 15 else ">"
        out.write("22-Dec-2026 10:00:00 %AAA-I-CONNECT: New ssh connection\r\n")
        while True:
            out.write(f"office-sw-01{mode}{sign}")
            line = (await lines.readline()).rstrip("\r\n")
            if not line and lines.at_eof():
                return
            self.typed.append(line)
            out.write(line + "\r\n")
            if line == "write memory" and self.level == 15:
                out.write("Overwrite file [startup-config].... (Y/N)[N] ?")
                if (await lines.readline()).strip() == "Y":
                    self.saved += 1
                    out.write("Y\r\n22-Dec-2026 10:00:01 %COPY-I-FILECPY: Files Copy")
                    out.write("\r\n22-Dec-2026 10:00:03 %COPY-N-TRAP: Copy succeeded")
                    out.write("\r\n")
                continue
            if line == "configure terminal":
                mode = "(config)"
            elif line == "end":
                mode = ""
            elif mode:
                mode = "(config-if)" if line.startswith("interface") else mode
                out.write(self.configure(line))
            else:
                out.write(self.answer(line).replace("\n", "\r\n"))

    def section(self, n):
        body = "".join(f" {x}\n" for x in self.ports.get(n, []))
        return f"interface GigabitEthernet1/0/{n}\n{body}!\n" if body else ""

    def answer(self, line):
        config = (
            "config-file-header\noffice-sw-01\nv3.4.0.17 / RCBS3.4_950_377\nCLI v1.0\n"
            "file SSD indicator encrypted\n@\nssd-control-start\nssd config\n"
            "ssd-control-end cb0a3fdb1f3a1af4e4430033719968c0\n!\n"
            "vlan database\nvlan 10,20\nexit\nhostname office-sw-01\n"
            "username netops password encrypted $15$SECRETHASH privilege 15\n!\n"
            + "".join(self.section(n) for n in sorted(self.ports))
        )
        if line in self.refuse:
            return "% Unrecognized command\n"
        if line.startswith("show running-config"):
            if self.level < 15:
                return "% Unrecognized command\n"
            _, _, name = line.partition("interface GigabitEthernet1/0/")
            return self.section(int(name)) or "\n" if name else config
        return {
            "show system": SYSTEM,
            "show version": VERSION,
            "show inventory": INVENTORY,
            "show interfaces status": STATUS,
            "show lldp neighbors": LLDP,
            "show mac address-table": MACS,
            "terminal datadump": "",
            "terminal width 0": "",
        }.get(line, "% Unrecognized command\n")

    def configure(self, line):
        if line.startswith("interface "):
            self.port = int(line.rsplit("/", 1)[1])
            return ""
        lines = self.ports.setdefault(self.port, [])
        if line == "switchport access vlan 66":
            return "VLAN was not created by user.\r\n% bad parameter value\r\n"
        bare = line.removeprefix("no ")
        words = 1 if bare.startswith(("description", "shutdown")) else 3
        stem = " ".join(bare.split()[:words])
        lines[:] = [x for x in lines if not x.startswith(stem)]
        if line == bare and line not in (
            "switchport mode access",
            "power inline auto",
        ):
            lines.append(line)
        return ""


@pytest.fixture
def play(monkeypatch):
    """Run one driver call against a simulated switch."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))
    real = drivers.ssh_connect

    def run(switch, call):
        async def scenario():
            server = await asyncssh.listen(
                "127.0.0.1",
                0,
                server_host_keys=[KEY],
                server_factory=switch,
                process_factory=switch.shell,
                line_editor=False,
            )
            port = server.sockets[0].getsockname()[1]

            def connect(address, **kw):
                assert (address, kw["port"]) == (ADDRESS, 22)
                return real("127.0.0.1", **{**kw, "port": port})

            monkeypatch.setattr(drivers, "ssh_connect", connect)
            try:
                return await asyncio.wait_for(call(), 20)
            finally:
                server.close()

        return asyncio.run(scenario())

    return run


def account(pin=PIN, password=PASSWORD):
    return (USER + (f";pin={pin}" if pin else ""), password)


def poll_it(play, switch, who=None):
    return play(
        switch, lambda: drivers.CiscoBusiness().collect(ADDRESS, *(who or account()))
    )


def port_it(play, switch, kind="read", port="gi1/0/2", **extra):
    return play(
        switch,
        lambda: drivers.port_job(
            "cbs", ADDRESS, account(), {"kind": kind, "port": port, **extra}
        ),
    )


@pytest.mark.parametrize("password_auth", [True, False])
def test_poll(play, password_auth):
    result = poll_it(play, Switch(password_auth=password_auth))
    assert result["status"] == "online"
    assert (result["hostname"], result["model"]) == ("office-sw-01", "CBS350-24P-4G")
    assert (result["serial"], result["release"]) == ("SIM0000001A", "3.4.0.17")
    assert result["uptime_seconds"] == 21 * 86400 + 5 * 3600 + 26 * 60 + 26
    ports = {p["port"]: p for p in result["ports"]}
    assert list(ports) == ["gi1/0/1", "gi1/0/2", "gi1/0/3", "gi1/0/4", "gi1/0/25"]
    assert ports["gi1/0/1"]["description"] == "Lobby AP"
    assert ports["gi1/0/1"]["vlan"] == "trunk"
    assert (ports["gi1/0/2"]["vlan"], ports["gi1/0/2"]["speed"]) == ("20", "100M")
    assert ports["gi1/0/3"]["state"] == "disabled"
    assert (ports["gi1/0/4"]["state"], ports["gi1/0/4"]["vlan"]) == ("notconnect", "1")
    ap, core = result["neighbors"]
    # A long name wraps onto a second line.
    assert (ap["port"], ap["remote_name"]) == ("gi1/0/1", "office-ap-lobby-south")
    assert ap["capabilities"] == ["bridge", "access-point"]
    assert (core["remote_name"], core["remote_port"]) == ("core-sw-01", "Te1/0/1")
    assert [(m["port"], m["vlan"]) for m in result["_learned"]] == [
        ("gi1/0/2", 20),
        ("gi1/0/25", 20),
    ]


def test_only_show_commands_are_sent(play):
    switch = Switch()
    poll_it(play, switch)
    assert all(x.startswith(("show ", "terminal ")) for x in switch.typed)


@pytest.mark.parametrize("password_auth", [True, False])
@pytest.mark.parametrize("pin", [None, "ab" * 32])
def test_key_is_confirmed_before_the_password_is_sent(play, pin, password_auth):
    switch = Switch(password_auth=password_auth)
    result = poll_it(play, switch, account(pin))
    assert result["status"] == "error" and result["fingerprint"] == PIN
    assert ("changed" in result["reason"]) == bool(pin)
    assert switch.offered == [] and switch.typed == []
    # A site connector's report keeps the fingerprint.
    assert remote_results.normalize(result, "cbs")["fingerprint"] == PIN


@pytest.mark.parametrize("password_auth", [True, False])
def test_wrong_password_is_sent_once(play, password_auth):
    switch = Switch(password_auth=password_auth)
    result = poll_it(play, switch, account(password="wrong-secret"))
    assert result["status"] == "error" and "refused" in result["reason"]
    assert "fingerprint" not in result and "wrong-secret" not in str(result)
    assert switch.offered == ["wrong-secret"]


def test_low_privilege_and_old_firmware(play):
    result = poll_it(play, Switch(level=7))
    assert result["status"] == "partial" and "privilege level 15" in result["reason"]
    assert (
        result["ports"][0]["port"] == "gi1/0/1" and result["ports"][0]["vlan"] is None
    )
    assert len(result["neighbors"]) == 2
    # A command this firmware does not have leaves only that part out.
    result = poll_it(play, Switch(refuse=("show lldp neighbors", "show inventory")))
    assert result["status"] == "online" and result["neighbors"] is None
    assert result["model"] == "CBS350-24P-4G" and result["serial"] is None
    assert result["_learned"]


def test_connection_test_reads_the_identity_only(play):
    switch = Switch()
    result = play(
        switch,
        lambda: drivers.ConnectionMonitor("cbs").collect(ADDRESS, *account()),
    )
    assert result["status"] == "online" and result["model"] == "CBS350-24P-4G"
    assert "show running-config" not in switch.typed
    result = play(
        Switch(),
        lambda: drivers.ConnectionMonitor("cbs").collect(ADDRESS, *account(None)),
    )
    assert result["status"] == "error" and result["fingerprint"] == PIN


def test_a_stack_has_no_single_serial():
    system = SYSTEM.replace(
        " 1       CBS350-24P-4G", " 1       CBS350-24P-4G\n 2       CBS350-48T-4X"
    )
    inventory = INVENTORY + INVENTORY.replace("NAME: 1", "NAME: 2").replace(
        "0001A", "0002B"
    )
    seen = drivers.CiscoBusiness.identity(system, VERSION, inventory)
    assert seen["model"] is None and seen["serial"] is None
    # A transceiver is not the chassis.
    extra = 'NAME: "gi1/0/25"  DESCR: "SFP"\nPID: MGBSX1  VID: V01  SN: SIMOPTIC\n'
    seen = drivers.CiscoBusiness.identity(SYSTEM, VERSION, INVENTORY + extra)
    assert seen["serial"] == "SIM0000001A"


def test_default_vlan_and_general_mode():
    config = (
        "default-vlan vlan 90\nvlan database\nvlan 10\nexit\n"
        "interface GigabitEthernet1/0/2\n switchport mode general\n!\n"
    )
    ports = {p["port"]: p for p in drivers.CiscoBusiness.ports(STATUS, config)}
    assert ports["gi1/0/1"]["vlan"] == "90" and ports["gi1/0/2"]["vlan"] is None


def test_backup_leaves_out_keys_and_secrets(play):
    text = play(Switch(), lambda: config_reader.read("cbs", ADDRESS, account(), None))
    assert "ssd-control" not in text and "interface GigabitEthernet1/0/2" in text
    kept = config_reader.sanitize(text)
    assert "SECRETHASH" not in kept and "switchport access vlan 20" in kept
    key = "---- BEGIN SSH2 PRIVATE KEY ----\nAAAA\n---- END SSH2 PRIVATE KEY ----\n"
    assert config_reader.business("a\n" + key + "b\n") == "a\nb\n"
    with pytest.raises(ValueError):
        config_reader.business("---- BEGIN SSH2 PRIVATE KEY ----\nAAAA\n")


def test_save(play):
    switch = Switch()

    def save():
        return drivers.save_startup("cbs", ADDRESS, account())

    assert play(switch, save) == "saved" and switch.saved == 1
    assert play(Switch(level=7), save) == "refused"


def test_port_read_and_apply(play):
    switch = Switch()
    before = port_it(play, switch)["config"]
    assert before["mode"] == "access" and before["access_vlan"] == 20
    assert before["edge"] is True and before["poe"] == "auto"
    after = {
        **before,
        "description": "Printer room 2",
        "mode": "trunk",
        "native_vlan": 10,
        "allowed_vlans": "10,20",
        "edge": False,
        "poe": "off",
        "storm": "5",
    }
    done = port_it(play, switch, "apply", before=before, after=after)
    assert done == {"code": "applied", "config": after}
    start = switch.typed.index("configure terminal")
    assert switch.typed[start + 1 : switch.typed.index("end")] == [
        "interface GigabitEthernet1/0/2",
        'description "Printer room 2"',
        "switchport trunk native vlan 10",
        "switchport trunk allowed vlan 10,20",
        "switchport mode trunk",
        "no spanning-tree portfast",
        "power inline never",
        "storm-control broadcast level 5",
    ]
    assert switch.saved == 0


def test_port_edge_cases(play):
    # A port with factory settings has no section of its own.
    fresh = port_it(play, Switch(), port="gi1/0/9")
    assert fresh["code"] == "read" and fresh["config"]["access_vlan"] == 1
    # The switch refuses a line: the earlier ones are undone.
    switch = Switch()
    before = port_it(play, switch)["config"]
    after = {**before, "description": "X", "access_vlan": 66}
    done = port_it(play, switch, "apply", before=before, after=after)
    assert done["code"] in ("reverted", "rejected") and done["config"] == before
    # Someone changed the port since it was read.
    stale = {**before, "access_vlan": 30}
    done = port_it(play, switch, "apply", before=stale, after=before)
    assert done["code"] == "changed"
    assert port_it(play, Switch(level=7))["code"] == "refused"
    assert port_it(play, Switch(), port="mgmt0")["code"] == "unsupported"


def test_port_text():
    def parsed(*lines):
        text = "interface GigabitEthernet1/0/2\n" + "".join(f" {x}\n" for x in lines)
        return drivers.port_parse("cbs", "GigabitEthernet1/0/2", text)

    assert parsed("switchport mode general")["mode"] == "other"
    assert parsed("switchport trunk allowed vlan remove 2-4094")["allowed_vlans"] == "1"
    assert parsed("spanning-tree portfast auto")["edge"] is False
    assert parsed("storm-control broadcast level 10 trap")["storm"] == "custom"
    good = drivers.port_defaults("cbs")
    assert not drivers.port_valid("cbs", good, {**good, "storm": "2.5"})
    assert drivers.port_valid("cbs", good, {**good, "storm": "25"})


def latest(uid):
    with db.engine.connect() as c:
        row = db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    return json.loads(row)


def test_enroll_poll_and_trust(client, monkeypatch):
    """The whole path: poll, confirm the key once, poll again with the login intact."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    login(client)
    uid = enroll(client, platform="cbs", name="office", address=ADDRESS)
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET due=:t WHERE id!=:i", t=db.now() + 3600, i=uid)
        db.run(c, "UPDATE devices SET due=0 WHERE id=:i", i=uid)
    seen = []

    async def collect(self, address, username, password, **_):
        seen.append(username)
        if drivers.account(username)[1] == PIN:
            return {
                "status": "online",
                "hostname": "office-sw-01",
                "model": "CBS350-24P-4G",
                "ports": drivers.CiscoBusiness.ports(STATUS, None),
            }
        return {"status": "error", "reason": self.UNCONFIRMED, "fingerprint": PIN}

    monkeypatch.setattr(drivers.CiscoBusiness, "collect", collect)
    asyncio.run(poll.once())
    assert latest(uid).get("fingerprint") == PIN, latest(uid)
    path = f"/devices/{uid}/certificate"
    wrong = client.post(path, json={"fingerprint": "cd" * 32})
    assert wrong.status_code == 409 and "SSH key" in wrong.json()["detail"]
    client.post(path, json={"fingerprint": PIN}).raise_for_status()
    asyncio.run(poll.once())
    assert seen[-1].endswith(";pin=" + PIN)
    assert PIN not in seen[0]
    assert latest(uid)["status"] in ("online", "partial")
    with db.engine.begin() as c:
        actions = db.run(c, "SELECT action FROM audit").scalars().all()
    assert "trust SSH key" in actions


def test_registry():
    caps = platforms.REGISTRY["cbs"].capabilities
    assert platforms.PORT_CONFIG in caps and platforms.BACKUP in caps
    assert "cbs" in drivers.PINNABLE and drivers.PORTS["cbs"] == 22
