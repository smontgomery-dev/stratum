"""Host firewall rules for connector syslog: site-firewall.sh and the Windows MSI.

Nothing here touches this computer's firewall: Linux uses stub commands, and the
MSI is opened, never installed.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
WINDOWS = pytest.mark.skipif(sys.platform != "win32", reason="Windows Installer")

# ------------------------------------------------------------------ Linux

UFW = r"""#!/bin/sh
echo "ufw $*" >> "$STUB/calls"
rules=$STUB/ufw-rules; touch "$rules"
case "$1 $2" in
  "status "*) cat "$STUB/ufw-status" ;;
  "show added") echo "Added user rules (see 'ufw status' for running firewall):"; cat "$rules" ;;
  "allow from") shift; echo "ufw allow $1 $2 $3 $4 $5 $6 $7 $8 comment '${10}'" >> "$rules" ;;
  "delete allow") shift 2
     grep -v "^ufw allow $* comment" "$rules" > "$rules.next"; mv "$rules.next" "$rules" ;;
  *) echo "unexpected: $*" >&2; exit 9 ;;
esac
"""
FIREWALLD = r"""#!/bin/sh
echo "firewall-cmd $*" >> "$STUB/calls"
[ -f "$STUB/firewalld-on" ] || exit 252
kind=runtime; zone=
for a in "$@"; do case $a in
  --state) exit 0 ;;
  --get-default-zone) echo public; exit 0 ;;
  --get-zone-of-interface=*) echo internal; exit 0 ;;
  --permanent) kind=permanent ;;
  --zone=*) zone=${a#*=} ;;
  --query-rich-rule=*) grep -qxF "$zone ${a#*=}" "$STUB/fw-$kind"; exit $? ;;
  --add-rich-rule=*) echo "$zone ${a#*=}" >> "$STUB/fw-$kind" ;;
  --remove-rich-rule=*) grep -vxF "$zone ${a#*=}" "$STUB/fw-$kind" > "$STUB/next"
     mv "$STUB/next" "$STUB/fw-$kind" ;;
esac; done
exit 0
"""


class Host:
    def __init__(self, folder):
        self.bash = shutil.which("bash")
        if not self.bash:
            pytest.skip("bash is not available")
        self.stub, self.dir = folder / "stub", folder / "site"
        self.stub.mkdir()
        self.dir.mkdir()
        (self.stub / "calls").touch()
        for name in ("fw-permanent", "fw-runtime"):
            (self.stub / name).touch()
        # docker answers nothing: the networks come from .env unless a test says so.
        for name, body in {
            "ufw": UFW,
            "firewall-cmd": FIREWALLD,
            "id": "#!/bin/sh\necho 0\n",
            "ip": "#!/bin/sh\necho 'default via 192.0.2.1 dev eth0 proto static'\n",
            "docker": '#!/bin/sh\n[ -f "$STUB/pushed" ] || exit 1\n'
            '[ "$1" = volume ] || cat "$STUB/pushed"\n',
        }.items():
            (self.stub / name).write_text(body, newline="\n")
            (self.stub / name).chmod(0o755)
        shutil.copy(HERE / "site-firewall.sh", self.dir)
        self.ufw(True)
        self.env()

    def ufw(self, on):
        text = "Status: active\n" if on else "Status: inactive\n"
        (self.stub / "ufw-status").write_text(text, newline="\n")

    def firewalld(self):
        (self.stub / "firewalld-on").touch()

    def env(
        self, networks="192.0.2.0/25,198.51.100.7/32", publish="0.0.0.0:514", **more
    ):
        lines = {"MANAGEMENT_CIDRS": networks, "INTAKE_UDP_PUBLISH": publish, **more}
        text = "".join(f"{k}={v}\n" for k, v in lines.items())
        (self.dir / ".env").write_text(text, newline="\n")

    def run(self, action="apply", code=0):
        result = subprocess.run(
            [self.bash, (self.dir / "site-firewall.sh").as_posix(), action],
            env={
                "PATH": os.pathsep.join((self.stub.as_posix(), "/usr/bin", "/bin")),
                "STUB": self.stub.as_posix(),
                "TMPDIR": self.dir.as_posix(),
                **({"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}),
            },
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == code, result.stdout + result.stderr
        return result.stdout

    def rules(self, name="ufw-rules"):
        path = self.stub / name
        return path.read_text().splitlines() if path.exists() else []

    def changes(self):
        calls = (self.stub / "calls").read_text().splitlines()
        return [c for c in calls if " allow from " in c or "-rich-rule" in c]


@pytest.fixture
def host(tmp_path):
    return Host(tmp_path)


def ufw_rule(network):
    return (
        f"ufw allow from {network} to any port 514 proto udp"
        " comment 'Stratum site connector syslog'"
    )


def test_ufw_allows_only_the_site_networks_and_is_removed(host):
    out = host.run()
    expected = [ufw_rule("192.0.2.0/25"), ufw_rule("198.51.100.7")]
    assert host.rules() == expected
    assert "Allowed UDP 514 from 192.0.2.0/25 in ufw" in out
    # An upgrade runs it again: nothing is added twice.
    host.run()
    assert host.rules() == expected
    assert len((host.dir / ".firewall-rules").read_text().splitlines()) == 2
    host.run("remove")
    assert host.rules() == [] and not (host.dir / ".firewall-rules").exists()
    host.run("remove")
    # It never turned a firewall on.
    assert "enable" not in (host.stub / "calls").read_text()


def test_ufw_rules_follow_the_site_and_leave_others_alone(host):
    # The first network was already allowed by the administrator.
    own = "ufw allow from 192.0.2.0/25 to any port 514 proto udp comment 'mine'"
    ssh = "ufw allow 22/tcp"
    (host.stub / "ufw-rules").write_text(f"{ssh}\n{own}\n", newline="\n")
    assert "already allows UDP 514 from 192.0.2.0/25" in host.run()
    assert host.rules() == [ssh, own, ufw_rule("198.51.100.7")]
    # Stratum has sent the connector other networks since the install.
    (host.stub / "pushed").write_text("192.0.2.0/25,203.0.113.0/24\n", newline="\n")
    host.run()
    assert host.rules() == [ssh, own, ufw_rule("203.0.113.0/24")]
    # SYSLOG_FROM in .env wins.
    host.env(SYSLOG_FROM="10.1.0.0/16")
    host.run()
    assert host.rules() == [ssh, own, ufw_rule("10.1.0.0/16")]
    host.ufw(False)  # turned off since: the rule is still taken back
    host.run("remove")
    assert host.rules() == [ssh, own]


def test_linux_service_opens_all_its_ports(host):
    """Docker opens what it publishes past ufw. The service has only these rules."""
    more = {
        "INTAKE_SNMP_PUBLISH": "0.0.0.0:162",
        "INTAKE_TLS_PUBLISH": "0.0.0.0:6514",
        "AGENT_PUBLISH": "0.0.0.0:6516",
    }
    host.env(networks="192.0.2.0/25", SITE_MODE="docker", **more)
    host.run()
    udp = ufw_rule("192.0.2.0/25")
    assert host.rules() == [udp]
    host.env(networks="192.0.2.0/25", SITE_MODE="linux", **more)
    out = host.run()
    # 447 is the relay's own web page, for the site's networks like the agents' port.
    tls, agents, web = (
        udp.replace("514 proto udp", f"{p} proto tcp") for p in ("6514", "6516", "447")
    )
    traps = udp.replace("514", "162")
    assert host.rules() == [udp, traps, tls, agents, web]
    assert "Allowed TCP 6516 from 192.0.2.0/25 in ufw" in out
    host.run()
    assert host.rules() == [udp, traps, tls, agents, web]
    # Other syslog senders do not get at the port for DHCP/DNS agents, nor lose it.
    host.env(networks="192.0.2.0/25", SITE_MODE="linux", SYSLOG_FROM="none", **more)
    host.run()
    assert host.rules() == [agents, web]
    host.env(networks="0.0.0.0/0", SITE_MODE="linux", SYSLOG_FROM="none", **more)
    host.run()
    assert host.rules() == []
    host.ufw(False)
    host.firewalld()
    host.env(networks="192.0.2.0/25", SITE_MODE="linux", **more)
    host.run()
    assert 'port port="6516" protocol="tcp" accept' in host.rules("fw-permanent")[-2]
    assert 'port port="447" protocol="tcp" accept' in host.rules("fw-permanent")[-1]
    host.run("remove")
    assert host.rules("fw-permanent") == host.rules("fw-runtime") == []


@pytest.mark.parametrize("value", ["0.0.0.0/0", "10.0.0.0/8,0.0.0.0/0", "any;reboot"])
def test_never_opens_to_every_address(host, value):
    host.env(SYSLOG_FROM=value)
    assert "The firewall was not changed" in host.run(code=1)
    assert host.changes() == []


def test_dns_is_open_to_private_networks_only_where_it_is_allowed(host):
    host.env(networks="192.0.2.0/25", SYSLOG_FROM="none", DNS="1")
    host.run()
    ports = ("53 proto udp", "53 proto tcp")
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    assert host.rules() == [
        ufw_rule(n).replace("514 proto udp", p) for p in ports for n in private
    ]
    host.env(networks="192.0.2.0/25", SYSLOG_FROM="none", DNS="0")
    host.run()
    assert host.rules() == []


def test_without_an_active_firewall_it_says_so(host):
    host.ufw(False)
    out = host.run()
    assert "Neither ufw nor firewalld is active" in out
    assert "allow UDP 514 from 192.0.2.0/25,198.51.100.7/32" in out
    assert host.changes() == []


def test_syslog_from_none_adds_no_rule(host):
    host.run()
    host.env(SYSLOG_FROM="none")
    assert "SYSLOG_FROM is none" in host.run()
    assert host.rules() == []


def test_unpublished_port_is_reported_not_opened(host):
    host.run()
    host.env(publish="127.0.0.1:")
    out = host.run()
    assert "Syslog over UDP is not published on this host" in out
    assert "STRATUM_SYSLOG_PORT=5514" in out
    assert host.rules() == []


def test_rules_follow_a_changed_port(host):
    host.env(networks="192.0.2.0/25")
    host.run()
    host.env(networks="192.0.2.0/25", publish="0.0.0.0:5514")
    host.run()
    assert host.rules() == [ufw_rule("192.0.2.0/25").replace("514", "5514")]
    host.run("remove")
    assert host.rules() == []


def test_firewalld_rules_in_both_configurations(host):
    host.ufw(False)
    host.firewalld()
    host.env(networks="192.0.2.0/25")
    rule = (
        'internal rule family="ipv4" source address="192.0.2.0/25"'
        ' port port="514" protocol="udp" accept'
    )
    host.run()
    host.run()
    assert host.rules("fw-permanent") == host.rules("fw-runtime") == [rule]
    host.run("remove")
    assert host.rules("fw-permanent") == host.rules("fw-runtime") == []


def test_firewalld_keeps_an_existing_rule(host):
    host.ufw(False)
    host.firewalld()
    host.env(networks="192.0.2.0/25")
    own = (
        'internal rule family="ipv4" source address="192.0.2.0/25"'
        ' port port="514" protocol="udp" accept'
    )
    (host.stub / "fw-permanent").write_text(own + "\n", newline="\n")
    host.run()
    host.run("remove")
    assert host.rules("fw-permanent") == [own]


# ------------------------------------------------------------------ Windows


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.syspath_prepend(str(HERE / "windows"))
    import site_firewall

    return site_firewall


@WINDOWS
def test_windows_sources_cover_the_site(windows):
    default = windows.DEFAULT
    # Private site networks need nothing extra; others are added once.
    assert windows.widen(default, "10.20.0.0/16,192.168.4.0/24") == default
    wider = windows.widen(default, "10.20.0.0/16,192.0.2.0/25")
    assert wider == default + ",192.0.2.0/25"
    assert windows.widen(wider, "192.0.2.0/25") == wider
    # A narrower choice by the administrator stays, plus what the site needs.
    assert windows.widen("10.1.0.0/16", "10.1.2.0/24") == "10.1.0.0/16"
    assert windows.widen("10.1.0.0/16", "10.2.0.0/16") == "10.1.0.0/16,10.2.0.0/16"
    assert "0.0.0.0/0" not in windows.widen(default, "0.0.0.0/0")
    with pytest.raises(ValueError):
        windows.widen(default, '192.0.2.0/25" program="other')


@WINDOWS
def test_windows_save_applies_the_rules_again(windows, monkeypatch, tmp_path):
    settings = tmp_path / "Site"
    (settings / "updates").mkdir(parents=True)
    store = {"value": ""}
    monkeypatch.setattr(windows, "saved", lambda name="value": store.get(name, ""))
    monkeypatch.setattr(
        windows, "remember", lambda v, name="value": store.update({name: str(v)})
    )
    rules = {}

    def run(arguments):
        name = arguments.split('name="')[1].split('"')[0]
        if " delete rule " in arguments:
            return 0 if rules.pop(name, None) else 1
        assert name not in rules
        rules[name] = arguments
        return 0

    # A source checkout has no installed program: the firewall is left alone.
    assert windows.allow("192.0.2.0/25", settings, run) is None and not rules
    (tmp_path / windows.EXE).touch()
    (settings / "updates" / "site-config.json").write_text(
        '{"networks": "198.51.100.0/24"}'
    )
    for _ in range(2):
        assert windows.allow("192.0.2.0/25", settings, run) is True
        assert len(rules) == len(windows.firewall())
    udp = windows.firewall()[0][-1]
    rule = rules[udp]
    assert "protocol=UDP localport=514,162 " in rule
    sources = windows.DEFAULT + ",192.0.2.0/25,198.51.100.0/24"
    assert store["value"] == sources and f" remoteip={sources} " in rule
    assert f'program="{tmp_path / windows.EXE}"' in rule and "dir=in" in rule
    assert windows.allow("192.0.2.0/25", settings, lambda _: 1) is False
    # Another port replaces the rule, also one an older MSI left.
    rules[windows.OLD_RULE] = "from 0.8.0"
    windows.set_ports(5514, "5162")
    assert windows.ports() == (5514, 5162)
    assert windows.allow("192.0.2.0/25", settings, run) is True
    assert (
        len(rules) == len(windows.firewall()) and "localport=5514,5162 " in rules[udp]
    )
    # Ports the console can choose without anyone at this computer.
    other = next(rule for name, rule in rules.items() if "alternate" in name)
    assert "localport=5140,5162,5514,10162,10514 " in other
    assert f" remoteip={store['value']} " in other and 'program="' in other
    store["SyslogPort"] = "junk"
    assert windows.ports() == (514, 162)


@WINDOWS
def test_windows_port_precedence(windows, monkeypatch, tmp_path):
    """Console, then the app or installer, then what an old service environment had."""
    store = {}
    monkeypatch.setattr(windows, "saved", lambda name="value": store.get(name, ""))
    monkeypatch.setattr(
        windows, "remember", lambda v, name="value": store.update({name: str(v)})
    )
    kept = tmp_path / windows.KEPT_PORTS
    kept.parent.mkdir(parents=True)
    # The upgrade wrote the defaults; the service had 5514 only in its environment.
    store.update(SyslogPort="514", TrapPort="162")
    kept.write_text('{"udp": 5514, "snmp": 162}')
    assert windows.ports(tmp_path) == windows.used_ports(tmp_path) == (5514, 162)
    pushed = tmp_path / "updates" / "site-config.json"
    pushed.write_text('{"networks": "192.0.2.0/25", "ports": {"udp": 10514}}')
    assert windows.console_ports(tmp_path) == {"udp": 10514}
    assert windows.used_ports(tmp_path) == (10514, 162)
    pushed.write_text('{"ports": {"udp": "1; calc", "snmp": 6514}}')
    assert windows.console_ports(tmp_path) == {}
    # A choice in the app ends what the old environment said.
    windows.set_ports(514, 162, tmp_path)
    assert not kept.exists() and windows.ports(tmp_path) == (514, 162)


@WINDOWS
@pytest.mark.parametrize(
    "ports",
    [(0, 162), (514, 65536), ("x", 162), (5514, 5514), (6514, 162), (514, 6516)],
)
def test_windows_refuses_unusable_ports(windows, ports):
    with pytest.raises(ValueError):
        windows.check_ports(*ports)


@WINDOWS
def test_windows_setup_offers_a_free_port_and_never_switches_by_itself(windows):
    held = {514: "collectoragent.exe", 162: "nmsmanager.exe", 5162: ""}
    asked = []

    def settle(answer):
        asked.clear()

        def ask(text):
            asked.append(text)
            return answer

        return windows.settle(514, 162, held.get, ask, asked.append)

    assert settle(False) == (514, 162)
    assert "collectoragent.exe holds it" in asked[0] and "UDP 5514" in asked[0]
    assert "nmsmanager.exe" in asked[1] and "UDP 10162" in asked[1]
    assert settle(True) == (5514, 10162)
    # The running connector's own ports are no conflict.
    held.clear()
    held[514] = "StratumConnector.exe"
    assert settle(True) == (514, 162) and not asked
    held.update({514: "a.exe", 5514: "b.exe", 5140: "c.exe", 10514: "d.exe"})
    assert settle(True) == (514, 162) and "Choose a free port" in asked[0]


class Package:
    """An MSI opened by Windows Installer without looking at or changing this
    computer (MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE)."""

    def __init__(self, path):
        import ctypes
        from ctypes import wintypes

        self.c, self.msi = ctypes, ctypes.WinDLL("msi")
        self.msi.MsiSetInternalUI(2, None)
        self.handle = wintypes.ULONG()
        opened = self.msi.MsiOpenPackageExW(str(path), 1, ctypes.byref(self.handle))
        assert opened == 0, opened
        for action in ("CostInitialize", "FileCost", "CostFinalize"):
            assert self.msi.MsiDoActionW(self.handle, action) == 0

    def close(self):
        self.msi.MsiCloseHandle(self.handle)

    def set(self, name, value):
        assert self.msi.MsiSetPropertyW(self.handle, name, value) == 0

    def true(self, condition):
        return self.msi.MsiEvaluateConditionW(self.handle, condition) in (1, 2)

    def text(self, template):
        record = self.msi.MsiCreateRecord(1)
        self.msi.MsiRecordSetStringW(record, 0, template)
        size = self.c.c_ulong(4096)
        out = self.c.create_unicode_buffer(size.value)
        code = self.msi.MsiFormatRecordW(self.handle, record, out, self.c.byref(size))
        self.msi.MsiCloseHandle(record)
        assert code == 0, code
        return out.value


def rows(path, table, *columns):
    import msilib

    db = msilib.OpenDatabase(str(path), msilib.MSIDBOPEN_READONLY)
    names = ",".join(f"`{c}`" for c in columns)
    view = db.OpenView(f"SELECT {names} FROM `{table}`")
    view.Execute(None)
    found = []
    while (record := view.Fetch()) is not None:
        found.append(tuple(record.GetString(i + 1) for i in range(len(columns))))
    view.Close()
    db.Close()
    return found


def sequence(path):
    actions = dict(rows(path, "CustomAction", "Action", "Target"))
    steps = rows(path, "InstallExecuteSequence", "Action", "Condition", "Sequence")
    return actions, sorted(steps, key=lambda s: int(s[2]))


def firewall_after(package, path, **properties):
    """Play the firewall steps of one install in order, as Windows Installer
    would resolve them. Returns the netsh commands."""
    actions, steps = sequence(path)
    import installer

    for name in ("REMOVE", "Installed", *(n for k in installer.KEPT for n in k[1:3])):
        package.set(name, properties.get(name, ""))
    done = []
    for action, condition, _ in steps:
        for key, prop, *_ in installer.KEPT:
            if action in ("Keep" + key, "Default" + key) and package.true(condition):
                package.set(prop, package.text(actions[action]))
        if action == "BadPorts" and package.true(condition):
            return "stopped: " + package.text(actions[action])
        if action.startswith(("FwDel", "FwAdd")) and package.true(condition):
            done.append(package.text(actions[action]))
    return done


@WINDOWS
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize("built", ["sources", "repository"])
def test_msi_firewall_on_install_upgrade_repair_and_removal(windows, tmp_path, built):
    import installer

    if built == "repository":  # the installers this repository serves
        msi, agent = HERE / installer.CONNECTOR_MSI, HERE / installer.AGENT_MSI
    else:
        payload = tmp_path / "payload"
        (payload / "_internal" / "icons").mkdir(parents=True)
        (payload / installer.EXE).write_bytes(b"MZ")
        shutil.copy(
            next(HERE.glob("*.ico"), Path(sys.executable)),
            payload / "_internal" / "icons" / "brand.ico",
        )
        msi, agent = tmp_path / "site.msi", tmp_path / "agent.msi"
        installer.package(payload, msi)
        installer.package(payload, agent, agent=True)

    package = Package(msi)
    try:
        names = [rule[-1] for rule in windows.firewall()]
        installed = {"Installed": "1"}
        saved = {"STRATUM_SAVED_FROM": windows.DEFAULT + ",192.0.2.0/25"}
        chosen = {"STRATUM_SYSLOG_FROM": "10.1.0.0/16"}
        for case, sources in (
            ({}, windows.DEFAULT),
            (saved, saved["STRATUM_SAVED_FROM"]),  # upgrade
            ({**installed, **saved}, saved["STRATUM_SAVED_FROM"]),  # repair
            ({**saved, **chosen}, "10.1.0.0/16"),  # the administrator's choice wins
        ):
            done = firewall_after(package, msi, **case)
            # Every rule is deleted before it is added, so there is always one.
            old = [windows.OLD_RULE, *names]
            deleted, added = done[: len(old)], done[len(old) :]
            assert all(f'delete rule name="{n}"' in d for n, d in zip(old, deleted))
            assert len(added) == len(names)
            for name, command in zip(names, added):
                assert f'add rule name="{name}" dir=in action=allow' in command
                assert f" remoteip={sources} " in command
                assert command.lower().startswith(
                    os.path.join(
                        os.environ["SYSTEMROOT"], "system32", "netsh.exe"
                    ).lower()
                )
                assert 'Stratum Site Connector\\StratumConnector.exe" ' in command
            assert "protocol=UDP localport=514,162" in added[0]
        # Other ports: chosen on the command line, then kept by an upgrade.
        for ports in (
            {"STRATUM_SYSLOG_PORT": "5514", "STRATUM_TRAP_PORT": "5162"},
            {"STRATUM_SAVED_PORT": "5514", "STRATUM_SAVED_TRAPS": "5162"},
        ):
            done = firewall_after(package, msi, **ports)
            assert "protocol=UDP localport=5514,5162 " in done[len(old)]
        for bad in ("0", "70000", "abc", "6514", "162", '5" program="x'):
            stopped = firewall_after(package, msi, STRATUM_SYSLOG_PORT=bad)
            assert "must be two different ports" in stopped, (bad, stopped)
        removed = firewall_after(package, msi, REMOVE="ALL", **installed)
        assert len(removed) == len(old)
        assert all(" delete rule " in command for command in removed)
    finally:
        package.close()

    # The choice is stored for the next upgrade, in the place it is read from.
    key, value = windows.KEY, windows.VALUE
    values = {
        value: "[STRATUM_SYSLOG_FROM]",
        "SyslogPort": "[STRATUM_SYSLOG_PORT]",
        "TrapPort": "[STRATUM_TRAP_PORT]",
    }

    def stored(path):  # beside the app's own entries, such as Installed apps
        found = rows(path, "Registry", "Root", "Key", "Name", "Value")
        return sorted(row for row in found if row[1] == key and row[2] in values)

    kept = [("2", key, n, v) for n, v in sorted(values.items())]
    assert stored(msi) == kept
    found = rows(msi, "RegLocator", "Root", "Key", "Name", "Type")
    assert sorted(found) == [("2", key, n, "18") for n in sorted(values)]
    order = [step[0] for step in sequence(msi)[1]]
    assert (
        order.index("AppSearch")
        < order.index("KeepSources")
        < order.index("DefaultSources")
        < order.index("BadPorts")
        < order.index("RemoveExistingProducts")
        < order.index("FwDelUdp")
        < order.index("FwAddUdp")
    )
    # AppSearch runs only once: in the dialogs its result would be lost.
    assert "AppSearch" not in [r[0] for r in rows(msi, "InstallUISequence", "Action")]
    # A standard user must not reach netsh through this property.
    secure = dict(rows(msi, "Property", "Property", "Value"))["SecureCustomProperties"]
    assert not any(name.strip("[]") in secure for name in values.values())
    # The DHCP/DNS agent installer takes back the rules too, and adds them only on
    # a computer that is a paired site connector: the installation checks that.
    package = Package(agent)
    try:
        done = firewall_after(package, agent, **saved)
        deleted, added = done[: len(old)], done[len(old) :]
        assert all(" delete rule " in c and "cmd.exe" not in c for c in deleted)
        assert len(added) == len(names)
        for name, command in zip(names, added):
            assert '\\cmd.exe /c if exist "' in command
            assert 'Stratum Site Connector\\Site\\connection.json" ' in command
            assert f'add rule name="{name}" dir=in action=allow' in command
            assert f" remoteip={saved['STRATUM_SAVED_FROM']} " in command
    finally:
        package.close()
    # And it keeps the connector's ports and sources for the next upgrade.
    assert stored(agent) == kept
    for path in (msi, agent):
        steps = [step[0] for step in sequence(path)[1]]
        assert steps.index("CloseTray") < steps.index("StopServices")
        close = dict(rows(path, "CustomAction", "Action", "Target"))["CloseTray"]
        services = {r[0] for r in rows(path, "ServiceInstall", "Name")}
        assert services == {
            installer.SERVICE,
            installer.AGENT_SERVICE,
            installer.UPDATER,
        }
        assert all(f'"SERVICES ne {name}"' in close for name in services)
        # Shortcuts are files: "/" is not allowed in their names.
        assert not any("/" in r[0] for r in rows(path, "Shortcut", "Name"))
