"""Listening ports and Windows Firewall rules of the site connector.

The MSI adds the rules (installer.py) and saving the connector settings applies
them again (site_menu.apply), so a rule someone deleted comes back. They allow
only this program and only the source addresses in SyslogFrom: the local subnet
and the private ranges by default, plus any site network outside those. The
connector still drops senders outside the site's management networks.

The UDP ports for syslog and SNMP traps can be changed where another program
holds 514 or 162. They are kept in the registry beside SyslogFrom, where the
service, the settings window and the next MSI all read them.
"""

import ipaddress
import json
import subprocess
import winreg
from pathlib import Path

TITLE = "Stratum Site Connector"
EXE = "StratumConnector.exe"
# The rule's name before the ports could be changed (MSI 0.4.0 to 0.8.0).
OLD_RULE = f"{TITLE} (UDP 514,162)"
SYSLOG_PORT, TRAP_PORT = 514, 162
# Offered when the standard port is taken, in this order.
ALTERNATES = {"syslog": (5514, 5140, 10514), "traps": (5162, 10162)}
# Syslog over TLS and the DHCP/DNS agents. UDP could share the numbers, but
# two services on one number only confuses whoever sets up the devices.
RESERVED = (6514, 6516)
DEFAULT = "LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
# Who may send, in netsh remoteip form. Kept over upgrades and repairs.
KEY = r"SOFTWARE\Stratum\Site Connector"
VALUE = "SyslogFrom"
PORT_VALUES = ("SyslogPort", "TrapPort")


def firewall(syslog=SYSLOG_PORT, traps=TRAP_PORT):
    """Inbound rules: (key, protocol, ports, name). The names never change with
    the ports, so a rule for the old port is always found and replaced.
    TCP 6516 is where this site's DHCP/DNS agents push to the connector."""
    return (
        ("Udp", "UDP", f"{syslog},{traps}", f"{TITLE} (syslog and traps over UDP)"),
        ("Tls", "TCP", "6514", f"{TITLE} (TCP 6514)"),
        ("Agents", "TCP", "6516", f"{TITLE} (TCP 6516)"),
    )


def check_ports(syslog, traps):
    """Both as numbers. ValueError carries a sentence to show."""
    try:
        chosen = [int(str(port).strip()) for port in (syslog, traps)]
    except ValueError:
        raise ValueError("Enter the ports as numbers, such as 5514.") from None
    if any(not 1 <= port <= 65535 for port in chosen):
        raise ValueError("Use ports from 1 to 65535.")
    if chosen[0] == chosen[1]:
        raise ValueError("Syslog and SNMP traps need different ports.")
    for port in chosen:
        if port in RESERVED:
            raise ValueError(f"The connector already uses port {port}.")
    return tuple(chosen)


def delete_rule(name):
    return f'advfirewall firewall delete rule name="{name}"'


def add_rule(name, protocol, ports, program, sources):
    # Every profile: Windows often files a server's network under Public, and a
    # rule without it would silently block there. The sources are the limit.
    return (
        f'advfirewall firewall add rule name="{name}"'
        f" dir=in action=allow protocol={protocol} localport={ports}"
        f' remoteip={sources} program="{program}" profile=any enable=yes'
    )


def widen(sources, networks):
    """Add the site networks that the allowed sources do not cover yet."""
    items = [s.strip() for s in sources.split(",") if s.strip()]
    if any(s.lower() == "any" for s in items):
        return "any"
    known = []
    for item in items:
        try:
            known.append(ipaddress.IPv4Network(item, strict=False))
        except ValueError:
            pass  # LocalSubnet, or an address range
    for item in networks.split(","):
        if not item.strip():
            continue
        network = ipaddress.IPv4Network(item.strip())
        if network.prefixlen and not any(network.subnet_of(k) for k in known):
            known.append(network)
            items.append(str(network))
    return ",".join(items)


def saved(name=VALUE):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY) as key:
            value = winreg.QueryValueEx(key, name)[0]
    except OSError:
        return ""
    return value if isinstance(value, str) and '"' not in value else ""


def remember(value, name=VALUE):
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, KEY) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))


def ports():
    """The UDP ports for syslog and traps."""
    try:
        return check_ports(*(saved(name) for name in PORT_VALUES))
    except ValueError:
        return SYSLOG_PORT, TRAP_PORT


def set_ports(syslog, traps):
    """Needs administrator rights. The caller applies the rules and restarts."""
    for name, port in zip(PORT_VALUES, check_ports(syslog, traps), strict=True):
        remember(port, name)


def conflicts(syslog, traps, owner):
    """What other programs hold: [(what, port, program, free port or None)].

    owner(port) is site_receiver.port_owner. The connector itself, running with
    these ports, is no conflict."""
    found = []
    for what, port in (("syslog", syslog), ("traps", traps)):
        program = owner(port)
        if program is None or program.lower() == EXE.lower():
            continue
        others = (syslog, traps)
        free = next(
            (p for p in ALTERNATES[what] if p not in others and owner(p) is None), None
        )
        found.append((what, port, program or "another program", free))
    return found


def question(conflict):
    what, port, program, free = conflict
    name = "Syslog" if what == "syslog" else "SNMP traps"
    text = f"{name} cannot use UDP {port} on this computer: {program} holds it."
    if free is None:
        return text + " Choose a free port in Connector settings."
    return (
        f"{text}\n\nUse UDP {free} instead?\n\nYou must then set port {free} on every "
        f"device that sends {'syslog' if what == 'syslog' else 'traps'} here. "
        f"With No, the connector keeps UDP {port} and starts receiving when "
        f"{program} lets go of it. Stratum never stops the other program."
    )


def settle(syslog, traps, owner, ask, tell):
    """Ask about every port that is taken. Returns the ports to use."""
    chosen = {"syslog": syslog, "traps": traps}
    for conflict in conflicts(syslog, traps, owner):
        what, _, _, free = conflict
        if free is None:
            tell(question(conflict))
        elif ask(question(conflict)):
            chosen[what] = free
    return check_ports(chosen["syslog"], chosen["traps"])


def pushed(settings):
    """Networks Stratum sent this connector since it was set up."""
    try:
        text = (settings / "updates" / "site-config.json").read_text("utf-8")
        networks = json.loads(text)["networks"]
        return networks if widen("", networks) else ""
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return ""


def netsh(arguments):
    program = Path(system_folder()) / "netsh.exe"
    return subprocess.run(
        f'"{program}" {arguments}',
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=30,
        check=False,
    ).returncode


def system_folder():
    import win32api

    return win32api.GetSystemDirectory()


def allow(networks, settings, run=netsh):
    """Apply the rules for the installed connector. Needs administrator rights.

    Returns False when Windows refused one, None when there is no installed
    connector next to these settings (a source checkout)."""
    program = settings.parent / EXE
    if not program.is_file():
        return None
    try:
        sources = widen(saved() or DEFAULT, networks)
        sources = widen(sources, pushed(settings))
        remember(sources)
        ok = True
        run(delete_rule(OLD_RULE))
        for _, protocol, numbers, name in firewall(*ports()):
            run(delete_rule(name))
            ok = run(add_rule(name, protocol, numbers, program, sources)) == 0 and ok
        return ok
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
