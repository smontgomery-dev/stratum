"""Windows Firewall rules for the syslog, trap and DHCP/DNS agent listeners.

The MSI adds the rules (installer.py) and saving the connector settings applies
them again (site_menu.apply), so a rule someone deleted comes back. They allow
only this program and only the source addresses in SyslogFrom: the local subnet
and the private ranges by default, plus any site network outside those. The
connector still drops senders outside the site's management networks.
"""

import ipaddress
import json
import subprocess
import winreg
from pathlib import Path

TITLE = "Stratum Site Connector"
EXE = "StratumConnector.exe"
# Inbound rules: (key, protocol, ports).
# TCP 6516 is where this site's DHCP/DNS agents push to the connector.
FIREWALL = (
    ("Udp", "UDP", "514,162"),
    ("Tls", "TCP", "6514"),
    ("Agents", "TCP", "6516"),
)
DEFAULT = "LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
# Who may send, in netsh remoteip form. Kept over upgrades and repairs.
KEY = r"SOFTWARE\Stratum\Site Connector"
VALUE = "SyslogFrom"


def rule_name(protocol, ports):
    return f"{TITLE} ({protocol} {ports})"


def delete_rule(protocol, ports):
    return f'advfirewall firewall delete rule name="{rule_name(protocol, ports)}"'


def add_rule(protocol, ports, program, sources):
    # Every profile: Windows often files a server's network under Public, and a
    # rule without it would silently block there. The sources are the limit.
    return (
        f'advfirewall firewall add rule name="{rule_name(protocol, ports)}"'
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


def saved():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KEY) as key:
            value = winreg.QueryValueEx(key, VALUE)[0]
    except OSError:
        return ""
    return value if isinstance(value, str) and '"' not in value else ""


def remember(sources):
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, KEY) as key:
        winreg.SetValueEx(key, VALUE, 0, winreg.REG_SZ, sources)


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
        for _, protocol, ports in FIREWALL:
            run(delete_rule(protocol, ports))
            ok = run(add_rule(protocol, ports, program, sources)) == 0 and ok
        return ok
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
