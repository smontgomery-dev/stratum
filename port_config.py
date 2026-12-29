"""Configure one switch port from the console.

An administrator opens a port, Stratum reads its live settings from the switch, the
administrator edits them in a form and reviews the exact change, and Stratum applies
it. Both steps ride on the device's next poll, sent by whoever polls it (the central
worker, or at a site with a connector the server's relay to it, site_relay.py), with the
login stored for the device. The device calls live in drivers.port_job and
return an outcome code and normalized settings only; this module turns codes into
fixed sentences, so no device or connector text reaches the database or the browser.

Safety:
- An apply names the read it was reviewed against. The driver re-reads the port and
  stops when it changed in between.
- Only the fields that differ are sent. The driver reads the port back and restores
  the old settings when the result is not what was asked for.
- Changes that can cut off a trunk, an uplink or a neighbouring switch need a second
  confirmation.
- Safe undo: the switch holds the old settings and puts them back by itself unless
  Stratum, which must still reach it, calls that off (drivers "Safe undo"). When
  Stratum lost the switch, the job stays open as "undoing" and the port is read again
  once the switch's timer has ended.
- Port changes are on unless a platform administrator turns them off in
  Settings › Device writes.
"""

import hashlib
import json
import secrets
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import approvals
import config_save
import db
import drivers
from db import now, run
from tenancy import log, require_admin

SETTING = "ports"
# A queued job that no poll picked up in this time is reported as failed.
EXPIRY = 15 * 60
# A job a poller took and never answered (the poller stopped, or lost the hub).
LOST = 5 * 60
# An apply must follow a read this recent.
FRESH = 15 * 60
# Seconds a queued job waits for the fast path before a poll may carry it.
FAST = 20
RECENT = 120  # a poll that began before a change can finish this long after it
KEEP = 30 * 86400
# Matches site_jobs.LONG_POLL: room for the change, its read-back and the poll.
LEASE = 150
PENDING = ("queued", "sending")
# Safe undo: when to read a port again after contact was lost (the longest timer, on
# NX-OS, ends 210 seconds after it was set), how often to try, and until when.
UNDO_WAIT = 210
UNDO_AGAIN = 45
UNDO_UNTIL = 20 * 60
FEATURES = drivers.PORT_FEATURES
LABELS = {
    "description": "Description",
    "enabled": "Port",
    "mode": "Mode",
    "access_vlan": "Access VLAN",
    "voice_vlan": "Voice VLAN",
    "native_vlan": "Native VLAN",
    "allowed_vlans": "Allowed VLANs",
    "edge": "Edge port (PortFast)",
    "bpdu_guard": "BPDU guard",
    "speed": "Speed",
    "duplex": "Duplex",
    "poe": "PoE",
    "storm": "Broadcast storm control",
    "mtu": "MTU",
}
HINTS = {
    "nxos": "network-admin role",
    "eos": "privilege 15",
    "iosxe": "privilege 15",
    "ios": "privilege 15",
    "cbs": "privilege 15",
    "fortiswitch": "a FortiGate REST API token with read/write access to WiFi & Switch, "
    "and to Network to create VLANs",
    "aoscx": "administrators group and https-server rest access-mode read-write",
    "junos": "a login class that may configure, such as super-user",
    "os10": "the sysadmin role",
    "sonic": "a user that may run sudo config",
    "aoss": "manager access",
    "c9800": "privilege 15",
    "unifi-device": "a UniFi account, or the API key of one, with the Site Admin role",
}
# Where the others are configured today.
ELSEWHERE = {
    "snmp": "a switch polled over SNMP",
    "meraki-ms": "Meraki",
}
OLD_CONNECTOR = (
    "The Stratum Relay is too old to configure ports. It updates itself to this "
    "server's version; try again after it has."
)
MESSAGES = {
    "read": "Settings read from the switch.",
    "applied": "Applied and confirmed on the switch.",
    "unchanged": "The port already has these settings. Nothing was sent.",
    "changed": "The port was changed on the switch after you opened it. Nothing was sent. Review the current settings and try again.",
    "vlan_missing": "A VLAN in this change does not exist on the switch. Nothing was sent. Create the VLAN first.",
    "rejected": "The switch did not accept the change. The port has its previous settings.",
    "reverted": "The switch did not take the whole change, so Stratum put the previous settings back.",
    "partial": "The change was only partly applied and the previous settings could not be fully restored. Check the port on the switch.",
    "unconfirmed": "The change was sent but Stratum could not read the port afterwards. Check the port on the switch.",
    "refused": "The switch refused. The stored login needs write access ({hint}).",
    "unreachable": "The switch could not be reached. Nothing was sent.",
    "outside": "The switch is outside the permitted management networks.",
    "unreadable": "Stratum could not read this port's configuration from the switch.",
    "unsupported": "Stratum cannot configure this port.",
    "expired": "No poll picked this up in 15 minutes. Nothing was sent.",
    "lost": "The poller did not report back. Read the port again to see its settings.",
    "off": "Port changes were turned off before this was sent.",
    "vlan_exists": "This VLAN already exists on the FortiGate. Nothing was sent.",
    "vrf_exists": "The switch already has a VRF with this name. Nothing was sent.",
    "vlan_name": "The FortiGate already has an interface with this name. Nothing was sent.",
    "busy": "A guided change started on this switch first. Nothing was sent.",
    "already_blocked": "The client was already blocked on the controller, outside Stratum. Nothing was sent.",
    "no_undo": "The switch could not hold an automatic undo, and this change can cut Stratum off from it. Nothing was changed. You can apply it without automatic undo.",
    "undoing": "Stratum lost contact after the change. The switch puts the previous settings back by itself within about 4 minutes. Stratum then reads the port again and shows the result here.",
    "undone": "The change cut Stratum off, so the previous settings were put back.",
    "undo_unknown": "Stratum lost contact after the change and could not read the port since. The switch was set to put the previous settings back by itself. Check that you can reach it.",
    "ssh_key": "Stratum does not trust this switch's SSH key yet. Nothing was sent.",
    "offline": "The switch is not connected to its controller. Nothing was sent.",
    "uplink": "This port is the switch's own uplink, and this change would cut the switch off from its controller. Nothing was sent. Change it in UniFi.",
    "voice": "This port has a voice VLAN in UniFi, which this change would take away. Nothing was sent. Keep the port a trunk that carries the voice VLAN, or change it in UniFi.",
    "key_refused": "The controller takes this API key for reading but not for settings. Nothing was sent. Create a new key in UniFi with an administrator account. For Ubiquiti's cloud, the key also needs access to UniFi Network, not only to Site Manager.",
    "no_poe": "This port gives no power (PoE), so there was nothing to restart.",
    "limit": "Ubiquiti's request limit was reached. Nothing was sent. Try again in a minute.",
    "gone": "The controller no longer reports this device or site. Nothing was sent.",
    "in_use": "The controller did not remove it, because something still uses it.",
    "quarantine_off": "Quarantine is off on the FortiGate. Turn it on there (config user quarantine, set quarantine enable) and try again. Nothing was sent.",
    "address_taken": "The FortiGate sees another device at this IP address now, so it is not banned.",
    "vdom_unknown": "Stratum could not tell which VDOM of the FortiGate this client is behind. Nothing was sent. The API token needs Read on Network.",
}
assert set(drivers.PORT_CODES) <= set(MESSAGES)
SAVED = {
    "saved": "Saved to the startup configuration.",
    "refused": "The change is running but the switch refused to save it to startup.",
}
# Bouncing a port changes no setting: it is shut and turned back on.
BOUNCE_MESSAGES = {
    "applied": "The port was shut down and turned back on.",
    "unchanged": "The port is shut down on the switch, so there was nothing to bounce.",
    "rejected": "The switch did not accept the shutdown. The port is still on.",
    "partial": "The port was shut down but Stratum could not turn it back on. Turn it on now, on the switch or with Configure port.",
    "unconfirmed": "The port was shut down but Stratum could not confirm that it is back on. Check it now.",
    "unreadable": "Stratum could not read this port from the switch. Nothing was sent.",
    "expired": "No poll picked this up in 15 minutes. The port was not bounced.",
    "lost": "The poller did not report back. Check that the port is on.",
    "busy": "A guided change started on this switch first. The port was not bounced.",
    "undoing": "The port was shut down and Stratum lost contact. The switch turns it back on by itself within about 4 minutes. Stratum then reads the port again.",
    "undo_unknown": "The port was shut down and Stratum could not read it since. The switch was set to turn it back on by itself. Check it now.",
    "old": "The Stratum Relay is too old to bounce ports. It updates itself to this server's version; try again after it has.",
}
# A VLAN is created on the FortiGate, so its outcomes read differently.
VLAN_MESSAGES = {
    "applied": "VLAN created on the FortiGate. Its FortiSwitch ports can use it now.",
    "rejected": "The FortiGate did not accept the VLAN. Nothing was changed.",
    "unconfirmed": "The VLAN was sent but Stratum could not confirm it. Check the FortiGate before trying again.",
    "unreachable": "The FortiGate could not be reached. Nothing was sent.",
    "outside": "The FortiGate is outside the permitted management networks.",
    "unreadable": "Stratum could not read this switch from the FortiGate. Nothing was sent.",
    "unsupported": "Stratum could not find this switch's FortiLink on the FortiGate. Nothing was sent.",
    "lost": "The poller did not report back. Check the FortiGate before trying again.",
}
# Creating the VLANs a replaced switch had (replacement.py).
VLANSET_MESSAGES = {
    "applied": "VLANs created and confirmed on the switch.",
    "unchanged": "The switch already has these VLANs.",
    "rejected": "The switch did not accept the VLANs.",
    "partial": "The switch created only some of the VLANs. Check its VLAN list.",
    "unconfirmed": "The VLANs were sent but Stratum could not read the list afterwards.",
    "unreadable": "Stratum could not read the switch's VLAN list. Nothing was sent.",
    "unsupported": "The Stratum Relay is too old to create VLANs. It updates itself to this server's version; try again after it has.",
    "lost": "The poller did not report back. Try again: VLANs that exist are left alone.",
}
# Listing and adding VRFs (vrfs.py).
VRF_MESSAGES = {
    "read": "VRFs read from the switch.",
    "applied": "VRF added and confirmed on the switch.",
    "vrf_exists": "The switch already has a VRF with this name. Nothing was sent.",
    "rejected": "The switch did not accept the VRF. Nothing was left behind. Its model, license or SDM template may not allow it, or it already uses this route distinguisher.",
    "reverted": "The switch did not take the whole VRF, so Stratum removed it again.",
    "partial": "Only part of the VRF was added and Stratum could not remove it again. Check the VRF on the switch.",
    "unconfirmed": "The VRF was sent but Stratum could not confirm it. Read the VRFs again before trying once more.",
    "unreadable": "Stratum could not read the VRFs of this switch. Its model or release may not have them.",
    "unsupported": "Stratum could not read VRFs here. If the site has a Stratum Relay, it may still be updating itself to this server's version; try again after it has.",
    "lost": "The poller did not report back. Read the VRFs again to see what is on the switch.",
    "old": "The Stratum Relay is too old for VRFs. It updates itself to this server's version; try again after it has.",
}
# Reading and changing a switch's configuration (switch_config.py).
SWITCH_MESSAGES = {
    "read": "Configuration read from the switch.",
    "applied": "Applied and confirmed on the switch.",
    "unchanged": "The switch already has these settings. Nothing was sent.",
    "changed": "This was changed on the switch in the meantime. Nothing was sent. Look at the current settings and try again.",
    "rejected": "The switch did not accept the change, and it has its previous settings. Its model, license or a setting it already has may not allow it.",
    "reverted": "The switch did not take the whole change, so Stratum put the previous settings back.",
    "partial": "The change was only partly applied and the previous settings could not be fully restored. Check the switch.",
    "unconfirmed": "The change was sent but Stratum could not read the switch afterwards. Read it again to see what it has.",
    "unreachable": "The switch could not be reached on the connection this needs. Nothing was sent. Cisco IOS, IOS XE, Cisco Business, AOS-CX, Junos, OS10 and SONiC need SSH open from Stratum, or from the Stratum Relay.",
    "unreadable": "Stratum could not read this switch's configuration.",
    "unsupported": "Stratum could not do this here. If the site has a Stratum Relay, it may still be updating itself to this server's version; try again after it has.",
    "lost": "The poller did not report back. Read the switch again to see what it has.",
    "undoing": "Stratum lost contact after the change. The switch puts the previous settings back by itself within about 4 minutes. Stratum then reads it again and shows the result here.",
    "undo_unknown": "Stratum lost contact after the change and could not read the switch since. It was set to put the previous settings back by itself. Check that you can reach it.",
    "old": "The Stratum Relay is too old for this. It updates itself to this server's version; try again after it has.",
}
# Reading and changing a firewall's rules, addresses and services (firewall_config.py).
FIREWALL_MESSAGES = {
    "read": "Read from the firewall.",
    "applied": "Applied and confirmed on the firewall.",
    "unchanged": "The firewall already has these settings. Nothing was sent.",
    "changed": "This was changed on the firewall in the meantime. Nothing was sent. Look at the current settings and try again.",
    "rejected": "The firewall did not accept the change, and it has its previous settings.",
    "reverted": "The firewall did not take the whole change, so Stratum put the previous settings back.",
    "undone": "After this change the site could not reach Stratum, so the previous settings were put back.",
    "partial": "The change was only partly applied and the previous settings could not be fully restored. Check the firewall.",
    "unconfirmed": "The change was sent but Stratum could not read the firewall afterwards. Read it again to see what it has.",
    "refused": "The firewall refused. The profile of the API token needs Read/Write on Firewall to change this, and Read on Network. Check its trusted hosts too.",
    "unreachable": "The firewall could not be reached on its HTTPS port, or its certificate is not trusted yet. Its device page says which. Nothing was sent.",
    "outside": "The firewall is outside the permitted management networks.",
    "unreadable": "Stratum could not read this firewall's configuration.",
    "unsupported": "Stratum could not do this here. If the site has a Stratum Relay, it may still be updating itself to this server's version; try again after it has.",
    "off": "Changes were turned off for this firewall before this was sent.",
    "lost": "The poller did not report back. Read the firewall again to see what it has.",
    "old": "The Stratum Relay is too old for this. It updates itself to this server's version; try again after it has.",
}
# Reading and changing the Wi-Fi of a controller (wireless_config.py).
WIFI_MESSAGES = {
    "read": "Read from the controller.",
    "applied": "Applied and confirmed on the controller.",
    "unchanged": "The controller already has these settings. Nothing was sent.",
    "changed": "This was changed on the controller in the meantime. Nothing was sent. Look at the current settings and try again.",
    "rejected": "The controller did not accept the change, and it has its previous settings. Its release, country or another setting may not allow it.",
    "reverted": "The controller did not take the whole change, so Stratum put the previous settings back.",
    "partial": "The change was only partly applied and the previous settings could not be fully restored. Check the controller.",
    "unconfirmed": "The change was sent but Stratum could not read the controller afterwards. Read it again to see what it has.",
    "refused": "The controller refused. The stored login needs write access ({hint}).",
    "unreachable": "The controller could not be reached over HTTPS. Nothing was sent.",
    "outside": "The controller is outside the permitted management networks.",
    "unreadable": "Stratum could not read this controller's Wi-Fi configuration. RESTCONF has to be on, and the login needs {hint}.",
    "unsupported": "Stratum could not do this here. If the site has a Stratum Relay, it may still be updating itself to this server's version; try again after it has.",
    "off": "Changes were turned off for this controller before this was sent.",
    "busy": "A guided change started on this controller first. Nothing was sent.",
    "lost": "The poller did not report back. Read the controller again to see what it has.",
    "old": "The Stratum Relay is too old for this. It updates itself to this server's version; try again after it has.",
}
RESTART_MESSAGES = {
    "applied": "The controller took the restart. The access point is back in about 5 minutes.",
    "changed": "The access point left the controller or got another name in the meantime. Nothing was sent.",
    "rejected": "The controller did not accept the restart.",
    "unconfirmed": "The restart was sent but the controller did not answer. Check the access point.",
}
# A UniFi switch is changed in its controller, so its outcomes read differently.
UNIFI_MESSAGES = {
    "read": "Settings read from the UniFi controller.",
    "applied": "Applied and read back from the UniFi controller. It keeps the setting and gives it to the switch, also after a restart.",
    "changed": "The port was changed in UniFi after you opened it. Nothing was sent. Review the current settings and try again.",
    "vlan_missing": "UniFi has no network for a VLAN in this change. Nothing was sent. Add the VLAN under Networks and Wi-Fi first.",
    "rejected": "The controller did not accept the change. The port has its previous settings. The switch model may not support it.",
    "reverted": "The controller did not take the whole change, so Stratum put the previous settings back.",
    "undone": "After the change the switch stopped reporting to its controller, or the site could not reach Stratum. The previous settings are back in the controller, and the switch takes them as soon as it is connected.",
    "partial": "The change was only partly applied and the previous settings could not be fully restored. Check the port in UniFi.",
    "unconfirmed": "The change was sent but Stratum could not read the port afterwards. Check the port in UniFi.",
    "refused": "The controller refused. Stratum needs {hint}. A View Only account can be read but not changed.",
    "unreachable": "The UniFi controller could not be reached. Nothing was sent.",
    "outside": "The UniFi controller is outside the permitted management networks.",
    "unreadable": "Stratum could not read this port from the UniFi controller.",
    "unsupported": "Stratum cannot do this here. If the site has a Stratum Relay, it may still be updating itself to this server's version; try again after it has.",
    "off": "Changes were turned off for this controller before this was sent.",
}
UNIFI_BOUNCE = {
    "applied": "The power of the port was turned off and on again. No setting was changed.",
    "rejected": "The controller did not accept this. The power was not interrupted.",
    "unconfirmed": "The request was sent but the controller did not answer. Check what is plugged in.",
    "unreadable": "Stratum could not read this port from the UniFi controller. Nothing was sent.",
    "expired": "No poll picked this up in 15 minutes. The power was not interrupted.",
    "lost": "The poller did not report back. Check what is plugged in.",
    "busy": "A guided change started on this switch first. Nothing was sent.",
}
# Reading and changing a UniFi console's networks and Wi-Fi (unifi_settings.py).
UNIFI_SETTINGS_MESSAGES = {
    "read": "Read from the UniFi controller.",
    "applied": "Applied and read back from the UniFi controller.",
    "changed": "This was changed in UniFi in the meantime. Nothing was sent. Look at the current settings and try again.",
    "rejected": "The controller did not accept the change, and it has its previous settings.",
    "undone": "After this change the site could not reach Stratum, so the previous settings were put back.",
    "vlan_exists": "UniFi already has a network with this VLAN. Nothing was changed.",
    "in_use": "UniFi did not remove it, because a port or a Wi-Fi network still uses it. Nothing was changed.",
    "partial": "The change was only partly applied and the previous settings could not be fully restored. Check it in UniFi.",
    "unconfirmed": "The change was sent but Stratum could not read the controller afterwards. Read it again to see what it has.",
    "unreadable": "Stratum could not read the settings of this controller.",
    "lost": "The poller did not report back. Read the controller again to see what it has.",
}
# Blocking one client happens on its wireless controller, console or FortiGate.
BLOCK_MESSAGES = {
    "applied": "Done and confirmed on the controller.",
    "unchanged": "Stratum's block was no longer on the controller, so there was nothing to lift.",
    "rejected": "The controller did not take the change. Nothing changed.",
    "unconfirmed": "The request was sent but Stratum could not confirm it. Check the client on the controller.",
    "refused": "The controller refused. The login or API key stored for it needs write access.",
    "unreachable": "The controller could not be reached. Nothing was sent.",
    "outside": "The controller is outside the permitted management networks.",
    "unreadable": "Stratum could not look up this client on the controller. Its release, or the login stored for it, may not allow that. Nothing was sent.",
    "unsupported": "Clients cannot be blocked here yet. If the site has a Stratum Relay, it may still be updating itself to this server's version.",
    "lost": "The poller did not report back. Check the client on the controller.",
    "off": "Blocking clients on controllers and firewalls is turned off in Settings › Device writes. Nothing was sent.",
    "busy": "A guided change started on this controller first. Nothing was sent.",
}
# Banning a client's IP address at a firewall (firewall_ban.py).
BAN_MESSAGES = {
    "applied": "Done and confirmed on the firewall.",
    "unchanged": "The ban was no longer on the firewall, so there was nothing to lift.",
    "rejected": "The firewall did not take the change. Nothing changed.",
    "partial": "The firewall took only part of the change. Check the Quarantine monitor there.",
    "unconfirmed": "The request was sent but Stratum could not confirm it. Check the Quarantine monitor on the firewall.",
    "already_blocked": "The firewall already bans this address, not through Stratum. Nothing was sent.",
    "refused": "The firewall refused. The profile of its API token needs Read/Write on User & Authentication (User & Device on older releases). Check its trusted hosts too.",
    "unreachable": "The firewall could not be reached on its HTTPS port, or its certificate is not trusted yet. Its device page says which. Nothing was sent.",
    "outside": "The firewall is outside the permitted management networks.",
    "unreadable": "Stratum could not read the list of banned addresses on this firewall. Nothing was sent.",
    "unsupported": "Clients cannot be held at this firewall yet. If the site has a Stratum Relay, it may still be updating itself to this server's version.",
    "lost": "The poller did not report back. Check the Quarantine monitor on the firewall.",
    "off": "Holding clients at this firewall is turned off. Nothing was sent.",
    "busy": "A guided change started on this firewall first. Nothing was sent.",
}
NOT_SAVED = "The change is running but saving to startup was not confirmed."

Vlan = Annotated[int, Field(ge=1, le=4094, strict=True)]
# Children configured through the device that manages them, with its login.
THROUGH_PARENT = ("fortiswitch", "unifi-device")
# The port_jobs.port of a VLAN creation. No port has this name.
VLANS = "(VLANs)"
# The port_jobs.port of blocking a client, or lifting the block (quarantine.py).
CLIENTS = "(Client)"
# The port_jobs.port of changing the switch's login or SNMP user (credential_rotation.py).
LOGINS = "(Login)"
# The port_jobs.port of creating the VLANs a replaced switch had (replacement.py).
VLANSET = "(VLAN list)"
# The port_jobs.port of listing or adding VRFs (vrfs.py).
VRFS = "(VRFs)"
# The port_jobs.port of reading or changing the switch's configuration (switch_config.py).
SWITCH = drivers.SWITCH
# The port_jobs.port of reading or changing a firewall (firewall_config.py).
FIREWALL = "(Firewall)"
# The port_jobs.port of reading or changing a controller's Wi-Fi (wireless_config.py).
WIFI = drivers.WIFI
# The port_jobs.port of a UniFi console's networks and Wi-Fi (unifi_settings.py).
UNIFI = "(UniFi)"
# Requests about the whole switch, as the audit log names them.
WHOLE = {
    VLANS: "VLAN change",
    CLIENTS: "Client block",
    VRFS: "VRF change",
    VLANSET: "VLAN change",
    SWITCH: "Switch change",
    FIREWALL: "Firewall change",
    WIFI: "Wi-Fi change",
    UNIFI: "UniFi change",
}


class Settings(BaseModel):
    """What the form sends. Fields left out keep their current value."""

    model_config = ConfigDict(extra="forbid")
    description: str | None = Field(None, max_length=64)
    enabled: bool | None = None
    mode: Literal["access", "trunk"] | None = None
    access_vlan: Vlan | None = None
    voice_vlan: Vlan | Literal["off"] | None = None
    native_vlan: Vlan | None = None
    allowed_vlans: str | None = Field(None, max_length=2000)
    edge: bool | None = None
    bpdu_guard: Literal["default", "on", "off"] | None = None
    speed: str | None = Field(None, max_length=6)
    duplex: Literal["auto", "full", "half"] | None = None
    poe: Literal["auto", "off"] | None = None
    storm: str | None = Field(None, max_length=5)
    mtu: Annotated[int, Field(ge=64, le=65535)] | Literal["default"] | None = None


class Read(BaseModel):
    port: str = Field(min_length=1, max_length=40)


class Change(BaseModel):
    port: str = Field(min_length=1, max_length=40)
    # The read this change was made against.
    revision: str = Field(min_length=1, max_length=64)
    settings: Settings
    save: bool = False
    confirm: bool = False
    # The digest of the reviewed plan. Without it the plan is returned, nothing is sent.
    approve: str | None = Field(None, max_length=64)
    # Send it even when the switch cannot hold an automatic undo.
    without_undo: bool = False
    # For the second administrator, when the organization requires approvals.
    reason: str = Field("", max_length=300)


class BulkItem(Change):
    device: str = Field(min_length=1, max_length=64)
    # A port in a bulk change was always reviewed first.
    approve: str = Field(min_length=1, max_length=64)


class Bulk(BaseModel):
    model_config = ConfigDict(extra="forbid")
    changes: list[BulkItem] = Field(min_length=1, max_length=approvals.BULK)
    reason: str = Field("", max_length=300)


class Bounce(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: str = Field(min_length=1, max_length=40)
    # Without it the plan is returned and nothing is sent.
    confirm: bool = False
    reason: str = Field("", max_length=300)


class NewVlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: Vlan
    name: str = Field(min_length=1, max_length=15)
    description: str = Field("", max_length=63)
    reason: str = Field("", max_length=300)


class Stored(BaseModel):
    """Normalized settings as a poller reports them. Anything else is dropped."""

    model_config = ConfigDict(extra="forbid")
    description: str | None = Field(max_length=240)
    enabled: bool | None
    mode: Literal["access", "trunk", "dynamic", "routed", "other"] | None
    access_vlan: Vlan | None
    native_vlan: Vlan | None
    allowed_vlans: str | None = Field(max_length=2000)
    voice_vlan: Vlan | Literal["off", "custom"] | None
    edge: bool | None
    bpdu_guard: Literal["default", "on", "off"] | None
    speed: str | None = Field(max_length=8)
    duplex: Literal["auto", "full", "half"] | None
    poe: Literal["auto", "off", "custom"] | None
    storm: str | None = Field(max_length=8)
    # Absent from a site connector older than this field.
    mtu: Annotated[int, Field(ge=64, le=65535)] | Literal["default"] | None = None
    channel: (
        Annotated[int, Field(ge=0, le=65535)]
        | Annotated[str, Field(min_length=1, max_length=15)]
        | None
    )


class Vrf(BaseModel):
    """One VRF as a poller reports it."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(max_length=240)
    rd: str = Field(max_length=40)
    ipv4: bool | None
    ipv6: bool | None
    interfaces: list[Annotated[str, Field(max_length=64)]] | None = Field(
        max_length=4096
    )


class Outcome(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(max_length=20)
    config: Stored | None = None
    undo: Literal["armed", "none"] | None = None
    vrfs: list[Vrf] | None = Field(None, max_length=4096)
    # Checked by switch_config.clean, for that job only.
    settings: dict | None = None
    offer: str | None = Field(None, max_length=2000)
    saved: str | None = Field(None, max_length=20)


# ---------------------------------------------------------------- support


def enabled(c):
    """Port changes are on unless a platform administrator turned them off."""
    return config_save.enabled(c, SETTING)


def support(platform):
    """(True, "") or (False, why not) for a platform."""
    if platform in FEATURES:
        return True, ""
    name = ELSEWHERE.get(platform)
    if name:
        return False, (
            f"Stratum does not change {name} ports yet. Use the command guide or "
            "the Remote console for this switch."
        )
    return False, "This device has no switch ports Stratum can configure."


def _device(c, user, uid):
    row = (
        run(
            c,
            """SELECT id,name,site,tenant,platform,parent,latest FROM devices WHERE id=:i
            AND tenant=:tenant AND (:scope='' OR site=:scope)""",
            i=uid,
            tenant=user["tenant"],
            scope=user["scope"],
        )
        .mappings()
        .first()
    )
    if not row:
        raise HTTPException(404, "Device not found")
    return row


def _port(row, port, known=False):
    """The port as the last poll reported it, or 404: only polled ports are configured."""
    try:
        latest = json.loads(row["latest"] or "{}")
    except ValueError:
        latest = {}
    for item in latest.get("ports") or []:
        if isinstance(item, dict) and item.get("port") == port:
            return item, latest
    if known:
        # A failed poll reports no ports. An open dialog still shows its result.
        return {}, latest
    raise HTTPException(404, "Port not found on this switch")


def _latest_of(row):
    try:
        return json.loads(row["latest"] or "{}") or {}
    except ValueError:
        return {}


def _blocked(c, user, row, switch=False):
    """Why nothing can be sent now. switch: about the whole switch, which more
    platforms take than ports."""
    ok, why = support(row["platform"])
    if not ok and not switch:
        return why
    if user["role"] != "admin":
        return "Administrator access is required to change a port."
    if row["parent"] and row["platform"] not in THROUGH_PARENT:
        return "This device is managed through its console."
    if not enabled(c):
        return (
            "Port changes are turned off. A platform administrator can turn them "
            "on in Settings › Device writes."
        )
    if row["platform"] == "unifi-device":
        import unifi_settings

        if (_latest_of(row).get("unifi_member") or {}).get("role") == "gateway":
            return (
                "The ports of a UniFi gateway also carry its internet connection. "
                "Change them in UniFi."
            )
        if not unifi_settings.allowed(c, row["parent"]):
            return unifi_settings.OFF
    if run(c, "SELECT 1 FROM reserved_devices WHERE device=:i", i=row["id"]).first():
        return (
            "A guided change is running on this switch. Try again when it has finished."
        )
    return ""


# ---------------------------------------------------------------- jobs


def _recheck(c, row, wait):
    """Keep a change open whose end nobody saw, and read the port again after `wait`
    seconds. By then the switch has put the old settings back, or never had to."""
    job = json.loads(row["job"])
    if job.get("kind") != "check":
        job.update(
            kind="check", bounce=job.get("kind") == "bounce", until=now() + UNDO_UNTIL
        )
    run(
        c,
        """UPDATE port_jobs SET state='queued',code='undoing',requested=:t,job=:j
        WHERE id=:id""",
        t=now() + wait,
        j=json.dumps(job, sort_keys=True),
        id=row["id"],
    )


def _expire(c, uid):
    t = now()
    silent = run(
        c,
        """SELECT id,job FROM port_jobs WHERE device=:i AND state='sending'
        AND kind='apply' AND requested<=:cut""",
        i=uid,
        cut=t - LOST,
    ).mappings()
    for row in silent.all():
        # A poller that lost the server cannot say what became of a guarded change.
        job = json.loads(row["job"])
        if job.get("undo") and t < job.get("until", t + 1):
            _recheck(c, row, 0)
    for code, state, limit in (
        ("expired", "queued", EXPIRY),
        ("lost", "sending", LOST),
    ):
        run(
            c,
            """UPDATE port_jobs SET state='failed',finished=:t,
            code=CASE WHEN code='undoing' THEN code ELSE :code END
            WHERE device=:i AND state=:s AND requested<=:cut""",
            code=code,
            t=t,
            i=uid,
            s=state,
            cut=t - limit,
        )
    _scrub(c, uid)


def _scrub(c, uid):
    import unifi_settings

    unifi_settings.scrub(c, uid)


def _bounces(job):
    job = json.loads(job or "{}")
    return job.get("kind") == "bounce" or bool(job.get("bounce"))


def _job(platform, row):
    if not row:
        return None
    code = row["code"]
    message = ""
    if code:
        words = MESSAGES
        if row["port"] == VLANS:
            words = {**MESSAGES, **VLAN_MESSAGES}
        elif row["port"] == CLIENTS:
            words = {**MESSAGES, **BLOCK_MESSAGES}
            if json.loads(row["job"] or "{}").get("kind") == "ban":
                words |= BAN_MESSAGES
        elif row["port"] == VLANSET:
            words = {**MESSAGES, **VLANSET_MESSAGES}
        elif row["port"] == VRFS:
            words = {**MESSAGES, **VRF_MESSAGES}
        elif row["port"] == SWITCH:
            words = {**MESSAGES, **SWITCH_MESSAGES}
        elif row["port"] == FIREWALL:
            words = {**MESSAGES, **FIREWALL_MESSAGES}
        elif row["port"] == WIFI:
            words = {**MESSAGES, **WIFI_MESSAGES}
            if json.loads(row["job"] or "{}").get("op") == "restart":
                words |= RESTART_MESSAGES
        elif row["port"] == UNIFI:
            words = {**MESSAGES, **UNIFI_MESSAGES, **UNIFI_SETTINGS_MESSAGES}
        elif platform == "unifi-device":
            words = {**MESSAGES, **UNIFI_MESSAGES}
            if _bounces(row["job"]):
                words |= UNIFI_BOUNCE
        elif _bounces(row["job"]):
            words = {**MESSAGES, **BOUNCE_MESSAGES}
        shown = "undo_unknown" if code == "undoing" and row["finished"] else code
        message = words.get(shown, words["unconfirmed"]).format(
            hint=HINTS.get(
                "unifi-device" if platform == "unifi" else platform, "write access"
            )
        )
        if code == "applied" and row["saved"]:
            message += " " + SAVED.get(row["saved"], NOT_SAVED)
    return {
        "id": row["id"],
        "port": row["port"],
        "kind": row["kind"],
        "state": row["state"],
        "code": code,
        "message": message,
        "actor": row["actor"],
        "requested": row["requested"],
        "finished": row["finished"],
        "config": json.loads(row["result"]) if row["result"] else None,
    }


def _latest(c, uid, port=None):
    return (
        run(
            c,
            """SELECT * FROM port_jobs WHERE device=:i AND (:p='' OR port=:p)
            ORDER BY seq DESC LIMIT 1""",
            i=uid,
            p=port or "",
        )
        .mappings()
        .first()
    )


def busy(c, uid):
    _expire(c, uid)
    return bool(
        run(
            c,
            "SELECT 1 FROM port_jobs WHERE device=:i AND state IN ('queued','sending')",
            i=uid,
        ).first()
    )


def undoing(c, uid):
    """Whether a change is open because Stratum lost the switch after sending it."""
    return bool(
        run(
            c,
            """SELECT 1 FROM port_jobs WHERE device=:i AND code='undoing'
            AND state IN ('queued','sending')""",
            i=uid,
        ).first()
    )


def _queue(c, user, row, port, kind, job):
    if busy(c, row["id"]):
        if undoing(c, row["id"]):
            raise HTTPException(
                409,
                "The switch is putting back the settings of an earlier change. Try "
                "again in a few minutes.",
            )
        raise HTTPException(
            409, "Another port request is on its way to this switch. Try again shortly."
        )
    t = now()
    run(c, "DELETE FROM port_jobs WHERE requested<:t", t=t - KEEP)
    jid = secrets.token_hex(12)
    run(
        c,
        """INSERT INTO port_jobs(id,device,port,kind,state,actor,requested,job,seq)
        VALUES(:id,:d,:p,:k,'queued',:a,:t,:j,
         (SELECT COALESCE(MAX(seq),0)+1 FROM port_jobs WHERE device=:d))""",
        id=jid,
        d=row["id"],
        p=port,
        k=kind,
        a=user["name"],
        t=t,
        j=json.dumps(job, sort_keys=True),
    )
    # Poll now unless a poll is running; the next poll picks it up.
    if not row["parent"]:
        run(
            c,
            "UPDATE devices SET due=0 WHERE id=:i AND until_at<=:t",
            i=row["id"],
            t=t,
        )
    return jid


def claim(c, uid, platform, *, ride=True):
    """The device's queued port job, marked as sent, or None.

    Port jobs normally run at once on their own (next_job). ride=True is the poll
    asking: it only takes a job the fast path left for FAST seconds (a site
    connector too old to know port jobs), and its lease is extended to cover the
    read-back after a change."""
    _expire(c, uid)
    row = (
        run(
            c,
            """SELECT id,port,kind,job FROM port_jobs WHERE device=:i AND state='queued'
            AND requested<=:cut AND (:ride=0 OR port<>:login) ORDER BY seq LIMIT 1""",
            i=uid,
            cut=now() - FAST if ride else now(),
            ride=int(ride),
            login=LOGINS,
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    if row["port"] == LOGINS:
        return _claim_login(c, uid, row)
    stop = None
    block = row["port"] == CLIENTS
    job = json.loads(row["job"])
    if row["kind"] == "apply" and job.get("kind") != "check":
        if job.get("undo") and not ride and config_save.sending(c, uid):
            # The undo a switch holds must not end up in its startup configuration.
            return None
        if not (config_save.enabled(c, "quarantine") if block else enabled(c)):
            stop = "off"
        elif run(c, "SELECT 1 FROM reserved_devices WHERE device=:i", i=uid).first():
            stop = "busy"
        elif row["port"] == FIREWALL:
            import firewall_access

            if not firewall_access.of(c, uid)["config"]:
                stop = "off"
        elif block and job.get("kind") == "ban":
            import firewall_access

            if not firewall_access.of(c, uid)["quarantine"]:
                stop = "off"
        elif row["port"] == WIFI:
            import wireless_config

            if not wireless_config.allowed(c, uid):
                stop = "off"
        elif row["port"] == UNIFI or platform == "unifi-device":
            import unifi_settings

            console = uid
            if row["port"] != UNIFI:
                console = run(
                    c, "SELECT parent FROM devices WHERE id=:i", i=uid
                ).scalar()
            if not unifi_settings.allowed(c, console):
                stop = "off"
    known = (
        drivers.BLOCKERS
        if block
        else drivers.SWITCH_TOPICS
        if row["port"] == SWITCH
        else ("fortigate",)
        if row["port"] == FIREWALL
        else drivers.WIFI_PLATFORMS
        if row["port"] == WIFI
        else ("unifi",)
        if row["port"] == UNIFI
        else FEATURES
    )
    if stop or platform not in known:
        run(
            c,
            "UPDATE port_jobs SET state='failed',code=:code,finished=:t WHERE id=:id",
            code=stop or "unsupported",
            t=now(),
            id=row["id"],
        )
        return None
    # Remembered for rides(): whether a poll carries this job.
    job.pop("poll", None)
    if not run(
        c,
        """UPDATE port_jobs SET state='sending',requested=:t,job=:j
        WHERE id=:id AND state='queued'""",
        t=now(),
        j=json.dumps({**job, "poll": True} if ride else job, sort_keys=True),
        id=row["id"],
    ).rowcount:
        return None
    latest = run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    try:
        release = json.loads(latest or "{}").get("release")
    except ValueError:
        release = None
    if ride:
        run(
            c,
            "UPDATE devices SET until_at=:u WHERE id=:i AND until_at>0",
            u=now() + LEASE,
            i=uid,
        )
    if row["port"] == SWITCH or platform in drivers.PORT_OTHERS:
        import routing

        # These lines go over SSH on most platforms.
        job["host_key"] = routing.host_key(c, uid)
    if row["port"] == WIFI:
        import wireless_config

        job = wireless_config.unseal(job)
    if row["port"] == UNIFI:
        import unifi_settings

        job = unifi_settings.unseal(job)
    return {
        "id": row["id"],
        "kind": row["kind"],
        "port": row["port"],
        "release": release if isinstance(release, str) else None,
        **job,
    }


def _claim_login(c, uid, row):
    """A password change never rides on a poll, and no poll runs beside it. Its secrets
    are added here, on the way out: port_jobs holds none."""
    import credential_rotation

    if not credential_rotation.hold(c, uid):
        return None
    if not run(
        c,
        "UPDATE port_jobs SET state='sending',requested=:t WHERE id=:id AND state='queued'",
        t=now(),
        id=row["id"],
    ).rowcount:
        return None
    order = credential_rotation.order(c, uid, json.loads(row["job"]))
    if not order:
        record(c, uid, {"code": "off"})
        return None
    return {"id": row["id"], "port": row["port"], **order}


def next_job(c, pool, remote=None):
    """The oldest queued port job this poller serves, marked as sent: the device row
    with the job under "port", or None. The central worker serves devices outside
    connector sites; a site connector (remote) serves its own site. A hosted UniFi
    controller is reached over the internet, so its devices are always the hub's."""
    hosted = """(COALESCE(m.platform,d.platform)='unifi'
        AND COALESCE(m.address,d.address) LIKE '%/%')"""
    place = (
        f"d.tenant=:t AND d.site=:s AND NOT {hosted}"
        if remote
        else f"""({hosted} OR NOT EXISTS (SELECT 1 FROM remote_sites r
            WHERE r.tenant=d.tenant AND r.site=d.site))"""
    )
    # Approved changes that waited for their switch.
    approvals.advance(c)
    row = (
        run(
            c,
            f"""SELECT d.id,COALESCE(m.address,d.address) AS address,
            COALESCE(m.secret,d.secret) AS secret,d.platform,d.member FROM port_jobs j
            JOIN devices d ON d.id=j.device LEFT JOIN devices m ON m.id=d.parent
            WHERE j.state='queued' AND j.requested<=:now AND d.collector=:pool
            AND NOT EXISTS (SELECT 1 FROM config_saves s WHERE s.device=j.device
             AND s.state='sending' AND j.kind='apply')
            AND (d.parent IS NULL OR d.platform IN ('fortiswitch','unifi-device'))
            AND {place}
            AND (j.port<>:login OR d.until_at<=:now)
            ORDER BY j.requested,j.seq LIMIT 1""",
            pool=pool,
            login=LOGINS,
            now=now(),
            **({"t": remote["tenant"], "s": remote["site"]} if remote else {}),
        )
        .mappings()
        .first()
    )
    if not row:
        return None
    job = claim(c, row["id"], row["platform"], ride=False)
    if job and row["member"]:
        # Sent to the FortiGate or the UniFi console, naming the switch behind it.
        job["member"] = row["member"]
    return dict(row, port=job) if job else None


def take_local(pool):
    with db.engine.begin() as c:
        return next_job(c, pool)


def finish(c, uid, outcome):
    """Store a fast-path result and poll the device now, so the inventory shows the
    port as it is after a change."""
    record(c, uid, outcome, error=outcome is None)
    row = (
        run(
            c,
            """SELECT port,result,job FROM port_jobs WHERE device=:i AND kind='apply'
            AND code='applied' AND finished>=:t ORDER BY seq DESC LIMIT 1""",
            i=uid,
            t=now() - 5,
        )
        .mappings()
        .first()
    )
    if not row:
        return
    if row["port"] == VLANS:
        _reflect_vlan(c, uid, json.loads(row["job"])["vlan"])
    elif row["result"]:
        _reflect(c, uid, row["port"], json.loads(row["result"]))
    else:
        return
    # A managed switch is polled through its FortiGate or console, never on its own.
    run(
        c,
        """UPDATE devices SET due=0 WHERE until_at<=:t AND
        id=COALESCE((SELECT parent FROM devices WHERE id=:i),:i)""",
        i=uid,
        t=now(),
    )


def _reflect_vlan(c, uid, vlan):
    latest = run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    try:
        data = json.loads(latest or "{}")
    except ValueError:
        return
    held = [v for v in data.get("vlans") or [] if v.get("id") != vlan["id"]]
    data["vlans"] = [*held, {"id": vlan["id"], "name": vlan["name"]}]
    run(c, "UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(data), i=uid)


def settle(c, uid):
    """Keep changes that finished while a poll was in flight: that poll read the
    switch before the change, and its result has just replaced the inventory."""
    rows = run(
        c,
        """SELECT port,result FROM port_jobs WHERE device=:d AND kind='apply'
        AND state='done' AND result IS NOT NULL AND finished>=:t ORDER BY seq""",
        d=uid,
        t=now() - RECENT,
    ).mappings()
    for row in rows.all():
        _reflect(c, uid, row["port"], json.loads(row["result"]))


def _reflect(c, uid, port, config):
    """Show a confirmed change in the inventory at once. The next poll replaces it
    with what the switch reports."""
    latest = run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    try:
        data = json.loads(latest or "{}")
    except ValueError:
        return
    for item in data.get("ports") or []:
        if not isinstance(item, dict) or item.get("port") != port:
            continue
        item["description"] = config.get("description") or None
        if config.get("mode") == "trunk":
            item.update(vlan="trunk", native_vlan=config.get("native_vlan"))
        elif config.get("mode") == "access":
            number = isinstance(item.get("vlan"), int)
            vlan = config.get("access_vlan")
            item.update(vlan=vlan if number else str(vlan), native_vlan=None)
            item.pop("tagged", None)
        if "mode" in item and config.get("mode") in ("access", "trunk"):
            item["mode"] = config["mode"]
        if config.get("enabled") is False:
            item.update(state="disabled", speed=None)
        elif item.get("state") == "disabled":
            item["state"] = "notconnect"
        run(
            c,
            "UPDATE devices SET latest=:l WHERE id=:i",
            l=json.dumps(data),
            i=uid,
        )
        return


def finish_local(uid, outcome):
    with db.engine.begin() as c:
        finish(c, uid, outcome)


def rides(c, uid):
    """Whether a poll carries the job that is under way. A poll of the same switch can
    also run beside a job of the fast path (next_job) and knows nothing about it."""
    job = run(
        c, "SELECT job FROM port_jobs WHERE device=:i AND state='sending'", i=uid
    ).scalar()
    return bool(job) and bool(json.loads(job).get("poll"))


def record(c, uid, outcome, *, error=False):
    """Store what the poller reported. Called inside the poll's transaction.

    outcome is untrusted at connector sites: only a known code and normalized
    settings are kept. None means the poller never tried (an older connector)."""
    row = (
        run(
            c,
            """SELECT id,port,kind,code,job FROM port_jobs
            WHERE device=:i AND state='sending'""",
            i=uid,
        )
        .mappings()
        .first()
    )
    if not row:
        return
    if row["port"] == LOGINS:
        import credential_rotation

        code = credential_rotation.outcome(c, row, outcome)
        run(
            c,
            "UPDATE port_jobs SET state=:s,code=:code,finished=:t WHERE id=:id",
            s="done" if code == "applied" else "failed",
            code=code,
            t=now(),
            id=row["id"],
        )
        return
    job = json.loads(row["job"])
    code, config, saved = "unreachable" if error else None, None, None
    held = None
    if isinstance(outcome, dict):
        try:
            parsed = Outcome.model_validate(outcome)
            if parsed.code not in drivers.PORT_CODES:
                raise ValueError("code")
            code, held = parsed.code, parsed.undo
            saved = parsed.saved if parsed.saved in drivers.SAVE_CODES else None
            config = parsed.config.model_dump() if parsed.config else None
            if row["port"] == VRFS:
                config = None
                if parsed.vrfs is not None:
                    config = {"vrfs": [v.model_dump() for v in parsed.vrfs]}
            if row["port"] == SWITCH:
                import switch_config

                config = switch_config.clean(parsed)
            if row["port"] == FIREWALL:
                import firewall_config

                config = firewall_config.clean(parsed)
            if row["port"] == WIFI:
                import wireless_config

                config = wireless_config.clean(parsed)
            if row["port"] == UNIFI:
                import unifi_settings

                config = unifi_settings.clean(parsed)
            if row["port"] in (VLANS, CLIENTS, VLANSET):
                config = None
                if job.get("kind") == "ban":
                    import firewall_ban

                    config = firewall_ban.clean(parsed.settings)
            elif row["port"] == WIFI and code == "applied":
                pass  # Confirmed, though the rest could not be read again.
            elif code in ("read", "applied") and config is None:
                code = "unreadable" if code == "read" else "unconfirmed"
        except (ValidationError, ValueError, TypeError):
            code = "unreadable" if row["kind"] == "read" else "unconfirmed"
    if job.get("kind") == "check":
        if code != "read":
            if now() < job["until"]:
                return _recheck(c, row, UNDO_AGAIN)
            code, config = "undoing", None
        elif job["bounce"]:
            code = "applied" if config and config["enabled"] else "partial"
        elif row["port"] == SWITCH:
            found = drivers.switch_now(
                config["settings"], job["topic"], job["before"], job["after"]
            )
            code = "applied" if found == job["after"] else "partial"
            if found == job["before"]:
                code = "undone"
            elif code == "applied" and job.get("save"):
                saved = "unconfirmed"
        elif config == job["after"]:
            # The change arrived and stayed. Only the answer was lost.
            code, saved = "applied", "unconfirmed" if job.get("save") else None
        else:
            code = "undone" if _put_back(job["before"], config) else "partial"
    elif code == "undoing" and job.get("undo"):
        _audit(c, uid, row, code, held)
        return _recheck(c, row, UNDO_WAIT)
    bounced = _bounces(row["job"])
    if bounced and code == "read":
        # A connector from before bounces only read the port.
        code = "old"
    good = code in ("read", "applied", "unchanged")
    run(
        c,
        """UPDATE port_jobs SET state=:s,code=:code,saved=:v,result=:r,finished=:t
        WHERE id=:id""",
        s="done" if good else "failed",
        code=code or "old",
        v=saved,
        r=json.dumps(config, sort_keys=True) if config else None,
        t=now(),
        id=row["id"],
    )
    if row["port"] == WIFI:
        import wireless_config

        wireless_config.scrub(c, row)
    if (
        row["port"] in (SWITCH, FIREWALL, WIFI, UNIFI)
        and config
        and "settings" in config
    ):
        if row["port"] == SWITCH:
            import fabric

            fabric.learn(c, uid, config["settings"])
        # Only the newest configuration is kept.
        run(
            c,
            """UPDATE port_jobs SET result=NULL WHERE device=:i AND port=:p
            AND id<>:id AND result IS NOT NULL""",
            i=uid,
            p=row["port"],
            id=row["id"],
        )
    if row["port"] == UNIFI:
        _scrub(c, uid)
    if row["kind"] == "apply":
        # The check that keeps a ban in place runs all day. Only what it changed is news.
        if not (job.get("again") and code != "applied"):
            _audit(c, uid, row, code, held)
        import quarantine

        quarantine.job_done(c, row["id"])
    import replacement

    replacement.job_done(c, row["id"])


def _put_back(before, config):
    """Whether the switch undid the change. A description may stay when it held
    characters a command cannot carry."""
    differ = {k for k in before if before[k] != config.get(k)}
    return not differ & set(drivers.UNDO_FIELDS)


def _audit(c, uid, row, code, held):
    """held: whether the switch held an undo, "armed" or "none", when it was asked."""
    bounced = _bounces(row["job"])
    device = run(c, "SELECT tenant,site FROM devices WHERE id=:i", i=uid).first()
    what = WHOLE.get(row["port"]) or ("Port bounce" if bounced else "Port change")
    if device:
        log(
            c,
            "stratum",
            f"{what} {code or 'not sent'}",
            uid if row["port"] in WHOLE else f"{uid} {row['port']}",
            device[0],
            device[1],
            {"undo_on_switch": held == "armed"} if held else None,
        )


MESSAGES["old"] = OLD_CONNECTOR

# ---------------------------------------------------------------- plan

CRITICAL = ("enabled", "mode", "access_vlan", "native_vlan", "allowed_vlans", "mtu")


def _show(field, value):
    if value is None:
        return "Not managed"
    if field == "enabled":
        return "Enabled" if value else "Shut down"
    if field == "edge":
        return "On" if value else "Off"
    if field == "description":
        return value or "None"
    if field == "mode":
        return {
            "access": "Access",
            "trunk": "Trunk",
            "dynamic": "Automatic (negotiated)",
            "routed": "Routed",
            "other": "Other",
        }[value]
    if field in ("access_vlan", "native_vlan") and value is None:
        return "None"  # A SONiC or Junos trunk without an untagged VLAN.
    if field in ("access_vlan", "native_vlan") or (
        field == "voice_vlan" and isinstance(value, int)
    ):
        return f"VLAN {value}"
    if field == "allowed_vlans":
        return {"all": "All VLANs", "none": "None"}.get(value, value)
    if field == "bpdu_guard":
        return {"default": "Switch default", "on": "On", "off": "Off"}[value]
    if field == "speed" and str(value).isdecimal():
        n = int(value)
        return (
            f"{n // 1000} Gb/s"
            if n >= 1000 and n % 1000 == 0
            else (f"{n / 1000:g} Gb/s" if n >= 1000 else f"{n} Mb/s")
        )
    if field == "storm" and value not in ("off", "custom"):
        return f"{value}% of the link"
    if field == "mtu":
        return "Switch default" if value == "default" else f"{value} bytes"
    return {
        "off": "Off",
        "auto": "Automatic",
        "custom": "Custom (set on the switch)",
        "full": "Full",
        "half": "Half",
    }.get(str(value), str(value))


def editable(platform, config):
    """The fields the form may change for this port as it is now."""
    fields = list(FEATURES[platform])
    if platform == "unifi-device" and (
        config.get("channel") is not None or config.get("mode") == "other"
    ):
        # A port profile or an aggregate sets everything else.
        return ["description"]
    if platform in THROUGH_PARENT and config.get("poe") is None:
        fields.remove("poe")  # A port without PoE.
    vlan = ("mode", "access_vlan", "voice_vlan", "native_vlan", "allowed_vlans")
    if config.get("channel") is not None:
        # A member takes its VLANs and link settings from the port-channel.
        return [f for f in fields if f in ("description", "enabled")]
    if config.get("mode") in ("routed", "other"):
        fields = [
            f for f in fields if f not in vlan and f not in ("edge", "bpdu_guard")
        ]
    return fields


def plan(
    platform, port, item, before, settings, *, vlans=None, save=False, revision=""
):
    """The reviewed change: after, changes, equivalent lines, warnings and a digest.

    Raises 422 with a plain sentence when a value cannot be applied to this port."""
    allowed = editable(platform, before)
    after = dict(before)
    for field, value in settings.model_dump(exclude_none=True).items():
        if value == before.get(field):
            continue
        if field not in allowed:
            raise HTTPException(
                422,
                f"{LABELS[field]} cannot be changed on this port"
                + (
                    " because it belongs to a port-channel. Change the port-channel instead."
                    if before.get("channel") is not None
                    else "."
                ),
            )
        after[field] = value
    if after.get("allowed_vlans") != before.get("allowed_vlans"):
        try:
            after["allowed_vlans"] = drivers.vlan_text(
                drivers.vlan_members(after["allowed_vlans"])
            )
        except ValueError:
            raise HTTPException(
                422, "Allowed VLANs must be a list such as 10,20,30-40, or all."
            ) from None
        if after["allowed_vlans"] == "none" and platform == "aoscx":
            raise HTTPException(422, "AOS-CX needs at least one allowed VLAN.")
    if platform == "fortiswitch" and (after["mode"], after["allowed_vlans"]) == (
        "trunk",
        "none",
    ):
        raise HTTPException(
            422,
            "A FortiSwitch trunk needs at least one allowed VLAN. Choose Access for a "
            "port with one VLAN.",
        )
    if platform == "unifi-device" and (after["mode"], after["allowed_vlans"]) == (
        "trunk",
        "none",
    ):
        raise HTTPException(
            422,
            "A trunk needs at least one allowed VLAN. Choose Access for a port with "
            "one VLAN.",
        )
    if platform in drivers.PORT_OTHERS and after.get("mode") == "trunk":
        # These keep the tagged VLANs of a port as a list.
        listed = after["allowed_vlans"]
        if listed == "all" and platform != "junos":
            raise HTTPException(
                422,
                "List the VLANs this trunk carries under Allowed VLANs, such as "
                "10,20,30-40. This switch has no setting for all of them.",
            )
        tagged = (
            set()
            if listed == "all"
            else drivers.vlan_members(listed) - {after.get("native_vlan")}
        )
        if listed != "all" and not tagged:
            raise HTTPException(
                422,
                "A trunk needs at least one allowed VLAN besides its native VLAN. "
                "Choose Access for a port with one VLAN.",
            )
        if len(tagged) > drivers.PORT_TAGS and platform != "os10":
            raise HTTPException(
                422,
                f"Stratum sets up to {drivers.PORT_TAGS} allowed VLANs on a port of "
                "this switch.",
            )
        if after.get("native_vlan") is None and platform in ("os10", "aoss"):
            raise HTTPException(422, "Enter the native VLAN.")
    if (
        platform in drivers.PORT_OTHERS
        and after.get("mode") == "access"
        and after.get("access_vlan") is None
    ):
        raise HTTPException(422, "Enter the VLAN.")
    if after.get("mtu") != before.get("mtu"):
        low, high = drivers.PORT_MTU
        if after["mtu"] == "default":
            if platform not in drivers.MTU_DEFAULT:
                raise HTTPException(
                    422, "This switch needs a number for the MTU, such as 1500."
                )
        elif not low <= after["mtu"] <= high:
            raise HTTPException(422, f"The MTU is a number from {low} to {high}.")
    if isinstance(after.get("description"), str):
        after["description"] = after["description"].strip()
    if after.get("storm") != before.get("storm") and after["storm"] != "off":
        try:
            level = float(after["storm"])
            if platform in drivers.PORT_PERCENT and level != int(level):
                raise HTTPException(
                    422, "This switch takes a whole percentage from 1 to 99, or off."
                )
            if not 0 < level < 100:
                raise ValueError
            after["storm"] = f"{round(level, 2):g}"
        except ValueError:
            raise HTTPException(
                422, "Storm control is a percentage between 0.01 and 99.99, or off."
            ) from None
    trunk = after.get("mode") == "trunk"
    if (
        trunk
        and after["allowed_vlans"] != "all"
        and after["native_vlan"] not in drivers.vlan_members(after["allowed_vlans"])
        and {"mode", "native_vlan", "allowed_vlans"}
        & set(drivers.port_diff(platform, before, after))
        and platform == "aoscx"
    ):
        raise HTTPException(
            422, "On AOS-CX the native VLAN must be one of the allowed VLANs."
        )
    if not drivers.port_valid(platform, before, after):
        bad = next(
            (
                f
                for f in drivers.port_diff(platform, before, after)
                if not drivers.port_valid(platform, before, {**before, f: after[f]})
            ),
            None,
        )
        if bad == "description" and platform == "unifi-device":
            raise HTTPException(422, "The description has up to 64 characters.")
        if bad == "description":
            raise HTTPException(
                422,
                "The description can use letters, numbers, spaces and . _ - : / ( ) [ ] , # & + @ = *, up to "
                f"{63 if platform == 'fortiswitch' else 64} characters.",
            )
        raise HTTPException(
            422, f"{LABELS.get(bad, 'A value')} is not a value this switch accepts."
        )
    # AOS-CX, FortiSwitch and UniFi keep one VLAN tag: the other mode's fields read back as defaults.
    after = drivers.port_settled(platform, after)
    idle = (
        ()
        if platform not in drivers.ONE_TAG
        else ("access_vlan",)
        if after["mode"] == "trunk"
        else ("native_vlan", "allowed_vlans")
    )
    fields = [f for f in drivers.port_diff(platform, before, after) if f not in idle]
    changes = [
        {
            "field": f,
            "label": LABELS[f],
            "before": _show(f, before[f]),
            "after": _show(f, after[f]),
        }
        for f in fields
    ]
    name = drivers.port_name(platform, port) or port
    warnings = []
    neighbor = bool(item.get("neighbor") or item.get("neighbors") or item.get("uplink"))
    was_trunk = before.get("mode") == "trunk"
    risky = [f for f in fields if f in CRITICAL]
    if "allowed_vlans" in risky and "mode" not in fields:
        # Adding VLANs to a trunk interrupts nothing.
        old = drivers.vlan_members(before["allowed_vlans"])
        if old <= drivers.vlan_members(after["allowed_vlans"]):
            risky.remove("allowed_vlans")
    if "enabled" in risky and after["enabled"] and risky == ["enabled"]:
        risky = []
    channel = bool(drivers.port_channel(port) or item.get("aggregate"))
    needs_confirm = bool(risky) and (was_trunk or neighbor or channel)
    if needs_confirm:
        what = (
            "a trunk"
            if was_trunk
            else "a port-channel"
            if channel
            else "a port with a neighbouring switch or access point"
        )
        warnings.append(
            "This port carries several networks, as every UniFi port does until it is "
            "set up. If another switch or an access point is behind it, the change can "
            "cut that off."
            if platform == "unifi-device" and was_trunk
            else f"This is {what}. The change can cut off everything behind it, "
            "including Stratum's own path to this switch."
        )
    if "enabled" in fields and not after["enabled"]:
        warnings.append("Shutting the port down disconnects whatever is plugged in.")
    if platform == "unifi-device" and "enabled" in fields:
        warnings.append(
            f"UniFi keeps no VLAN for a port that is off. The port comes on with "
            f"{'VLAN ' + str(after['native_vlan' if after['mode'] == 'trunk' else 'access_vlan'])}."
            if after["enabled"]
            else "UniFi forgets the VLANs of a port that is off. Choose them again "
            "when you turn it on."
        )
    if "mode" in fields or "access_vlan" in fields or "native_vlan" in fields:
        warnings.append("Connected devices lose the network for a few seconds.")
    if "mtu" in fields:
        warnings.append(
            "Set the same MTU on the other end of this link, or large packets are "
            "dropped. The link can restart when the MTU changes."
        )
    known = {int(v) for v in vlans or [] if str(v).isdecimal()}
    if known:
        used = set()
        if after.get("mode") == "access" and {"mode", "access_vlan"} & set(fields):
            used.add(after["access_vlan"])
        if trunk and {"mode", "native_vlan"} & set(fields):
            used.add(after["native_vlan"])
        if "voice_vlan" in fields and isinstance(after["voice_vlan"], int):
            used.add(after["voice_vlan"])
        if trunk and "allowed_vlans" in fields and after["allowed_vlans"] != "all":
            new = drivers.vlan_members(after["allowed_vlans"])
            if len(new) <= 64:
                used |= new - drivers.vlan_members(before["allowed_vlans"])
        missing = sorted(used - known - {1})
        if missing:
            listed = ", ".join(map(str, missing[:12]))
            warnings.append(
                f"VLAN {listed} was not seen on any port of this switch. "
                + (
                    "Create it first: the FortiGate refuses a VLAN that does not exist."
                    if platform == "fortiswitch"
                    else "UniFi needs a network for it. Add one under Networks and Wi-Fi."
                    if platform == "unifi-device"
                    else "AOS-CX refuses a VLAN that does not exist."
                    if platform == "aoscx"
                    else "Make sure it exists, or the port will not pass traffic."
                )
            )
    if "edge" in fields and after["edge"]:
        warnings.append(
            "An edge port forwards at once. Only use it for end devices, never "
            "towards another switch."
        )
    if (
        before.get("mode") == "dynamic"
        and "mode" not in fields
        and ({"access_vlan", "native_vlan", "allowed_vlans"} & set(fields))
    ):
        warnings.append(
            "The port negotiates its mode. Choose Access or Trunk to fix it."
        )
    undo = undo_mode(platform, fields, needs_confirm)
    digest = hashlib.sha256(
        json.dumps([port, revision, after, bool(save)], sort_keys=True).encode()
    ).hexdigest()
    return {
        "after": after,
        "changes": changes,
        "lines": drivers.port_lines(platform, name, before, after),
        "warnings": warnings,
        "needs_confirm": needs_confirm,
        "undo": undo,
        "undo_note": undo_note(platform, undo, needs_confirm),
        "digest": digest,
    }


def undo_mode(platform, fields, link, without=False):
    """How a change is guarded (drivers "Safe undo"), or None when it cannot cut
    anything off. Links need the undo on the switch; other ports go on without it."""
    if not set(fields) & set(drivers.UNDO_FIELDS):
        return None
    if without or platform not in drivers.UNDO_PLATFORMS:
        return "skip" if link else "try"
    return "must" if link else "try"


def undo_note(platform, mode, link):
    if not mode or not link:
        return ""
    if platform == "unifi-device":
        return (
            "Stratum checks that the switch still reports to its controller, for up to "
            "a minute. If it does not, Stratum puts the previous settings back in the "
            "controller. Somebody may have to reconnect the switch to get them."
        )
    if mode == "must":
        return (
            "If this cuts Stratum off, the switch puts the previous settings back by "
            "itself within about 4 minutes."
        )
    return (
        "This switch cannot undo a change by itself. If this cuts Stratum off, you "
        "need another way to reach it."
    )


# ---------------------------------------------------------------- routes


def _vlans(latest):
    """VLAN IDs seen on the switch's ports and VLAN list at the last poll."""
    seen = set()
    for row in latest.get("vlans") or []:
        value = row.get("id", row.get("vlan")) if isinstance(row, dict) else row
        if str(value).isdecimal():
            seen.add(int(value))
    for p in latest.get("ports") or []:
        if not isinstance(p, dict):
            continue
        for value in (p.get("vlan"), p.get("native_vlan"), *(p.get("tagged") or [])):
            if str(value).isdecimal():
                seen.add(int(value))
    return sorted(v for v in seen if 1 <= v <= 4094)


def _view(c, user, row, port):
    known = bool(_latest(c, row["id"], port))
    latest = _port(row, port, known)[1]
    ok, why = support(row["platform"])
    blocked = _blocked(c, user, row)
    if ok and not drivers.port_name(row["platform"], port):
        ok, why = False, "Stratum configures physical ports and port-channels only."
        blocked = blocked or why
    _expire(c, row["id"])
    job = _job(row["platform"], _latest(c, row["id"], port)) if ok else None
    on = enabled(c)
    return {
        "port": port,
        "supported": ok,
        "detail": why,
        "enabled": on,
        "blocked": blocked,
        # An administrator can allow changes for this UniFi controller in the dialog.
        "can_allow": bool(
            row["platform"] == "unifi-device"
            and on
            and user["role"] == "admin"
            and not user["scope"]
            and blocked.startswith("Stratum only reads this UniFi")
        ),
        # A platform administrator can turn port changes back on from the dialog.
        "can_enable": bool(ok and not on and user.get("platform_admin")),
        "features": [
            f
            for f in FEATURES.get(row["platform"], ())
            if f != "poe"
            or row["platform"] not in THROUGH_PARENT
            or not (job and job["config"])
            or job["config"]["poe"] is not None
        ],
        "editable": editable(row["platform"], job["config"])
        if job and job["config"]
        else [],
        "speeds": [str(s) for s in drivers.PORT_SPEEDS],
        "vlans": _vlans(latest),
        "can_save": bool(
            ok
            and config_save.support(row["platform"])[0] == "send"
            and config_save.enabled(c)
        ),
        "hint": HINTS.get(row["platform"], ""),
        # Apply asks a second administrator instead of sending.
        "approval": approvals.required(c, row["tenant"]),
        "job": job,
    }


def status(user, uid, port):
    with db.engine.begin() as c:
        return _view(c, user, _device(c, user, uid), port)


def read(user, uid, data):
    """Queue a read of the port's live settings."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _device(c, user, uid)
        _port(row, data.port, bool(_latest(c, row["id"], data.port)))
        ok, why = support(row["platform"])
        if not ok or not drivers.port_name(row["platform"], data.port):
            raise HTTPException(409, why or "Stratum cannot configure this port.")
        if row["parent"] and row["platform"] not in THROUGH_PARENT:
            raise HTTPException(409, "This device is managed through its console.")
        _queue(c, user, row, data.port, "read", {})
        return _view(c, user, row, data.port)


def change(user, uid, data):
    """Return the plan for a change, or queue it once the plan is approved."""
    require_admin(user)
    with db.engine.begin() as c:
        return _change(c, user, uid, data)


def bulk(user, data):
    """Ask a second administrator for a change to many ports at once. Every port was
    read and planned on its own first; this stores them as one request. Ports that
    can no longer be asked for are named and do not hold the others back."""
    require_admin(user)
    batch, results = secrets.token_hex(12), []
    with db.engine.begin() as c:
        # Writes first: SQLite opens the transaction here, so the ports are stored
        # together and no other writer can come between them.
        approvals.expire(c, user["tenant"])
        if not approvals.required(c, user["tenant"]):
            raise HTTPException(
                409, "This organization does not require approvals. Apply the ports."
            )
        for position, item in enumerate(data.changes):
            error = ""
            try:
                with c.begin_nested():
                    _change(c, user, item.device, item, data.reason, batch, position)
            except HTTPException as err:
                error = str(err.detail)
            results.append({"device": item.device, "port": item.port, "error": error})
    return {"results": results, "asked": sum(not r["error"] for r in results)}


def _change(c, user, uid, data, reason=None, batch=None, position=0):
    row = _device(c, user, uid)
    item, latest = _port(row, data.port, bool(_latest(c, row["id"], data.port)))
    blocked = _blocked(c, user, row)
    if blocked:
        raise HTTPException(409, blocked)
    if not drivers.port_name(row["platform"], data.port):
        raise HTTPException(409, "Stratum cannot configure this port.")
    _expire(c, row["id"])
    base = (
        run(
            c,
            """SELECT * FROM port_jobs WHERE id=:id AND device=:d AND port=:p
                AND state IN ('done','failed') AND result IS NOT NULL""",
            id=data.revision,
            d=row["id"],
            p=data.port,
        )
        .mappings()
        .first()
    )
    newest = _latest(c, row["id"], data.port)
    if (
        not base
        or not newest
        or newest["id"] != base["id"]
        or (base["finished"] or 0) < now() - FRESH
    ):
        raise HTTPException(
            409,
            "These settings are out of date. Read the port again before changing it.",
        )
    before = json.loads(base["result"])
    save = bool(
        data.save
        and config_save.support(row["platform"])[0] == "send"
        and config_save.enabled(c)
    )
    result = plan(
        row["platform"],
        data.port,
        item,
        before,
        data.settings,
        vlans=_vlans(latest),
        save=save,
        revision=base["id"],
    )
    result["save"] = save
    after = result.pop("after")
    if not result["changes"]:
        raise HTTPException(
            409, "Nothing to change: the port already has these settings."
        )
    if data.approve is None:
        return {"plan": result}
    if not secrets.compare_digest(data.approve, result["digest"]):
        raise HTTPException(
            409, "The change differs from the one you reviewed. Review it again."
        )
    if result["needs_confirm"] and not data.confirm:
        raise HTTPException(409, "Confirm that you understand the risk to this link.")
    job = {"before": before, "after": after, "save": save}
    fields = [x["field"] for x in result["changes"]]
    undo = undo_mode(
        row["platform"], fields, result["needs_confirm"], data.without_undo
    )
    if undo:
        job["undo"] = undo
    if undo == "skip" and result["undo"] == "must":
        result["warnings"].append(
            "Without automatic undo: if this cuts Stratum off, somebody has to put the "
            "settings back at the switch."
        )
    if approvals.required(c, row["tenant"]):
        asked = approvals.ask(
            c,
            user,
            "port",
            target=f"{row['id']} {data.port}",
            device=row,
            reason=data.reason if reason is None else reason,
            batch=batch,
            position=position,
            payload={
                "title": data.port,
                "port": data.port,
                "job": job,
                "fields": fields,
                "changes": result["changes"],
                "devices": [{"name": row["name"], "lines": result["lines"]}],
                "warnings": result["warnings"],
            },
        )
        return {**_view(c, user, row, data.port), "asked": asked}
    _send(c, user, row, data.port, job, fields)
    return _view(c, user, row, data.port)


def _send(c, user, row, port, job, fields):
    ref = _queue(c, user, row, port, "apply", job)
    log(
        c,
        user["name"],
        "Port change requested",
        f"{row['id']} {port}",
        row["tenant"],
        row["site"],
        # Field names only: descriptions and VLAN plans stay out of the audit trail.
        {"fields": fields, "save": job["save"]},
    )
    return ref


def _send_bounce(c, user, row, port):
    job = {"kind": "bounce", "undo": "try"}
    if row["platform"] == "unifi-device":
        job.pop("undo")  # Nothing is changed that could be undone.
    ref = _queue(c, user, row, port, "apply", job)
    log(
        c,
        user["name"],
        "Port bounce requested",
        f"{row['id']} {port}",
        row["tenant"],
        row["site"],
    )
    return ref


def _bounce_plan(port, item, latest):
    """What bouncing this port interrupts. Raises 409 for a link to another switch or
    router: shutting it can cut the path that would turn it back on."""
    if drivers.port_channel(port) or item.get("aggregate"):
        raise HTTPException(
            409, "This port belongs to a port-channel. Bounce it at the switch."
        )
    warnings = [
        (
            "Whatever is plugged in loses its connection for about 10 seconds. A "
            "device that gets its power from this port restarts."
        )
    ]
    if item.get("uplink"):
        raise HTTPException(
            409, "This port is the switch's uplink. Bounce it at the switch."
        )
    found = [
        n
        for n in latest.get("neighbors") or []
        if isinstance(n, dict) and n.get("port") == port
    ]
    if not found and item.get("neighbor"):
        found = [{"remote_name": str(item["neighbor"])[:80]}]
    for n in found:
        name = n.get("remote_name") or n.get("remote_address") or "a network device"
        roles = {str(r).lower() for r in n.get("capabilities") or []}
        edge = roles & {"access-point", "telephone", "station"}
        if roles & {"router", "bridge"} and not edge:
            raise HTTPException(
                409,
                f"This port links to {name}, another switch or router. Bouncing it could "
                "cut Stratum off before it turns the port back on.",
            )
        warnings.append(f"{name} is connected here and goes offline meanwhile.")
        if not roles:
            warnings.append(
                "The switch does not say what it is. Do not continue if Stratum "
                "reaches this switch through it."
            )
    if item.get("vlan") == "trunk" or item.get("mode") == "trunk":
        warnings.append(
            "This is a trunk. Do not continue if Stratum or its Stratum Relay is "
            "behind it."
        )
    return warnings


def _power_plan(port, item):
    """What restarting the power of a UniFi port interrupts. Shutting the port instead
    would make UniFi forget its VLANs."""
    if not item.get("poe"):
        raise HTTPException(
            409,
            "This port gives no power (PoE). Stratum does not turn a UniFi port off and "
            "on, because UniFi would forget its VLANs.",
        )
    return [
        (
            "Whatever gets its power from this port restarts, such as a phone, a camera or "
            "an access point. No setting changes."
        )
    ]


def bounce(user, uid, data):
    """Return what a bounce interrupts, or queue it once that was confirmed."""
    require_admin(user)
    with db.engine.begin() as c:
        row = _device(c, user, uid)
        item, latest = _port(row, data.port)
        blocked = _blocked(c, user, row)
        if blocked:
            raise HTTPException(409, blocked)
        if not drivers.port_name(row["platform"], data.port):
            raise HTTPException(409, "Stratum cannot bounce this port.")
        power = row["platform"] == "unifi-device"
        warnings = (
            _power_plan(data.port, item)
            if power
            else _bounce_plan(data.port, item, latest)
        )
        approval = approvals.required(c, row["tenant"])
        if not data.confirm:
            return {"plan": {"warnings": warnings, "approval": approval}}
        if approval:
            asked = approvals.ask(
                c,
                user,
                "port",
                target=f"{row['id']} {data.port}",
                device=row,
                reason=data.reason,
                payload={
                    "title": f"{'Restart the power of' if power else 'Bounce'} {data.port}",
                    "bounce": True,
                    "port": data.port,
                    "changes": [
                        {
                            "label": "Power (PoE)" if power else "Port",
                            "before": "On",
                            "after": "Off for a few seconds, then on"
                            if power
                            else "Shut down for a few seconds, then on",
                        }
                    ],
                    "devices": [
                        {
                            "name": row["name"],
                            "lines": []
                            if power
                            else [
                                f"interface {data.port}",
                                " shutdown",
                                " no shutdown",
                            ],
                        }
                    ],
                    "warnings": warnings,
                },
            )
            return {"asked": asked}
        _send_bounce(c, user, row, data.port)
        return {"job": _job(row["platform"], _latest(c, row["id"], data.port))}


def _send_vlan(c, user, row, wanted):
    ref = _queue(c, user, row, VLANS, "apply", {"kind": "vlan", "vlan": wanted})
    log(
        c,
        user["name"],
        "VLAN requested",
        row["id"],
        row["tenant"],
        row["site"],
        {"vlan": wanted["id"]},
    )
    return ref


def send_approved(c, user, row, payload):
    """Queue exactly the change a second administrator approved (approvals.py). The
    driver reads the port again first and stops when it is not as it was reviewed."""
    if "replacement" in payload:
        import replacement

        return replacement.send_approved(c, user, row, payload)
    if payload.get("bounce"):
        return _send_bounce(c, user, row, payload["port"])
    if "vrf" in payload:
        import vrfs

        return vrfs.send(c, user, row, payload)
    if "switch" in payload:
        import switch_config

        return switch_config.send(c, user, row, payload)
    if "firewall" in payload:
        import firewall_config

        return firewall_config.send(c, user, row, payload)
    if "wifi" in payload:
        import wireless_config

        return wireless_config.send(c, user, row, payload)
    if "unifi" in payload:
        import unifi_settings

        return unifi_settings.send(c, user, row, payload)
    if "vlan" in payload:
        return _send_vlan(c, user, row, payload["vlan"])
    return _send(c, user, row, payload["port"], payload["job"], payload["fields"])


def _vlan_view(c, user, row):
    try:
        latest = json.loads(row["latest"] or "{}")
    except ValueError:
        latest = {}
    _expire(c, row["id"])
    on = enabled(c)
    return {
        "vlans": sorted(latest.get("vlans") or [], key=lambda v: (v["id"], v["name"])),
        "blocked": _blocked(c, user, row),
        "can_enable": bool(not on and user.get("platform_admin")),
        "approval": approvals.required(c, row["tenant"]),
        "job": _job(row["platform"], _latest(c, row["id"], VLANS)),
    }


def _vlan_device(c, user, uid):
    row = _device(c, user, uid)
    if row["platform"] != "fortiswitch":
        raise HTTPException(
            409, "Stratum creates VLANs here on FortiSwitches managed by a FortiGate."
        )
    return row


def vlans(user, uid):
    """The VLANs a FortiSwitch's ports can use, and the last request to add one."""
    with db.engine.begin() as c:
        return _vlan_view(c, user, _vlan_device(c, user, uid))


def add_vlan(user, uid, data):
    """Queue a new VLAN on the FortiLink of a FortiSwitch's FortiGate."""
    require_admin(user)
    name, about = data.name.strip(), data.description.strip()
    if not drivers.VLAN_NAME.fullmatch(name):
        raise HTTPException(
            422,
            "The name can use letters, numbers and . _ -, and starts with a letter or number.",
        )
    if not drivers.PORT_TEXT.fullmatch(about):
        raise HTTPException(
            422,
            "The description can use letters, numbers, spaces and . _ - : / ( ) [ ] , # & + @ = *.",
        )
    with db.engine.begin() as c:
        row = _vlan_device(c, user, uid)
        view = _vlan_view(c, user, row)
        if view["blocked"]:
            raise HTTPException(409, view["blocked"])
        if any(v["id"] == data.id for v in view["vlans"]):
            raise HTTPException(409, f"VLAN {data.id} already exists.")
        if any(v["name"].lower() == name.lower() for v in view["vlans"]):
            raise HTTPException(409, "Another VLAN already has this name.")
        wanted = {"id": data.id, "name": name, "description": about}
        if approvals.required(c, row["tenant"]):
            asked = approvals.ask(
                c,
                user,
                "vlan",
                target=f"{row['id']} {data.id}",
                device=row,
                reason=data.reason,
                payload={
                    "title": f"VLAN {data.id} {name}",
                    "vlan": wanted,
                    "changes": [
                        {"label": label, "before": "", "after": str(value)}
                        for label, value in (
                            ("VLAN", data.id),
                            ("Name", name),
                            ("Description", about),
                        )
                        if value
                    ],
                },
            )
            return {**_vlan_view(c, user, row), "asked": asked}
        _send_vlan(c, user, row, wanted)
        return _vlan_view(c, user, row)


def turn_on(user):
    """The dialog's "Turn on port changes" for a platform administrator."""
    return config_save.save_setting(
        user, config_save.Setting(enabled=True, name=SETTING)
    )
