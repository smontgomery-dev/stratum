# FortiSwitches and FortiAPs managed by a FortiGate

Add the FortiGate once and give it a REST API token. Stratum then adds the FortiSwitches on its FortiLink and the FortiAPs of its wireless controller by itself, and keeps them up to date. They need no login, address or SNMP setup of their own.

![A FortiSwitch in Stratum](fortinet-switch.png)

## Set it up

1. Add the FortiGate if it is not there yet. **Add device › Firewall › Fortinet FortiGate** makes the profile and the token for you, with **Read** on WiFi & Switch and **Read/Write** on Network and User & Authentication ([firewall.md](firewall.md#fortigate-set-up-by-stratum)). To configure FortiSwitch ports, raise WiFi & Switch in its profile `stratum`. Steps 2 to 5 are for a FortiGate set up by hand.
2. On the FortiGate, create an administrator profile under **System › Admin Profiles**:

   | You want to | WiFi & Switch | Network |
   |---|---|---|
   | See FortiSwitches, FortiAPs, clients and VLANs | Read | Read |
   | Configure FortiSwitch ports | Read/Write | Read |
   | Create VLANs too | Read/Write | Read/Write |

   To hold clients in quarantine at the firewall, also give **User & Authentication** Read/Write ([client-quarantine.md](client-quarantine.md#block-it-at-the-firewall)).

   To back up the FortiGate's configuration as well, also give **System** Read/Write. FortiOS requires it for that download ([config-backups.md](config-backups.md#what-is-read)).

3. Create the token under **System › Administrators › Create New › REST API Admin** with that profile, and the server's or Stratum Relay's address as a trusted host. Allow HTTPS administrative access on the interface Stratum reaches.
4. In Stratum open the FortiGate, choose **Edit** and enter the token under **FortiOS REST API token**.
5. If the FortiGate uses its own certificate, its page shows the fingerprint. Compare it and choose **Trust this certificate and poll again**. The token is not sent before that.

The devices appear with the next poll, also when the FortiGate does not answer SNMP. A Stratum Relay has to update itself to this release first, which it does on its own.

An existing token keeps working for routing. If its profile lacks WiFi & Switch, the FortiGate's page says so.

## What you get

- **Each FortiSwitch is a device**: model, serial, FortiSwitchOS release, ports with state, speed, VLANs, PoE and traffic, connected clients with name and address, and its cabling to the FortiGate, other FortiSwitches and FortiAPs. It appears in Devices, Interfaces, Clients, VLANs, Issues and the network diagram like any switch.
- **FortiAPs** appear under a device named after the FortiGate (`<name>-wireless`) and on the Wireless pages: access points with radios and channels, SSIDs and wireless clients.
- Devices waiting for authorization on the FortiGate are left out until you authorize them there.
- A FortiSwitch the FortiGate loses contact with shows as offline. One removed from the FortiGate shows "No longer managed by the FortiGate".

FortiLink often uses the same private addresses behind every FortiGate. Where an address is already taken, Stratum adds the serial number to it. Stratum never connects to these addresses.

## Configure ports

Open the FortiSwitch, pick a port and choose **Configure port**, or select several ports on **Network › Interfaces**. It is the same dialog as for other switches ([port-config.md](port-config.md)): description, on or off, access or trunk, VLANs, PoE, edge port, BPDU guard, speed and duplex. The change is made in the FortiGate's configuration, which pushes it to the switch.

- FortiLink ports, NAC ports and ports with a dynamic port policy keep their VLANs. Stratum only offers their other settings.
- The quarantine VLAN that FortiOS puts on every port is left alone and not listed.
- Voice VLAN and storm control are named policies on a FortiGate (LLDP profile and storm control policy), not port settings, so they are not offered here.

## Create a VLAN

**VLANs** on a FortiSwitch lists the VLANs its ports can use and creates new ones. A new VLAN is an interface on the FortiLink, so every FortiSwitch on that FortiLink can use it. It has no IP address, DHCP server or firewall policy until you add them on the FortiGate. Stratum does not change or delete existing VLANs.

Port and VLAN changes are for administrators, follow **Settings › Device writes › Port changes** and are in the audit log.

## What is read and sent

Reads (GET, every poll): `monitor/switch-controller/managed-switch/status`, `port-stats` and `health-status`, `monitor/switch-controller/detected-device`, `monitor/network/arp`, `monitor/user/device/query`, `monitor/wifi/managed_ap`, `monitor/wifi/client`, `cmdb/switch-controller/managed-switch`, `cmdb/system/interface`, `cmdb/wireless-controller/vap`. All VDOMs the token may read are covered.

Writes, only when an administrator applies a change: `PUT cmdb/switch-controller/managed-switch/<switch>/ports/<port>` with the fields that differ, and `POST cmdb/system/interface` for a new VLAN. Both are read back. A quarantine at the firewall sends `POST monitor/user/banned/add_users` and `clear_users`. If a port does not end up as asked, the previous settings are restored.

## Limits

- **Not validated on hardware.** Tested against a simulated FortiGate built from Fortinet's API documentation (`test_fortinet.py`). Try the first change on a spare port.
- FortiAPs are read only. FortiSwitches in standalone mode or managed by FortiLAN Cloud are not covered; add those as an SNMP switch.
- Port changes keep ports in aggregates to description and on or off.
- FortiSwitch and FortiAP firmware is not matched against CVEs.

API: `GET` and `POST /devices/{id}/switch-vlans`; ports use the `/devices/{id}/port-config` calls. Code: `fortinet.py`, `FortiFabric`, `FortiApi` and `_PortForti` in `drivers.py`, migration 092.
