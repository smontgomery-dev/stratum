# Switches over SNMP

Stratum reads most switches through their vendor API (NX-API, RESTCONF, eAPI, the Junos, OS10 and Aruba REST APIs). For a switch whose API is off, too old, or from a vendor Stratum has no driver for, **Add device → Switch** offers SNMP as well: under Cisco, Arista, Dell, HPE Aruba and Juniper there is an SNMP entry next to the API one, and **Other → Any switch** covers every other vendor. All of them use the `snmp` platform.

Stratum only reads. The poller sends SNMP GET and GETBULK and nothing else (the same read-only manager the firewall pages use, `drivers.Query`).

## What is read

| Data | MIB and objects |
|---|---|
| Name, uptime, description | SNMPv2-MIB `sysName`, `sysUpTime`, `sysDescr` |
| Model, serial, software | ENTITY-MIB `entPhysicalModelName`, `entPhysicalSerialNum`, `entPhysicalSoftwareRev` of the first chassis (`entPhysicalClass` 3). The release falls back to the version in `sysDescr` |
| Ports, state, speed, description, traffic | IF-MIB `ifType` (Ethernet and port channels only), `ifName`, `ifOperStatus`, `ifAdminStatus`, `ifHighSpeed`, `ifAlias`, `ifHCInOctets`/`ifHCOutOctets` read twice 2 s apart |
| Access VLAN and trunks | Q-BRIDGE-MIB `dot1qPvid`, `dot1qVlanStaticEgressPorts`/`UntaggedPorts` (a port tagged in any VLAN is a trunk), BRIDGE-MIB `dot1dBasePortIfIndex`. Catalyst: CISCO-VTP-MIB `vlanTrunkPortDynamicStatus` and CISCO-VLAN-MEMBERSHIP-MIB `vmVlan` |
| Learned MACs | Q-BRIDGE-MIB `dot1qTpFdbPort` with status learned, VLAN from `dot1qVlanFdbId` |
| Neighbors | LLDP-MIB remote table (name, port, system description, capabilities, IPv4 management address) |

A table the switch does not offer reads as unavailable, never as empty. Catalyst switches keep MAC tables per VLAN context, so learned MACs are usually unavailable there. CDP is not read.

Cisco Business: the 220 series is read this way (**Cisco → Cisco Business CBS220**); the 250 and 350 series have their own [SSH platform](cisco-business.md), and SNMP is an alternative that adds traffic rates.

## What it does not do

Backups, ACLs, routing tables, Test connection, port security and ChangeGuard need the vendor API, so an SNMP switch has only **Inventory and port polling** and **LLDP / CDP neighbors and MAC tables** in the [capability matrix](drivers.md). The wizards still plan for it (the site-wide VLAN includes it), but give no lines to apply. Prefer the vendor platform when the switch has one.

## Switch setup

Create a read-only SNMPv3 user with authentication and AES-128 privacy, and allow SNMP queries from the site connector (or from the Stratum server at a site without one). The easiest way is **Wizards → Switch setup** with **SNMPv3 read-only**: it gives the exact lines for Cisco IOS, IOS XE, NX-OS, EOS, Junos, OS10 and AOS-CX, creating user `stratum` with SHA and AES-128, and the same user then serves both traps and polling. In **Add device**, choose **SHA-1** as the authentication protocol for that user, and enter its two passwords.

SNMPv2c is available in the wizard for switches that have nothing else; the community crosses the network in plain text.

Credentials are stored like every other device login: the username `stratum` (plus `;auth=sha` and so on when not SHA-256, `;port=n` for a port other than 161) and the two passwords on two lines, encrypted at rest. **Edit** on the device page changes them.

## Remote sites

Connectors poll SNMP switches with the `drivers.py` they take from each release, so no reinstall is needed. A connector that reports "too old to poll switches over SNMP" predates the SNMP client and needs reinstalling from Sites.
