# Meraki MS switches without a dashboard (experimental)

Stratum can list a factory-reset Cisco Meraki MS switch that is in no dashboard and has no license, by reading the switch's own **local status page**. This is experimental, read-only and off until a platform administrator turns it on. It is meant for an isolated lab.

It is separate from [Cisco Meraki](meraki.md), which reads a licensed organization through the Dashboard API.

## Before you use it

- **Licence terms are your decision.** The firmware on the switch is Cisco software under Cisco's End User License Agreement, which covers use on second-hand equipment and use after a licence ends. Keeping the switches out of production does not by itself answer that. Read the terms for your switches, or ask Cisco, before turning this on.
- Stratum uses only what the switch openly offers: the local status page Cisco documents, with the login Cisco documents. It does not open the switch, change or replace its firmware, use the serial console, or get around a login or a licence check, and this guide will not describe doing so.
- Keep the switches off the internet if they should stay as they are. A switch that reaches the Meraki cloud takes whatever the cloud holds for it.

## What a switch offers on its own

| | Classic MS (MS120, MS125, MS210, MS220, MS225, MS250, MS320, MS350, MS410, MS425 …) | MS390 and Catalyst in Meraki mode (C9300-M …) |
|---|---|---|
| Local status page | `http://<switch>` (also `switch.meraki.com`; `1.1.1.100` with no DHCP server) | `198.18.0.1` on CS 16 and later, on the management port |
| Login | `admin` and the serial number on MS 17 and later; before that the serial number as the user and no password. HTTP digest | `admin` and the serial number. Nothing is shown before login |
| Shown | Connection to the cloud, the switch's address, port status | The same, with bytes in and out per port |
| Can be changed there | Address, VLAN and DNS of the switch; per port: on or off, native VLAN, link negotiation | The same, plus allowed VLANs |
| Command line, console, SSH | None | None for the owner. The console only reports migration progress |
| SNMP, syslog | Only after a dashboard turns them on, so not on a reset switch | The same |
| LLDP and CDP | Sent, so neighbouring switches in Stratum list the MS on their ports | The same |

Sources: Cisco's [local status page overview](https://documentation.meraki.com/General_Administration/Tools_and_Troubleshooting/Using_the_Cisco_Meraki_Device_Local_Status_Page), [MS switches](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Troubleshooting_and_Support/Troubleshooting/Using_the_Cisco_Meraki_Device_Local_Status_Page/Cisco_Meraki_Local_Status_Page:_MS_Switches), [Catalyst IOS XE switches](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Troubleshooting_and_Support/Troubleshooting/Using_the_Cisco_Meraki_Device_Local_Status_Page/Cisco_Meraki_Local_Status_Page:_Catalyst_IOS_XE_Switches) and [device reporting](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Operate_and_Maintain/Monitoring_and_Reporting/Meraki_Device_Reporting_-_Syslog,_SNMP,_and_API), read in December 2026.

What cannot be done locally, on any model: create access ports or per-port allowed VLANs (classic MS), PoE control, spanning tree settings, link aggregation, stacking, routing, ACLs, 802.1X, port mirroring, firmware updates, SNMP or syslog. Those exist only in the configuration the Meraki cloud sends. A reset switch that never hears from the cloud runs its defaults: every port a trunk on native VLAN 1.

## Turn it on and add a switch

1. A platform administrator turns on **Settings › Device writes › Meraki switches without a dashboard (experimental)**. ChangeGuard does not turn it on.
2. Give the switch an address inside the site's management networks (a DHCP lease, or a static address set on its local status page).
3. **Add device › Switch › Cisco Meraki › Meraki MS without a dashboard**. Enter the address and the local status page login.

## What Stratum reads

One request per poll: `GET http://<address>/index.json`, the document the page itself loads. It is sent without a login first, and repeated with digest authentication only when the switch answers 401. Nothing is written, no other path is requested and redirects are not followed. The page is plain HTTP on classic MS, so the read is not encrypted.

Cisco does not document the fields of that document. A public example confirms `config.node_name`, `client.port` and `client.vlan`. The driver (`drivers.MerakiLocal`) looks for the name there and tries a short list of candidate names for model, serial number, firmware, uptime and the port table. What it does not find shows as unavailable, and a poll with no port table is **partial** with the reason "The local status page did not list the ports". Neighbours, learned MAC addresses, traffic rates, PoE, backups, wizards and port changes are not available.

## Tell us what your firmware offers

Run this on a computer that reaches the switch, from a Stratum checkout:

```sh
python meraki_local.py 192.0.2.50
python meraki_local.py 192.0.2.50 --user admin --password <serial number>
```

It makes the same single read and prints the names and types of the fields, never their values, so the output has no serial number, address or client name and is safe to share. With that list the candidate names can be replaced by the real ones for your firmware.

## Not built, and why

- **Port changes** (on or off, native VLAN, link negotiation). The page offers them, but the requests behind its form are not documented. They can be added to Configure port, with the usual read first, review, read back and restore, once a capture from a real switch shows them.
- **MS390 and Catalyst in Meraki mode.** Their page sits on the management port and shows nothing before login; untested. A Catalyst 9300 that was moved to Meraki management can go back to IOS XE through Cisco (Meraki support, and for -M models a licence purchase), after which Stratum manages it as a Catalyst. Cisco documents no such path for the MS390.
- **Replacement firmware.** Community firmware exists for a few older models. It means opening the switch and replacing Cisco's software, which is outside what Stratum does.
