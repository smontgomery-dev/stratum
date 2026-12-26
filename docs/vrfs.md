# VRFs

An administrator can see the VRFs of a switch and add one without a CLI. Open a switch and choose **VRFs**, or choose **VRFs** on **Network › Routing**.

![The VRFs of a switch and the form that adds one](vrfs.png)

The dialog reads the VRFs from the switch: name, description, route distinguisher, address families and the interfaces that use them. **Review** shows the exact configuration. **Add VRF** sends it.

## What each platform takes

| Platform | Added by Stratum | Description | Route distinguisher | IPv4 / IPv6 |
|---|---|---|---|---|
| Cisco IOS XE | Yes, RESTCONF `native/vrf/definition` | Yes | Optional | Address families |
| Cisco IOS | Yes, SSH `vrf definition` | Yes | Optional | Address families |
| Cisco NX-OS | Yes, NX-API `vrf context` | Yes | Optional, or `auto` | Always both |
| Arista EOS | Yes, eAPI `vrf instance` | Yes | No: it belongs to `router bgp` | `ip routing vrf`, `ipv6 unicast-routing vrf` |
| HPE Aruba AOS-CX | Yes, REST `system/vrfs` | No | Optional | Always both |
| Juniper Junos | Commands to paste (`instance-type virtual-router`) | Yes | No | Always both |
| Dell OS10 | Commands to paste (`ip vrf`) | No | No | Always both |
| SONiC | Commands to paste (`config vrf add`). The name starts with `Vrf`, up to 15 characters. | No | No | Always both |

ArubaOS-Switch, Cisco Business, UniFi, Meraki, FortiSwitches behind a FortiGate and switches polled over SNMP cannot get a VRF from Stratum.

## How a VRF is added

1. Stratum reads the VRFs again and stops when the name is taken, in any spelling. An existing VRF is never changed. On IOS and IOS XE an older `ip vrf` counts too.
2. It sends the reviewed configuration and reads it back.
3. When the switch did not take all of it, Stratum removes the VRF it just created and says so. EOS holds the change open with a commit timer and undoes it by itself when Stratum cannot confirm.
4. With Save to startup turned on, it saves the configuration (the tick box is on by default).

A new VRF has no interfaces, so adding it interrupts nothing. Requests are sent by whoever polls the switch, the server or the Stratum Sensor, with the login stored for the switch, which needs write access.

VRFs follow **Settings › Device writes › Port changes** and [change approvals](approvals.md): when the organization requires approvals, the VRF waits for a second administrator. The audit log keeps who asked, the name and the outcome.

## Limits

- **Not validated on hardware.** Every platform is tested against simulated switches (`test_vrfs.py`). Try it in a lab first.
- Interfaces are not moved into a VRF here, because the switch removes their IP addresses when that happens. Use Configure or the Remote console. Removing a VRF and route targets are not covered either.
- On NX-OS some releases take a route distinguisher only with `feature bgp` or an EVPN license. The switch refuses it otherwise and nothing stays behind.
- Entry-level models and licenses may not allow VRFs. Stratum then reports that the switch did not accept it.
- Interfaces are not listed on IOS XE 16.9, which does not report them.

API: `GET /devices/{id}/vrfs`, `POST /devices/{id}/vrfs/read`, `POST /devices/{id}/vrfs` (without `approve` it returns the plan; with the plan's digest it queues the change). Code: `vrfs.py`, the VRF section of `drivers.py`, `portconfig.js`. Jobs share `port_jobs` with port changes.
