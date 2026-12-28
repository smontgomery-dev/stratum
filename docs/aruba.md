# HPE Aruba Networking switches

Stratum monitors two HPE Aruba switch families, read-only, with the same features as the other switch platforms: enrollment and connection tests, polling, interfaces and the switch face, LLDP neighbors, MAC and ARP observations for discovery, Wired clients and the network diagram, firmware targets, configuration history and compliance, Wizards through Stratum ChangeGuard, and the grant-gated SSH console. Nothing here writes to a switch.

| Profile | Families | API |
|---|---|---|
| `aoscx` HPE Aruba AOS-CX | CX 4100i, 6000, 6100, 6200, 6300, 6400, 8100, 8320, 8325, 8360, 8400, 9300, 10000 | [AOS-CX REST API](https://developer.arubanetworks.com/aoscx/docs/introduction) v10.08 over HTTPS 443 |
| `aoss` HPE Aruba AOS-S (ProVision, ProCurve) | 2530, 2540, 2920, 2930F/M, 3810M, 5400R | [AOS-S REST API](https://arubanetworking.hpe.com/techdocs/AOS-Switch/16.10/Aruba%20REST%20API%20for%20ArubaOS-Switch%2016.10.pdf) v7 over HTTPS 443 |

Instant On 1900/1930/1960 and the older AOS-S 15.x trains aren't supported.

## Switch setup

**AOS-CX.** Enable HTTPS on the VRF that Stratum reaches, for example `https-server vrf mgmt`. Keep the default `https-server rest access-mode read-only`. Use an account in the built-in `operators` group, or a local role that allows read access only. Trust the switch certificate through `DEVICE_CA` and include the management IP in its subject alternative names.

**AOS-S.** Enable `web-management ssl` and `rest-interface`. An operator account reads status, ports, LLDP and MAC tables. The ARP table and configuration backups use the fixed `show arp` and `show running-config` commands through the REST `/cli` resource, which needs a manager account. With an operator account those two stay unavailable and everything else works.

Both families limit concurrent REST sessions (AOS-CX allows six per user). Stratum opens one session per poll, connection test or capture and always logs out, even when a read fails.

## Fixed reads

AOS-CX, all under `/rest/v10.08`:

- `POST /login` with a form body (never the query string) and `POST /logout`.
- Identity: `GET /system?attributes=hostname,platform_name,software_version` and `GET /system/subsystems/chassis,1?attributes=product_info` for the product name and serial number.
- Interfaces: `GET /system/interfaces?depth=2` with name, description, admin and link state, link speed and VLAN mode and tag. Front-panel ports (`1/1/1`, breakouts `1/1/49:1`) and LAGs are kept.
- Discovery tables on 10.08 to 10.16: `GET /system/interfaces/*/lldp_neighbors?depth=2`, `GET /system/vlans/*/macs?depth=2` (dynamic entries only) and `GET /system/vrfs/*/neighbors?depth=2` for ARP. The wildcard form is the one [HPE's community answer](https://airheads.hpe.com/discussion/api-show-lldp-neighbors-cx-1004) confirms.
- Configuration history: `GET /configs/running-config` with `Accept: text/plain`, which returns the CLI text.

AOS-S, all under `/rest/v7`:

- `POST /login-sessions` with `userName` and `password`; the reply's `sessionId` cookie is sent on later requests. `DELETE /login-sessions` logs out.
- Identity: `GET /system/status` (name, serial number, firmware version, product model).
- Interfaces: `GET /ports`, plus `GET /port-statistics` for speed and `GET /vlans-ports` for VLAN membership. Ports `1`, module ports `A1`, stack members `2/A1` and trunks `Trk1` are kept. A port with a tagged VLAN shows as a trunk.
- Discovery tables on 16.08 to 16.11: `GET /lldp/remote-device`, `GET /mac-table` and `POST /cli {"cmd":"show arp"}`. The AOS-S ARP table has no VLAN column, so an IP is matched by MAC only when it's unique.
- Configuration history: `POST /cli {"cmd":"show running-config"}`.

Releases outside those ranges still poll identity and interfaces. Their discovery tables and backups stay unavailable, as on the other platforms.

## Switch face

AOS-CX ports are drawn per member and slot (`1/1/`). The 6100, 6200F, 6300F/M, 8325, 8360 and 2930F faces follow the real panel (uplinks on the left of the 6100 and 2930F, console and label on the right); see [switch-face.md](switch-face.md). The port mix printed in the model name, such as `48G ... 4SFP56` on a 6300M or `48G-PoE+-4SFP+` on a 2930F, or the JL part number, fills in unreported sockets and marks the uplinks as SFP. Other models show only the ports they report.

## Limits

- Field names follow HPE's published schemas and were tested with synthetic replies only. Check each target release in a lab before relying on it.
- VSX pairs and stacks report one identity per member address. Add each member you want to see.
- Guided LLDP enablement, routing tables and the Configure editor stay Cisco-only. Wizards for VLANs, port profiles, LACP and firmware include Aruba switches as rehearsals, like every other platform.
- The console uses SSH with the host key pinned in `DEVICE_KNOWN_HOSTS`, as for other switches.
