# VXLAN fabric

**Network › VXLAN fabric** shows the Nexus switches that carry networks between each other with VXLAN and BGP EVPN, finds what does not fit together, and adds or removes networks and tenants on several switches at once. Everyone who sees a site sees its fabric. Only administrators read again or change something.

![The VXLAN fabric page](vxlan.png)

## What it reads

Every Cisco Nexus that Stratum polls is asked whether it has a tunnel endpoint. Nothing has to be turned on in Stratum. A Nexus without one is asked again once an hour.

| What | Command, over NX-API | How often |
|---|---|---|
| Tunnel endpoint | `show nve interface nve 1` | 5 minutes |
| EVPN neighbors | `show bgp l2vpn evpn summary` | 5 minutes |
| Other tunnel endpoints | `show nve peers` | 5 minutes |
| State of each VNI | `show nve vni` | 5 minutes |
| Networks, tenants, gateways, route targets | `show running-config` | 1 hour, and after a change |

Stratum keeps the values it needs from the configuration and not the text. **Refresh** reads all of it now.

Switches that name each other as tunnel peers or neighbors form one fabric. So do switches of one site with networks and the same AS number or gateway MAC address.

## What it finds

Most faults of a fabric do not show on one switch, so each switch is compared with the others. The one that differs from most gets the finding, which says what to do.

| Finding | Severity |
|---|---|
| nve1, an EVPN neighbor, the tunnel to a switch, or a VNI is down | Critical. A single network is a warning |
| Two switches use the same tunnel address, or a vPC pair has no shared one | Critical |
| Gateway, tenant, ARP suppression, broadcasts or route target of a network differ | Warning |
| The gateway MAC address, or the VNI of a tenant differs | Warning |
| Automatic route targets between two AS numbers without `rewrite-evpn-rt-asn` | Warning |
| One switch of a vPC pair lacks a network or tenant, or has it in another VLAN | Warning |
| Two switches with the same network have no tunnel to each other | Warning |
| A VLAN whose VNI nve1 does not carry, a VNI without a VLAN, a network without a way for broadcasts, a gateway that is off or is not a fabric gateway, a tenant that cannot route | Warning |

Findings are also issues of the switch, so alerts, incidents and the timeline work as for others. A difference between switches becomes an issue after 15 minutes, because a change reaches one switch after the other.

## Add a network or a tenant

A **network** is a VLAN with a VNI, with the same gateway address on every switch that has it. A **tenant** is a VRF with a VNI of its own that keeps its networks apart from those of other tenants.

![Adding a network](vxlan-add-network.png)

1. Choose **Add network** or **Add tenant**. The second switch of a vPC pair is chosen with the first.
2. Read the review. It shows the exact lines, and refuses what would not fit the other switches: another gateway, a VNI or subnet that is taken, or a tenant with another VNI.
3. Each switch gets its own change. Stratum reads the switch again first, lets NX-OS hold an undo, sends the lines, reads them back and saves them to startup if you ticked that. See [how a change is made](switch-config.md#how-a-change-is-made).
4. When one switch refuses, it goes back to what it had, the others keep the change, and **Try again there** repeats it on that switch.

**Add to a switch** beside a network brings it to a switch that lacks it, with the settings the others have. **Remove** takes it from the switches you choose. The VLAN stays.

If changes need a second administrator, each switch waits under [change approvals](approvals.md).

## What it needs

- NX-OS 9.3 or newer for changes. Older releases are only shown.
- Changes to switches turned on for the installation, and a switch account that may configure.
- A fabric that already works: `feature nv overlay`, `nv overlay evpn`, nve1 with `host-reachability protocol bgp`, a loopback, and for gateways `fabric forwarding anycast-gateway-mac`. The review names what is missing.

## Limits

- Stratum does not build a new fabric. The guide under **Tasks** writes the lines for the tunnel endpoint, and you paste them.
- A network cannot be edited. Remove it and add it again.
- Gateways are IPv4. Settings Stratum does not know, such as DHCP relay on a gateway or multisite, are named and left alone. A network that has some can still be removed, and the review lists what goes with it.
- Only Nexus. Fabrics on Arista, Juniper, Dell, Aruba or Catalyst are not read.
- Tested with simulated switches and with the published configuration of a real fabric on NX-OS 9.3(4). Not yet tried on a real Nexus.

## For developers

`drivers.FabricMonitor` reads, `drivers.fabric_parse` turns the configuration into networks and tenants, and `fabric.py` stores, groups, compares and judges. Changes are the topics `networks` and `tenants` of `switch_config.py`. `fabric_state` (migration 198) holds the last reading of each switch. Tests: `test_fabric.py`, `tests/fabric_app.py`.

The commands follow Cisco's Nexus 9000 VXLAN configuration guides for NX-OS 9.3(x) and 10.4(x).
