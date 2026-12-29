# Configure a switch

An administrator can configure a switch without a CLI. Open one switch and choose **Configure**.

![The Configure page of one switch](switch-config.png)

It opens on **Ports**: every port with its state (up, down, turned off by an administrator, or blocked by the switch with the reason), its VLAN and what is connected to it, from the switch's last report. Filter by state or search for a port, a description or a connected device. Open a port to see what is connected, change its [settings](port-config.md), restart it, or turn a blocked port back on. **Change several ports at once** is under the list. The other topics are grouped on the left: **Network** (VLANs, IP interfaces, static routes, VRFs), **Links and protection** (port-channels, spanning tree, access lists) and **More** (routing protocols and the command line).

In a topic, Stratum reads that switch and lists what it has. Choose **Add**, **Change** or **Remove**, fill in the form, and read the review. It says in plain words what will change and shows the exact configuration. **Apply** sends it to this switch only.

## What each platform takes

| | IOS XE | IOS | NX-OS | Arista EOS | AOS-CX |
|---|---|---|---|---|---|
| VLANs | ✓ | ✓ | ✓ | ✓ | ✓ |
| IP interfaces, with DHCP relay | ✓ | ✓ | ✓ | ✓ | ✓ |
| Static routes | ✓ | ✓ | ✓ | ✓ | ✓ |
| Port-channels | ✓ | ✓ | ✓ | ✓ | ✓ |
| Spanning tree | ✓ | ✓ | ✓ | ✓ | — |
| IPv4 access lists | ✓ | ✓ | ✓ | ✓ | — |
| IP routing on or off | ✓ | ✓ | — | ✓ | — |
| VRFs ([vrfs.md](vrfs.md)) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Port mirrors ([intrusion-detection.md](intrusion-detection.md#from-a-switch-with-any-firewall)) | ✓ | ✓ | ✓ | ✓ | ✓ |

| | Junos | Dell OS10 | SONiC | ArubaOS-Switch | Cisco Business 250 / 350 |
|---|---|---|---|---|---|
| VLANs | ✓, always with a name | ✓, the name is its description | ✓, without names | ✓ | ✓ |
| IP interfaces for VLANs | ✓ | ✓ | ✓ | ✓ | ✓ |
| Loopbacks | ✓ | ✓ | ✓ | — | — |
| DHCP relay | — | ✓ | — | ✓ | — |
| VRF of an interface or route | ✓ | ✓ | ✓ | — | — |
| Static routes, one next hop each | ✓ | ✓ | ✓, without distance | ✓ | ✓ |
| Port-channels | ✓, ae0 to ae127 | ✓, numbers 1 to 128 | — | — | — |
| Spanning tree | — | ✓, Rapid PVST+, RSTP or MST | — | — | — |
| IPv4 access lists | — | ✓, without TCP replies and logging | — | — | — |
| IP routing on or off | — | — | — | ✓ | ✓ |
| Port mirrors | ✓ | — | — | ✓ | ✓ |
| The switch can undo a change by itself | ✓ | — | — | — | — |

Port-channels on these five: Junos and Dell OS10 have them, with LACP active, passive or always on; the VLANs of one are changed under **Ports** like those of a port. A port that leaves is shut down first. On Junos, port-channel 4 is `ae4`; Stratum raises the chassis `device-count` when a new one needs room and never lowers it, and a port that joins loses its own unit 0. OS10 cannot undo by itself, so when the switch refuses a line in the middle, Stratum takes back what it can and says what stayed. Cisco Business is left out because no Cisco page that could be read shows how a port leaves a port-channel. SONiC and ArubaOS-Switch are still open.

Spanning tree and access lists on these five: Dell OS10 has both. An OS10 switch runs Rapid PVST+ unless its configuration says otherwise; RSTP and MST have one priority for the switch, and Stratum writes the priority of the mode it turns on. A switch with spanning tree turned off is shown and left alone. An access list on OS10 goes on a VLAN's IP interface, in or out; a list with a rule Stratum has no field for (a remark, a counter, TCP flags) is shown and left alone. Junos (firewall filters), SONiC, ArubaOS-Switch and Cisco Business are still open for both.

The page leaves out what the platform does not take. Settings and interfaces it cannot change are shown and left alone. OSPF, BGP, HSRP, VRRP and DHCP servers are not covered.

Port mirrors are set up from **Security › Intrusion detection** and not on this page. The networks and tenants of a Nexus VXLAN fabric are on **Network › VXLAN fabric** ([vxlan.md](vxlan.md)), and the VLANs and interfaces that belong to them are left alone here.

FortiSwitches behind a FortiGate, UniFi and Meraki do not have this page. Their controller holds these settings for the whole site. The ports of a FortiSwitch can be changed under **Change ports**.

## How a change is made

1. Stratum reads the item again and stops when it is no longer what the review showed.
2. When the change can cut the switch off, the switch first holds an automatic undo. If it cannot hold one, nothing is sent, and the page offers to apply the change without it. OS10, SONiC, ArubaOS-Switch and Cisco Business have no such undo. The review says so and asks for a tick before it goes on.
3. Stratum sends the lines, reads the item back and calls the undo off. When the switch did not take all of it, the item is put back.
4. With **Save to startup** turned on, the configuration is saved. The box is ticked by default.

The interface that Stratum uses to reach the switch keeps its address, its VRF and its state, and cannot be removed.

IOS XE, IOS, AOS-CX, Junos, OS10 and SONiC are configured over SSH, with the login Stratum already has. The first time, the page shows the SSH key of the switch and asks whether to trust it. NX-OS uses NX-API, EOS uses eAPI, and ArubaOS-Switch its REST API. Cisco Business uses the SSH key confirmed when it was added.

On Junos a change is a `commit confirmed` of 3 minutes in a private candidate, so unfinished work of others is not committed with it. On SONiC the login needs `sudo` without a password, which the `admin` account has.

It needs **Settings › Device writes › Port changes**. With [approvals](approvals.md) turned on, a second administrator approves each change first.

## The command line console

**Console** on a switch opens its command line in the browser, for every switch platform that has one. Stratum signs in with the stored login, also on Cisco Business switches that ask for it after SSH has opened. UniFi, Meraki and FortiSwitches behind a FortiGate are managed by their controller and have no console here.

## Tested with

Simulated switches only (`test_switch_config.py`, `test_switch_vendors.py`, `test_port_vendors.py`, `test_console_relay.py`). No real switch has been configured from this page yet. Try each platform on a spare switch first.
