# Proxmox VE hosts

**Infrastructure › Virtual hosts** shows what is inside each Proxmox VE node at the chosen site: its bridges and SDN zones, the VLANs and guests on them, the physical adapters they leave by, and the traffic of every guest adapter. It is the same page as for [VMware ESXi](esxi.md). A node is added like any other device and polled on the normal schedule by the Stratum Sensor or the central worker.

Stratum only reads. The driver (`drivers.ProxmoxHost`) sends a fixed list of GET requests, all of which the built-in **PVEAuditor** role allows. It cannot change the node, a bridge or a guest.

## Adding a node

1. In Proxmox VE, open **Datacenter › Permissions › Users** and add a user for Stratum, such as `stratum@pve`. It needs no password that anyone uses.
2. Open **API Tokens** and add a token for that user, such as `monitor`. Copy the secret: Proxmox VE shows it once.
3. Open **Permissions › Add** and give the role **PVEAuditor** on the path `/` with **Propagate** on, to the user and, when **Privilege Separation** is on for the token, to the token as well.
4. Make sure the Stratum Sensor (or the central worker) reaches the node's management address on TCP 8006.
5. In Stratum: **Add device → Virtualization host → Proxmox**, or **Add host** on the page. Enter the node's own address, the full token ID (`stratum@pve!monitor`) and the secret. Run **Test connection**: a self-signed certificate is shown with its fingerprint, and you accept it once.

The same on the node's shell:

```sh
pveum user add stratum@pve
pveum user token add stratum@pve monitor --privsep 0
pveum acl modify / --users stratum@pve --roles PVEAuditor
```

In a cluster, add every node by its own address. The same token works for all of them, and each poll reads only the node that owns the address.

## What the page shows

- **Virtual switches**: one card per Linux bridge, Open vSwitch bridge and SDN zone. Guests are grouped by VLAN: *Untagged*, *VLAN 20*, or *Trunk 10,20* for an adapter with trunks. A bridge on a VLAN interface such as `eno1.50` counts as VLAN 50. Uplinks are the physical adapters behind the bridge, also through a bond, whose mode is shown. The node's own addresses are listed on the VLAN they belong to.
- **SDN**: a card per zone on this node, with its VNets. VLAN and QinQ zones show the uplinks of their bridge. VXLAN and EVPN zones have none, because they leave in a tunnel from the node's own address; their VNets show the VNI.
- **Virtual machines**: virtual machines and containers together, with networks, addresses, traffic, processor and memory. Containers say so under their name. Templates are left out.
- **One machine**: a chart per adapter over 1 hour, 24 hours, 7, 30 or 90 days or a year.

Addresses of a virtual machine need the QEMU guest agent, enabled in the machine's options and running in the guest. Containers need nothing.

## Where traffic comes from

Proxmox VE counts the bytes of each guest adapter. Stratum reads the counters at each poll and stores the average since the previous one, so a new host shows traffic from its second poll. A guest that restarts begins at zero: that interval is left empty rather than guessed.

## Issues

An uplink of a bridge that is turned off opens the same **link down** issue as a switch port and closes when it returns. A pulled cable does not: the API only says whether an adapter is turned on, not whether it has a link. The switch port at the other end shows it.

## Data

Migration 094 adds `proxmox` to `device_platforms`. Reports and traffic use the tables, the result contract (`remote_results.Esxi`) and the endpoints of [ESXi](esxi.md#data). The driver sends `counters`; `virtual.settle` turns them into rates. A Stratum Sensor needs a release that contains `ProxmoxHost`; it updates itself.

## Limits

- Not run against a real node yet. It was written from the published Proxmox VE 9 source and tested with simulated answers.
- The API does not report traffic, speed or cable state of physical adapters, or the server's model and serial number.
- Before Proxmox VE 9 the PVEAuditor role may not ask the guest agent, so virtual machines show no addresses there. Do not give the token more rights for it.
- On a VLAN aware bridge, an adapter without a VLAN tag is shown as *Untagged*. Proxmox VE also passes tagged VLANs to it.
- The API port is always 8006.
- Storage, high availability, backups and migration history are not read. A guest that moves to another node starts a new chart there.
