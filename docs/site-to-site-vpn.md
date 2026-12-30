# Site-to-site VPN with one button

**Network › VPN tunnels › Connect two firewalls**, or **Site-to-site VPN** on a firewall's page. Choose two firewalls, look at what Stratum would add to each, and press **Build the tunnel**. Stratum builds an IPsec tunnel with its routes and rules on both firewalls and then asks them whether it is up.

Not yet tried on a real firewall. It was built from the vendors' documentation and tested against simulated firewalls. Try it on two spare firewalls first.

## What it can do

| Firewall | What Stratum does |
| --- | --- |
| FortiGate, Palo Alto Networks | Builds this end, with the key Stratum stores or an administrator's sign-in |
| Cisco ASA, Juniper SRX, MikroTik | Builds this end over SSH, with an administrator's sign-in that you give for the tunnel |
| OPNsense | Builds this end over its API, with an API key and secret that you give for the tunnel |
| Sophos Firewall | Builds this end over its API on port 4444, with an administrator's sign-in that you give for the tunnel |
| Cisco Meraki MX | Adds the tunnel in the Meraki dashboard, with the API key Stratum has, or one with full access that you give for the tunnel. To a firewall of another make only |
| WatchGuard Firebox | Builds this end over SSH on port 4118, with an administrator's sign-in. You name the external interface and type the networks. Stratum can disable this end, not delete it |
| Any other make, or a firewall that is not in Stratum | Shows what to enter there: addresses, networks, settings and the key. Stratum builds the other end |

Every make in the first six rows pairs with every other, except one MX with another. A tunnel cannot be built between two firewalls of the last row. Meraki to Meraki stays with Meraki's own Auto VPN.

Stratum does not build on a FortiGate with VDOMs, in policy-based or transparent mode, or run by a FortiManager. Nor on a Palo Alto firewall with several virtual systems, run by Panorama, with the advanced routing engine, or the passive one of a pair. Nor on an ASA with several security contexts or the standby unit of a pair, an ASA behind a router that translates its address, or RouterOS before 6.44. It says so before anything is changed.

## What you need

- An administrator whose access covers both sites.
- **Settings › Device writes** on. Organizations that want a second administrator to approve changes cannot use the button yet.
- Both firewalls added with an admin sign-in or an API key. The key that Stratum makes when it adds a firewall may only read. Stratum then asks once for an administrator's sign-in for that firewall, uses it for this tunnel and does not store it.
- For a Cisco ASA, a Juniper SRX or a MikroTik: an administrator's sign-in for SSH on port 22, on an ASA also the enable password when it differs. Stratum shows the fingerprint of the firewall's SSH key first and sends the sign-in only after you confirmed it. The sign-in stays in the open window, is used for this tunnel and is not stored. Testing or removing the tunnel later asks for it again.
- Different networks at the two sites. Stratum stops when they overlap, or when a firewall already has a route to the other site's networks.
- At least one of the two firewalls with an internet address of its own. When a router in front has the address, enter that address under **Change addresses or networks**, and let the router send UDP 500 and 4500 to the firewall.

## What is added

Everything has the name of the tunnel, such as `st-aus-dal-4f1a`. Nothing of yours is changed.

| | FortiGate | Palo Alto |
| --- | --- | --- |
| Tunnel | Phase 1 and phase 2 | Crypto profiles, IKE gateway, IPsec tunnel, a new `tunnel.N` in a zone of its own |
| Routes | One to each network of the other site, and a black hole with distance 254 | The same, with a discard route of metric 250 |
| Rules | Two policies, address objects | Two rules, and one that lets the two firewalls negotiate |

| | Cisco ASA | Juniper SRX | MikroTik |
| --- | --- | --- | --- |
| Tunnel | An entry in the crypto map of the internet interface, an IPsec proposal, a tunnel group, an access list | IKE and IPsec proposals, policies, a gateway and a VPN on a new `st0.N` in a zone of its own | Profile, proposal, peer, identity, one policy for each pair of networks |
| Routes | None are needed. A NAT exemption above the other NAT rules | Traffic selectors, or static routes between two firewalls that route everything | None are needed. A NAT bypass above the other NAT rules |
| Rules | None when `sysopt connection permit-vpn` is on, which is the default. Otherwise Stratum says that the access list is yours to change | Two policies, global addresses | Accept rules above the other rules, for the networks and for IKE and ESP from the other firewall |
| Kept for good | `write memory`, which also saves what others left unsaved | `commit confirmed 5`, then a second commit. Without it Junos takes the change back by itself | At once |

- On an ASA an IKEv2 policy and `crypto ikev2 enable`, on an SRX the permission for IKE in the zone of the internet interface, are added when missing and stay when the tunnel is removed. The review says so.
- An ASA and RouterOS match traffic by networks, so a tunnel with one of them has one selector for each pair of networks, at most 32 pairs.
- IKEv2, AES-256 and SHA-256. Diffie-Hellman group 20 between two firewalls that Stratum sets up, 14 with another make. IKE lasts 8 hours, IPsec 1 hour, with perfect forward secrecy.
- The pre-shared key has 40 random characters. Stratum makes it, sends it to both firewalls and deletes it when the tunnel is built. For another make it is shown once.
- The rules allow **all traffic** between the networks you ticked, both ways, logged, without security profiles. Narrow them on the firewalls if the sites should not trust each other fully.
- The rules stand above your other rules, below Stratum's own block lists. They match only traffic of this tunnel.
- The black hole keeps traffic for the other site from leaving to the internet while the tunnel is down.

## OPNsense

- Give an API key and its secret (System › Access › Users), for a user who may change VPN: IPsec and Firewall: Rules and read Interfaces: Overview and the routes. Stratum shows the certificate of the firewall to compare before it sends them.
- Stratum adds a pre-shared key, a connection with its local and remote authentication and one child with policies for each pair of networks, and firewall rules: IKE and ESP from the other firewall on the internet interface, and the other site's networks on IPsec. Everything has the name of the tunnel as its description. Then it applies the rules and reconfigures IPsec.
- IPsec is turned on when it was off, and stays on when the tunnel is removed. The review says so.
- Diffie-Hellman group 14 with an OPNsense at one end, because that is the proposal every release offers.
- Needs OPNsense 23.7 or later, where firewall rules can be made over the API.

## Advanced

**Advanced** is a button under the firewalls in the first step, and beside **Change addresses or networks** in the review. Leave it alone and Stratum chooses everything.

- **Which network reaches which.** Every network of one site is paired with every network of the other. Untick a pair to keep those two apart. Each network needs at least one on the other side. Stratum then builds one selector for each pair that is left, on both firewalls, and the tunnel carries nothing else, whatever the rules allow. A Sophos Firewall and a Meraki MX always offer all their networks, so there the other firewall holds the pairs; Stratum refuses single pairs between two of those.
- **Renew the keys.** The IKE keys after 1 to 24 hours (8 unless you say otherwise), the IPsec keys after 1 to 24 hours (1), and not later than the IKE keys.
- **Key exchange group.** Group 14 or 20. Stratum takes 20 where both firewalls offer it. OPNsense, Sophos and Meraki get 14.
- **Your own pre-shared key.** 20 to 64 letters and digits, nothing else, because the key goes into commands on some makes. Stratum keeps it only until the tunnel is built, like its own.
- **Allowed ports.** Empty means all traffic between the paired networks. List up to 12 ports or ranges, like `tcp/443, udp/5060-5061`, and only those pass, whichever site opens the connection. Nothing else does, not even ping. Stratum holds the ports in the rules it makes on a FortiGate (a custom service), a Palo Alto firewall (service objects), a Sophos Firewall (a service) and a Juniper SRX (an application). One of these at either end is enough, because all traffic of the tunnel passes its rules; the review names the firewall that holds the ports. With two other makes Stratum refuses ports: narrow the rules it made on the firewalls yourself, they have the name of the tunnel.
- **Encryption and integrity.** AES-256 or AES-128, with SHA-256, SHA-384 or SHA-512, the same in both phases and on both firewalls. AES-256 with SHA-256 is what Stratum takes unless you say otherwise, and every make has it. FortiGate, Palo Alto, WatchGuard and Sophos take every choice. OPNsense and MikroTik have no SHA-384. A Meraki MX takes AES-128 but only SHA-256. Cisco ASA and Juniper SRX stay at AES-256 with SHA-256 until their other values are checked against the vendors' references. Stratum says which firewall does not take a choice before anything is built. It offers no DES, 3DES, MD5 or SHA-1, and no AES-GCM yet.
- Always IKEv2. Every make is built with dead peer detection, so a tunnel whose other end is gone is noticed and set up again; its timing is the make's own (30 seconds where Stratum sets it) and cannot be chosen.

**Change it**, on a tunnel that is built, removes the tunnel and opens the same steps again with what it had: firewalls, addresses, networks, pairs, ports, encryption and key lifetimes. The sites cannot reach each other in between, and a firewall that asked for a sign-in asks again. A relay at a site that is older than this release builds with 8 hours and 1 hour until it has updated itself.

## Cisco Meraki MX

- The MX must be in Stratum through its Meraki organization (**Add device › Meraki**). Stratum asks the Meraki dashboard, not the MX itself.
- Reading works with the key Stratum has. Most of these keys may only read, so the dialog asks for an API key of an organization administrator with full access when it comes to the change. It is used for the tunnel and not stored.
- A tunnel to another make is a non-Meraki VPN peer in Meraki, and those are one list for the whole organization that is written at once. Stratum adds its peer at the end, sends every other peer back as it read it, reads the list again, and puts the old list back when another peer came out differently. It writes nothing when Meraki lists the other peers without their keys.
- The peer is for this network only, by a tag with the name of the tunnel that Stratum puts on the network.
- An MX sends every network it has in the VPN through each tunnel, so all of them have to be ticked. A network that is not in the VPN yet is put in, and the review says so. Where site-to-site VPN is off, Stratum turns it on as a hub; with other hubs in the organization, Meraki's Auto VPN connects them too. Both stay when the tunnel is removed.
- Stratum refuses networks of the other site that are in the VPN of the organization already, because Meraki's API does not check that.
- Diffie-Hellman group 14 with an MX at one end. The MX answers on its active uplink.
- Not on a network bound to a configuration template, not on the spare of a pair, and not on an MX that translates its addresses in the VPN.
- **Test** reads from Meraki whether the peer is reachable.

## Sophos Firewall

- Turn the API on first, under Backup & firmware › API, and allow the address Stratum comes from. Then sign in as an administrator in the dialog. Stratum shows the certificate of the firewall to compare before it sends the sign-in.
- Stratum adds an IPsec profile (IKEv2, AES-256, SHA2-256, group 14), an IP host for each network of both sites, a site-to-site IPsec connection, and two firewall rules at the top: this site to the other through the zone VPN, and back. Sophos does not take hyphens in these names, so the tunnel `st-aus-dal-4f1a` is `st_aus_dal_4f1a` there.
- The networks of this site must be behind an interface in a zone other than WAN and VPN.
- Diffie-Hellman group 14 with a Sophos Firewall at one end.
- The API reference does not say how a tunnel that is up reads, so **Test** says for this end only that the connection is there. Look under Site-to-site VPN on the firewall, or at the other end.
- Removing deletes all of it. When something else on the firewall uses one of the IP hosts, Stratum says so and leaves that part.

## WatchGuard

- Fireware's command line reference does not say what its `show` commands print, so Stratum does not read a Firebox. Enter the name of the external interface as the Firebox shows it (`External` on most), its internet address and the networks behind it.
- Stratum adds a phase 2 proposal, a branch office VPN gateway and one tunnel for each pair of networks, and puts the tunnels into the BOVPN-Allow policies.
- The reference has no command that deletes a gateway or a tunnel. When a build fails, and when you remove the tunnel, Stratum disables the gateway, which stops its traffic, and says so. Delete the gateway, the tunnels and the proposal in Fireware Web UI under **VPN › Branch Office VPN**. The review says this before anything is built.
- **Test** cannot ask a Firebox whether the tunnel is up. The list shows it from SNMP after the next poll.
- A Firebox that is fully managed by a WatchGuard Management Server or in WatchGuard Cloud refuses the change.

## When something fails

- Stratum reads the firewalls again before it writes, and stops when they are not as reviewed.
- When a step fails, Stratum takes its changes back on both firewalls and says why.
- When a firewall does not answer any more, the tunnel stays on the list with **Continue**, which takes it back when the firewall answers again.
- On a Palo Alto firewall nothing starts while anybody's changes wait for a commit, and Stratum holds the configuration lock until its own commit is done.
- Closing the window pauses the work. **Continue** in the list goes on with it. If a firewall was being changed at that moment, Stratum takes the tunnel back instead.

If the tunnel is built and does not come up: check that the internet provider or a router in front lets UDP 500 and 4500 through, and look at the VPN events of the firewalls.

## Removing it

**Remove** in the list deletes the tunnel, its routes and its rules on both firewalls. If one of them was removed from Stratum, delete its end there by hand. A firewall refuses to delete something you use elsewhere, for example a policy of yours with the tunnel. Take it out there, then press **Continue**.

## For developers

| | |
| --- | --- |
| Server | `site_vpn.py`: the choice of addresses, the plan, the row in `site_vpns` (migration 197) and the steps |
| At the firewalls | `site_vpn_fortigate.py`, `site_vpn_paloalto.py`, `site_vpn_shells.py` (ASA, SRX and MikroTik, on the sessions of `firewall_makes.py`), `site_vpn_watchguard.py`, `site_vpn_opnsense.py`, `site_vpn_sophos.py`, `site_vpn_meraki.py` (asked from Stratum itself, not through a relay), shared parts in `site_vpn_side.py`. They ride on `fortigate_setup.run` with `op` `vpn-read`, `vpn-apply`, `vpn-watch`, `vpn-remove` and `vpn-state` |
| Page | `site_vpn.js` (the dialog), `vpn.js` (the list) |
| API | `GET /site-vpn`, `POST /site-vpn/read`, `/plan`, `/site-vpn`, `/{id}/step`, `/{id}/remove`, `/{id}/test` |
| Tests | `test_site_vpn.py`, `test_site_vpn_shells.py`, `tests/site_vpn_app.py` |

Another make needs `lines(found, task)`, `run(...)`, `ROUTED` and `SIGN`, an entry in `site_vpn.MAKES` and one in `fortigate_setup.run`.
