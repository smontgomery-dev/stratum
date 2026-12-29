# Site-to-site VPN with one button

**Network › VPN tunnels › Connect two firewalls**, or **Site-to-site VPN** on a firewall's page. Choose two firewalls, look at what Stratum would add to each, and press **Build the tunnel**. Stratum builds an IPsec tunnel with its routes and rules on both firewalls and then asks them whether it is up.

Not yet tried on a real firewall. It was built from the vendors' documentation and tested against simulated firewalls. Try it on two spare firewalls first.

## What it can do

| Firewall | What Stratum does |
| --- | --- |
| FortiGate, Palo Alto Networks | Builds this end, in any combination of the two |
| Any other make, or a firewall that is not in Stratum | Shows what to enter there: addresses, networks, settings and the key. Stratum builds the other end |

A tunnel cannot be built between two firewalls of other makes.

Stratum does not build on a FortiGate with VDOMs, in policy-based or transparent mode, or run by a FortiManager. Nor on a Palo Alto firewall with several virtual systems, run by Panorama, with the advanced routing engine, or the passive one of a pair. It says so before anything is changed.

## What you need

- An administrator whose access covers both sites.
- **Settings › Device writes** on. Organizations that want a second administrator to approve changes cannot use the button yet.
- Both firewalls added with an admin sign-in or an API key. The key that Stratum makes when it adds a firewall may only read. Stratum then asks once for an administrator's sign-in for that firewall, uses it for this tunnel and does not store it.
- Different networks at the two sites. Stratum stops when they overlap, or when a firewall already has a route to the other site's networks.
- At least one of the two firewalls with an internet address of its own. When a router in front has the address, enter that address under **Change addresses or networks**, and let the router send UDP 500 and 4500 to the firewall.

## What is added

Everything has the name of the tunnel, such as `st-aus-dal-4f1a`. Nothing of yours is changed.

| | FortiGate | Palo Alto |
| --- | --- | --- |
| Tunnel | Phase 1 and phase 2 | Crypto profiles, IKE gateway, IPsec tunnel, a new `tunnel.N` in a zone of its own |
| Routes | One to each network of the other site, and a black hole with distance 254 | The same, with a discard route of metric 250 |
| Rules | Two policies, address objects | Two rules, and one that lets the two firewalls negotiate |

- IKEv2, AES-256 and SHA-256. Diffie-Hellman group 20 between two firewalls that Stratum sets up, 14 with another make. IKE lasts 8 hours, IPsec 1 hour, with perfect forward secrecy.
- The pre-shared key has 40 random characters. Stratum makes it, sends it to both firewalls and deletes it when the tunnel is built. For another make it is shown once.
- The rules allow **all traffic** between the networks you ticked, both ways, logged, without security profiles. Narrow them on the firewalls if the sites should not trust each other fully.
- The rules stand above your other rules, below Stratum's own block lists. They match only traffic of this tunnel.
- The black hole keeps traffic for the other site from leaving to the internet while the tunnel is down.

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
| At the firewalls | `site_vpn_fortigate.py`, `site_vpn_paloalto.py`, shared parts in `site_vpn_side.py`. They ride on `fortigate_setup.run` with `op` `vpn-read`, `vpn-apply`, `vpn-watch`, `vpn-remove` and `vpn-state` |
| Page | `site_vpn.js` (the dialog), `vpn.js` (the list) |
| API | `GET /site-vpn`, `POST /site-vpn/read`, `/plan`, `/site-vpn`, `/{id}/step`, `/{id}/remove`, `/{id}/test` |
| Tests | `test_site_vpn.py`, `tests/site_vpn_app.py` |

Another make needs one more module with `lines(found, task)` and `run(...)`, and an entry in `site_vpn.MAKES`. WatchGuard is missing because its published command reference could not be read as far as the commands for BOVPN virtual interfaces.
