# Quarantine network

A client in quarantine reaches the internet and none of your networks, and you can still
reach it for remote support. Stratum sets that network up for you: one VLAN per site, on the firewall and on the
switches.

## One question

**Security › Quarantine › Quarantine network › Set up**, or **Set up** at the end of
**Add firewall**. Stratum reads the firewall and asks: *Set up the quarantine network?*
**Set up** adds it. Then it asks once more to carry the VLAN to your switches.

Stratum chooses the VLAN, the network and the interface. It asks only for what it cannot
know: the interface that leads to your switches when there is more than one candidate, the
interface number on a Firebox, and an administrator sign-in when its own may not change the
firewall. **Details** shows every line it adds and lets you choose otherwise.

## What Stratum adds

Everything is named `stratum-quarantine-…` and carries the note "Created by Stratum. Do not
change." Nothing that is on the firewall is changed.

| Part | Value |
|---|---|
| VLAN | `stratum-quarantine-vlan`, an unusual number from 601 to 873 that nothing at the site uses (873 first) |
| Network | a /26 from 172.16.200.0 to 172.16.249.192 that no site of yours uses. The firewall is .1 |
| DHCP | .10 to .62, for 8 hours |
| In | RDP, SSH, VNC and ping from the networks of the site (Site settings, or else the networks behind the firewall) |
| Out | the whole internet. DNS to the servers the firewall gives out |
| Private networks | blocked and logged: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 and 100.64.0.0/10, so also your other VLANs, VPN tunnels and the firewall's own management |
| From the internet in | nothing is opened |

FortiGate: interface `stratum-quar` with the alias `stratum-quarantine-vlan` (FortiOS allows
15 characters), no administrative access. Firebox: VLAN and policies with the full names.

## What keeps the network online

- The review writes nothing. What you approve is what is sent; a firewall that changed since
  the review is not touched.
- Stratum only adds. It never changes an interface, a policy or a port that exists.
- If a step fails, or the firewall stops answering, Stratum removes its parts by name and
  checks that none is left. If it cannot reach the firewall any more, the page says
  **Interrupted** and offers **Take it back**.
- It refuses before writing anything on a FortiGate with VDOMs, under FortiManager, in
  transparent or policy-based mode, or with an HA cluster out of sync; on the internet
  interface, FortiLink, or an interface that is down; on a Firebox port that has a network
  (the port must already be of the type VLAN); and on a VLAN number or network that is taken.
- Switches go one at a time. Stratum creates the VLAN, then reads each link to another switch
  or the firewall. A trunk that carries every VLAN is left alone. Otherwise the VLAN is added
  to the list the trunk has, and only on switches that put the old list back by themselves if
  Stratum loses contact (Cisco IOS, IOS XE, NX-OS, Arista EOS). Port-channels, access ports
  and other makes get **By hand** with the lines to enter. After a failure nothing else is
  changed.
- An upgrade changes no device. Nothing happens until an administrator answers the question.

## When you quarantine

**Move to the quarantine VLAN** is offered first on a switch that has the VLAN. On a switch
that does not have it yet Stratum says so and offers **Shut the port** instead.

## Check and Remove

**Check** reads the firewall and tells you when somebody changed or deleted one of Stratum's
parts; the VLAN is then not offered until it is put right. **Remove** takes away only what
Stratum added, and not while a client is held in the VLAN. The switches keep the VLAN.

## Limits

- FortiGate and WatchGuard Firebox. Other firewalls: make the VLAN by hand and enter its
  number under Quarantine VLAN.
- A quarantined client keeps its internet access, so ScreenConnect and other remote tools
  work, and so does whatever else is on it. To cut a client off completely, choose **Shut the
  port**.
- Two clients in quarantine are in the same VLAN and can reach each other through the
  switches. Stratum does not isolate ports from each other.
- On a Firebox the order of policies is the Firebox's own (auto-order). Stratum's block of
  private networks is more specific than its internet policy and is placed first; with manual
  order, check that it is above.
- Stratum does not check the firewall by itself on a schedule. Use **Check**.
- Wi-Fi networks and FortiSwitches on FortiLink are not set up.
- Tested against simulated firewalls and switches only (`quarantine_lab.py`). The Firebox
  commands follow the Fireware CLI reference 12.12; what `show` prints on a real Firebox was
  not seen.

## For developers

| Part | Where |
|---|---|
| Server | `quarantine_network.py`: the choice of VLAN and network, the plan, the row in `quarantine_networks` (migration 199), the switch steps, `ready()` for `quarantine.py` |
| At the firewalls | `quarantine_network_fortigate.py`, `quarantine_network_watchguard.py`, shared parts in `quarantine_network_side.py`. They ride on `fortigate_setup.run` with `op` `qnet-read`, `qnet-apply`, `qnet-state` and `qnet-remove`, on the server or a Stratum Relay |
| At the switches | jobs of `switch_config.py` (the VLAN) and `port_config.py` (the links, with `undo` `must`) |
| Page | `quarantine_network.js` (the dialog and the panel on Security › Quarantine), a row in `add_firewall.js`, a step in `setup_guide.js` |
| API | `GET /quarantine-network?site=`, `POST /quarantine-network/plan`, `/quarantine-network`, `/check`, `/remove`, `/switches` |
| Tests | `test_quarantine_network.py` with the simulated firewalls of `quarantine_lab.py`, `tests/quarantine_network_app.py` in Chromium |
