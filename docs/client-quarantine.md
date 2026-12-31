# Client quarantine

Open a client in **Network › Clients** and choose **Quarantine**. Stratum isolates that one
device, and puts everything back when you release it. **Security › Quarantine** lists who is
held now and what ended. The same button is on findings in **Suspicious clients** and
**DHCP and ARP**. Only administrators can quarantine and release.

![A client in quarantine](quarantine-profile.png)

Stratum also recommends clients to quarantine, and can act by itself if you allow it: see
[Automatic quarantine](auto-quarantine.md).

## Four ways to hold a client

| Choice | What happens | Where it works |
|---|---|---|
| Shut its switch port | The port goes down. | Wired clients of a switch Stratum can configure, trunk ports after an extra confirmation |
| Move it to a quarantine VLAN | The access VLAN of its switch port changes. The voice VLAN stays, so a phone on the same port keeps working. | Wired clients on an access port of such a switch |
| Block it on the controller | The controller refuses the client's MAC address. | Catalyst 9800, UniFi consoles, FortiGates with FortiSwitches or FortiAPs |
| Block it at the firewall | The firewall bans the client's IP address: what the client sends through it is dropped, and its open connections end. | Any client with a known IPv4 address at a site with a FortiGate, on any make of switch or Wi-Fi |

**A wired client's port is shut** unless you choose another way in the dialog. The phone app and
Stratum acting by itself do the same. A Wi-Fi client has no port, so it is blocked on its
controller, or at the firewall. Shutting a port cuts off everything on it: with a phone or
another device there, Stratum names it and asks first. The quarantine VLAN is for those ports.

The switches are those of **Configure port**: Cisco IOS, IOS XE and NX-OS, Arista EOS, HPE
Aruba CX, Cisco Business and FortiSwitch. Sites with a Stratum Relay work the same way.

**You make the quarantine VLAN,** if you want one. Stratum moves the port into it and nothing else. Create it
on the switches and give it no route to the rest of the network. Each site has one, set in
the dialog or on the Quarantine page.

A client that changes VLAN keeps its old IP address until it asks for a new one. **Restart
the link** takes the port down for about 10 seconds so that it asks at once, in both
directions.

## Block it at the firewall

![Block a client at the firewall](quarantine-firewall.png)

This is for a client on a switch or access point that Stratum cannot configure, or for one that
must lose the internet and the other networks at once. A FortiGate that Stratum sets up when you
add it has this ticked already ([firewall.md](firewall.md#fortigate-set-up-by-stratum)).
Otherwise turn it on once per firewall:

1. Give the FortiGate a REST API token in Stratum (**Devices › the FortiGate › Edit**). Its
   administrator profile needs **Read/Write** on **User & Authentication** and **Read** on
   **Network** (see [fortinet.md](fortinet.md)). FortiOS calls the first one User & Device in
   older releases.
2. Tick **Hold clients in quarantine at this firewall** under **Configure › Access** of the
   firewall. An administrator of the whole organization can do this.
3. **Block clients on controllers and firewalls** has to be on under **Settings › Device
   writes**. A platform administrator can do this.

For somebody who may do both, the quarantine dialog has one button for steps 2 and 3.

What to know:

- **Only traffic through the firewall is blocked.** The client still reaches devices in its own
  network, and services of the firewall itself such as DHCP or DNS. To cut it off completely,
  also move or shut its port: **Hold it another way too**.
- A ban is for an IPv4 address. IPv6 traffic is not blocked.
- Stratum looks every 10 minutes. It moves the ban along when the client gets another address,
  lifts it from an address that another device has now, and sets it again when the firewall lost
  it. A FortiGate forgets its bans when it restarts, unless `banned-ip-persistency` is set under
  `config firewall global`. Between two checks the client can have a gap.
- When the check fails three times in a row, the alert rule for clients that got out says so.
- An [automation](automations.md#block-a-client-at-the-firewall) can do it for clear cases, for a
  limited time. There is none until you make one.
- Bans that the firewall or a person made are left alone, and never lifted by Stratum.
- The switch of a firewall cannot be turned off while it holds clients. Release them first.

## Before anything is sent

![The change to review](quarantine-review.png)

1. Stratum looks up where the client is now and reads its port.
2. You see the exact change, the configuration lines and the warnings.
3. After you choose **Quarantine**, only that change is sent. It is read back, and the old
   settings are restored if the switch did not take it.

Stratum refuses when more than the client is behind the port: an uplink, a port-channel, a
neighbor that is a switch, router or access point, or a client seen only through an uplink.
It also refuses its own managed devices and Stratum Relays. It asks for a confirmation when
other devices share the port, when the port is not an access port, when other clients use
the quarantine VLAN, and when the client signed in through RADIUS, because a VLAN from
RADIUS can win over the one on the port.

## Release

**Release** is one click. Stratum recorded the port's settings, so there is nothing to
review. If something else on the port changed in between, only the quarantine is undone. If
its VLAN or state itself was changed on the switch, Stratum leaves the port alone and says
so: set it with **Configure port**, then choose **Mark as ended**.

A port that was shut comes back up with the settings it had. A client that was put on a
quarantine VLAN goes back to its earlier VLAN, also when it was put there before shutting
the port became the first choice. To shut its port instead, release it and quarantine it again.

A quarantine can also end by itself, after 1 hour to 1 week. When that release fails,
Stratum tries again after 10 minutes, then less often, up to every 6 hours. **Change timer**
sets a new end, counted from now.

On a controller Stratum lifts only the entry it made. A client that was already blocked
there is left alone. UniFi keeps no note of who blocked a client, so there Stratum lifts
the block of a client it blocked itself, whoever set it again since.

## A client that gets out

Stratum checks every minute, and the profile, the page and the alert rule **Client got out
of quarantine or could not be released** say when:

- the client is seen on another port, network or site,
- a blocked client is still connected 20 minutes later,
- its port is back in another VLAN, or up again,
- a new MAC address with the same host name joins the site. This is a hint, not proof.

Stratum does not follow the client by itself. Choose **Quarantine where it is now** to hold
it on the new port too.

## Settings and approvals

- Port quarantines follow **Settings › Device writes › Port changes** (on by default).
- Blocks have their own switch there, **Block clients on controllers and firewalls**, which is
  off until a platform administrator turns it on. A firewall also needs its own permission.
- With [change approvals](approvals.md) on, a second administrator approves the quarantine
  together with its timer. Releasing early, and making the timer shorter, needs another
  approval. The timer itself does not.
  If the client has left the port before the approval, nothing is changed: the request
  ends with that reason, and the quarantine is started again where the client is now.
- Every request, start, release and timer change is in the audit log, with the end of the
  MAC address only.

## What each controller does

- **Catalyst 9800:** adds the client to the exclusion list
  (`wireless exclusionlist <mac> description "Quarantined by Stratum"`). Cisco does not say
  whether a connected client is dropped at once. It is refused when it next connects.
- **FortiGate:** adds a target `stratum-<mac>` under `config user quarantine`. Quarantine must
  be enabled there. Wi-Fi clients are held only on tunnel-mode SSIDs with quarantine on.
- **FortiGate, at the firewall:** adds the IP addresses to the banned list
  (`POST monitor/user/banned/add_users`) in the VDOM the client is in, without an end, and
  reads the list back. Release sends `clear_users` with the same addresses only.
- **UniFi:** sends the command behind the console's own Block button. Ubiquiti's published API
  has no call for it, so a console may refuse the API key. Stratum reads the client back and
  reports a block only when the console confirms it.

## Not covered

- Wi-Fi clients of ArubaOS 8 controllers and Meraki, and any Meraki device: Stratum only
  reads these. Block the client in their own console.
- Virtual machines: disconnect the network adapter on the host, or block it at the firewall.
- A phone or laptop can switch to another private MAC address. A block on a controller
  follows the address. A VLAN or a shut port holds whatever is plugged in.
- Tested with simulated switches and controllers only. Try it on a spare client first.

Code: `quarantine.py`, `quarantine.js`, `drivers.client_block`, `firewall_ban.py`, migrations
`120.sql`, `164.sql` and `199.sql`, `test_quarantine.py`, `test_firewall_ban.py`,
`tests/firewall_quarantine_app.py`.
