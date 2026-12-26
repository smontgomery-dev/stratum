# Client quarantine

Open a client in **Network › Clients** and choose **Quarantine**. Stratum isolates that one
device, and puts everything back when you release it. **Security › Quarantine** lists who is
held now and what ended. The same button is on findings in **Suspicious clients** and
**DHCP and ARP**. Only administrators can quarantine and release.

![A client in quarantine](quarantine-profile.png)

Stratum also recommends clients to quarantine, and can act by itself if you allow it: see
[Automatic quarantine](auto-quarantine.md).

## Three ways to hold a client

| Choice | What happens | Where it works |
|---|---|---|
| Move it to a quarantine VLAN | The access VLAN of its switch port changes. The voice VLAN stays, so a phone on the same port keeps working. | Wired clients on an access port of a switch Stratum can configure |
| Shut its switch port | The port goes down. | Wired clients, trunk ports after an extra confirmation |
| Block it on the controller | The controller refuses the client's MAC address. | Catalyst 9800, UniFi consoles, FortiGates with FortiSwitches or FortiAPs |

The switches are those of **Configure port**: Cisco IOS, IOS XE and NX-OS, Arista EOS, HPE
Aruba CX, Cisco Business and FortiSwitch. Sites with a Stratum Sensor work the same way.

**You make the quarantine VLAN.** Stratum moves the port into it and nothing else. Create it
on the switches and give it no route to the rest of the network. Each site has one, set in
the dialog or on the Quarantine page.

A client that changes VLAN keeps its old IP address until it asks for a new one. **Restart
the link** takes the port down for about 10 seconds so that it asks at once, in both
directions.

## Before anything is sent

![The change to review](quarantine-review.png)

1. Stratum looks up where the client is now and reads its port.
2. You see the exact change, the configuration lines and the warnings.
3. After you choose **Quarantine**, only that change is sent. It is read back, and the old
   settings are restored if the switch did not take it.

Stratum refuses when more than the client is behind the port: an uplink, a port-channel, a
neighbor that is a switch, router or access point, or a client seen only through an uplink.
It also refuses its own managed devices and Stratum Sensors. It asks for a confirmation when
other devices share the port, when the port is not an access port, when other clients use
the quarantine VLAN, and when the client signed in through RADIUS, because a VLAN from
RADIUS can win over the one on the port.

## Release

**Release** is one click. Stratum recorded the port's settings, so there is nothing to
review. If something else on the port changed in between, only the quarantine is undone. If
its VLAN or state itself was changed on the switch, Stratum leaves the port alone and says
so: set it with **Configure port**, then choose **Mark as ended**.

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
- Blocks have their own switch there, **Block clients on controllers**, which is off until a
  platform administrator turns it on.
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
- **UniFi:** sends the command behind the console's own Block button. Ubiquiti's published API
  has no call for it, so a console may refuse the API key. Stratum reads the client back and
  reports a block only when the console confirms it.

## Not covered

- Wi-Fi clients of ArubaOS 8 controllers and Meraki, and any Meraki device: Stratum only
  reads these. Block the client in their own console.
- Virtual machines: disconnect the network adapter on the host.
- A phone or laptop can switch to another private MAC address. A block on a controller
  follows the address. A VLAN or a shut port holds whatever is plugged in.
- Tested with simulated switches and controllers only. Try it on a spare client first.

Code: `quarantine.py`, `quarantine.js`, `drivers.client_block`, migration `120.sql`,
`test_quarantine.py`.
