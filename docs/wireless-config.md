# Configure the Wi-Fi of a Catalyst 9800

An administrator can change the Wi-Fi networks, tags, profiles and access points of a Cisco Catalyst 9800 controller from Stratum. Stratum only reads a controller until this is allowed, for that one controller.

![The networks of a simulated controller](wireless-config.png)

## Turn it on

1. Open the controller on **Devices** and choose **Configure**. Everything can be looked at right away.
2. Under **Access**, tick **Let administrators change networks, tags and access points**. Only an administrator of the whole organization can change this, and the audit log has it.
3. **Settings › Device writes › Port changes** has to be on too, and the login stored for the controller needs privilege 15.

Moving the controller to another site, or replacing it, turns it off again.

## What can be changed

| | Settings |
|---|---|
| Networks | Wi-Fi name, on or off, security, password or authentication list, hidden name, keeping devices apart |
| Policy profiles | VLAN, how long devices stay signed in, on or off |
| Policy tags | The networks an access point broadcasts, each with its policy profile |
| Site tags | AP join profile, local or remote site, flex profile |
| RF tags | The RF profile of each band |
| RF profiles | Lowest and highest power, channel width, on or off |
| Access points | Name, location, tags, on or off, each radio's channel and power, restart |

Security is open, encrypted without a password (OWE), a password with WPA2, WPA3 or both, or a sign-in with WPA2, WPA3 or both. A network with anything else, such as several passwords, keeps its security; its other settings can be changed.

**Configure** on an access point's own panel opens the list on that access point.

A new network is on the air once a policy tag has it. Networks with numbers 1 to 16 are on the air at once on every access point with the default policy tag, so Stratum gives a new network a number from 17 unless you choose one.

## How a change is made

![The review of a change, with who loses Wi-Fi](wireless-config-review.png)

1. The review shows what changes, how many devices lose Wi-Fi as counted at the last poll, and the exact requests. A change that interrupts Wi-Fi asks for a tick.
2. Stratum reads the item again and stops when it is no longer what the review showed.
3. It sends the change and reads it back. When the controller did not take all of it, the old settings are put back.
4. With **Save to startup** turned on, the configuration is saved. The box is ticked by default.

With [approvals](approvals.md) turned on, a second administrator approves each change first.

| Change | What it interrupts |
|---|---|
| A network or policy profile that is on | It goes off for a few seconds, because the controller takes most changes only then |
| The networks of a policy tag | Its access points may restart their Wi-Fi for a few seconds |
| The tags of an access point | It leaves the controller and is back after about a minute |
| A restart of an access point | It is back after about 5 minutes |

A Wi-Fi password is never shown again. It is not in the review, the approval, the audit log or the plan. It is encrypted while a change waits, and deleted from the job afterwards.

Removing something that is still in use is refused, with what uses it. The default tags and profiles cannot be removed.

## Limits

- **Tried on a simulated controller only**, not yet on a real one. Try it on a lab controller first. Start with the location of one access point, then a network that no policy tag has.
- IOS XE 17.3 and later, over RESTCONF. RF profiles for 6 GHz and the 6 GHz radios of an access point depend on the release; the page leaves out or explains what the controller cannot take.
- Radios that can change their band are shown and left alone. The channel width of one access point follows its RF profile.
- The bands and the sign-in page of a network are shown, not changed. So are AAA servers, flex profiles, AP join profiles, mobility, guest anchors and software.
- The controller cannot undo a change by itself. A change to a network that Stratum itself needs to reach the controller is not recognised.
- When Catalyst Center manages the controller, it can overwrite what was changed here.

## For developers

`wireless_config.py` plans, reviews and queues (`port_jobs`, port `(Wi-Fi)`), and holds the switch (migration 138, `wifi_access`). `drivers.wifi_job` runs at whoever polls the controller. The page is `wirelesssetup.js`. Tests: `test_wireless_config.py`, and `tests/wireless_config.cjs` in Chrome.
