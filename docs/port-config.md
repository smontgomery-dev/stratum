# Configure a switch port

An administrator can configure a switch port from the console without a CLI. Open a switch, choose **Configure** and open a port under **Ports**. A port selected on the switch page opens the same view with **Configure port**, and so does **Configure** on **Network › Interfaces**. The port view also says whether the port is up, down, turned off or blocked, what is connected to it, and can restart it.

![Configure port: edit, see what changes, apply](port-config.png)

## What you can set

| Setting | Cisco IOS XE | Cisco IOS | Cisco NX-OS | Arista EOS | HPE Aruba CX | FortiSwitch (through its FortiGate) |
|---|---|---|---|---|---|---|
| Description, enable or shut down | Yes | Yes | Yes | Yes | Yes | Yes |
| Mode: access or trunk | Yes | Yes | Yes | Yes | Yes | Yes |
| Access VLAN | Yes | Yes | Yes | Yes | Yes | Yes |
| Native VLAN and allowed VLANs | Yes | Yes | Yes | Yes | Yes | Yes |
| Voice VLAN | Yes | Yes | No | No | No | No |
| Edge port (PortFast), BPDU guard | Yes | Yes | Yes | Yes | No | Yes |
| Speed and duplex | Yes | Yes | Yes | No | No | Yes |
| PoE on or off | Yes | Yes | No | No | No | Yes |
| Broadcast storm control | Yes | Yes | Yes | Yes | No | No |
| MTU, 1280 to 9216 bytes | Yes | No | Yes | No | No | No |

**Cisco Business 250 and 350** offer description, enable or shut down, access or trunk, access, native and allowed VLANs, edge port, BPDU guard, PoE and broadcast storm control (whole percentages). Voice VLAN, speed and duplex work differently on them and stay in their own web page or CLI. See [Cisco Business switches](cisco-business.md).

Physical ports and port-channels are supported. A port that belongs to a port-channel only offers its description and enable or shut down, because the rest comes from the port-channel. Routed ports keep their description, state and link settings; for routed ports, SVIs and VXLAN the dialog links to the existing plan editor. Meraki and SNMP-polled switches are not supported yet, and the dialog says so.

**UniFi** switches are changed through their controller, never over SSH: description, enable or shut down, access or trunk, VLANs, speed and duplex, PoE and storm control (whole percentages). An administrator allows it once for each console. See [Changing UniFi from Stratum](unifi.md#changing-unifi-from-stratum).

**Juniper Junos, Dell OS10 and ArubaOS-Switch** offer description, enable or shut down, access or trunk, and the access, native and allowed VLANs. Junos, OS10 and SONiC also take the MTU. OS10 and ArubaOS-Switch also take edge port and BPDU guard, which is on or off for one port there, without a switch default. **SONiC** offers the same without a description, and access or trunk only from release 202311, which has `config switchport mode`; on an older release only enable and shut down are offered. These four keep the VLANs of a trunk as a list, so the allowed VLANs are typed out (Junos also takes all), up to 128 of them outside OS10. A Junos port that takes its settings from a group or an interface range, or names a VLAN the switch does not define, keeps its VLANs and only offers description and state.

## Several ports at once

On **Network › Interfaces**, tick the ports you want, or open a switch and choose **Change ports** to start with its ports. Shift-click a second tick box to take every port between the two, the way `interface range` does. **Select all** takes every port that matches the current switch, search and filter, on all pages of the list. The selection survives sorting, filtering and paging and can span switches. VLAN interfaces, loopbacks and tunnels have no tick box.

![Ports selected on the Interfaces page](port-config-select.png)

**Configure selected** opens one form where every field starts as *Leave as is*. Only what you set is changed; each port keeps the rest of its settings.

- **On or off, access or trunk, VLAN and PoE** are on the form itself. Voice VLAN (a number or `off`), edge port, BPDU guard, speed, duplex and storm control are under **More settings**.
- **Review** checks each port and lists what changes on it, with the commands for each switch. Nothing is sent before **Apply to N ports**.
- On the **Configure** page of one switch, tick ports in the table (Shift-click takes a range, Ctrl-click on the switch face adds a port) and choose **Edit**. It is the same form.
- **Add VLANs to trunks** and **Remove VLANs from trunks** change the allowed list each trunk has now, so trunks with different lists keep their differences. Access ports in the selection are skipped.

**Apply** then reads every selected port from its switch, shows what will change on each, and applies the ports one after another per switch (several switches run side by side). Stratum asks once more before it sends anything when some of the ports are trunks or uplinks, or when a VLAN was not seen on a switch.

Each port gets its own line with the result: *Done*, *Already set*, a setting the port does not have (PoE on a fibre uplink, for example), or the reason it was not changed. A port that fails keeps its previous settings and stays selected so you can try it again; the others are not held back. Every port is still its own audited change with its own read-back, exactly as when you configure it alone. Keep the window open until it is finished: closing it stops before the next port.

**Undo** puts back what each port had before. It is offered until you close the window. A setting that somebody changed again in the meantime is left alone, and settings Stratum cannot write (a custom PoE limit, for example) are named.

With save to startup turned on, the configuration is saved once per switch, after its last port. If that last port fails, Stratum says that the switch was not saved.

### With change approvals

When the organization [requires approvals](approvals.md), the ports are read and checked the same way and then sent as **one request** with one reason. The approver sees what changes, on how many ports and switches, each port with its value before and after, and the configuration lines, and approves or rejects all of them at once. After the approval Stratum sends the ports by itself, in order, one at a time per switch; the window can be closed. One request holds up to 200 ports; a larger selection becomes several requests.

## How a change is applied

A change takes the same three steps on every switch, whatever its make.

1. **Settings.** The form opens with the port's current settings, read from the switch: name, port status, type, VLAN, voice VLAN, native VLAN, allowed VLANs, then the link (speed, duplex, PoE, MTU) and protection (edge port, BPDU guard, storm control). The form is the same on every switch. A setting that the switch's software has no command for in Stratum stays in its place, greyed out, with the reason below it. A box above the buttons lists each setting that will change, from and to.
2. **Review.** What changes in plain words, what loses its connection, and **Commands**: the exact lines for this switch's software, with **Copy**. The commands are the only part that differs between makes. A UniFi switch or a FortiSwitch has no command lines, and the box says that the change goes through its controller.
3. **Apply.** Stratum sends it, and the form comes back with the settings the switch now has.

A change that can cut off a trunk, a port-channel or a port with a neighbouring switch or access point shows a warning in the review and asks for a tick before **Apply**.

![A trunk change asks once more](port-config-review.png)

Behind Apply, Stratum:

1. Reads the port again and stops if someone changed it in the meantime.
2. Has the switch hold the previous settings, so that it puts them back by itself if the change cuts Stratum off. See [Safe undo](safe-undo.md) for the switches that can.
3. Sends only the settings that differ.
4. Reads the port back over a new connection and calls the undo off. If the switch did not end up with what was asked, it puts the previous settings back and says so.
5. Saves to startup, when Save to startup is turned on (the tick box in the review, ticked by default).

The read and the apply run at once, not on the switch's poll: the worker picks them up within half a second, or, at a site with a Stratum Relay, the server's relay to that site (about 1.5 seconds). Opening a port and applying a change each take a second or two plus the switch's own response time. A confirmed change shows in the inventory immediately and the switch is polled straight after. A Stratum Relay too old to know port jobs still gets them on a poll after 20 seconds. They are sent by whoever polls the switch (the server, or the Stratum Relay at a Stratum Relay site) and use the login stored for the switch, which needs write access (privilege 15, network-admin, or the AOS-CX administrators group with `https-server rest access-mode read-write`). A read-only login can still open the form; the apply reports that the switch refused.

## Turning it off

Port changes are **on by default**. A platform administrator can turn them off, and back on, in **Settings › Device writes › Port changes**. While they are off the dialog explains why and shows a **Turn on port changes** button to platform administrators. Only administrators (organization or site) can change a port. Every request and outcome is in the audit log with the setting names, never the values.

## How each platform is changed

| Platform | Read | Change | Undo |
|---|---|---|---|
| IOS XE | RESTCONF GET of `Cisco-IOS-XE-native:native/interface/<type>=<name>` | PUT of the same entry with only the changed leaves replaced; the switch validates the whole entry first | PUT of the original entry |
| NX-OS | NX-API `show running-config interface <port> all` | NX-API `cli_conf` | The reverse lines |
| EOS | eAPI `show running-config interfaces <port>` | A configuration session committed with `commit timer 00:03:00`, confirmed after the read-back | `abort`; EOS also rolls back by itself if Stratum never confirms |
| IOS | SSH with the pinned host key, `show running-config interface <port>` | `configure terminal` in the same session | The reverse lines |
| Cisco Business 250/350 | SSH with the confirmed key, `show running-config interface <port>` | `configure terminal` in the same session | The reverse lines |
| FortiSwitch | FortiOS REST GET of the managed switch on its FortiGate | PUT of the port with only the changed fields; VLANs are checked to exist first | PUT of the original fields |
| UniFi | Controller API `stat/device` of the switch | PUT of the switch's `port_overrides` on the controller with only that port changed | PUT of the original entry |
| AOS-CX | REST v10.08 GET `/system/interfaces/<port>?selector=writable` | PUT of the same entry; VLANs are checked to exist first | PUT of the original entry |
| Junos | SSH with the confirmed key, `show configuration \| display set` | `set` and `delete` of `interface-mode`, `vlan members`, `native-vlan-id`, `description` and `disable`, committed with `commit confirmed 3` | Junos rolls back by itself unless Stratum confirms |
| Dell OS10 | SSH, `show running-configuration` | `switchport mode`, `switchport access vlan`, `switchport trunk allowed vlan`, `spanning-tree port type edge`, `spanning-tree bpduguard enable` or `disable`, `description`, `shutdown` in the interface | The reverse lines |
| SONiC | SSH, `show runningconfiguration all` | `config switchport mode`, `config vlan member add` and `del`, `config interface startup` and `shutdown` | The reverse lines |
| ArubaOS-Switch | SSH, `show running-config` | `untagged`, `tagged` and `no tagged` in each VLAN, `name`, `enable` and `disable` in the interface, `spanning-tree <port> admin-edge-port` and `bpdu-protection` | The reverse lines |

IOS XE model paths follow the YANG models for 16.9 to 26.2: `switchport-config` from 17.4, `portfast-v2` and `port-settings` from 17.15, `never-choice` for PoE from 17.3. A release that still reports the older containers is answered in the same containers.

Only fixed commands built from validated values are sent. A description may use letters, numbers, spaces and `. _ - : / ( ) [ ] , # & + @ = *`. Device replies never leave the driver: the server stores an outcome code and the normalized settings, and writes its own sentences.

## Limits

- **Not validated on hardware.** Every platform is tested against simulated switches (`test_port_config.py`, `test_port_vendors.py`). The Junos, OS10, SONiC and ArubaOS-Switch lines were written from the vendors' guides and never ran on a real switch. Try it on a spare port in a lab before production. The NX-OS `show running-config interface … all` layout and the classic IOS prompts in particular come from vendor documentation.
- One request per switch at a time. A request no poll picks up in 15 minutes expires and nothing is sent.
- Cisco Business, Dell OS10, SONiC and ArubaOS-Switch switches and FortiSwitches cannot undo a change by themselves. If the path to one is lost in the middle, Stratum reports that the change was not confirmed. The others put it back, see [Safe undo](safe-undo.md).
- MTU: an IOS XE, Junos or OS10 port can go back to the switch default (an empty box). NX-OS and SONiC always hold a number, so there an empty box changes nothing. A Layer 2 port of a Nexus 9000 only takes 1500 or the system jumbo MTU; the switch refuses another value and Stratum says so. Per-port MTU needs IOS XE 17.1 on a Catalyst 9000. EOS, classic IOS, AOS-CX, ArubaOS-Switch (jumbo frames are set per VLAN there), Cisco Business and FortiSwitch are left out.
- Port security (lock, sticky lock, allowed addresses) stays the existing step for IOS XE and NX-OS; the port view of **Configure** shows it under the settings.
- Not covered yet: creating VLANs (except on FortiSwitches, see [fortinet.md](fortinet.md)), port-channel membership, port security (see the port panel), QoS, private VLANs and 802.1X.

API: `GET /devices/{id}/port-config?port=`, `POST /devices/{id}/port-config/read`, `POST /devices/{id}/port-config` (without `approve` it returns the plan; with the plan's digest it queues the change). `POST /port-changes` asks for approval for many reviewed ports at once. Code: `port_config.py`, the port section of `drivers.py`, `portconfig.js`, migration 081.
