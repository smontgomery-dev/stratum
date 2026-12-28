# Port security and interface descriptions

On the dashboard, select a red lockout alert to open that switch and port. You can also filter **Interfaces** or a switch face by **Security locked** or **Has secure MACs**. In **Devices**, open a switch and choose a socket. A confirmed lockout pulses red unless the browser requests reduced motion. Ordinary link loss, unrelated error-disable reasons and old violation counts do not trigger a security alert. Alerts follow the latest current site poll and disappear after recovery. In the offline demo use **Central DC → dc1-spine-01 → Ethernet1/36**.

[Example switch face and port details](port-security.png)

**Allowed MACs** lists switch-reported static, sticky and dynamic secure addresses by VLAN. A dynamic secure address can age out. Counts are unique MACs per port. The same MAC can have entries on several VLANs. A missing table means the data is unavailable. An empty table does not establish whether a security policy is enabled. On IOS XE 17.6 and later (including 26.1 and 26.2) a RESTCONF 404 for the psecure model is an empty container, so the port shows **No secure addresses on this port** instead of unavailable. Learned clients remain separate. Administrators can add and remove addresses from the port panel (see [Adding and removing allowed MACs](#adding-and-removing-allowed-macs)).

Only administrators with client access can read addresses. Per-device `GET /wired?device=ID` uses the existing tenant, site, role, expiry and poll checks. Private addresses share the encrypted latest wired snapshot with learned clients. The site-wide endpoint omits secure entries. Snapshots from earlier versions remain readable. No new MACs enter inventory or sample history. Upgrade the API, poller and any remote Stratum Relays together.

## Verified read profiles

- Catalyst IOS XE 17.12 uses the [Cisco psecure operational model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-psecure-oper.yang) over RESTCONF. It prefers the VLAN-aware list. The [interface model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-interfaces-oper.yang) and [error types](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-ios-common-oper.yang) distinguish a port-security shutdown from an 802.1X error.
- Nexus NX-OS 10.3 uses [show port-security address](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/show/b_n9k_show_commands_103x/m_p_showcmds.html) and [show interface status err-disabled](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-103x/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x_chapter_01110.html) via NX-API. The shutdown reason and error-disabled interface must agree.
- Catalyst IOS XE 26.1 and 26.2 (the releases after 17.18) publish the same interface, MAC, LLDP, CDP, ARP and psecure models with only added leaves ([26.2.1 psecure](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/2621/Cisco-IOS-XE-psecure-oper.yang)), so Stratum reads them like 17.18.
- Other releases and unrecognized responses show unavailable data. Checks use simulated responses. Confirm each hardware and software combination in an isolated lab before rollout.

## Description changes

Select **Edit description**, enter 1–64 plain characters and review the before and after values. The Stratum ChangeGuard intent is `description`, restricted to one switch and one reported interface. The compiler selects that interface and changes only its description. See Cisco’s [Catalyst 9300 IOS XE 17.12 interface guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/int_hw/b_1712_int_and_hw_9300_cg/configuring_interface_characteristics.pdf) and [Nexus 9000 NX-OS 10.3 interface guide](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-103x.pdf).

Writes are disabled by default. An administrator can rehearse a supported plan. Live changes require [Stratum ChangeGuard](changeguard.md), the correct device grant for `description`, and explicit approval. Stratum Relays must support this intent and have a local grant. Nexus requires approved configuration files. Confirm before the 60-second device timer expires. Verify the resulting description on the next poll. Demo edits stay in memory until reload.

## Lock, sticky lock and turn off

Administrators see three buttons in the port-security box of an IOS XE or NX-OS access port: **Lock port**, **Sticky lock** and **Turn off**. Trunks, uplinks, UniFi members and stale polls show none.

| Choice | Effect | Fields |
|---|---|---|
| **Lock** | The port accepts a set number of devices. It forgets them when it goes down. | Devices allowed (1–1024), what happens when another device connects |
| **Sticky lock** | The same, and the switch writes the devices it sees into its configuration, so they are kept after a restart once the configuration is saved. | The same |
| **Turn off** | Port security and sticky learning are removed from the port. | None |

"When another device connects" is the violation mode: **Shut the port down** (`shutdown`, the Cisco default; the port stays down until it is bounced), **Block it and log it** (`restrict`) or **Block it silently** (`protect`). On IOS XE, **Set the port to access mode first** adds `switchport mode access`, which the switch needs on a port still in dynamic mode.

The intent is `port_security` with `action` `lock`, `sticky` or `unlock`, and `maximum`, `violation`, `access` ([wizard_commands.py](../wizard_commands.py) `port_lock_lines`). The review shows before, after, the exact lines and warnings (a maximum below the addresses already learned, a port already locked out, what shutdown means). **Apply to switch** runs the lines in the console, which asks once, stops at the first refused line and saves the configuration. Stratum ChangeGuard never deploys these plans: they are several lines with no single line to verify, so there is no timed rollback. Nexus plans start with `feature port-security`.

```
interface GigabitEthernet1/0/1
 switchport mode access
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security mac-address sticky
 switchport port-security
```

Syntax follows Cisco's Catalyst 9300 port security guide and the NX-OS 10.3 security guide (linked below). Checks use simulated polls ([test_changeguard.py](../test_changeguard.py) `test_port_lock_and_sticky_lock`); try a lock on a spare port before rolling it out.

## Adding and removing allowed MACs

Administrators see **Add MAC** in the port-security box of an IOS XE or NX-OS access port, and **Remove** beside each static address (and each sticky address on IOS XE). Trunks, uplinks, UniFi members and stale polls show no buttons. The Stratum ChangeGuard intent is `port_security` with fields `action` (`add` or `remove`), `mac`, optional `voice=yes` (IOS XE voice VLAN) and `source` (`static` or `sticky`, removals only). Plans read the newest encrypted secure-address report to refuse duplicates and to require that a removal names a static or sticky entry from the last poll; dynamic entries are cleared by the switch. The lines compile from the fields alone, so a Stratum Relay reproduces them:

```
interface GigabitEthernet1/0/1
 switchport port-security mac-address 0011.2233.4455 [vlan voice]
 no switchport port-security mac-address [sticky] 0011.2233.4455 [vlan voice]
```

Syntax follows Cisco's [Catalyst 9300 port security guide](https://www.cisco.com/c/deleteme/sec/b_1710_sec_9300_cg/port_security.html) (`switchport port-security mac-address mac-address [vlan {vlan-id | {access | voice}}]`, `... sticky ...`) and the NX-OS 10.3 security guide. An address is bound to the access VLAN unless voice is set. A removal is planned as voice when the entry's VLAN differs from the port's access VLAN (IOS XE only).

Stratum ChangeGuard applies the change with the 60-second rollback on Catalyst 9300 17.12 and Nexus 9000 10.3, the same releases as other port changes (`wizard_commands.supported`). On any other IOS XE or NX-OS switch, such as a Catalyst 9200 on 26.2, and for Nexus removals (Stratum ChangeGuard verifies Nexus candidates by added lines only), the plan shows the two lines to paste with a Copy button and saves a rehearsal; nothing is pushed. Poll the switch afterwards to see the list update. Adding past the port maximum, or removing the address a device uses, can block it or shut the port down; a port already locked needs a bounce after the change.
