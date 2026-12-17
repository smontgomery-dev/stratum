# Port security and interface descriptions

On the dashboard, select a red lockout alert to open that switch and port. You can also filter **Interfaces** or a switch face by **Security locked** or **Has secure MACs**. In **Devices**, open a switch and choose a socket. A confirmed lockout pulses red unless the browser requests reduced motion. Ordinary link loss, unrelated error-disable reasons and old violation counts do not trigger a security alert. Alerts follow the latest current site poll and disappear after recovery. In the offline demo use **Central DC → dc1-spine-01 → Ethernet1/36**.

[Example switch face and port details](port-security.png)

**Allowed MACs** lists switch-reported static, sticky and dynamic secure addresses by VLAN. A dynamic secure address can age out. Counts are unique MACs per port. The same MAC can have entries on several VLANs. A missing table means the data is unavailable. An empty table does not establish whether a security policy is enabled. Learned clients remain separate. Stratum does not change the allowlist.

Only administrators with client access can read addresses. Per-device `GET /wired?device=ID` uses the existing tenant, site, role, expiry and poll checks. Private addresses share the encrypted latest wired snapshot with learned clients. The site-wide endpoint omits secure entries. Snapshots from earlier versions remain readable. No new MACs enter inventory or sample history. Upgrade the API, poller and any remote site connectors together.

## Verified read profiles

- Catalyst IOS XE 17.12 uses the [Cisco psecure operational model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-psecure-oper.yang) over RESTCONF. It prefers the VLAN-aware list. The [interface model](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-interfaces-oper.yang) and [error types](https://github.com/YangModels/yang/blob/main/vendor/cisco/xe/17121/Cisco-IOS-XE-ios-common-oper.yang) distinguish a port-security shutdown from an 802.1X error.
- Nexus NX-OS 10.3 uses [show port-security address](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/show/b_n9k_show_commands_103x/m_p_showcmds.html) and [show interface status err-disabled](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-103x/b-cisco-nexus-9000-nx-os-interfaces-configuration-guide-93x_chapter_01110.html) via NX-API. The shutdown reason and error-disabled interface must agree.
- Other releases and unrecognized responses show unavailable data. Checks use simulated responses. Confirm each hardware and software combination in an isolated lab before rollout.

## Description changes

Select **Edit description**, enter 1–64 plain characters and review the before and after values. The ChangeGuard intent is `description`, restricted to one switch and one reported interface. The compiler selects that interface and changes only its description. See Cisco’s [Catalyst 9300 IOS XE 17.12 interface guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/int_hw/b_1712_int_and_hw_9300_cg/configuring_interface_characteristics.pdf) and [Nexus 9000 NX-OS 10.3 interface guide](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-103x.pdf).

Writes are disabled by default. An administrator can rehearse a supported plan. Live changes require [ChangeGuard](changeguard.md), the correct device grant for `description`, and explicit approval. Remote connectors must support this intent and have a local grant. Nexus requires approved configuration files. Confirm before the 60-second device timer expires. Verify the resulting description on the next poll. Demo edits stay in memory until reload.
