# Switch and wireless controller compatibility matrix

Last reviewed 2026-12-17 on branch `claude/vendor-os-wireless-tests`.

**Nothing in this matrix was tested on real hardware or a virtual network OS.** The sandbox could not reach Cisco DevNet always-on sandboxes (host not allowed) and had no Docker engine for cEOS, SONiC-VS or vJunos. Every result below comes from replaying responses through `httpx.MockTransport` or a fake SSH session, running the same code a worker or Stratum Relay runs.

How much each fixture can be trusted depends on where its shape came from:

| Source | Meaning |
|---|---|
| **Recorded** | Real device output published by [NAPALM](https://github.com/napalm-automation/napalm) and [ntc-templates](https://github.com/networktocode/ntc-templates) (both Apache 2.0), copied unchanged into `tests/compat/recorded/`. |
| **Reference** | Field names taken from the vendor's own API reference or published YANG for that release: the [Cisco Nexus 9000 NX-API CLI reference 9.3(x)](https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/lldp-commands), [Arista EOS user manual](https://www.arista.com/en/um-eos/eos-ipv4) and [YangModels/yang `vendor/cisco/xe`](https://github.com/YangModels/yang/tree/main/vendor/cisco/xe) (16.12.1, 17.3.1, 17.6.1, 17.9.1, 17.12.1, 17.15.1). |
| **Synthetic** | Built from the driver and vendor guides. The shape is plausible but unconfirmed. |

Tests: `test_compat_matrix.py` covers switches and `test_wireless_matrix.py` covers controllers.

## What each column means

- **Poll**: identity (hostname, model, serial, release) and the port table through `drivers.observe`, a full `poll.once()` into `/inventory` and `/wired`, and the identity check behind *Test connection*.
- **Tables**: LLDP/CDP neighbors, learned MACs and ARP-matched client IPs. Only qualified releases read these. Other releases show them as unknown, never empty.
- **Routing**: routing and neighbor tables (`routing.profile`).
- **Backups / ACLs**: saved configuration (`config_reader.capture`), which also feeds the ACLs tab.
- **Wizards**: every reference wizard renders through `/change-plans`. Applied changes (Stratum ChangeGuard) remain limited to Catalyst 9300 on IOS XE 17.12 and Nexus 9000 on NX-OS 10.3. This work did not widen them.

## Switches

| Vendor / OS | Release | Source | Poll | Tables | Routing | Backups / ACLs | Notes |
|---|---|---|---|---|---|---|---|
| Cisco NX-OS | 7.3(1)D1(1) | Recorded `show version` (NX-OSv) | ✓ | unknown | – | – | "[build …]" suffix now stripped from the release |
| | 9.2(4) | Reference | ✓ | unknown | – | – | |
| | 9.3(8) | Reference (9.3(x) NX-API) | ✓ | ✓ newly qualified | ✓ newly qualified | ✓ newly qualified | |
| | 10.2(7), 10.4(3), 10.5(1) | Reference schema | ✓ | ✓ newly qualified | ✓ | ✓ | |
| | 10.3(4) | Reference schema | ✓ | ✓ | ✓ | ✓ | Was the only qualified train |
| Arista EOS | 4.15.5M | Recorded `show version` (vEOS) | ✓ | unknown | – | – | Empty serial now unknown, not "" |
| | 4.24.2F, 4.28.3M | Recorded table shapes | ✓ | ✓ newly qualified | ✓ newly qualified | ✓ newly qualified | |
| | 4.30.0F | Recorded `show version` (cEOS-lab) + tables | ✓ | ✓ | ✓ | ✓ | |
| | 4.32.2F | Recorded table shapes | ✓ | ✓ | ✓ | ✓ | |
| Cisco IOS XE (RESTCONF) | 16.9 | Reference | ✓ | unknown | – | – | |
| | 16.12, 17.3 | Reference (YANG verified) | ✓ | ✓ newly qualified; no port security (no psecure-oper model) | ✓ newly qualified | ✓ newly qualified | |
| | 17.6 | Reference (YANG verified) | ✓ | ✓ newly qualified incl. port security (`psecure-param`) | ✓ | ✓ | |
| | 17.9, 17.15 | Reference (YANG verified) | ✓ | ✓ newly qualified | ✓ | ✓ | |
| | 17.12 | Reference (YANG verified) | ✓ | ✓ | ✓ | ✓ | |
| Cisco IOS (SSH) | 12.2(54)SG1, 03.06.05E, 15.2(4)E, 16.9.3, 16.12.4 | **Recorded** `show version` / `show interfaces status` | ✓ | – | 15.2 only | 15.0–15.2 | Several parser fixes, listed below |
| Juniper Junos | 19.4R3 | Recorded tables (converted to REST JSON) | ✓ | unknown | – | – | |
| | 21.4R3, 22.4R3, 23.4R2 (2-member VC), 24.2R1 | Recorded LLDP, ARP, ELS MAC | ✓ | ✓ | – (SSH profile not defined) | ✓ | Brief and extensive ELS MAC layouts both read |
| Dell OS10 | 10.3.0E | Synthetic | ✓ | unknown | – | – | |
| | 10.4.3, 10.5.4, 10.5.6, 10.6.0 | Synthetic (user guide) | ✓ | ✓ (10.4 and 10.6 newly qualified) | – | ✓ | Serial (service tag) not in the version reply |
| SONiC (community) | 202311, 202405, 202411, 202505 | Synthetic (command reference) | ✓ | ✓ (all but 202405 newly qualified) | ✓ | ✓ | |
| Enterprise SONiC | 4.2.0 | Synthetic | ✓ | unknown | ✓ | – | Its numbering doesn't match the community gate |
| Aruba AOS-CX | 10.06 | Synthetic (REST v10.08) | ✓ | unknown | – | – | REST v10.08 starts at 10.08 |
| | 10.08, 10.10, 10.13, 10.16 | Synthetic (REST v10.08) | ✓ | ✓ | – | ✓ | |
| Aruba AOS-S | 16.04 | Synthetic REST v7 | ✓ | unknown | – | – | |
| | 16.08, 16.10, 16.11 | Synthetic REST v7 + **recorded** `show arp` | ✓ | ✓ | – | ✓ | |

✓ means the test passes. – means the feature isn't implemented for that platform or release. *Unknown* means the console shows the table as unavailable.

## Wireless controllers

| Controller | Version | Source | Identity | APs | Clients | SSIDs | Radios/RRM | Notes |
|---|---|---|---|---|---|---|---|---|
| Catalyst 9800-CL | 17.3 | Reference (YANG xe/1731) | ✓ | ✓ through capwap-data (fixed) | ✓ through co-state (fixed); count derived | ✓ | ✓ band, channel, use; per-radio SSIDs unknown | No ap-global or client-global models |
| Catalyst 9800-40 | 17.6 | Reference (YANG xe/1761) | ✓ | ✓ | ✓ through co-state (fixed); count derived | ✓ | ✓ | No join count or session stats |
| Catalyst 9800-80 HA SSO | 17.9 | Reference (YANG xe/1791) | Hostname and release; model and serial unknown with two chassis | ✓ | ✓ | ✓ | ✓ | Joined count derived |
| Catalyst 9800-L | 17.12 | Reference (YANG xe/17121) | ✓ | ✓ | ✓ | ✓ | ✓ incl. 6 GHz | |
| Catalyst 9800-CL | 17.15 | Reference (YANG xe/17151) | ✓ | ✓ | ✓ | ✓ | ✓ incl. 6 GHz | Same paths and leaf types as 17.12 |
| Aruba Mobility Controller | 8.3, 8.6, 8.10, 8.12 | Synthetic | Not collected | Not collected | Not collected | ✓ | Not collected | Status stays partial by design. Login without a CSRF token now works |

UniFi is validated separately in the UniFi API thread.

## Bugs found and fixed

The first group was found by replaying recorded or reference output through the parsers:

- **NX-OS LLDP never parsed.** Stratum sends `show lldp neighbors detail`, which answers `TABLE_nbor_detail` / `ROW_nbor_detail` according to the NX-API reference. The parser only knew `TABLE_nbor`.
- **NX-OS learned MACs were always empty.** In NX-API JSON, `disp_type` holds the `*` / `+` / `G` flag, and `disp_is_static` says whether the entry was learned (confirmed in NAPALM's recording and the NX-API reference). The parser expected `disp_type: "dynamic"`. Gateway (`G`) entries stay excluded.
- **NX-OS CDP duplicated each neighbor.** `device_id` carries the serial ("spine-1(FDO…)"), so the CDP and LLDP rows for one switch didn't merge. The parser now prefers `sysname` and strips the serial.
- **NX-OS release on 9.x and later.** The release is now read from `nxos_ver_str`, and the "[build …]" suffix on older trains is stripped.
- **EOS learned MACs were always empty.** Real eAPI output is `unicastTable.tableEntries`, but the parser only read `unicastTableEntries`. Multicast entries are ignored.
- **EOS client IPs were never matched.** EOS names an SVI ARP entry "Vlan10, Ethernet44", and the VLAN is now read from the first part.
- **EOS serial number.** vEOS and cEOS report an empty serial, which now shows as unknown.
- **Junos ELS MAC tables were dropped.** Brief output nests `l2ng-mac-entry` rows under the VLAN with D/S flags, and extensive output lists comma flags. Both layouts are now read, and only static or persistent entries are excluded.
- **IOS / IOS XE over SSH lost the release.** On 16.x and later the release was missing, because "Cisco IOS Software [Fuji], …" carries a train name. Fixed chassis such as the 4948E and IOSv now take the model from the processor line and the serial from the board ID.
- **IOS port tables failed as a whole on common rows.** The affected rows were multi-word VLAN cells ("pvlan prom"), long cells that shift the columns ("unassigned", "err-disabled"), "notconnect: TDR" notes, Fibre Channel summary lines and dash separators.
- **OS10 MAC table header.** The parser now accepts "VlanId  Mac Address".
- **AOS-S `show arp` rows with an empty Port cell were skipped.** Those rows are now read.

Release qualification was widened where the reference or recorded shapes match. The pattern is shared by tables, routing and backups:

- NX-OS 9.3 and 10.1–10.5
- IOS XE 16.12, 17.3–17.18, 26.1 and 26.2 (26.x models checked against YangModels 2611/2621 on 2026-12-19: only added leaves)
- EOS 4.20–4.35
- OS10 10.4–10.6
- SONiC 2023–2025 May/November releases

Wireless fixes are listed in the controller table above.

## What still needs a lab

- Any real device accepting these requests. The most valuable checks per vendor:
  - the NX-OS 9.3 and 10.4 MAC and LLDP JSON;
  - EOS 4.2x ARP strings;
  - IOS XE 16.12 / 17.3 RESTCONF table encoding (enum prefixes, empty lists);
  - Junos brief ELS layout over REST;
  - OS10 CLI headers;
  - SONiC 202311 / 202505 CLI tables;
  - AOS-CX 10.16;
  - ArubaOS 8 login and the `/mm/mynode` path on a Conductor-managed controller.
- NX-OS `show port-security address` and `show interface status err-disabled` JSON (no published reference found).
- Cisco Business 250 and 350 (firmware 3.x): simulated SSH switches with Cisco's documented output only. Check the prompts, a long LLDP table, a stack and a save on hardware.
- Junos routing over SSH (no profile defined) and classic IOS tables beyond the IPv4 route table.
- Stacks and HA pairs that share one model keep the model unknown by design. Showing the shared model is a candidate change.
