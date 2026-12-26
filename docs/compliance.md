# Configuration compliance

**Configuration › Compliance** compares every device's newest [config backup](config-backups.md) with a baseline you set, and flags the ones that differ. Administrators only. Stratum never changes a device because of it.

Without backups there is nothing to compare: set a schedule on **Config backups** first.

## Baselines

A baseline has a name, the sites it is for (or all sites, including new ones), optionally only some platforms, and what to check. Several baselines can apply to one device, such as a company standard and one for access switches. Start from the **Security basics**, from **a device you trust** (its own servers, timeout and the checks it passes) or empty.

| Check | What passes |
|---|---|
| NTP, syslog and DNS servers | Every server you list is set. **No other servers** also fails extra ones. With an empty list any server passes. |
| SSH for remote access | SSH is on, version 2 where the platform has a version |
| Telnet is off | No remote line, service or interface accepts Telnet |
| Plain HTTP management is off | HTTPS may stay on |
| Idle sessions are closed | Within the minutes you set, on every remote line |
| Login banner | A banner is set and contains your text, if you gave one |
| No SNMP v1 or v2c communities | None are set, or only SNMPv3 is accepted |
| SNMPv3 with encryption | An encrypted group, user or global enforcement, by platform |
| LLDP is on | Globally. Single ports are not checked. |

**Your own lines** must or must not be in the configuration. `*` stands for anything. **Under** limits a line to blocks, such as `spanning-tree bpduguard enable` under `interface Gi*`: every matching block is checked. Lines are compared as they appear in the backup (open **View** there to copy one). Choose the platform when the syntax belongs to one vendor.

Backups hold no passwords, keys, communities or user names, so a line with one of those words can't be checked and is refused. That includes `service password-encryption` and `aaa authentication`.

A site administrator sees the baselines that apply to the site and can only change those for that site alone.

## What the page says

- **Meets baseline**: every check that could be made passes.
- **Drifted**: it passed before, and a configuration change broke a check. The page shows when that change was backed up.
- **Does not meet it**: it fails, but not because of a change since the baseline was set.
- **Not fully checked**: nothing fails, but the backup does not answer every check. "Can't tell" is never counted as a pass.

Open a device for each check, what was found and, for most checks on Cisco, Arista and Aruba switches, lines that fix it. Review them before pasting. **Accept** takes a check out of the count for one device, with a reason and your name. **Download CSV** exports the list shown.

**Alerts › Configuration drifted from its baseline** sends one message when a change breaks a check, and one when the device meets the baseline again. Changing a baseline sends none. A failing check is also a [recommendation](recommendations.md).

A drift is noticed with the next backup: about a minute after a change on devices that report changes over syslog or traps, otherwise at the next scheduled backup.

## Platforms

Command-line backups (Cisco NX-OS, IOS and Business, Arista EOS, Aruba AOS-CX and AOS-S, FortiGate) and Cisco IOS XE answer nearly every check. Junos answers what its configuration names, and says "can't tell" when Telnet or HTTP is absent. SONiC and Dell OS10 only answer what is found. UniFi has only your own lines. Where a setting is missing, the documented default of the platform counts; if the default differs between releases the check fails or says "can't tell".

The checks were tested with simulated configurations. Compare the first results with a real device of each platform.

NTP servers with a key number (`ntp server 192.0.2.1 key 4`) were left out of backups before this release. Until a site's Stratum Sensor has updated and taken a new backup, they count as missing.

References, checked 2026-12-22: the Cisco IOS XE 17.12 YANG models ([YangModels](https://github.com/YangModels/yang/tree/main/vendor/cisco/xe/17121)), [Arista connection management](https://arista.com/um-eos/eos-connection-management), [Cisco NX-OS security primer](https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/cisco-software-security.html), and the CIS and vendor hardening audits for [AOS-CX](https://www.tenable.com/audits/items/CIS_HPE_Aruba_Networking_CX_Switch_v1.0.1_L1.audit:ca841a87192146b347da80b8063fd0d7), [AOS-S](https://www.tenable.com/audits/items/ArubaOS-Switch-16.x-Hardening-Guide-v1.0.0.audit:8545279680a36282798c87110038f1fd) and [NX-OS](https://tenable.com/audits/items/CIS_Cisco_NX-OS-v1.1.0_Level_1.audit:501eeb119e69bc412a9dbb71580730d4).

## Storage and API

Outcomes are stored as pass, fail or "can't tell" only. What was found is read again from the encrypted backup when an administrator opens a device, and that is audited. Baselines (server addresses and your lines) are stored as entered.

`GET /compliance`, `POST /compliance/baselines` (an `id` updates), `POST /compliance/baselines/{id}/remove`, `GET /devices/{id}/compliance`, `GET /devices/{id}/compliance/suggestion`, `POST /devices/{id}/compliance/exceptions` (an empty `reason` removes it). Code: `compliance.py`, `compliance_checks.py` (the checks), `compliance.js`, migration 099. The site templates from before became one baseline per site.
