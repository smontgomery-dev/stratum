# CVEs and patching plans

**Security → CVEs** matches the release every switch runs against public threat intelligence and turns the result into patching plans. It only advises: nothing here changes a device. **Plan upgrade** opens the existing Firmware upgrade workflow.

![CVEs page](cves.png)

## What is checked

| Source | What Stratum uses | Host |
|---|---|---|
| NVD CVE API 2.0 (NIST) | CVEs whose applicability statement includes the running release (`cpeName` with `isVulnerable`), CVSS score, weakness, vendor advisory links, fixed releases when NVD lists a version range | `services.nvd.nist.gov` |
| CISA Known Exploited Vulnerabilities | Exploited in the wild, CISA due date, required action, known ransomware use | `www.cisa.gov` |
| FIRST EPSS | Probability of exploitation in the next 30 days | `api.first.org` |
| Cisco security advisories (CSAF, public) | Every advisory from the last 5 years (`STRATUM_CISCO_CSAF_YEARS`) for IOS XE (incl. Catalyst 9800), IOS, NX-OS, ASA and FTD: the exact releases Cisco lists as affected per CVE, the advisory ID and score. Each advisory is downloaded once and kept compact. | `www.cisco.com/.well-known/csaf/` (its `changes.csv` lists every advisory and when it last changed; changed advisories are downloaded again) |
| Palo Alto Networks advisories (public) | Advisories that affect each PAN-OS release in use, as CVE records | `security.paloaltonetworks.com` |
| Cisco PSIRT openVuln (optional, key) | Cisco's own advisories for an IOS XE, IOS, NX-OS, ASA or FTD release: advisory ID, SIR, first fixed releases, and CVEs NVD has not analysed yet | `id.cisco.com`, `apix.cisco.com` |

**No key is needed for any of this.** Every default source is open and keyless; an NVD key only makes refreshes faster and a Cisco openVuln client only adds first-fixed releases.

**Releases newer than NVD's product dictionary.** NVD answers a `cpeName` query for a release it has no dictionary entry for (a brand-new IOS XE or FortiOS release) with nothing. When that happens Stratum asks again with `virtualMatchString` and the release as both ends of a version range, and keeps only CVEs whose vulnerable criteria include the release (a range around it, or the exact release). The device then says it was matched by version ranges, so a zero is a real zero. Cisco's CSAF lists new releases by name as soon as an advisory covers them.

Only the vendor, product and release leave the server (for example `cpe:2.3:o:cisco:ios_xe:17.9.4a`). Device names, addresses, sites and configurations are never sent. Raw responses are not stored; each CVE is reduced to the fields above (`threat_intel.compact`).

Releases are mapped to NVD product names in `threat_intel.PRODUCTS`:

| Platform | NVD product | Release needed |
|---|---|---|
| Catalyst IOS XE, Catalyst 9800 | `cisco:ios_xe` | Full release such as `17.9.4a`, read from the running image (`device-system-data/software-version`); the configuration's `version 17.12` line is only the train. IOS XE's zero padding (`17.09.04a`) is removed. |
| Cisco NX-OS, Catalyst IOS | `cisco:nx-os`, `cisco:ios` | `10.3(4a)`, `15.2(7)E8` |
| Juniper Junos | `juniper:junos` | `23.4R2-S3` (version `23.4`, update `r2-s3`) |
| Arista EOS | `arista:eos` | `4.30.2F` (matched as `4.30.2`) |
| Dell OS10 | `dell:smartfabric_os10` | `10.5.6.2` |
| HPE Aruba AOS-CX, AOS-S, AOS 8 | `hpe:` and `arubanetworks:` `arubaos-cx`, `arubaos-switch`, `arubaos` | `FL.10.13.1050` (matched as `10.13.1050`) |
| FortiGate (FortiOS) | `fortinet:fortios` | `7.4.3` (SNMP's `v7.4.3,build2573` is read as `7.4.3`) |
| Palo Alto PAN-OS | `paloaltonetworks:pan-os` | `11.1.2-h3` (version `11.1.2`, update `h3`) |
| Cisco ASA, Firepower Threat Defense | `cisco:adaptive_security_appliance_software`, `cisco:firepower_threat_defense` (NVD files both as applications) | `9.18(4)22` (matched as `9.18.4.22`), `7.4.1.1` |
| WatchGuard Fireware | `watchguard:fireware` | `12.10.3` |
| SonicWall SonicOS | `sonicwall:sonicos` | `7.0.1-5161` (with the build, as NVD lists it) |
| Sophos Firewall (SFOS) | `sophos:firewall` (application), `sophos:xg_firewall_firmware` | `20.0.1` |
| Check Point Gaia | `checkpoint:gaia_os` | `R81.20` (matched as `r81.20`) |
| Juniper SRX | `juniper:junos` | as Junos |
| pfSense, OPNsense | `pfsense:pfsense`, `opnsense:opnsense` (applications) | `2.7.2`, `24.7.5` |
| MikroTik RouterOS | `mikrotik:routeros` | `7.14.2` |
| Barracuda CloudGen Firewall | none | NVD has no product entry. Shown as **Not matched** with that reason. |
| Meraki MX, MS | none | Cisco does not publish Meraki firmware in NVD. Shown as **Not matched** with that reason. |
| SONiC, UniFi | none | Shown as **Not matched**; check the vendor's advisories. |

NVD matches by release only. It cannot see whether the affected feature (web UI, SNMP, a routing protocol) is configured, so every plan starts with confirming exposure.

## Priorities

| Priority | When | Patch within |
|---|---|---|
| P1 Patch now | In CISA KEV, or CVSS 9.0 or higher | 7 days, or the CISA due date if sooner |
| P2 High | EPSS 10% or higher, or CVSS 7.0 or higher | 30 days |
| P3 Medium | CVSS 4.0 to 6.9 | 90 days |
| P4 Low | Lower or no score | 180 days |

The clock starts the first day Stratum saw the CVE on a switch in scope. Change the policy in `threat_intel.PRIORITIES`.

## The page

- **Next steps**: what to do first, such as known-exploited CVEs, overdue deadlines, platforms with no firmware target, or a target that is itself affected.
- **Patching plans**: one plan per platform and release. Each shows the organization firmware target and how many CVEs it clears (the target is scanned too), the lifecycle state of the train, and seven remediation steps: confirm exposure, mitigate now (KEV required action plus mitigations picked from the advisory text: web UI, SNMP, SSH, routing protocols, IPv6, CDP/LLDP, AAA, CLI access, denial of service), choose the release (with the vendor's fixed-release tool), back up and stage, pilot, roll out in waves, and verify. The rollout lists a pilot switch and waves. For Catalyst 9000 switches, **Upgrade these switches** opens a [site rollout](firmware-rollouts.md) with them chosen, and the plan then shows **Upgrade planned**.
- **Vulnerabilities**: every CVE with priority, CVSS, EPSS, KEV details, affected releases, fixed releases from NVD, links and switches. Filter by priority, release, known exploited, or text.
- **Switches**: each switch's exposure, or why it could not be matched.
- **Download plan (CSV)**: one row per CVE and switch, for change tickets. Cells that start with `=`, `+`, `-` or `@` are quoted against formula injection.

## Refreshing

The worker refreshes once a day. Platform administrators can choose **Refresh now** (the data is shared by every organization), turn the daily refresh off and save an NVD API key under **NVD settings**. Without a key NVD allows about five requests every 30 seconds, so Stratum waits 6.5 seconds between releases; with a key it waits 0.7 seconds. The key is encrypted with the installation key.

| Variable | Default | Purpose |
|---|---|---|
| `STRATUM_THREAT_INTEL` | `1` | `0` turns every outbound call off and hides Refresh now. |
| `STRATUM_THREAT_INTEL_HOURS` | `24` | Daily refresh interval. |
| `STRATUM_NVD_API_KEY` | empty | Overrides the key saved in the app. |
| `STRATUM_NVD_URL`, `STRATUM_KEV_URL`, `STRATUM_EPSS_URL`, `STRATUM_CISCO_CSAF_URL`, `STRATUM_PAN_URL` | public endpoints | Internal mirrors for servers without internet access. |
| `STRATUM_CISCO_CSAF` | `1` | `0` skips Cisco's CSAF advisories. |
| `STRATUM_CISCO_CSAF_YEARS` | `5` | Years of Cisco advisories kept (up to 250 new ones are downloaded per refresh). |

### Cisco openVuln (optional)

Under **Optional: faster refresh and Cisco fixed releases** a platform administrator can save a Cisco openVuln API client ID and secret (free: register an app at developer.cisco.com with the "Cisco PSIRT openVuln API"). The refresh then asks `apix.cisco.com/security/advisories/v2/OSType/{iosxe|ios|nxos|asa|ftd}?version=` for each Cisco release in use. Only the OS type and release are sent. Cisco's advisory ID, SIR and **First fixed (Cisco)** releases are added to the matching CVEs, the first fixed releases feed the plan's release step, and CVEs that only Cisco lists so far are added with Cisco's score. The client is encrypted with the installation key. `STRATUM_CISCO_PSIRT_ID` and `STRATUM_CISCO_PSIRT_SECRET` override it; `STRATUM_PSIRT_URL` and `STRATUM_PSIRT_TOKEN_URL` point at mirrors.

Data is stored in the `threat_intel` table (migration 052): one row per queried release, the KEV and EPSS subsets for matched CVEs, the first-seen dates and the refresh state.

## Limits

- NVD sometimes lags vendor advisories by days, and some Cisco records enumerate releases instead of ranges, so **Fixed in (NVD)** can be empty. The plan then links the vendor's tool (Cisco Software Checker and the other vendors' advisory pages).
- A switch that reports only a train (`17.12`) cannot be matched until the driver reports the full release.
- Fortinet and WatchGuard advisories come through NVD (Fortinet publishes version ranges, so new FortiOS releases are covered by the range check). Their PSIRT pages are linked from each plan.
- Cisco's CSAF has no fixed release numbers; the plan links the Cisco Software Checker, or use the optional openVuln client.
- Simulated data only so far. A real refresh against NVD, CISA and FIRST has not been run from a Stratum server.
