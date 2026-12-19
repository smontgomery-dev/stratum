# CVEs and patching plans

**Security → CVEs** matches the release every switch runs against public threat intelligence and turns the result into patching plans. It only advises: nothing here changes a device. **Plan upgrade** opens the existing Firmware upgrade workflow.

![CVEs page](cves.png)

## What is checked

| Source | What Stratum uses | Host |
|---|---|---|
| NVD CVE API 2.0 (NIST) | CVEs whose applicability statement includes the running release (`cpeName` with `isVulnerable`), CVSS score, weakness, vendor advisory links, fixed releases when NVD lists a version range | `services.nvd.nist.gov` |
| CISA Known Exploited Vulnerabilities | Exploited in the wild, CISA due date, required action, known ransomware use | `www.cisa.gov` |
| FIRST EPSS | Probability of exploitation in the next 30 days | `api.first.org` |

Only the vendor, product and release leave the server (for example `cpe:2.3:o:cisco:ios_xe:17.9.4a`). Device names, addresses, sites and configurations are never sent. Raw responses are not stored; each CVE is reduced to the fields above (`threat_intel.compact`).

Releases are mapped to NVD product names in `threat_intel.PRODUCTS`:

| Platform | NVD product | Release needed |
|---|---|---|
| Catalyst IOS XE, Catalyst 9800 | `cisco:ios_xe` | Full release such as `17.9.4a`. IOS XE's zero padding (`17.09.04a`) is removed. A train such as `17.12` cannot be matched. |
| Cisco NX-OS, Catalyst IOS | `cisco:nx-os`, `cisco:ios` | `10.3(4a)`, `15.2(7)E8` |
| Juniper Junos | `juniper:junos` | `23.4R2-S3` (version `23.4`, update `r2-s3`) |
| Arista EOS | `arista:eos` | `4.30.2F` (matched as `4.30.2`) |
| Dell OS10 | `dell:smartfabric_os10` | `10.5.6.2` |
| HPE Aruba AOS-CX, AOS-S, AOS 8 | `hpe:` and `arubanetworks:` `arubaos-cx`, `arubaos-switch`, `arubaos` | `FL.10.13.1050` (matched as `10.13.1050`) |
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
- **Patching plans**: one plan per platform and release. Each shows the organization firmware target and how many CVEs it clears (the target is scanned too), the lifecycle state of the train, and seven remediation steps: confirm exposure, mitigate now (KEV required action plus mitigations picked from the advisory text: web UI, SNMP, SSH, routing protocols, IPv6, CDP/LLDP, AAA, CLI access, denial of service), choose the release (with the vendor's fixed-release tool), back up and stage, pilot, roll out in waves, and verify. The rollout lists a pilot switch and waves.
- **Vulnerabilities**: every CVE with priority, CVSS, EPSS, KEV details, affected releases, fixed releases from NVD, links and switches. Filter by priority, release, known exploited, or text.
- **Switches**: each switch's exposure, or why it could not be matched.
- **Download plan (CSV)**: one row per CVE and switch, for change tickets. Cells that start with `=`, `+`, `-` or `@` are quoted against formula injection.

## Refreshing

The worker refreshes once a day. Organization administrators can choose **Refresh now**; platform administrators can turn the daily refresh off and save an NVD API key under **NVD settings**. Without a key NVD allows about five requests every 30 seconds, so Stratum waits 6.5 seconds between releases; with a key it waits 0.7 seconds. The key is encrypted with the installation key.

| Variable | Default | Purpose |
|---|---|---|
| `STRATUM_THREAT_INTEL` | `1` | `0` turns every outbound call off and hides Refresh now. |
| `STRATUM_THREAT_INTEL_HOURS` | `24` | Daily refresh interval. |
| `STRATUM_NVD_API_KEY` | empty | Overrides the key saved in the app. |
| `STRATUM_NVD_URL`, `STRATUM_KEV_URL`, `STRATUM_EPSS_URL` | public endpoints | Internal mirrors for servers without internet access. |

Data is stored in the `threat_intel` table (migration 052): one row per queried release, the KEV and EPSS subsets for matched CVEs, the first-seen dates and the refresh state.

## Limits

- NVD sometimes lags vendor advisories by days, and some Cisco records enumerate releases instead of ranges, so **Fixed in (NVD)** can be empty. The plan then links the vendor's tool (Cisco Software Checker and the other vendors' advisory pages).
- A switch that reports only a train (`17.12`) cannot be matched until the driver reports the full release.
- Simulated data only so far. A real refresh against NVD, CISA and FIRST has not been run from a Stratum server.
