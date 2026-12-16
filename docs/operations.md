# Operations in Stratum

Use Wizards to review intent against a fresh poll. Device changes default to rehearsals. See [ChangeGuard and BGP peering](changeguard.md) for supported switch workflows, the optional write worker and 60-second automatic rollback. The existing vPC lab mode retains its separate opt-in. Site bootstrap creates the inventory record and hands off to connector pairing and explicit adoption.

## Command helper

**Operations → Command helper** lists 29 common switching tasks (show VLANs, interfaces, MAC, ARP, LLDP, trunks, port-channels and spanning tree, configure access and trunk ports, add a VLAN, SVIs, save, logs, optics, PoE and firmware) with the exact commands for Catalyst IOS XE, Catalyst IOS, NX-OS, Arista EOS, Junos, Dell OS10, SONiC, AOS-CX and AOS-S. UniFi entries give the UniFi Network steps, because the controller overwrites CLI changes. The page opens on the most common platform in scope, and `#/commands?platform=junos` links to one platform. Fill-in values (interface, VLAN, IP and so on) update every command and stay in the browser tab. Unfilled slots stay as `<placeholders>` when copied.

The device panel's **Commands** button opens the guide for that switch. In the SSH terminal, **Commands** shows the same tasks beside the session. **Type** pastes one line without pressing Enter. Configuration lines need a configure grant. Stratum never runs these commands itself. The library is browser-only in `commands.js`, with no API or database changes. Commands were checked against vendor references (Cisco command references, Arista EOS manual, Junos ELS guides, Dell OS10 knowledge base, the SONiC Command-Reference, AOS-CX CLI bank), not against hardware.

## Configuration history

Admins choose a device under Config backups. Capture now uses the next poll, including when the site is remote. Upgrade the site bundle with the server. An old connector cannot provide a snapshot. Off is the default. A failed capture leaves history intact. Keep the vault key with your recovery materials. Only scoped administrators can read decrypted versions. Limit access as configuration may contain private data even after best-effort redaction.

Versions contain normalized configuration lines or sorted model paths. They are for comparison, not for restoring secrets or replacing device startup configurations. Limit 512 KiB and 15,000 lines per version. Missing permissions, unsupported releases, timeouts and unrecognized responses appear as unavailable. Identical consecutive snapshots are deduplicated. No automatic expiry.

### Fixed reads and reference material

- [IOS XE RESTCONF](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/prog/configuration/1713/b_1713_programmability_cg/m_1712_prog_restconf.pdf#page=16) for 17.12 Catalyst and 9800 native configuration, excluding operational data.
- [Nexus 10.3 NX-API](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-release-103x/m-n9k-nx-api-cli-101x.html) ASCII show running-config and [Catalyst IOS 15.2](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_2_e/configuration/guide/b_1522e_2960_2960c_2960s_2960sf_2960p_cg/m_1522e_sm_swadmn_2960_2960s_2960c_cg.html) over host-key verified SSH.
- [Arista EOS](https://www.arista.com/en/um-eos/eos-configuration-files) show running-config through eAPI in text format, 4.30–4.35.
- [Junos get-configuration](https://www.juniper.net/documentation/us/en/software/junos/junos-xml-protocol/topics/ref/tag/junos-xml-protocol-get-configuration.html) with the committed database, Junos 21–24.
- [OS10 RESTCONF](https://dl.dell.com/topicspdf/dell-emc-smartfabric-os10_Users-Guide16_en-us.pdf#page=576) 10.5 and [SONiC management framework](https://github.com/sonic-net/SONiC/blob/master/doc/mgmt/Management%20Framework.md?plain=1) 202405 use the [RESTCONF config filter](https://tools.ietf.org/html/rfc8040#section-4.8.1). Coverage depends on the models exposed by the image and the account.

- [AOS-CX](https://developer.arubanetworks.com/aoscx/reference/get_configs-name.md) GET configs/running-config as text/plain, 10.08–10.16, and AOS-S show running-config through the REST /cli resource, 16.08–16.11. See [HPE Aruba switches](aruba.md).

These are fixture targets. Vendor references describe the underlying reads, not validation of every build or model. Verify model coverage on a disposable lab image before enabling a schedule. No raw HTTP responses are persisted.

## Alert routes

Set STRATUM_ALERT_ROUTES on the polling worker via a secret. The JSON keys are organization ID and exact site name. Update routes after site renames. Example with reserved addresses

```json
{"default":{"Test lab":{"webhook":"https://hooks.example.invalid/events","teams":"https://teams.example.invalid/flow","email":{"host":"smtp.example.invalid","port":587,"from":"ops@example.invalid","to":"noc@example.invalid"}}}}
```

Email requires STARTTLS. Add user and password to the email object for authenticated SMTP. Teams uses an Adaptive Card workflow. Keep HTTP client debug logging disabled. Only enable channels provisioned for that site. Missing destinations retry up to five attempts. Webhooks can deduplicate by event ID. Disabling a channel cancels queued deliveries. A port must first be observed up for a down transition. Config changes require scheduled backups.

## Multivendor wired discovery

The existing poll adds read-only observations on the releases below. Connector sites collect locally. Update the connector as well as the central installation. No new discovery endpoint or database is required.

| Platform | Collection and vendor references |
| --- | --- |
| Nexus 10.3(x) | NX-API JSON for [LLDP](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-103x/m-configuring-lldp-10x.html), [CDP](https://spg.xgslb-v3.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-103x/m-configuring-cdp.html), [dynamic forwarding entries](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/show/b_n9k_show_commands_103x/m_m_showcmds.html) and [IPv4 ARP](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-release-103x/m-n9k-configuring-ipv4-93x.html) |
| Arista EOS 4.30–4.35 | eAPI JSON for [LLDP](https://www.arista.com/en/um-eos/eos-link-layer-discovery-protocol?searchword=eos+lldp%2F1000), [MAC addresses](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=2273) and [ARP](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=1744) |
| Junos 21–24 R releases | HTTPS RPCs for [LLDP](https://www.juniper.net/documentation/us/en/software/junos-pyez/junos-pyez-developer/junos-pyez-developer.pdf#page=210), [Ethernet switching and ARP tables](https://www.juniper.net/documentation/us/en/software/junos-pyez/junos-pyez-developer/junos-pyez-developer.pdf#page=209) |
| SONiC 202405 | SSH exec for [show lldp table, show mac and show arp](https://raw.githubusercontent.com/sonic-net/sonic-utilities/202405/doc/Command-Reference.md) |
| Dell OS10 10.5 | SSH exec for [LLDP neighbors](https://dl.dell.com/manuals/common/SmartFabricOS-10-5-0-UG-en-us.pdf#page=387), [MAC table](https://dl.dell.com/topicspdf/dell-emc-smartfabric-os10_Users-Guide16_en-us.pdf#page=597) and [IPv4 ARP](https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-5-5/show-ip-arp?guid=guid-018bbe25-ed6a-48af-9ca1-32e907804208&lang=en-us) |

| HPE Aruba AOS-CX 10.08–10.16 | REST [LLDP neighbors](https://developer.arubanetworks.com/aoscx/reference/get_system-interfaces-interface-name-lldp-neighbors.md), [VLAN MACs](https://developer.arubanetworks.com/aoscx/reference/get_system-vlans-vlan-id-macs.md) and VRF neighbors (ARP) in the poll's session. See [HPE Aruba switches](aruba.md) |
| HPE Aruba AOS-S 16.08–16.11 | REST lldp/remote-device and mac-table, and show arp through /cli with a manager account |

For SONiC and OS10, pin the SSH host key in DEVICE_KNOWN_HOSTS on the polling worker or site connector. The account needs permission for these three commands. Without host trust, RESTCONF inventory continues and the optional tables stay unavailable. CDP is collected on supported Cisco platforms. Other adapters use LLDP.

The poller joins forwarding entries only to recognized inventory interfaces. The private report is available to administrators through the existing Wired clients and port views. Matching requires a unicast MAC and a numeric VLAN. An IP is displayed only for one matching ARP address. Junos IRB unit numbers are treated as VLAN IDs, so verify that convention before relying on the IP match. No inference is made from an ambiguous address or a missing table. A port can report several downstream clients. An observation alone does not establish physical attachment.

Vendor command documentation and synthetic replies cannot establish support for every hardware SKU, JSON field layout or maintenance release. Check each target image with sanitized fixtures before deploying. The additional reads share a five-second budget. Profile gaps and access failures leave optional values unavailable and do not overwrite a successful interface poll.

Moving a device to another site resets its backup schedule and current poll. Configuration history stays bound to the capture site. Run a new capture at the destination.
