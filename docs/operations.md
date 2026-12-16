# Operations in Stratum

Use Wizards to review intent against a fresh poll. Approval records a rehearsal under ChangeGuard. No new switch or firmware write transport is installed. The existing vPC lab mode retains its separate opt-in. Site bootstrap creates the inventory record and hands off to connector pairing and explicit adoption.

## Configuration history

Admins choose a device under Config backups. Capture now uses the next poll, including when the site is remote. Upgrade the site bundle with the server. An old connector cannot provide a snapshot. Off is the default. A failed capture leaves history intact. Keep the vault key with your recovery materials. Only scoped administrators can read decrypted versions. Limit access as configuration may contain private data even after best-effort redaction.

Versions contain normalized configuration lines or sorted model paths. They are for comparison, not for restoring secrets or replacing device startup configurations. Limit 512 KiB and 15,000 lines per version. Missing permissions, unsupported releases, timeouts and unrecognized responses appear as unavailable. Identical consecutive snapshots are deduplicated. No automatic expiry.

### Fixed reads and reference material

- [IOS XE RESTCONF](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/prog/configuration/1713/b_1713_programmability_cg/m_1712_prog_restconf.pdf#page=16) for 17.12 Catalyst and 9800 native configuration, excluding operational data.
- [Nexus 10.3 NX-API](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-release-103x/m-n9k-nx-api-cli-101x.html) ASCII show running-config and [Catalyst IOS 15.2](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_2_e/configuration/guide/b_1522e_2960_2960c_2960s_2960sf_2960p_cg/m_1522e_sm_swadmn_2960_2960s_2960c_cg.html) over host-key verified SSH.
- [Arista EOS](https://www.arista.com/en/um-eos/eos-configuration-files) show running-config through eAPI in text format, 4.30–4.35.
- [Junos get-configuration](https://www.juniper.net/documentation/us/en/software/junos/junos-xml-protocol/topics/ref/tag/junos-xml-protocol-get-configuration.html) with the committed database, Junos 21–24.
- [OS10 RESTCONF](https://dl.dell.com/topicspdf/dell-emc-smartfabric-os10_Users-Guide16_en-us.pdf#page=576) 10.5 and [SONiC management framework](https://github.com/sonic-net/SONiC/blob/master/doc/mgmt/Management%20Framework.md?plain=1) 202405 use the [RESTCONF config filter](https://tools.ietf.org/html/rfc8040#section-4.8.1). Coverage depends on the models exposed by the image and the account.

These are fixture targets. Vendor references describe the underlying reads, not validation of every build or model. Verify model coverage on a disposable lab image before enabling a schedule. No raw HTTP responses are persisted.

## Alert routes

Set STRATUM_ALERT_ROUTES on the polling worker via a secret. The JSON keys are organization ID and exact site name. Update routes after site renames. Example with reserved addresses

```json
{"default":{"Test lab":{"webhook":"https://hooks.example.invalid/events","teams":"https://teams.example.invalid/flow","email":{"host":"smtp.example.invalid","port":587,"from":"ops@example.invalid","to":"noc@example.invalid"}}}}
```

Email requires STARTTLS. Add user and password to the email object for authenticated SMTP. Teams uses an Adaptive Card workflow. Keep HTTP client debug logging disabled. Only enable channels provisioned for that site. Missing destinations retry up to five attempts. Webhooks can deduplicate by event ID. Disabling a channel cancels queued deliveries. A port must first be observed up for a down transition. Config changes require scheduled backups.
