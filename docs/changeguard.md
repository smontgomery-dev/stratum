# Stratum ChangeGuard and BGP peering

Use **Wizards → Routing · BGP**. Select two switches at one site for a reciprocal pair, or one switch and **External peer** for a directly connected firewall/router. Enter existing interface addresses, local and peer AS numbers and the exact names of reviewed input and output route maps. Equal AS numbers select iBGP. Different AS numbers select eBGP. The review shows which side owns each address. For a Palo Alto upstream, configure the reverse neighbor and routing policies on the firewall separately. Stratum never authenticates to the external peer.

Scope is new directly connected IPv4 unicast peers in the default routing table. Prepare L3 connectivity, route maps and any required route origination first. The wizard does not create permit-all policies, redistribute routes, configure multihop or change an existing BGP neighbor. On IOS XE it creates a per-neighbor peer group with both policies before attaching the neighbor. Existing explicit address-family configurations are rejected. Review routing and reachability independently before confirming. An established session alone does not prove that the expected routes are exchanged.

## Enabling local deployment

Leave the default installation unchanged for read-only monitoring. Deploy initially in a disposable isolated lab. For local changes, only the separate worker reads write credentials. Do not use the monitoring account. These are the prerequisites for a guarded deployment.

1. Enroll a locally collected, supported switch with a current successful poll, serial number, model and exact release. The API and worker must share the database, installation encryption key and collector identity. Configure MANAGEMENT_CIDRS and verified SSH host keys.
2. On Catalyst 9300 IOS XE 17.12, enable a working native configuration archive with sufficient space. Test one-minute confirmed changes and restore access on that exact lab image first. Ensure no other software or operator is changing the device. Use a privileged SSH account with exec and shell channels. Configurations with automatic changes may fail the hash check.
3. For Nexus 9000 NX-OS 10.3(x), independently review and pre-stage a **complete** configuration as `bootflash:stratum-guard.cfg`. The reviewed changes must appear in that file. The worker verifies full baseline and candidate SHA-256 hashes from the grant and checks the wizard delta. The independent review must cover the entire file, including unrelated lines. Never use the wizard snippet as a replacement file. To obtain both hashes from authorized local lab files use the shared `guard_device.fingerprint()` function, which strips volatile leading headers. Keep those files outside the repository.
4. Set up a private, read-only worker mount. For Compose put `known_hosts` and `grants.json` in the ignored `guard-secrets/` directory, readable by UID 10001. Key each grant by the device ID returned by the scoped inventory. Use the organization ID, exact site, exact initiating admin name, a short approved window expressed in Unix seconds and only the workflows required. An example with inactive placeholders follows.

```json
{
  "DEVICE_ID": {
    "tenant": "default", "site": "Lab", "actor": "operator",
    "address": "192.0.2.10", "platform": "iosxe", "serial": "SIM-1", "release": "17.12.4",
    "from": 0, "until": 0, "workflows": ["routing"],
    "known_hosts": "/guard/known_hosts", "username": "CHANGE_ACCOUNT", "password": ""
  }
}
```

5. For Nexus use platform `nxos` and add `baseline` and `candidate` hash strings. Grant every participating switch. The window must have over 90 seconds left during preflight. Keep the original grants and host keys available until recovery is verified. Store no credentials in Git, tickets or agent notes.
6. Set `STRATUM_CHANGEGUARD=1` for the API and worker and start Compose with `docker compose --profile changeguard up -d --build`. Retain the other profiles already in use. Outside Compose run `python guard_worker.py` separately with `STRATUM_GUARD_GRANTS` pointing at the JSON file. Keep the secret mount out of the API service. Disable new submissions by returning the API flag to 0. Do not stop verification during outstanding jobs.

Eligible grant names are `routing`, `neighbors`, `profile`, `vlan` and `lacp`. NX-OS voice profiles, unsupported releases, firmware changes and wireless changes remain plans only. Site bootstrap changes local inventory. [vPC](vpc.md) retains its own gated worker. The deployment limit is 16 devices. A new poll or a changed plan requires another review. Reusing a previously submitted approval requires a fresh poll.

## Remote sites

Stratum ChangeGuard's timed rollback runs for switches this server reaches itself. It does not run through a Stratum Relay: it would need a switch account with its password stored at the site, and Stratum keeps no credentials there. Until 2026-12-26 that was possible with `guard-grants.json`. A Stratum Relay no longer reads that file, and **Sites → Stratum Relays** says so when one is left. Delete it at the site and change that account's password.

At Stratum Relay sites use **Apply to switch** below, or **Configure** on a port. The server signs in through the Stratum Relay, the password stays on the server, and [Safe undo](safe-undo.md) puts the earlier configuration back when a change cuts Stratum off.

## Applying on other switches

Stratum ChangeGuard's timed rollback drives Catalyst 9300 17.12 and Nexus 9000 10.3. On every other Cisco IOS, IOS XE and NX-OS switch (for example a Catalyst 9200 on 26.2) the VLAN, site-wide VLAN, port profile, port description, discovery, LACP and port security wizards still produce the exact lines, and the review shows **Apply to switch** beside them.

**Apply to switch** opens the [remote console](routing.md) on that switch with the lines listed under **Reviewed configuration**: `configure terminal`, the plan, `end`, then `write memory` (`copy running-config startup-config` on NX-OS). Nothing runs until you choose **Apply all lines** and confirm it once. Stratum then sends one line at a time, waits for the prompt, and stops at the first line the switch refuses, saying which line it was, how many ran before it and that nothing was saved. When every line ran it polls the switch so the change shows at once. You watch the whole exchange in the terminal.

This needs console access with **Configure** on the switch and a login that opens in privileged mode; the terminal says so when either is missing. **Apply all lines** has the switch put its earlier configuration back by itself if the plan cuts Stratum off, see [Safe undo](safe-undo.md). **Type next line** sets no undo and remains for going one line at a time, and Copy for pasting from your own SSH client. Approving the rehearsal keeps a record; it does not change the switch.

For the site-wide VLAN, trunks come from the poll. Catalyst IOS XE reads `switchport mode` from RESTCONF (see [Catalyst IOS XE collection](administration.md#catalyst-ios-xe-collection)); internal ports such as AppGigabitEthernet are skipped. If a switch reports no trunk, the plan creates only the VLAN and says so. At Stratum Relay sites the Stratum Relay must run this release to report trunks.

**Choosing switches.** Every switch at the site starts included. Clear a switch's box in step 1 to leave it out (or **Clear all**, then tick the ones you want); the count shows how many are in. Left-out switches get no lines, keep their VLANs and trunks, cannot own the gateway SVI, and are named at the top of the review. The API takes them as `exclude` (device ids) on `POST /change-plans` for `kind: "vlan"` only.

## Countdown and recovery

Review the per-switch delta and click **Apply with Stratum ChangeGuard** after checking consent. Stratum ChangeGuard reserves all targets against concurrent changes, console sessions and movement, and checks grants and configuration before writing. The common 60-second budget starts at staging. Each device starts its own native rollback timer. The available time in the browser is shorter because staging takes time and confirmation closes five seconds early. Confirmation records the request first. The worker checks the running configuration, timer and BGP state on every target before sending confirmations. Confirmed changes affect running configuration only.

**Cancel / let revert**, closing the browser, loss of connectivity, or a missed deadline leave unconfirmed timers to run out. The executor checks the original hashes after a grace period. Reopen Wizards to view active jobs. Recovery verification may finish later than the 60-second timer. A confirmation across two switches is not atomic. A partial commit or unverified restoration keeps the targets reserved under **uncertain**. Use independent recovery access to restore the approved baselines, then choose **Verify rollback**. Never infer recovery from a lost SSH session. The worker persists encrypted fingerprints and normalized plans, never raw device responses.

## Command references and remaining validation

- [IOS XE confirmed changes](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/cf_command_ref/C_commands.html), [timer inspection](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/Cisco_IOS_Configuration_Fundamentals_Command_Reference/show_through_show_fm_summary.html) and [Catalyst configuration replacement](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/config-replace/configuration-replace.html).
- [Catalyst 9300 17.12 BGP](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/rtng/b_1712_rtng_9300_cg/configuring_bgp.html), [routing commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/command_reference/b_1712_9300_cr/unicast_routing_commands.html), [VLANs](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/vlan/b_1712_vlan_9300_cg/configuring_vlans.html), [EtherChannel and edge ports](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/command_reference/b_1712_9300_cr/layer_2_3_commands.html) and [LLDP](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/int_hw/b_1712_int_and_hw_9300_cg/configuring_lldp__lldp_med__and_wired_location_service.html).
- [Nexus 10.3 commit-timeout](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-103x/m-performing-configuration-replace.html), [BGP](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-release-103x/m-n9k-configuring-advanced-bgp-102x.html), [interfaces](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/interfaces/cisco-nexus-9000-nx-os-interfaces-configuration-guide-103x.pdf#page=133), [switchport commands](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/config/b_n9k_config_commands_103x/m_s_cmds.html), [LACP](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus3600/103x/configuration/interfaces/cisco-nexus-3600-nx-os-interfaces-configuration-guide-103x/m-configuring-port-channels.html) and [show commands](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/command-reference/show/b_n9k_show_commands_103x/n9k_show_commands_103x_CLT_chapter.html).

The vendor references establish the command families. Fixture tests do not certify an individual SKU, maintenance release, archive filesystem, prompt format or rollback behavior. Verify failure, expiry and partial confirmation on isolated hardware before considering deployment.
