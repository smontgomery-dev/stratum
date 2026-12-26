# Current state and next steps

Living handoff for Codex and Claude. Update this file whenever the work queue changes. Last updated 2026-12-19 by Claude (connector overhaul: certificate rotation, Stratum-named releases, firewall syslog).

## Where the code is

| Branch | Tip | State |
|---|---|---|
| `codex/release-candidate` | `29c6d93` until the PR merges | **Shared base for Codex and Claude.** Combined release candidate (SSO, deploy fixes, ACLs, UniFi API, switch face, HA). |
| `codex/one-command` | see `git log -1` | **Newest deployment tip.** Includes Claude 64cf9e5. Fresh Ubuntu uses the [README one-liner](../../README.md#install-with-one-command) with a read-only GitHub token. Keep codex/one-command available until the documented branch changes. The stratum-linux package remains available. |
| `claude/mark-devices-offline` | see `git log -1` | merged to main 2026-12-26. **Mark offline** on device pages (`offline.py`, migration 142). See [offline.md](../offline.md). |
| `claude/site-vlans` | see `git log -1` | Open PR into `codex/one-command`. **Network → VLANs**: VLANs at a site with subnets and clients. Browser-only (`vlans.js`), no API or migration. |
| `claude/clients-hub` | see `git log -1` | Open PR into `codex/one-command`. Clients is the single client list with cable/Wi-Fi icons; Wired clients and Wireless › Clients removed. Builds on merged `claude/site-clients`: **Network → Clients**: every wired and wireless client at a site with IP and MAC, one row per MAC. Browser-only (`siteclients.js`), no API or migration. Needs a check against Sam's real switches and controllers. |
| `claude/m365-sign-in-setup` | see `git log -1` | Open PR into `codex/one-command`. Settings › Authentication is a list of sign-in methods with a guided setup (Microsoft 365 enterprise app SAML or app registration, Duo, Okta, Google, any SAML 2.0 / OpenID Connect). Settings API body is now `{connections, local}`. See the top CHANGELOG-AGENTS entry. |
| `claude/connector-overhaul` | see `git log -1` | PR into `codex/one-command`. Connector certificate rotation (7 days, two-step, revert), hub certificate 90 days with hot renewal, launcher API 2, releases named by Stratum version, tunnel record splitting and Cloudflare diagnostics, `CONNECTOR_PROXY`, hub-pushed site settings, **Monitor → Firewall** from firewall syslog. Migrations 054 and 055. See the top CHANGELOG-AGENTS entry, [connectors.md](../connectors.md#certificate-rotation) and [firewall.md](../firewall.md). |
| `claude/noc-unifi`, `claude/unifi-nearby-networks`, `claude/dhcp-dns-autotrust` | see `git log -1` | merged to main 2026-12-26 with the rows marked with that date. UniFi on the NOC dashboard and release of removed devices, nearby networks for UniFi, DHCP and DNS servers trusted through their agent (migration 143). Need one real UniFi site and one Windows DHCP server. |
| `claude/unifi-config` | see `git log -1` | merged to main 2026-12-24. **UniFi changed through its controller**: ports, VLAN-only networks, Wi-Fi, restart and PoE (`unifi_config.py`, `unifi_settings.py`, `unifisetup.js`, no migration). Open: a real console, a live switch, a real API key and cloud key. |
| `claude/unifi-hosted` | see `git log -1` | merged to main 2026-12-24. **UniFi hosted or cloud controller**: guided setup from Add device (`unifi_hosted.py`, `unifi_hosted.js`, no migration) for unifi.ui.com (Site Manager API key), or a controller at its own address (local user or Network API key); lists sites, matches them to Stratum sites, the hub polls them. See [unifi.md](../unifi.md#hosted-or-cloud-controller). Needs one run against a real hosted controller and a real Site Manager key. |
| `claude/meraki-networks` | see `git log -1` | merged to main 2026-12-24. **Match Meraki networks to sites**: guided setup from Add device (`meraki_networks.py`, `meraki_networks.js`, no migration). See [meraki.md](../meraki.md#match-networks-to-sites). Needs one run with a real read-only Dashboard API key. |
| `claude/capacity-unifi` | see `git log -1` | merged to main 2026-12-26. **Capacity for UniFi** (migration 145), on top of `claude/unifi-no-open-port`. Needs a look at a real UniFi site. See [capacity.md](../capacity.md#unifi). |
| `claude/unifi-no-open-port` | see `git log -1` | merged to main 2026-12-26. Hosted UniFi through Ubiquiti's cloud reads the full classic detail (`Classic.with_key`), so a controller hosted by another company needs no open port. See [unifi.md](../unifi.md#no-open-port-at-the-controller). Needs one run with a real unifi.ui.com key. |
| `claude/unifi-add-choice` | see `git log -1` | merged to main 2026-12-24. Add device asks how UniFi equipment is managed (cloud, hosted, on site, not sure). UniFi switches get LLDP neighbors with both ports, port MAC tables, serials and per-client traffic from the controller's `stat/device`. See [unifi.md](../unifi.md#what-an-imported-unifi-site-shows-next-to-a-cisco-site). |
| `claude/cve-exposure` | see `git log -1` | **Security → CVEs** (threat_intel.py, cves.js, migration 052): releases matched to NVD, CISA KEV and EPSS with patching plans. See [cves.md](../cves.md) and the top CHANGELOG-AGENTS entry. |
| `claude/suspicious-clients` | see `git log -1` | **Security → Suspicious clients** (suspicious.py, suspicious.js, migration 056): replugs, many MACs, spoofed MACs and IPs, security violations, with an AI review. See [suspicious-clients.md](../suspicious-clients.md). |
| `claude/scheduled-reboot` | see `git log -1` | **Schedule** on device pages: restarts at site local time (IOS XE, NX-OS, EOS, AOS-CX, Junos) and Catalyst 9000 software updates (stage ahead, activate with auto-abort, commit). Clock and NTP checked first. Operations › Scheduled tasks; Settings › Device writes switches. Migration 050. See the top CHANGELOG-AGENTS entry and [scheduled-tasks.md](../scheduled-tasks.md). |
| `claude/firmware-rollouts` | see `git log -1` | Merged to main 2026-12-22. **Firmware › New rollout**: Catalyst 9000 upgrades of a site in waves with a link check, `install abort` and rollback (firmware_rollouts.py, rollouts.js, migration 100). See [firmware-rollouts.md](../firmware-rollouts.md). Needs a real Catalyst 9000, first a spare one. |
| `claude/fortigate-managed` | merged to main 2026-12-22 | FortiSwitches and FortiAPs through their FortiGate (fortinet.py, `drivers.FortiFabric`, migration 092). See [fortinet.md](../fortinet.md). Needs a check against a real FortiGate with FortiLink: poll shapes, one port change, one VLAN. |
| `claude/safe-undo` | see `git log -1` | **Safe undo**: the switch holds the old settings and puts them back when a change cut Stratum off (drivers.py "Safe undo", port_config.py, `consoleUndo` in switch.js, no migration). See [safe-undo.md](../safe-undo.md). Needs one trial per platform on a spare switch: NX-OS scheduler output, IOS event manager output, AOS-CX automatic checkpoint. |
| `claude/switch-port-config` | see `git log -1` | Local until sam pushes it. **Configure port** dialog (port_config.py, portconfig.js, `drivers.port_job`, migration 081) for IOS, IOS XE, NX-OS, EOS and AOS-CX; port changes on by default. See [port-config.md](../port-config.md) and the top CHANGELOG-AGENTS entry. Needs lab validation per platform. |
| `claude/cisco-cbs` | merged | Cisco Business 250/350 over SSH (platform `cbs`), 220 over SNMP. Needs a check on a real CBS switch. See [cisco-business.md](../cisco-business.md). |
| `claude/network-diagram` | see `git log -1` | Local until sam pushes it; on top of `claude/switch-port-config`. Network diagram rebuilt (diagram.js, diagrams.py, migration 082): traffic, link matching from both ends, saved corrections per site. See the top CHANGELOG-AGENTS entry. Needs a check against real LLDP reports. |
| `claude/save-startup-connector` | see `git log -1` | **Save to startup** on switch device pages, central and connector sites (config_save.py, `drivers.save_startup`, migrations 047 and 049). Turned on in Settings › Device writes. See the top CHANGELOG-AGENTS entry and [save-config.md](../save-config.md). |
| `claude/simple-updates-tab` | see `git log -1` | Open PR into `codex/one-command`. Settings › Updates is one status card; the updater builds before stopping services, keeps a heartbeat during long steps, explains Git failures, re-offers a failed update and restarts itself when its own code changes. Real Docker lab passed (see the top CHANGELOG-AGENTS entry). After merge, Sam runs `sudo ./stratumctl upgrade` once so the updater image is rebuilt. |
| `claude/port-security-macs` | see `git log -1` | Open PR into `codex/one-command`. Port panel **Add MAC** / **Remove** (ChangeGuard intent `port_security`; lines to paste outside C9300 17.12 / N9K 10.3) and IOS XE 26.1/26.2 table reads (MAC, neighbors, secure MACs). See the top CHANGELOG-AGENTS entry. |

| `claude/real-switch-faces` | see `git log -1` | Open PR into `codex/one-command`. Switch faces drawn after the real model (`switch_models.js` from the NetBox device-type library, `panels` in visuals.js); see [switch-face.md](../switch-face.md). |
| `claude/windows-tunnel` | see `git log -1` | Windows app (MSI 0.5.0) pairs and runs through Cloudflare Tunnel with an `https://` setup code; MSI offered in tunnel mode. PR into `codex/one-command`. |
| `claude/connector-public-hub` | see `git log -1` | Hub aliases (public name plus LAN IP), setup code per name, bare code hidden. Merged into `codex/one-command`. |
| `claude/connector-setup-updates` | merged (PR #5) | **Merged into `codex/one-command`.** Connector setup readiness, hub heartbeat, console-added management networks (`/state/management-networks`), `stratumctl setup`, `set-networks`, `updates on` with a stored read-only token, and upgrade prompting for it. Sam's lab server needs this merged, then `upgrade` and `setup`. See the top CHANGELOG-AGENTS entry. |
| `claude/deploy-verify` | `64cf9e5` | Based on `codex/redundant-ha`; end-to-end deployment check and first-upgrade fixes (stratumctl, install.sh, system_backup.py). Included in codex/one-command. |
| `codex/redundant-ha` | see PR checks | PR #3, based on PR #2. Routed A/B and a small independent witness C are the default. |
| `codex/production-polish` | see `git log -1` | Restore preflight, PostgreSQL writer selection, HA lease guard and Docker rollback labs. Based on `4e13ea4` in PR #1. |
| `claude/agent-handoff-tidy` | see `git log -1` | Open PR into `codex/release-candidate`: deployment hardening plus the docs reorganization. Start here only while that PR is unmerged. |
| `claude/deployment-hardening` | `8097d26` | Fleet performance, `./stratumctl` upgrades and backups, cluster health, security fixes. Included in `claude/agent-handoff-tidy`. |
| `claude/scheduled-reports` | see `git log -1` | merged to main 2026-12-22 (PR 40). **Overview › Reports**: weekly PDF per organization (reports.py, report_layout.py, pdf.py, reports.js, migration 106). See [reports.md](../reports.md). Needs one report through a real Google or Microsoft mailbox. |
| `claude/intrusion-detection` | see `git log -1` | On top of `claude/decrypted-traffic` and `claude/cloudflare-update-build`. **Security › Intrusion detection** (intrusion.py, intrusion.js, migration 139): Suricata beside a Docker connector. Presets and findings in plain words, and sizes for a bigger connector (`packet_probe.SIZES`, `Ring`, `Apart`), on `claude/intrusion-preset` (intrusion_words.py, migration 141), merged to main 2026-12-26. See [intrusion-detection.md](../intrusion-detection.md). On main and signed by sam (installers 2026.12.24.25). Needs a real firewall. |
| `main` | see `git log -1` | **Newest deployment tip since 2026-12-22**, followed by production. Holds everything merged that day: port configuration, network diagram, site map and WAN links, six themes, DHCP/DNS agent installer, connector host firewall (Windows 0.8.1), configure-mode console on by default, the proxy lookup fix, per-second internet monitoring with providers and outages, the speed test, and one-click alert email. Merges and tags need Sam's approval. |

- Migrations in use 001–044 (043 `ha_nodes`/`ha_events`, 044 `samples.status` and dashboard indexes, both on `claude/deployment-hardening`). **Next free: 146** (145 `claude/capacity-unifi` DHCP ranges of a device, 144 unused, 143 `claude/dhcp-dns-autotrust` roles of DHCP/DNS agents, 142 `claude/mark-devices-offline` devices marked offline, 141 `claude/intrusion-preset` presets and findings of intrusion detection, 140 `claude/server-side-sign-in` relay heartbeat and device trust per site, 139 `claude/intrusion-detection` intrusion detection, 138 `claude/wireless-config` Wi-Fi access, 137 `claude/firewall-config` firewall access, 136 `claude/decrypted-traffic` decrypted traffic, 135 `claude/connector-projection` connector traffic per day, 131 `claude/auto-quarantine` quarantine recommendations, 132 `claude/firewall-rule-cleanup` firewall rules, 134 `claude/change-timeline` device restarts, 130 and 133 are unused, 129 `claude/firewall-log-tabs` firewall event details, 128 `claude/rotate-credentials` password rotations, 125 `claude/capacity-forecast` capacity forecasts, 124 self-updating agents, 126 `claude/replace-switch` switch replacements, 127 `claude/cable-optic-health` cable and optic health, 123 `claude/agent-hardening-2` the release each DHCP/DNS agent runs, 122 `claude/client-vpn` client VPN sessions, 121 `claude/ping-test` ping tests, 120 `claude/client-quarantine` client quarantine, 119 `claude/bulk-port-changes` bulk approval requests, 117 `claude/notes` notes; 118 is unused; 116 `claude/connector-listeners` what connectors receive, 112 `claude/network-search` client places, 113 `claude/packet-capture` packet captures, 114 `claude/rogue-dhcp-arp` DHCP servers and ARP bindings, 115 `claude/authentication` RADIUS sessions and sign-ins, 111 `claude/device-testing` real device tests, 110 `claude/synthetic-monitoring` synthetic checks, 109 `claude/mobile-app` phone app, 108 `claude/device-lifecycle` lifecycle and contracts, 107 `claude/meraki-local`, 101 `claude/flow-analysis` flow analysis, 102 `claude/ipam` IP addresses, 106 `claude/scheduled-reports` weekly reports, 105 `claude/change-approvals` change approvals, 100 `claude/firmware-rollouts` site firmware rollouts, 102 to 104 left for parallel work, 099 `claude/config-compliance` baselines, compliance outcomes and exceptions, 098 `claude/config-backups` backup policies and version notes, 097 `claude/connector-key-protection` connector key storage, 096 `claude/long-history` long history, 095 `claude/hyperv-hosts` Hyper-V hosts, 094 Proxmox VE hosts, 093 `claude/getting-started` setup guide, 092 FortiSwitch and FortiAP, 091 `claude/cisco-cbs` Cisco Business platform, 090 connector ports, 089 VMware ESXi hosts, 088 profile pictures, 085 `claude/site-internet-outages`, 086 `claude/speed-test`, 087 one-click alert email) (057 `lan_ai`, `ai_reports.task`, `ai_reports.lan_revision` on `codex/local-ai`; 056 `ai_reports.kind`, `suspicious_expected` on `claude/suspicious-clients`; 054 and 055 claimed by the connector overhaul; 050 `sites.timezone`, `device_clocks`, `reboot_schedules`, `firmware_images`, `firmware_jobs` on `claude/scheduled-reboot`; 052 `threat_intel` on `claude/cve-exposure`; 053 `api_tokens`, `api_webhooks`, `api_webhook_events` on `claude/read-api`; 045 `console_access`, 046 `console_relays` on `claude/console-over-connector`, 047 `config_saves` on `claude/save-startup-config`, 048 `devices.ssh_key` on `claude/routing-iosxe-26`, 049 `write_settings` on `claude/save-startup-connector`). Re-check with `handoff.py` before claiming.

- [PR #2](https://github.com/smontgomery-dev/stratum/pull/2) on 56c8b9c passed SQLite (646/15), all three image checks, both Docker rollback labs, failover and the 3,000-device fleet. Three PostgreSQL partition fixtures assumed TCP on Linux. See the latest PR checks for the Unix socket fix.

## Start

```sh
git fetch --depth=300 origin
# Once the PR from claude/agent-handoff-tidy is merged (check: git merge-base --is-ancestor origin/claude/agent-handoff-tidy origin/codex/release-candidate)
git switch -c codex/<topic> origin/codex/release-candidate
# While it is still open, branch from origin/claude/agent-handoff-tidy instead
git config --local core.hooksPath .githooks
python handoff.py --since 29c6d93     # everything since the Codex release candidate
```

## Work queue (in order)

Phone app security review — `claude/mobile-app-security` (no migration), merged to main 2026-12-26, see the top CHANGELOG-AGENTS entry and [mobile-app.md](../mobile-app.md). Open: a real iPhone and Android phone (install, push, Microsoft sign-in inside the installed app), a bounce of a spare real port.

Passwords stay on the server — `claude/server-side-sign-in` (migration **140**): the server signs in to site devices through the connector's relay link, `site_relay.py`, `site_jobs.py`, `site_trust.py`, see [connectors.md](../connectors.md#passwords-stay-on-the-server). Needs no new signature. Connectors that have not updated are not polled. Open: one real site with a real switch, first a spare one; poll time and hub CPU at a far site; whether remote ChangeGuard (passwords typed at the site) should go too.

Projected connector traffic — merged to main 2026-12-24 (migration **135**): Administration › Connector traffic › Projected, `traffic_forecast.py`, see [connector-traffic.md](../connector-traffic.md#projected). Open: compare one day with the interface counters of a real site's router; `decrypted` is reserved in `hub_traffic.TYPES` for `claude/decrypted-traffic`.

Decrypted traffic — merged to main 2026-12-24 (migration **136**): reads the decrypted traffic mirror of a FortiGate or Palo Alto, see [decrypted-traffic.md](../decrypted-traffic.md). Open: a real FortiGate, then a real Palo Alto; packet rate on a real site computer; whether findings should raise alerts or feed Suspicious clients.

Organization administrators manage their own connectors — merged to main 2026-12-24 (no migration), see [connectors.md](../connectors.md#who-can-manage-connectors).

Agent installs that update themselves — merged to main 2026-12-24 (migration **124**), see [connector-security.md](../connector-security.md). Open: every site connector needs its installer run once; a real Docker Desktop, and a restart of the computer in the middle of an update.

Automatic quarantine — `claude/auto-quarantine` (migration **131**): recommendations with their evidence, phone, and acting without a person (off by default), `auto_quarantine.py`, see [auto-quarantine.md](../auto-quarantine.md). Open: a real rogue DHCP server behind DHCP snooping on a spare switch, first with a person, then with acting turned on.

Firewall logs by type — `claude/firewall-log-tabs` (migration **129**): Security › Firewall logs in seven tabs, `firewall_logs.py`, `firewall.js`, see [firewall.md](../firewall.md#the-tabs). Open: compare every tab with sam's FortiGate-60F.

Site documentation — `claude/site-documentation` (no migration): **Site settings › Site documentation (PDF)**, `site_documentation.py`, `documentation_layout.py`, see [site-documentation.md](../site-documentation.md). Waits for sam's push and merge. Open: compare one document with a real site.

Change impact tab — `claude/change-impact-tab` (no migration): **Change impact** next to the review in every dialog that changes a switch, `impact.py`, `impact_scope.py`, `impact.js`, see [what-if.md](../what-if.md). The first part, what loses its connection, is merged. Waits for sam's go-ahead to push. Open: compare with a real site, first a site with a known second path and a switch that is a gateway; which VLANs phones and access points use; IPv6 networks; networks in a VRF.

Hardening pass — `claude/hardening-pass` (no migration): encrypted off-box copies of system backups with a weekly restore check (`backup_offsite.py`, [system-backups.md](../system-backups.md)), firmware rollouts and single updates held for a second administrator, five new lab checklist items. Merged to main 2026-12-23. Open: a real bucket and a real NAS; the full restore check on PostgreSQL from the scheduler; restarts and Save to startup under approvals if sam wants them; the same route sweep for `claude/authentication` once merged; sam's three lab rounds on real gear.

Replace a failed switch — `claude/replace-switch` (migration **126**): **Replace** puts VLANs and ports back from the last backup and checks the links, `replacement.py`, see [replace-switch.md](../replace-switch.md). Open: the first replacement of a real switch, in the lab, per platform.

Change a firewall — merged to main 2026-12-24 (migration **137**): **Configure** and **Web page** on a firewall, both off until allowed for it, `firewall_config.py`, `firewall_device.py`, `firewall_web.py`, `firewallsetup.js`, see [firewall-config.md](../firewall-config.md). Open: a real FortiGate with a Read/Write token (add an unused address first, then a rule that is off), a real page through a real connector, then forms for Palo Alto, OPNsense, Sophos, SonicWall, MikroTik, ASA, FTD and SRX.

Configure the Wi-Fi of a Catalyst 9800 — merged to main 2026-12-24 (migration **138**): **Configure** on a controller and its access points, off until allowed for it, `wireless_config.py`, `wirelesssetup.js`, `drivers.wifi_job`, see [wireless-config.md](../wireless-config.md). Not tried on a real controller. Open: a lab C9800 (location of one access point first, then a network no policy tag has, then the security of a network on the air), then bands of a network, flexible radios and AAA servers.

Configure a switch — merged to main (no migration): **Configure** on one switch, `switch_config.py`, `switchsetup.js`, `drivers.switch_job`, see [switch-config.md](../switch-config.md). `claude/switch-interfaces` is **local until sam pushes it**: Configure opens on Ports (state, connected devices, embedded port form, restart), and port settings on Junos, OS10, SONiC and ArubaOS-Switch (`drivers.PORT_OTHERS`, `test_port_vendors.py`). Open: port-channels, spanning tree and access lists on the five SSH platforms; FortiSwitch, UniFi and Meraki; spanning tree and access lists on AOS-CX; MTU and port security in the port view; one change of each kind on a spare real switch per platform.

VRFs — `claude/vrf-management` (no migration): `vrfs.py`, `drivers.vrf_job`, see [vrfs.md](../vrfs.md). Open PR into main, waits for sam. Open: one VRF on a spare real switch of each platform; moving routed interfaces into a VRF with their addresses kept; removing a VRF.

Cables and optics — `claude/cable-optic-health` (migration **127**): failing cables and weakening optics, see [cable-health.md](../cable-health.md). Waits for sam's merge. Open: read one real switch per platform through Administration › Device testing (NX-OS and EOS light levels first), then error counters and light for Aruba, UniFi, Meraki and FortiSwitch.

Wi-Fi health — `claude/wifi-health` (no migration): why a client's Wi-Fi is bad, `wifi_health.py`, see [wifi-health.md](../wifi-health.md). Local until sam pushes it. Open: compare with a real Catalyst 9800, UniFi console and FortiGate, first the frames sent again and UniFi channel use; single clients of Aruba controllers.

Notes — `claude/notes` (migration **117**): notes on sites, devices, ports, access points, VLANs and clients, Operations › Notes, see [notes.md](../notes.md). Merged to main 2026-12-23. Open: nothing known; notes in the phone app if sam wants them.

Bulk port changes — `claude/bulk-port-changes` (migration **119**): one approval for many ports, trunk VLAN add and remove, undo, see [port-config.md](../port-config.md#several-ports-at-once). Merged to main 2026-12-23. Open: a bulk VLAN and PoE change on spare ports of a real switch.

Firewall rule cleanup — `claude/firewall-rule-cleanup` (migration **132**): Security › Firewall rules, `firewall_rules.py`, `drivers.FortiRules`, see [firewall-rules.md](../firewall-rules.md). Local until sam pushes it. Open: compare with a real FortiGate.

Client VPN — `claude/client-vpn` (migration **122**): Network › Client VPN, `vpn_clients.py`, `drivers.PanosClients`, `drivers.FortiClients`, see [client-vpn.md](../client-vpn.md). Merged to main 2026-12-23. Open: compare with a real GlobalProtect, FortiGate, ASA, Check Point and Firebox; client profiles read it through `vpn_clients.lookup`.

Rogue DHCP and ARP spoofing — `claude/rogue-dhcp-arp` (migration **114**): Security › DHCP and ARP, `lan_threats.py`, see [dhcp-arp.md](../dhcp-arp.md). Waits for sam's approval to merge. Open: a real snooping message of each switch vendor (AOS-CX and EOS wording is not verified); a home router on a lab port; the DHCP request copy on a Docker connector and an installer option for it.

Lifecycle — `claude/device-lifecycle` (migration **108**, merged to main 2026-12-23): Administration › Lifecycle, `assets.py`, `lifecycle.HARDWARE`, see [lifecycle.md](../lifecycle.md). Open: compare the model names of real devices with the patterns; access points of Cisco and FortiGate controllers (they are not devices here); serial numbers of stack members; Juniper and Fortinet dates (no readable public page).

What a connector receives — `claude/connector-listeners` (migration **116**): Sites › Connectors › What it receives, `listeners.py`, see [connectors.md](../connectors.md#what-a-connector-receives). Open: a real Windows and Docker connector; RADIUS accounting arrives with `claude/authentication` (migration 115).

Real device testing — `claude/device-testing` (migration **111**): Administration › Device testing, see [device-testing.md](../device-testing.md). Merged to main 2026-12-22. Open: the first test of each real platform, captures into `tests/compat/captures/`, replay for FortiGate, SNMP and the virtual hosts.

DHCP/DNS agent hardening — `claude/agent-hardening-2` (migration **123**, agent 2.2.0, Windows 0.10.1, merged to main 2026-12-23): see [dhcp-dns-agent.md](../dhcp-dns-agent.md#when-something-goes-wrong) and `test_agent_hardening.py`. Open: the two PowerShell scripts on a real DHCP and DNS server (the role check by Windows service is new), a pilot of the 30-minute alert.

DHCP/DNS agent beside the connector — `claude/agent-beside-connector` (no migration, Windows 0.10.0): two services in one app, see [dhcp-dns-agent.md](../dhcp-dns-agent.md#on-the-same-computer-as-the-site-connector). Open: a pilot on a real DHCP server that is also the site connector; the Windows workflow (`verify_install.py` now runs both services).

Password rotation — `claude/rotate-credentials` (migration **128**, waiting for sam to approve the merge): Configuration › Switch passwords, `credential_rotation.py`, `rotation.js`, `drivers.login_job`, see [credential-rotation.md](../credential-rotation.md). Open: one spare switch of each platform, above all IOS (SSH) and Aruba CX; the SNMP user on Aruba CX; Junos, Dell and Cisco Business.

Client quarantine — `claude/client-quarantine` (migration **120**, on top of `claude/client-profiles`; merged to main 2026-12-23): `quarantine.py`, `quarantine.js`, `drivers.client_block`, approvals kind `client`, see [client-quarantine.md](../client-quarantine.md). Open: one real switch port each way; a real Catalyst 9800 (does it drop a connected client at once?), FortiGate and UniFi console (does the API key work on `cmd/stamgr`?); ArubaOS 8 and Meraki.

Client profiles — `claude/client-profiles` (no migration; merged to main 2026-12-23): Network › Clients, click a client, `client_profile.py`, `mac_vendors.py`, see [client-profiles.md](../client-profiles.md). Open: a real site with Authentication and a DHCP/DNS agent; refresh `mac_vendors.tsv.gz` now and then; link MAC addresses on the Authentication pages to the profile (`clientDetail.openFor({site, mac, ip})`) and show the vendor there (`mac_vendors.name`); traffic of earlier addresses.

RADIUS log — `claude/radius-logs` (no migration, merged to main 2026-12-23): Authentication › RADIUS log, `radius_journal.py`, and one way to show names and IP addresses on every Authentication page. Open: drop the guard around `import mac_vendors` once `claude/client-profiles` is on main; keep the earlier IP addresses of a session that changes address.

Authentication — `claude/authentication` (migration **115**, PR 48, merge approved by sam on 2026-12-23): the Authentication section (Overview, Sessions, Sign-ins and failures, Users and devices, RADIUS servers and certificates), `radius_collector.py` at the connector, `radius_logs.py`, `radius_auth.py` and `radius.js`, see [authentication.md](../authentication.md). Open: nothing has met a real RADIUS server yet. Try the log readers on real Cisco ISE, ClearPass, NPS and FreeRADIUS lines, accounting from a real switch and controller, the health and certificate checks against each product, and the Docker and Windows connectors with UDP 1813. Then RADIUS over TLS (RadSec), switch messages of other vendors, and a link from a client's page to its sign-ins.

Network search — `claude/network-search` (migration **112**, waiting for sam to approve the merge): Network › Search and Ctrl+K, `netsearch.py`, see [search.md](../search.md). Open: compare the chosen port with real switches, above all ports with phones and unmanaged switches.

IP addresses — `claude/ipam` (migration **102**, merged to main 2026-12-22): see [ipam.md](../ipam.md). Open: run agent 2.1.0 on a real Windows DHCP server and compare scope use, exclusions and declined addresses with the DHCP console.

Audit log — `claude/audit-log` (migration **103**; 099 to 102 are claimed by sibling threads of 2026-12-22): see [audit-log.md](../audit-log.md). Open: before and after values for automations, mail, log destinations and threat feeds; a real Entra ID and Okta tenant for sign-in.

Change approvals — `claude/change-approvals` (migration **105**): Configuration › Approvals, `approvals.py`, see [approvals.md](../approvals.md). Merged to main. Open: notify approvers by email or chat; try a held port change on a real switch.

Flow analysis — `claude/flow-analysis` (migration **101**): NetFlow, IPFIX and sFlow at the connector, see [flow-analysis.md](../flow-analysis.md). Merged to main 2026-12-22. Open: one real FortiGate and one Catalyst or Nexus, the Docker and Windows connectors, a Windows MSI build with the new firewall rule.

Synthetic monitoring — `claude/synthetic-monitoring` (migration **110**): see [synthetic-monitoring.md](../synthetic-monitoring.md). Merged to main 2026-12-22. Open: a Windows and a Docker connector, a real phone system, the SaaS hosts from a real site.

Internet quality, provider and outages — `claude/site-internet-outages` (migration **085**): see [internet.md](../internet.md). Open: a real site with a connector, a Windows connector (`IcmpSendEcho`), alerts for an outage or a poor connection.

Speed test — `claude/speed-test` (migration **086**; 085 belongs to the site ping, ISP and outages work): **Troubleshooting → Speed test**, see [troubleshooting.md](../troubleshooting.md). Cloudflare's pauses are handled on `claude/speed-test-polish` (merged to main 2026-12-23). Open: run it through a real site connector on a fast line, consider a speed test server of our own, and schedule tests or alert on a slow line if sam wants it.

Site map and internet connection — `claude/site-map` (migrations **083**, **084**): see [site-map.md](../site-map.md). Merged to main 2026-12-22. Open: read a real FortiGate with a performance SLA or link monitor, a real MX and an ASA or PAN-OS; an issue and alert for an unstable or down WAN link.

Connector host firewall — `claude/syslog-firewall` (migration **090**): syslog and trap ports per connector in the console and in Add firewall (`receiver_ports.py`), Windows connector 0.9.1 rules limited to private and site networks, configurable syslog and trap ports, `site-firewall.sh` for ufw and firewalld, see [syslog.md](../syslog.md#host-firewall). Open: run the Windows connector workflow (install, upgrade, removal), try real ufw, firewalld and Docker hosts, and try the generated trap commands with another port on a real OS10 and AOS-CX switch.

External database — `claude/project-thread-1x687q` (migration **078**): all data on a Patroni cluster behind a FortiGate virtual server, Settings › Database (test, prepare and switch), onboard fallback with exactly-once history replay, `install-database.sh`. See [database.md](../database.md). The installer asks local or external on first install, and `stratumctl move-database` moves live. Open: a fresh Docker install on an external server; run it against Sam's real Patroni pair and FortiGate; browser check of the Database tab.

Alert email — `claude/project-thread-1x687q` (migration **080**), one-click sign-in and SMTP on `claude/project-thread-omtj9p` (migration **087**): Alerts › Email delivery with Sign in with Google / Microsoft through installation-wide apps (Sign-in apps panel or STRATUM_GOOGLE_/STRATUM_MICROSOFT_CLIENT_ID), SMTP with a password, per-organization and per-site Google Workspace (service account or signed-in mailbox) and Microsoft 365 (app registration with certificate or secret, or signed-in mailbox) senders and alert recipients; alert emails and the automation email action use them, SMTP stays as a fallback. See [email-alerts.md](../email-alerts.md). Open: register the two sign-in apps and send through a real Workspace and Microsoft 365 tenant on the dev server; HTML email; per-rule recipients.

Phone app — `claude/mobile-app` (migration **109**; 107 is `claude/meraki-local`, 108 left for a parallel thread): `/app` with push alerts, acknowledge, mute and port bounce, see [mobile-app.md](../mobile-app.md). Open: a real iPhone and Android phone over `https://`, and a bounce on one spare port per platform, central and through a connector.

Alert channels and maintenance windows — `claude/alert-channels` (migration **104**; 099 to 103, 105 and 106 are for the other threads of 2026-12-22): see [alert-channels.md](../alert-channels.md). Open: send to a real Teams workflow, Slack webhook and PagerDuty service; mute automation notifications too, if sam wants it.

Hyper-V — `claude/hyperv-hosts` (migration **095**): Add device › Virtualization host › Microsoft, `drivers.HypervHost` and `drivers.NtlmAuth`, see [hyper-v.md](../hyper-v.md). Merged to main 2026-12-22. Open: poll a real host (local and domain account, counters, a team, a trunk) from a site connector.

Proxmox VE — `claude/proxmox-hosts` (migration **094**): Add device › Virtualization host › Proxmox, `drivers.ProxmoxHost`, see [proxmox.md](../proxmox.md). Merged to main 2026-12-22. Open: poll a real node and a cluster (counters, SDN, guest agent), traffic of physical adapters.

VMware ESXi — `claude/esxi-hosts` (migration **089**): Infrastructure › Virtual hosts, Add device › Virtualization host › VMware, `drivers.EsxiHost`, `virtual.py`, see [esxi.md](../esxi.md). Merged to main 2026-12-22. Open: poll a real ESXi host (traffic counters, CDP/LLDP hints, distributed switch); vCenter as a source. Machines show in Clients and on the network diagram (`virtualView.hosts`, `topoVirtual`).

Network change timeline — `claude/change-timeline` (migration **134**): Overview › Timeline, `timeline.py`, see [timeline.md](../timeline.md). Local until sam pushes it. Open: read one real day at a site with syslog and backups on, and check the restart times of real switches.

Capacity forecasts — `claude/capacity-forecast` (migration **125**): Overview › Capacity, `capacity.py`, see [capacity.md](../capacity.md). Open: compare PoE budgets with real Catalyst, AOS-CX, FortiSwitch and SNMP switches; port rates on NX-OS, EOS and AOS-CX so that their uplinks get a forecast.

Long history — `claude/long-history` (migration **096**): Overview › History and Settings › History, `history.py`, see [history.md](../history.md). Merged to main 2026-12-22. Open: port rates on NX-OS, EOS and AOS-CX; measure table sizes on a large live fleet.

UPS power — `claude/project-thread-1x687q` (migration **077**, `device_platforms` row only): Infrastructure › UPS power, Add device › UPS, `drivers.SnmpUps`, UPS issues and two automation triggers, see [ups.md](../ups.md). Open: poll a real UPS card (APC NMC and one RFC 1628 card), history charts, UPS traps to issues, environmental sensors and PDUs.

Automations — `claude/project-thread-kxf5it` (migration **074**, 075 claimed): phase 1 done locally, see [automations.md](../automations.md). Open: real Teams and SMTP delivery on the dev server; phase 2 approvals and write actions.

Server security review (19 Dec) — `claude/project-thread-1x687q` (migration **070**, console access expiry). Done: console expiry and renew, bounded logs, worker/hub health checks, Health and `doctor` warnings, `set-listen ADDRESS`. Open, waiting on Sam: short-lived operator updater, encrypted off-server backups, off-host log destination, separate connector hostname, Cloudflare Access/Entra for people. See [security.md](../security.md#december-19-2026-server-review).

Firewall vendors and VPN tunnels — `claude/firewall-vendors-asa-pan-wg` (migration **061**; 062 reserved, unused): ASA, FTD, PAN-OS and WatchGuard over SNMP, Network → VPN tunnels, vendor logos, WatchGuard syslog. Open: confirm the OIDs listed under Watch in its CHANGELOG-AGENTS entry on real units; raise an issue when a tunnel goes down. See [firewall.md](../firewall.md).

Multi-tenancy — `claude/multi-tenancy` (no migration; 068 was reserved and is unused): platform administrators create an organization with its first administrator and add administrators to any organization from **Organizations** (`POST /organizations/administrators`). `test_tenant_isolation.py` calls every route as another organization's administrator with this organization's site, device and people and fails on any leak or change; keep it passing when adding routes. Open: per-organization branding and limits, invitations by email instead of a typed password, organization administrators managing their own API tokens, and whether `/cves/refresh` (shared threat intel, any administrator can trigger it) should be platform-only.

Config compliance — `claude/config-compliance` (migration **099**): baselines, drift since a change, own lines, exceptions, alert, see [compliance.md](../compliance.md). Waits for sam's approval to merge. Open: compare the outcomes with a real device of each platform; the automation action `compliance.evaluate`.

Config backups — `claude/config-backups` (migration **098**), merged to main 2026-12-22: site schedules, reasons and retries, FortiGate, comparison, notes and restore plans, see [config-backups.md](../config-backups.md). Open: a real FortiGate and Catalyst; CLI text for IOS XE; ArubaOS 8.

Connector key protection — `claude/connector-key-protection` (migration **097**), merged to main 2026-12-22: keys in the TPM or Windows key storage (`connector_keys.py`), the signed channel on the direct port, a 24-hour overlap after rotation and the old-certificate warning. See [connector-security.md](../connector-security.md#key-protection). Open: watch a real Windows service and a Docker host with a TPM move their keys; build the connector image and the MSI; pair straight into the TPM; TPM attestation.

Connector overhaul — `claude/connector-overhaul` (migrations **054**, **055**). Open: rebuild the Windows MSI from this branch (workflow_dispatch on `windows-connector.yml`) and replace `Stratum-Site-Connector-x64.msi` (update its SHA in docs/windows-connector.md and tests) so Windows sites get launcher API 2 and lose the routing box; until then MSI 0.5.0 rotates through API 1 updates. Run the rotation once through Sam's real Cloudflare tunnel and check Monitor → Firewall with his firewall. CA rollover (CA lasts to ~2036) is not implemented.

Read-only API — `claude/read-api` (migration **053**): Settings › API access tokens, `/api/v1/summary` and friends, signed status webhooks; see [read-api.md](../read-api.md). Open: Colony to switch its bridge to a token and `/api/v1/summary`; decide whether organization administrators should manage their own tokens.

CVEs — `claude/cve-exposure` (migration **052**). Open: first live refresh on Sam's server (outbound HTTPS to services.nvd.nist.gov, www.cisa.gov, api.first.org must be allowed; otherwise set the mirror URLs), Helm values for the env vars, optional Cisco openVuln source for exact fixed releases, and handing plan waves to the scheduled firmware update.

Suspicious clients — `claude/suspicious-clients` (migration **056**). Open: check on Sam's C9200 that MAC tables and syslog `client_security` messages arrive; add firewall DHCP/DNS syslog signals once the connector overhaul lands; tune thresholds with real data.

Device uptime — `claude/device-uptime` (merged into `codex/one-command`): `uptime_seconds` in every poll result and the `poll.restarted` event (1404). See the top CHANGELOG-AGENTS entry. Open: OS10 and AOS-S report null until a source is verified on a lab switch.

Port security MACs — `claude/port-security-macs` (open PR). After merge and upgrade, Sam's C9200 on 26.2 should show its MAC table and secure MACs on the next poll. ChangeGuard is not qualified on C9200 or 26.x, so MAC changes there are lines to paste; qualifying it needs a lab switch (archive rollback timer and `configure confirm`).

Site-wide VLAN — `claude/site-vlan-wizard`: Catalyst IOS XE now reports trunks (switchport mode from RESTCONF native config) and the wizard gives paste-ready lines on switches ChangeGuard does not drive. Open: confirm on Sam's C9200 26.2 after the connector updates; qualify ChangeGuard on C9200/26.x.

Site clients — `claude/site-clients` adds **Network → Clients** (docs/administration.md#clients-at-a-site). Open: check on Sam's lab that wired MACs of wireless stations collapse into the wireless row (MAC formats from C9800/UniFi vs. switch tables), and that wired IPs appear where the gateway is a managed switch. If sites grow past a few thousand clients, move the merge server-side into one `GET /sites/clients` endpoint.

Site VLANs — `claude/site-vlans` adds **Network → VLANs** (docs/administration.md#vlans-at-a-site): VLANs at a site with gateway subnets from routing snapshots and /24s from client IPs. Browser-only (`vlans.js`). Open: check on Sam's lab; a controller-reported client VLAN (C9800 / UniFi) would remove the "VLAN not reported" group.

Routing — `claude/routing-iosxe-26` (migration **048** `devices.ssh_key`): routing is on by default, IOS XE 26.1/26.2 supported, SSH host keys are trusted on the Routing page and sent to connectors. Open: check on Sam's C9200. The Windows app's routing checkbox is removed on `claude/connector-overhaul` (needs the MSI rebuild).

DHCP/DNS agent and client drill-down — migrations **065** and **068** (`client_identity.py`, `dhcp_role.py`, `clientdetail.js`, docs/dhcp-dns-agent.md). The agent is a role of the site connector MSI and pushes to the on-site connector, never the hub. Open for the connector work: add `dhcp_role` to `connector_runtime.EXTRA`; in `connector.py` start `dhcp_role.Listener` on TCP 6516 with the receiver TLS context, send `listener.outgoing()` as `message["dhcp"]`, then `delivered(sent)` and `apply(jobs.get("dhcp"))`; publish 6516 in compose and site install; MSI role choice (Site connector / DHCP/DNS agent) that runs `dhcp_role.pair` at setup and `dhcp_role.run_agent` as the service, a firewall rule for 6516 on connector hosts, tray status from `dhcp-agent-status.json`; agent updates via the `release`/`install` callbacks (verify the signed bundle); a Sites › Connectors button calling `clientDetail.manage()`. Then pilot on Sam's Windows DHCP/DNS server, the UDP 67 packet listener, more fingerprint rules.

Site clients — **Network → Clients** (merged, PR #13) is now the only client list: `claude/clients-hub` removes the Wired clients page, the Wireless › Clients tab and `clients.js` (old `#/wired` and `#/clients` links open Clients filtered). See docs/administration.md#clients-at-a-site. Open: check on Sam's lab that wired MACs of wireless stations collapse into the wireless row (MAC formats from C9800/UniFi vs. switch tables), and that wired IPs appear where the gateway is a managed switch. If sites grow past a few thousand clients, move the merge server-side into one `GET /sites/clients` endpoint.

In-app console — `claude/console-in-app` claims migration **045** (`console_access`). The device page Terminal sets up SSH access (confirmed host key, monitoring or separate login) without grant files. Connector sites: `claude/console-over-connector` (046 `console_relays`) relays the terminal through the site connector. Open: HA multi-node API relay.

Self-signed switch certificates — `claude/switch-cert-pin` pins a switch's HTTPS certificate by SHA-256 fingerprint (device page **Trust this certificate**, or Test connection). Sam's Catalyst `mtx-coreswitch-01` needs it merged into `codex/one-command`, an upgrade, then one click. Design and limits: [administration.md](../administration.md#switches-with-a-self-signed-certificate) and the top CHANGELOG-AGENTS entry. Open: a browser check of both trust screens.

Save to startup — Works centrally and through site connectors, switched on in Settings › Device writes. Still open: the save on real hardware for each platform (docs/save-config.md table) and a verified API save for OS10, SONiC and ArubaOS 8, which show the CLI command for now. New device writes add a `write_settings` row and a checkbox on that tab.

In-app updates — The Updates tab and updater changed on `claude/simple-updates-tab` (see its CHANGELOG-AGENTS entry). Still unverified: the Alpine updater image, PostgreSQL backups through the updater, and a real GitHub token. `tests/browser.cjs` stops at the Sites connector step before Settings on `codex/one-command`; fix that first so the Settings section runs in the full suite.

Connector downloads — **Sites → Download connector** ships the 0.4.0 MSI from [build 50418116671](https://github.com/smontgomery-dev/stratum/actions/runs/50418116671) and builds the ZIP from the running release. For a Windows runtime update, rebuild with `windows-connector.yml`, verify both jobs and artifact digest, then replace the root MSI and update its SHA-256 in `test_connectors.py` and `docs/windows-connector.md`. Keep the ZIP guide list and `.dockerignore` in sync. Code signing remains open.

Installer handoff — [ad473a1 passed all 14 jobs](https://github.com/smontgomery-dev/stratum/actions/runs/50411813790). For PR #4, tests/ubuntu_lab.sh now installs the parent, upgrades to the tip and checks opt-in external access before and after reboot, then loopback restoration. Use the [upgrade command](../install.md#update-an-installed-lab-and-allow-remote-access). Keep the README and install guide commands in sync.

1. **Merge up.** PRs #1 → #2 → #3 are a linear stack with no conflicts, then `codex/one-command` on top. Until they merge, branch new deployment work from `codex/one-command`.
   PR #1 merges `claude/agent-handoff-tidy` (it contains `claude/deployment-hardening`) into `codex/release-candidate`; it fast-forwards today. After it merges, every new branch starts from `codex/release-candidate`. Run the full checks below on that tip and ask Sam before merging to `main` and tagging. If `codex/release-candidate` moved first, expect conflicts only in the generated `CHANGELOG.md` and `releases.js`; regenerate with the hook and run `python release_notes.py --check`.
2. **Console on paged inventory.** Pages still load the full `/inventory` (about 1 s p50 at 4,000 devices). Move the device table to `GET /inventory/devices` (device_pages.py); it needs a server-side attention filter and numeric sorts first.
3. **Rollups.** 168 h `/activity` (1.0 s) and 24 h `/talkers` (1.6 s) scale with table size. Add hourly rollup tables (new migration, both engines). Talker rows can reach about 90M on a full fleet.
4. **Edge partition detection.** A partition between the active node and the load balancer, with the database still reachable, is not detected. Either the edge exposes a witness the node checks, or the standby probes the edge.
5. **HA deployment.** Sam has routed networks only, two full hosts and one small independent VM. Use Settings > HA setup > Routed networks. The [routed job on PR #3 passed](https://github.com/smontgomery-dev/stratum/actions/runs/50136080555). Repeat it on staging with health-checked DNS. The separate floating-IP lab passed a full simulated host loss. Validate VRRP, backup recovery and loss of a complete host. Existing deployments need an explicit migration.
6. **Recovery.** Exercise `./stratumctl upgrade` from a `main` install (abff8ed, migration 009, no stratumctl) after `git pull`; the release-candidate path passed in a Docker 29 lab.
   Both Docker labs restored the original image, schema, row and key after a failed migration health check. Still needed on staging: off-host restore, scheduled retention and a two-host upgrade. Unify console and CLI backup locations.
7. **Platform alert route.** Cluster events 1900–1905 reach the System log and log forwarding only. Add an email/Teams route if operators need failover paging.
8. **Audit cursor.** Done for the page: `/audit/search` ends each page on a whole second. The older `GET /audit` list still can skip same-second rows.
9. **External validation (needs Sam's lab, never production):** Microsoft 365 enterprise application (SAML), Duo SAML and Entra ID OpenID Connect on real tenants (docs/sso.md); real Cloudflare tunnel with one Linux site; site installer on Raspberry Pi arm64/armv7; Windows MSI receiving syslog and a trap from a real switch, token pairing, tunnel transport, code signing, certificate renewal; UniFi OS console (API key, pinning, one restart and one PoE cycle on a lab port); NX-OS 9.3 and IOS XE 16.12 tables (docs/compatibility-matrix.md "What still needs a lab"); rendered ACLs per vendor; switch face port maps per model; offboarding undo lines; VXLAN wizard output on OS10, AOS-CX and IOS XE.
10. **After the lab:** gate UniFi `acl-rules` (10.0+) and `firewall/policies` (10.1+) on `UniFi.unifi_version()`; `syslog` and `issue` alert rule kinds; Helm/k8s read-only root filesystem; AI review against Sam's Ollama + Open WebUI server.

## Checks before handing off

Python 3.12 from the repository root, after `pip install -r requirements-dev.txt`:

```sh
python -m pytest -q                                   # SQLite, about 5 minutes
STRATUM_TEST_POSTGRES=1 python -m pytest -q           # PostgreSQL via pgserver 0.1.4, isolated clusters only
STRATUM_TEST_POSTGRES=1 python -m pytest -q test_cluster.py test_ha.py
ruff check .
mypy --ignore-missing-imports --check-untyped-defs <file list in README "Development">
node --check <each changed .js file>; node tests/switch_face.cjs; node tests/browser.cjs
python release_notes.py --check
```

Deployment milestones also need `docker compose config`, `helm lint chart`, `tests/image_smoke.py` and the Docker HA lab (`COMPOSE_FILE=compose.ha-test.yaml STRATUM_HA_LAB=1 docker compose up -d --build --wait && python3 tests/ha_failover.py`, with the environment the `failover` job in `.github/workflows/release-candidate.yml` sets). Never point tests or labs at a real deployment or real switches.

## Files that need coordination

`siteclients.js` reads `monitor.valid`, `monitor.explain` and `monitor.matches` (keep those exports), `ha.py`, `cluster.py`, `db.py` fence, `poll.py` `main()` task list, `api.py` (inventory, audit, wired, system routes), `device_pages.py`, `settings.js` tab list, `events.py` catalog with docs/logging.md, `stratumctl`, `install.sh`, `updater.py`, `system_backup.py`, Dockerfile `COPY` lists (test_deploy checks imports), `compose*.yaml`, migrations 043–044.

## Decisions to keep

- The PostgreSQL lease is the single source of truth for the active node; heartbeats (`ha_nodes`) are display only.
- Cluster checks run inside the active polling worker (`cluster.watch`), so one evaluator exists per installation.
- Pagination is additive (`/inventory/devices`); existing endpoints keep their defaults.
- Restores require an exact migration match unless `--with-code` rolls the code back too.
